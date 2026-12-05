#!/usr/bin/env python3
"""C2H6O 云端静态分析器。

输入一个样本文件，输出结构化报告：PE 结构、导入表、可疑字符串、YARA 命中、
行为画像与综合评分。不执行样本，纯静态；动态沙箱仍留在本地 Windows 测试机。

设计目标：24MB 以内的样本在 1 秒级完成分析，畸形 PE 不能把 worker 弄崩。
"""
from __future__ import annotations

import hashlib
import math
import os
import re
import struct
from datetime import datetime, timezone

MAX_STRING_SCAN = 32 * 1024 * 1024

# 超过这个大小就不再整文件读入内存，走 analyze_large：头部解析 + 抽样熵
DEEP_LIMIT = 64 * 1024 * 1024
HEAD_LIMIT = 8 * 1024 * 1024

# ---------------------------------------------------------------- 基础工具

def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def clamp(v: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, v))


def u16(b, off):
    return struct.unpack_from('<H', b, off)[0] if off + 2 <= len(b) else 0


def u32(b, off):
    return struct.unpack_from('<I', b, off)[0] if off + 4 <= len(b) else 0


def u64(b, off):
    return struct.unpack_from('<Q', b, off)[0] if off + 8 <= len(b) else 0


MACHINES = {0x014c: 'x86', 0x8664: 'x64', 0x01c0: 'ARM', 0xaa64: 'ARM64'}
SUBSYSTEMS = {1: 'native', 2: 'GUI', 3: 'CUI', 9: 'Windows CE', 16: 'Boot'}

# ---------------------------------------------------------------- PE 解析

class Section:
    __slots__ = ('name', 'va', 'vsize', 'raw_ptr', 'raw_size', 'flags', 'entropy')

    def __init__(self, name, va, vsize, raw_ptr, raw_size, flags):
        self.name = name
        self.va = va
        self.vsize = vsize
        self.raw_ptr = raw_ptr
        self.raw_size = raw_size
        self.flags = flags
        self.entropy = 0.0

    @property
    def perms(self):
        r = bool(self.flags & 0x40000000)
        w = bool(self.flags & 0x80000000)
        x = bool(self.flags & 0x20000000)
        return ('R' if r else '') + ('W' if w else '') + ('X' if x else '')

    def to_dict(self):
        return {
            'name': self.name, 'vsize': self.vsize, 'rawSize': self.raw_size,
            'perms': self.perms, 'entropy': round(self.entropy, 2),
        }


class PE:
    def __init__(self, data: bytes):
        self.data = data
        self.ok = False
        self.is_pe = False
        self.is_64 = False
        self.machine = ''
        self.subsystem = ''
        self.timestamp = 0
        self.entrypoint = 0
        self.image_base = 0
        self.sections: list[Section] = []
        self.imports: dict[str, list[str]] = {}
        self.exports: list[str] = []
        self.resource_count = 0
        self.has_signature = False
        self.has_clr = False
        self.overlay_size = 0
        self.overlay_entropy = 0.0
        self.parse_error = ''
        self._parse()

    def _parse(self):
        try:
            self._parse_inner()
        except Exception as exc:  # noqa: BLE001 - 畸形 PE 只记录，不抛出
            self.parse_error = f'{type(exc).__name__}: {exc}'

    def _parse_inner(self):
        d = self.data
        if len(d) < 0x40 or d[:2] != b'MZ':
            return
        e_lfanew = u32(d, 0x3C)
        if e_lfanew <= 0 or e_lfanew + 24 > len(d) or d[e_lfanew:e_lfanew + 4] != b'PE\0\0':
            return
        self.is_pe = True
        coff = e_lfanew + 4
        self.machine = MACHINES.get(u16(d, coff), hex(u16(d, coff)))
        nsec = u16(d, coff + 2)
        self.timestamp = u32(d, coff + 4)
        opt_size = u16(d, coff + 16)
        opt = coff + 20
        magic = u16(d, opt)
        self.is_64 = magic == 0x20B
        self.entrypoint = u32(d, opt + 16)
        self.image_base = u64(d, opt + 24) if self.is_64 else u32(d, opt + 28)
        self.subsystem = SUBSYSTEMS.get(u16(d, opt + (68 if self.is_64 else 68)), 'unknown')
        dd_off = opt + (112 if self.is_64 else 96)
        ndd = u32(d, opt + (108 if self.is_64 else 92))
        dirs = []
        for i in range(min(ndd, 16)):
            dirs.append((u32(d, dd_off + i * 8), u32(d, dd_off + i * 8 + 4)))

        sec_off = opt + opt_size
        raw_end = 0
        for i in range(min(nsec, 96)):
            base = sec_off + i * 40
            if base + 40 > len(d):
                break
            name = d[base:base + 8].rstrip(b'\0').decode('ascii', 'replace')
            vsize = u32(d, base + 8)
            va = u32(d, base + 12)
            raw_size = u32(d, base + 16)
            raw_ptr = u32(d, base + 20)
            flags = u32(d, base + 36)
            sec = Section(name, va, vsize, raw_ptr, raw_size, flags)
            if raw_ptr < len(d):
                sec.entropy = entropy(d[raw_ptr:min(raw_ptr + raw_size, len(d))])
            self.sections.append(sec)
            raw_end = max(raw_end, raw_ptr + raw_size)

        if raw_end and len(d) > raw_end:
            self.overlay_size = len(d) - raw_end
            self.overlay_entropy = entropy(d[raw_end:])

        if len(dirs) > 4 and dirs[4][0] and dirs[4][1]:
            self.has_signature = True
        if len(dirs) > 14 and dirs[14][0]:
            self.has_clr = True
        if len(dirs) > 2 and dirs[2][0]:
            self.resource_count = self._count_resources(dirs[2][0])
        if len(dirs) > 1 and dirs[1][0]:
            self.imports = self._parse_imports(dirs[1][0])
        if len(dirs) > 0 and dirs[0][0]:
            self.exports = self._parse_exports(dirs[0][0])

    def _rva_to_off(self, rva: int) -> int:
        for s in self.sections:
            if s.va <= rva < s.va + max(s.vsize, s.raw_size):
                delta = rva - s.va
                if delta < s.raw_size:
                    return s.raw_ptr + delta
        return rva if rva < len(self.data) else -1

    def _parse_imports(self, rva: int) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        d = self.data
        off = self._rva_to_off(rva)
        if off < 0:
            return out
        for i in range(64):
            desc = off + i * 20
            if desc + 20 > len(d):
                break
            name_rva = u32(d, desc + 12)
            thunk_rva = u32(d, desc + 16) or u32(d, desc)
            if not name_rva:
                break
            n_off = self._rva_to_off(name_rva)
            if n_off < 0:
                break
            dll = d[n_off:n_off + 64].split(b'\0')[0].decode('ascii', 'replace')
            funcs = []
            t_off = self._rva_to_off(thunk_rva)
            if t_off >= 0:
                step = 8 if self.is_64 else 4
                for j in range(200):
                    p = t_off + j * step
                    if p + step > len(d):
                        break
                    val = u64(d, p) if self.is_64 else u32(d, p)
                    if not val:
                        break
                    if val & (1 << (63 if self.is_64 else 31)):
                        funcs.append(f'#{val & 0xFFFF}')
                    else:
                        h_off = self._rva_to_off(val & 0x7FFFFFFF)
                        if h_off < 0 or h_off + 2 > len(d):
                            break
                        nm = d[h_off + 2:h_off + 2 + 64].split(b'\0')[0].decode('ascii', 'replace')
                        funcs.append(nm)
            out[dll] = funcs
        return out

    def _parse_exports(self, rva: int) -> list[str]:
        d = self.data
        off = self._rva_to_off(rva)
        if off < 0:
            return []
        count = u32(d, off + 20)
        names_rva = u32(d, off + 32)
        noff = self._rva_to_off(names_rva)
        out = []
        if noff < 0:
            return out
        for i in range(min(count, 200)):
            p = noff + i * 4
            if p + 4 > len(d):
                break
            n_off = self._rva_to_off(u32(d, p))
            if n_off < 0:
                break
            nm = d[n_off:n_off + 64].split(b'\0')[0].decode('ascii', 'replace')
            if nm:
                out.append(nm)
        return out

    def _count_resources(self, rva: int) -> int:
        """只数资源目录第一层的条目数，够用来判断有没有版本信息/图标。"""
        off = self._rva_to_off(rva)
        d = self.data
        if off < 0 or off + 16 > len(d):
            return 0
        named = u16(d, off + 12)
        ids = u16(d, off + 14)
        return named + ids


# ---------------------------------------------------------------- 字符串

URL_RE = re.compile(rb'https?://[^\x00\x20\x0a\x0d"\'<>]{4,160}', re.I)
IP_RE = re.compile(rb'\b(?:\d{1,3}\.){3}\d{1,3}\b')
REG_RE = re.compile(rb'(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|SOFTWARE\\\\|SYSTEM\\\\CurrentControlSet)[^\x00\x0a\x0d"\'<>]{0,120}')
CMD_RE = re.compile(rb'(?:powershell(?:\.exe)?|cmd(?:\.exe)?\s+/c|wmic|mshta|rundll32|regsvr32|schtasks|certutil)[^\x00]{0,110}', re.I)
B64_RE = re.compile(rb'[A-Za-z0-9+/]{48,}={0,2}')
BTC_RE = re.compile(rb'\b(?:bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b')

RUN_KEY_RE = re.compile(rb'\\CurrentVersion\\Run|\\RunOnce|Winlogon|Image File Execution Options', re.I)
RANSOM_RE = re.compile(rb'(?:Your files|decrypt|bitcoin|ransom|\.locked|README.*txt)', re.I)
RANSOM_CN = tuple(w.encode('utf-8') for w in ('恢复文件', '文件已被加密', '解密工具', '你的文件已'))


def looks_ransom(data: bytes) -> bool:
    return bool(RANSOM_RE.search(data)) or any(w in data for w in RANSOM_CN)


def collect_strings(data: bytes) -> dict:
    out = {'urls': [], 'ips': [], 'registry': [], 'commands': [], 'base64': 0, 'cryptoWallets': []}
    urls = {m.group(0).decode('ascii', 'replace') for m in URL_RE.finditer(data)}
    ips = {m.group(0).decode() for m in IP_RE.finditer(data)}
    regs = {m.group(0).decode('ascii', 'replace') for m in REG_RE.finditer(data)}
    cmds = {m.group(0).decode('ascii', 'replace') for m in CMD_RE.finditer(data)}
    wallets = {m.group(0).decode('ascii', 'replace') for m in BTC_RE.finditer(data)}
    out['urls'] = sorted(urls)[:12]
    out['ips'] = sorted(ips)[:12]
    out['registry'] = sorted(regs)[:12]
    out['commands'] = sorted(cmds)[:12]
    out['base64'] = len(B64_RE.findall(data))
    out['cryptoWallets'] = sorted(wallets)[:6]
    return out


# ---------------------------------------------------------------- 风险画像

INJECTION_APIS = {'virtualallocex', 'writeprocessmemory', 'createremotethread', 'ntwritevirtualmemory',
                  'queueuserapc', 'setthreadcontext', 'resumethread', 'ntmapviewofsection'}
HOLLOW_APIS = {'ntunmapviewofsection', 'zwunmapviewofsection', 'ntcreateprocessex'}
DOWNLOAD_APIS = {'urldownloadtofile', 'internetopenurl', 'internetopen', 'winhttpopen', 'urlmon', 'shellexecute'}
PERSIST_APIS = {'regsetvalueex', 'regcreatekeyex', 'regsetvalue', 'createservice', 'changeserviceconfig'}
CRYPTO_APIS = {'cryptencrypt', 'cryptgenkey', 'bcryptencrypt', 'cryptacquirecontext'}
ANTI_APIS = {'isdebuggerpresent', 'checkremotedebuggerpresent', 'ntqueryinformationprocess',
             'ntsetinformationthread', 'outputdebugstring'}
CRED_APIS = {'credenumerate', 'lsaretrieveprivatedata', 'minidumpwritedump', 'samiconvert'}
LOCKER_APIS = {'blockinput', 'setwindowpos', 'systemparametersinfoa', 'systemparametersinfow',
               'switchdesktop', 'createswitchdesktop'}
LOCKER_TEXT = (b'Your computer is not working right now', b'reinstall the system',
               b'STOP: Null', b'Windows Update')


def analyse_behavior(pe: PE, strings: dict, yara_matches: list) -> tuple[list, list, float]:
    """返回 (行为标签, 人类可读理由, 风险分)。"""
    tags, reasons = [], []
    risk = 0.0

    raw_funcs = {f.lower() for fs in pe.imports.values() for f in fs}

    def api_set(candidates):
        out = set()
        for f in raw_funcs:
            if f in candidates:
                out.add(f)
            elif f.endswith(('a', 'w')) and f[:-1] in candidates:
                out.add(f[:-1])
        return out

    all_funcs = raw_funcs
    dlls = {k.lower() for k in pe.imports}

    def add(tag, label, pts, reason):
        nonlocal risk
        tags.append({'id': tag, 'label': label})
        reasons.append(reason)
        risk += pts

    inj = api_set(INJECTION_APIS)
    if len(inj) >= 2:
        add('process-injection', '进程注入', 18,
            f'导入 {", ".join(sorted(inj)[:4])}：具备在目标进程分配内存并执行代码的能力')

    if api_set(HOLLOW_APIS) and {'writeprocessmemory', 'setthreadcontext'} & raw_funcs:
        add('process-hollowing', '进程镂空', 15, '导入 NtUnmapViewOfSection 等函数：典型的进程镂空手法')

    dl = api_set(DOWNLOAD_APIS)
    if dl and strings['urls']:
        add('downloader', '下载执行', 12, f'联网 API（{", ".join(sorted(dl)[:3])}）+ 内嵌 URL，具备下载后续载荷的能力')

    if api_set(PERSIST_APIS) and RUN_KEY_RE.search(pe.data):
        add('persistence', '开机自启', 12, '写入 Run/RunOnce 注册表键：样本试图建立持久化')

    if api_set(CRYPTO_APIS) and looks_ransom(pe.data):
        add('ransomware', '勒索行为特征', 16, '加密 API + 勒索提示文本：具备加密文件并索要赎金的行为特征')

    low = pe.data.lower()
    locker_hits = sum(1 for t in LOCKER_TEXT if t.lower() in low)
    if locker_hits >= 2 or (api_set(LOCKER_APIS) and locker_hits >= 1):
        add('screen-locker', '伪造蓝屏/锁屏', 18,
            '包含伪造系统蓝屏/重装提示文本，配合置顶窗口/阻断输入：典型的屏幕锁')

    raw_disk = any(t in low for t in (b'physicaldrive', b'\\device\\harddisk', b'\\??\\physicaldrive'))
    boot_words = any(t in low for t in (b'bootkit', b'mbr', b'bootmgr', b'boot sector'))
    if raw_disk:
        add('raw-disk', '原始磁盘访问', 16,
            '包含直接访问物理磁盘的路径/接口：可能改写 MBR/GPT 或分区表')
        if boot_words or api_set({'deviceiocontrol', 'writefile'}):
            add('bootkit', '引导区篡改', 20,
                '原始磁盘访问 + 引导区关键词/扇区写入 API：具备改写 MBR/GPT 的能力')

    keylog = api_set({'setwindowshookexa', 'setwindowshookexw', 'getasynckeystate', 'getkeyboardstate'})
    if keylog:
        add('keylogger', '键盘记录', 10, '安装键盘钩子/轮询按键：可能记录用户输入')

    cred = api_set(CRED_APIS)
    if cred:
        add('credential-access', '凭据访问', 12, f'导入 {", ".join(sorted(cred)[:3])}：可能读取凭据或转储进程内存')

    anti = api_set(ANTI_APIS)
    if len(anti) >= 2:
        add('anti-analysis', '反分析', 8, f'导入 {", ".join(sorted(anti)[:3])}：检测调试器/沙箱环境')

    packed_names = {'upx0', 'upx1', 'upx2', '.aspack', '.adata', '.mpress1', '.mpress2', 'pec1', 'pec2'}
    if {s.name.lower() for s in pe.sections} & packed_names:
        add('packed', '加壳', 10, '节区名命中 UPX/ASPack/MPRESS 等壳特征')

    if pe.sections:
        hi = [s for s in pe.sections if s.entropy >= 7.2 and s.raw_size > 4096]
        if hi:
            add('high-entropy', '高熵节区', min(12, 5 + 3 * len(hi)),
                f'{len(hi)} 个节区熵值 ≥ 7.2（最高 {max(s.entropy for s in hi):.2f}），常见于加壳或加密载荷')

    if any('W' in s.perms and 'X' in s.perms for s in pe.sections):
        add('wx-section', '可写可执行节区', 8, '存在同时可写与可执行的节区，常被用于自解码/注入')

    if pe.is_pe and not pe.has_signature:
        risk += 6
        reasons.append('无 Authenticode 数字签名')
    elif pe.has_signature:
        risk -= 8

    # 只有真 PE 才有时间戳一说，普通二进制/脚本不该在这里被扣分
    if pe.is_pe:
        if pe.timestamp:
            year = datetime.fromtimestamp(pe.timestamp, tz=timezone.utc).year
            now_year = datetime.now(timezone.utc).year
            if year < 1995 or year > now_year + 1:
                risk += 4
                reasons.append(f'PE 时间戳异常（{year} 年）')
        else:
            risk += 4
            reasons.append('PE 时间戳为 0（常见于伪造/加壳样本）')

    if strings['urls']:
        risk += min(6, 2 + len(strings['urls']))
        reasons.append(f'内嵌 {len(strings["urls"])} 个 URL')
    if strings['commands']:
        risk += min(8, 2 * len(strings['commands']))
        reasons.append(f'内嵌命令行片段 {len(strings["commands"])} 处')
    if strings['cryptoWallets']:
        risk += 8
        reasons.append('内嵌加密货币钱包地址')
    if strings['registry']:
        risk += min(6, len(strings['registry']))
    if strings['base64'] >= 3:
        risk += 4
        reasons.append(f'发现 {strings["base64"]} 段较长 Base64 数据，可能为编码载荷')

    if pe.overlay_size > 512 * 1024 and pe.overlay_entropy > 7.0:
        risk += 5
        reasons.append(f'附加数据 {pe.overlay_size // 1024} KB 且熵 {pe.overlay_entropy:.2f}（疑似捆绑载荷）')

    if pe.has_clr:
        risk -= 3

    for m in yara_matches:
        sev = str((m.meta or {}).get('severity', '')).lower()
        if sev == 'high':
            risk += 30
            reasons.insert(0, f'YARA 命中高危规则 {m.rule}')
        elif sev == 'medium':
            risk += 16
            reasons.insert(0, f'YARA 命中规则 {m.rule}')
        elif sev == 'low':
            risk += 6
            reasons.insert(0, f'YARA 命中低危规则 {m.rule}')

    return tags, reasons[:8], clamp(risk, 0, 100)


def verdict_for(risk: float, yara_matches: list) -> tuple[str, str, int]:
    high = any(str((m.meta or {}).get('severity', '')).lower() == 'high' for m in yara_matches)
    if high or risk >= 55:
        return 'malicious', 'block', 88
    if risk >= 30:
        return 'suspicious', 'sandbox', 62
    if risk >= 12:
        return 'suspicious', 'observe', 45
    # 这个字段是“威胁分”，不是“干净度”。干净样本就该是 0，
    # 之前给 95 会让前端出现「判定分 95 · 分级 clean」这种自相矛盾的卡片。
    return 'clean', 'clean', 0


# ---------------------------------------------------------------- 主入口

def analyze(path: str, sha256: str | None = None, yara_rules=None) -> dict:
    size = os.path.getsize(path)
    if size > DEEP_LIMIT:
        return analyze_large(path, size, sha256=sha256, yara_rules=yara_rules)
    with open(path, 'rb') as f:
        data = f.read()
    return analyze_bytes(data, sha256=sha256, yara_rules=yara_rules)


def analyze_bytes(data: bytes, sha256: str | None = None, yara_rules=None) -> dict:
    if sha256 is None:
        sha256 = hashlib.sha256(data).hexdigest()

    pe = PE(data)
    if pe.is_pe:
        file_type = f'PE{"32+" if pe.is_64 else "32"} {pe.machine} · {pe.subsystem}'
    elif data[:2] == b'MZ':
        file_type = 'DOS/MZ（非完整 PE）'
    else:
        head = data[:8]
        if head.startswith(b'#!') or head.startswith(b'<'):
            file_type = '脚本/文本'
        else:
            file_type = '未知二进制'

    strings = collect_strings(data[:MAX_STRING_SCAN])
    matches = []
    if yara_rules:
        try:
            matches = yara_rules.match(data=data)
        except Exception as exc:  # noqa: BLE001 - 规则错误不该拖垮分析
            matches = []
            strings.setdefault('yaraError', str(exc))

    tags, reasons, risk = analyse_behavior(pe, strings, matches)
    verdict, tier, score = verdict_for(risk, matches)

    report = {
        'schema': 'c2h6o.analysis/v1',
        'engine': 'static-1.0',
        'sha256': sha256,
        'size': len(data),
        'analyzedAt': datetime.now(timezone.utc).isoformat(),
        'fileType': file_type,
        'verdict': verdict,
        'tier': tier,
        'score': score,
        'risk': round(risk, 1),
        'reasons': reasons[:8],
        'behavior': tags,
        'fileEntropy': round(entropy(data), 2),
        'strings': strings,
        'yara': [
            {'rule': m.rule, 'severity': str((m.meta or {}).get('severity', '')),
             'tags': list(m.tags), 'meta': m.meta}
            for m in matches
        ],
        'pe': None,
    }
    if pe.is_pe:
        report['pe'] = {
            'machine': pe.machine,
            'subsystem': pe.subsystem,
            'timestamp': (datetime.fromtimestamp(pe.timestamp, tz=timezone.utc).isoformat()
                          if pe.timestamp else None),
            'entrypoint': hex(pe.entrypoint) if pe.entrypoint else None,
            'imageBase': hex(pe.image_base),
            'signed': pe.has_signature,
            'dotnet': pe.has_clr,
            'resources': pe.resource_count,
            'overlaySize': pe.overlay_size,
            'sections': [s.to_dict() for s in pe.sections[:16]],
            'imports': [{'dll': dll, 'count': len(fs), 'functions': fs[:24]}
                        for dll, fs in list(pe.imports.items())[:20]],
            'exports': pe.exports[:24],
        }
    if pe.parse_error:
        report['parseError'] = pe.parse_error

    try:
        from unpack import detect_packer, find_embedded
        up = detect_packer(data, pe)
        if up.get('packed'):
            up['embedded'] = [
                {'offset': e['offset'], 'size': e['size'], 'sha256': e['sha256'][:16]}
                for e in find_embedded(data)
            ]
        report['unpack'] = up
    except Exception:  # noqa: BLE001 - 拆包失败不该影响主判定
        report['unpack'] = None

    return report


# ---------------------------------------------------------------- 超大文件

_SAMPLE_CHUNK = 1024 * 1024
_SAMPLE_STRIDE = 64 * 1024 * 1024
_SAMPLE_MAX = 24


def _byte_hist(chunk: bytes) -> list[int]:
    """bytes.count 走 C 层扫描，比逐字节 Python 循环快两个数量级。"""
    return [chunk.count(i) for i in range(256)]


def sampled_entropy(path: str, size: int) -> float:
    """按 64MB 步长抽 1MB 采样算熵，几十 GB 的文件也只读 24MB。"""
    counts = [0] * 256
    total = 0
    taken = 0
    with open(path, 'rb') as f:
        off = 0
        while off < size and taken < _SAMPLE_MAX:
            f.seek(off)
            chunk = f.read(_SAMPLE_CHUNK)
            if not chunk:
                break
            for i, c in enumerate(_byte_hist(chunk)):
                counts[i] += c
            total += len(chunk)
            taken += 1
            off += _SAMPLE_STRIDE
    if not total:
        return 0.0
    return -sum((c / total) * math.log2(c / total) for c in counts if c)


def analyze_large(path: str, size: int, sha256: str | None = None, yara_rules=None) -> dict:
    """超过 DEEP_LIMIT 的样本：只读头部 + 抽样熵，绝不整文件读进内存。

    结论会标 partial=True，前端据此提示「只做了头部扫描」。
    """
    with open(path, 'rb') as f:
        head = f.read(HEAD_LIMIT)

    if sha256 is None:
        h = hashlib.sha256()
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(4 * 1024 * 1024), b''):
                h.update(chunk)
        sha256 = h.hexdigest()

    pe = PE(head)
    if pe.is_pe:
        file_type = f'PE{"32+" if pe.is_64 else "32"} {pe.machine} · {pe.subsystem}'
    elif head[:2] == b'MZ':
        file_type = 'DOS/MZ（非完整 PE）'
    elif head[:8].startswith(b'#!') or head[:8].startswith(b'<'):
        file_type = '脚本/文本'
    else:
        file_type = '未知二进制'

    # overlay 是相对整个文件量的，这里只有头部，置零避免误报「捆绑载荷」
    pe.overlay_size = 0

    strings = collect_strings(head)
    matches = []
    if yara_rules:
        try:
            matches = yara_rules.match(data=head)
        except Exception as exc:  # noqa: BLE001 - 规则错误不该拖垮分析
            strings.setdefault('yaraError', str(exc))

    tags, reasons, risk = analyse_behavior(pe, strings, matches)
    verdict, tier, score = verdict_for(risk, matches)

    report = {
        'schema': 'c2h6o.analysis/v1',
        'engine': 'static-1.0-partial',
        'partial': True,
        'note': (f'文件 {size / 1048576:.1f} MB，超过 {DEEP_LIMIT // 1048576} MB 的完整分析上限：'
                 f'只解析前 {HEAD_LIMIT // 1048576} MB 并按 64 MB 步长抽样计算熵，结论仅供参考'),
        'sha256': sha256,
        'size': size,
        'analyzedAt': datetime.now(timezone.utc).isoformat(),
        'fileType': file_type,
        'verdict': verdict,
        'tier': tier,
        'score': score,
        'risk': round(risk, 1),
        'reasons': reasons[:8],
        'behavior': tags,
        'fileEntropy': round(sampled_entropy(path, size), 2),
        'entropySampled': True,
        'strings': strings,
        'yara': [
            {'rule': m.rule, 'severity': str((m.meta or {}).get('severity', '')),
             'tags': list(m.tags), 'meta': m.meta}
            for m in matches
        ],
        'pe': None,
    }
    if pe.is_pe:
        report['pe'] = {
            'machine': pe.machine,
            'subsystem': pe.subsystem,
            'timestamp': (datetime.fromtimestamp(pe.timestamp, tz=timezone.utc).isoformat()
                          if pe.timestamp else None),
            'entrypoint': hex(pe.entrypoint) if pe.entrypoint else None,
            'imageBase': hex(pe.image_base),
            'signed': pe.has_signature,
            'dotnet': pe.has_clr,
            'resources': pe.resource_count,
            'overlaySize': 0,
            'sections': [s.to_dict() for s in pe.sections[:16]],
            'imports': [{'dll': dll, 'count': len(fs), 'functions': fs[:24]}
                        for dll, fs in list(pe.imports.items())[:20]],
            'exports': pe.exports[:24],
        }
    if pe.parse_error:
        report['parseError'] = pe.parse_error

    try:
        from unpack import detect_packer
        up = detect_packer(head, pe)
        up['partial'] = True
        report['unpack'] = up
    except Exception:  # noqa: BLE001
        report['unpack'] = None

    return report
