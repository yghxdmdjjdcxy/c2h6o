import re
#!/usr/bin/env python3
"""Score a Sysmon EVTX export captured inside the Windows sandbox VM.

The guest clears the Sysmon channel immediately before launching the sample and
exports it afterwards, so everything in the file belongs to this run.  We turn
raw events into weighted indicators and a 0-100 score, keeping a trimmed set of
concrete observations for the report the user sees.
"""

import json
import os
import re
import sys
from collections import Counter, OrderedDict

import xml.etree.ElementTree as ET

try:
    import Evtx.Evtx as evtx
except ImportError:  # reported upstream rather than crashing the worker
    evtx = None

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

# Our own tooling and Windows' background churn must never raise a score.
NOISE_IMAGES = {
    "curl.exe", "wevtutil.exe", "schtasks.exe", "taskkill.exe",
    "conhost.exe", "wsmprovhost.exe", "wmiprvse.exe", "taskhostw.exe",
    "dllhost.exe", "runtimebroker.exe", "searchindexer.exe",
    "trustedinstaller.exe", "tiworker.exe", "smartscreen.exe",
    "mpcmdrun.exe", "sihost.exe", "fontdrvhost.exe", "ctfmon.exe",
}

SYSTEM_DIRS = ("c:\\windows\\system32\\", "c:\\windows\\syswow64\\",
               "c:\\windows\\winsxs\\", "c:\\windows\\servicing\\")

TEMP_MARKERS = ("\\temp\\", "\\tmp\\", "\\appdata\\", "\\programdata\\",
                "\\users\\public\\", "\\downloads\\", "\\desktop\\")

NOISE_SERVICES = ("\\services\\tcpip\\", "\\services\\dnscache\\",
                  "\\services\\bam\\", "\\services\\dam\\",
                  "\\services\\vss\\", "\\services\\swprv\\",
                  "\\services\\dhcp\\", "\\services\\dnsclient\\",
                  "\\services\\nlasvc\\", "\\services\\bfe\\",
                  "\\services\\mpssvc\\", "\\services\\wuauserv\\")

SUSPECT_TLDS = (".top", ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu",
                ".buzz", ".cyou", ".rest", ".fit", ".shop", ".monster")

RARE_PORTS = {4444, 1337, 31337, 6667, 6666, 9001, 5555, 8888, 4443, 2222}

AUTORUN_KEYS = ("\\currentversion\\run", "\\currentversion\\runonce",
                "\\currentversion\\runservices")

SCRIPT_EXT = (".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf",
              ".hta", ".scr", ".vbe", ".wsh")

EXEC_EXT = (".exe", ".dll", ".sys", ".com", ".cpl", ".pif")

LOLBINS = {"mshta.exe", "regsvr32.exe", "rundll32.exe", "wmic.exe",
           "certutil.exe", "installutil.exe", "msbuild.exe", "bitsadmin.exe",
           "forfiles.exe", "pcalua.exe", "odbcad32.exe", "ieexec.exe"}

OFFICE_PARENTS = ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
                  "msaccess.exe", "wps.exe", "acrobat.exe", "acrord32.exe",
                  "foxitreader.exe")

MALICIOUS_AT = 70
SUSPICIOUS_AT = 40

# ---- ransomware vocabulary ---------------------------------------------------
# 蜜罐/用户目录里的“重要文件”：真勒索会成片地读写、改名、删除这里
USER_DOC_MARKERS = ("\\users\\analyst\\documents\\", "\\users\\analyst\\desktop\\",
                    "\\users\\analyst\\pictures\\", "\\users\\analyst\\downloads\\",
                    "\\users\\analyst\\videos\\", "\\users\\analyst\\music\\")
DOC_EXTS = (".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx",
            ".pdf", ".jpg", ".jpeg", ".png", ".bmp", ".txt", ".csv", ".md",
            ".zip", ".rar", ".7z", ".mp4", ".mp3", ".dbf", ".sql", ".psd", ".ai")
RANSOM_NOTE_RE = re.compile(
    r"(readme|read[ _-]?me|how[ _-]?to[ _-]?(restore|decrypt|recover)|"
    r"restore[ _-]?(my[ _-]?)?files|decrypt[ _-]?files|recover[ _-]?files|"
    r"your[ _-]?files|file[ _-]?backup|important[ _-]?note|"
    r"恢复文件|解密文件|解密方法|勒索|数据恢复|重要提示)", re.I)
SHADOW_CMD_RE = re.compile(
    r"(vssadmin\s+delete\s+shadows|wbadmin\s+delete|wmic\s+shadowcopy\s+delete|"
    r"bcdedit[^\n]*(recoveryenabled\s+no|ignoreallfailures|bootstatuspolicy\s+ignoreallfailures)|"
    r"wevtutil\s+cl|cipher\s+/w)", re.I)


def _bn(path: str) -> str:
    """Windows 路径取文件名。os.path.basename 在 Linux 上只认 /，而 evtx 里
    全是 C:\\... 的反斜杠路径，直接 basename 会原样返回整条路径，导致
    LOLBIN、办公软件父进程、伪装进程名这些按文件名匹配的规则全部失效。"""
    return (path or "").lower().rsplit("\\", 1)[-1].rsplit("/", 1)[-1]


def _data(record_xml: str):
    """Return (event_id, {field: value}) for one Sysmon record."""
    root = ET.fromstring(record_xml)
    eid_el = root.find(f"{NS}System/{NS}EventID")
    eid = int(eid_el.text) if eid_el is not None and eid_el.text else 0
    fields = {}
    for d in root.findall(f"{NS}EventData/{NS}Data"):
        name = d.get("Name")
        if name:
            fields[name] = (d.text or "").strip()
    return eid, fields


def _is_private(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4 or not all(p.isdigit() for p in parts):
        return True
    a, b = int(parts[0]), int(parts[1])
    if a in (0, 10, 127):
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    if a == 192 and b == 168:
        return True
    if a == 169 and b == 254:
        return True
    if a == 100 and 64 <= b <= 127:
        return True
    return False


def _looks_dga(host: str) -> bool:
    label = host.split(".")[0]
    if len(label) < 12:
        return False
    vowels = sum(ch in "aeiou" for ch in label.lower())
    digits = sum(ch.isdigit() for ch in label)
    return vowels / len(label) < 0.28 or digits / len(label) > 0.3


class Scorer:
    def __init__(self):
        self.hits = OrderedDict()   # id -> {desc, weight, detail}
        self.counts = Counter()
        self.processes = []
        self.network = []
        self.files = []
        self.registry = []
        self.dns = []
        self.deletes = []
        self.terminates = []
        self.user_writes = []     # 用户目录里被新建/改写的文件（勒索加密的证据）
        self.user_deletes = []    # 用户目录里被删掉的文件
        self._blocked = set()       # dedupe keys for capped rules

    # -- scoring helpers ---------------------------------------------------
    def hit(self, key: str, desc: str, weight: int, detail: str = "",
            cap: int = 0, cap_total: int = 0) -> None:
        if cap and cap_total:
            n = sum(1 for h in self.hits.values() if h["id"] == key)
            if n >= cap:
                return
        cur = self.hits.get(key)
        if cur is None:
            self.hits[key] = {"id": key, "desc": desc, "weight": weight,
                              "detail": detail, "count": 1}
        else:
            cur["count"] += 1
            if cap_total:
                cur["weight"] = min(cap_total, cur["weight"] + weight)
            if detail and len(cur["detail"]) < 300:
                cur["detail"] += " | " + detail

    # -- event handlers ----------------------------------------------------
    def on_process(self, f: dict) -> None:
        image = (f.get("Image") or "").lower()
        base = _bn(image)
        cmd = f.get("CommandLine") or ""
        cmd_l = cmd.lower()
        parent = _bn(f.get("ParentImage") or "")

        if base in NOISE_IMAGES or not image:
            return
        if len(self.processes) < 60:
            self.processes.append({
                "image": f.get("Image", ""),
                "cmd": cmd[:400],
                "pid": f.get("ProcessId", ""),
                "ppid": f.get("ParentProcessId", ""),
                "user": f.get("User", ""),
            })

        if base == "sample.exe" or image.startswith("c:\\run\\"):
            return  # the sample's own first process carries no signal

        self.counts["process"] += 1

        if any(m in image for m in TEMP_MARKERS):
            self.hit("proc.temp_exec", "从临时目录执行程序", 6,
                     f.get("Image", ""), cap=3)

        if re.search(r"-(enc|encodedcommand)\b", cmd_l) or "frombase64string" in cmd_l:
            self.hit("proc.encoded", "命令行使用 Base64 编码隐藏意图", 18,
                     cmd[:220])

        if re.search(r"-w(indowstyle)?\s+hidden|windowstyle\s+h", cmd_l):
            self.hit("proc.hidden", "以隐藏窗口方式启动", 12, cmd[:220])

        if re.search(r"(downloadstring|invoke-webrequest|\biwr\b|start-bitstransfer|bitsadmin|urlcache)", cmd_l) \
                and "http" in cmd_l:
            self.hit("proc.download", "命令行下载远程载荷", 16, cmd[:220])

        if base in LOLBINS and ("http" in cmd_l or "/i:" in cmd_l
                                or "-decode" in cmd_l or "javascript:" in cmd_l):
            self.hit("proc.lolbin", f"滥用系统程序 {base} 执行载荷", 16, cmd[:220])

        if base == "certutil.exe" and ("-decode" in cmd_l or "-urlcache" in cmd_l):
            self.hit("proc.certutil", "certutil 解码 / 下载文件", 18, cmd[:220])

        if base == "wmic.exe" and "process call create" in cmd_l:
            self.hit("proc.wmi", "通过 WMI 创建进程", 14, cmd[:220])

        if parent in OFFICE_PARENTS:
            self.hit("proc.office_parent", "办公软件派生进程（钓鱼文档特征）", 12,
                     f"{parent} -> {base}")
            # 文档实体打开了却拉起命令行/脚本宿主，基本就是宏在干活
            if base in ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe",
                        "cscript.exe", "mshta.exe", "rundll32.exe",
                        "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
                        "curl.exe", "schtasks.exe", "msiexec.exe"):
                self.hit("proc.office_shell", "办公软件宏拉起命令行 / 脚本宿主",
                         28, f"{parent} -> {base}: {cmd[:120]}")

        if base in ("svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe",
                    "services.exe", "explorer.exe", "smss.exe") \
                and not image.startswith(SYSTEM_DIRS):
            self.hit("proc.masquerade", "伪装系统进程名但路径异常", 20,
                     f.get("Image", ""))

        # 勒索软件开工前最爱先断后路：删卷影副本、关恢复、清日志
        if SHADOW_CMD_RE.search(cmd_l):
            self.hit("proc.shadow_del",
                     "删除卷影副本 / 关闭系统恢复 / 清日志（勒索前置动作）", 26,
                     cmd[:220], cap=2, cap_total=30)

    def on_network(self, f: dict) -> None:
        image = (f.get("Image") or "").lower()
        if _bn(image) in NOISE_IMAGES:
            return
        ip = f.get("DestinationIp", "")
        port = f.get("DestinationPort", "")
        host = f.get("DestinationHostname", "")
        if len(self.network) < 60:
            self.network.append({"image": f.get("Image", ""), "ip": ip,
                                 "port": port, "host": host})
        if _is_private(ip):
            return
        self.counts["network"] += 1
        self.hit("net.external", "连接外部网络地址", 6,
                 f"{ip}:{port}" + (f" ({host})" if host else ""), cap=4, cap_total=24)
        try:
            if int(port) in RARE_PORTS:
                self.hit("net.rare_port", "连接不常见端口", 8, f"{ip}:{port}")
        except ValueError:
            pass

    def on_dns(self, f: dict) -> None:
        q = (f.get("QueryName") or "").lower()
        if not q:
            return
        if len(self.dns) < 60:
            self.dns.append({"query": q, "image": f.get("Image", "")})
        self.counts["dns"] += 1
        if q.startswith("c2h6o") or q in ("wpad", "isatap"):
            return  # 沙箱自己的主机名 / Windows 局域网探测
        if q.endswith(SUSPECT_TLDS):
            self.hit("net.bad_tld", "查询高风险顶级域", 10, q)
        elif _looks_dga(q):
            self.hit("net.dga", "疑似 DGA 随机域名", 8, q)

    # -- 文件删除：Sysmon 26 -----------------------------------------------
    def on_delete(self, f: dict) -> None:
        image = (f.get("Image") or "").lower()
        if _bn(image) in NOISE_IMAGES:
            return
        path = f.get("TargetFilename", "")
        if not path:
            return
        # 我们自己的运行目录和 Windows 自维护的缓存目录，删了也没分析价值
        low0 = path.lower()
        if low0.startswith("c:\\run\\") or "apprepository" in low0 or \
                "regid." in low0 or low0.endswith(".swidtag"):
            return
        if len(self.deletes) < 40:
            self.deletes.append({"path": path, "image": f.get("Image", "")})
        if any(m in low0 for m in USER_DOC_MARKERS) and \
                not low0.endswith((".tmp", ".lnk")) and not _bn(low0).startswith("~$"):
            self.user_deletes.append(path)
        self.counts["delete"] += 1
        low = path.lower()
        if "\\system volume information\\" in low or "\\$recycle.bin\\" in low:
            self.hit("del.shadow", "删除卷影副本或回收站内容，反取证", 24, path)
        elif "\\winevt\\logs\\" in low or ("\\windows\\" in low and low.endswith(".evtx")):
            self.hit("del.log", "删除系统事件日志，反取证", 20, path)

    # -- 进程终止：Sysmon 5 ------------------------------------------------
    def on_terminate(self, f: dict) -> None:
        image = (f.get("Image") or "").lower()
        base = _bn(image)
        if base in NOISE_IMAGES or not image:
            return
        if len(self.terminates) < 40:
            self.terminates.append({
                "image": f.get("Image", ""),
                "pid": f.get("ProcessId", ""),
            })
        self.counts["terminate"] += 1
        if re.search(r"(defender|msmpeng|avp|360|huorong|qqpcmgr|sysmon)", base):
            self.hit("kill.av", "终止安全软件或监控进程", 30, base)

    def on_file(self, f: dict) -> None:
        image = (f.get("Image") or "").lower()
        if _bn(image) in NOISE_IMAGES:
            return
        path = f.get("TargetFilename", "")
        low = path.lower()
        if len(self.files) < 60:
            self.files.append({"path": path, "image": f.get("Image", "")})
        self.counts["file"] += 1

        # ---- ransomware: 成片改写用户文档 / 追加后缀 / 勒索说明 ----
        base_name = _bn(low)
        in_user = any(m in low for m in USER_DOC_MARKERS)
        if in_user and not base_name.startswith("~$") and not low.endswith(".tmp"):
            if len(self.user_writes) < 5000:
                self.user_writes.append(path)
            segs = base_name.split(".")
            # 报告.docx.locked / 照片.jpg.crypt：原扩展名后又追加新后缀
            if len(segs) >= 3 and ("." + segs[-2]) in DOC_EXTS \
                    and ("." + segs[-1]) not in DOC_EXTS:
                self.hit("file.ext_append", "文档被追加陌生扩展名（勒索加密特征）", 20,
                         path, cap=2, cap_total=30)
            if RANSOM_NOTE_RE.search(base_name) and low.endswith(
                    (".txt", ".html", ".htm", ".hta", ".rtf", ".bmp", ".png", ".url")):
                self.hit("file.ransom_note", "释放勒索 / 解密说明文件", 22,
                         path, cap=2, cap_total=26)

        if "\\start menu\\programs\\startup\\" in low or \
                "\\startup\\" in low and low.endswith(SCRIPT_EXT + EXEC_EXT):
            self.hit("file.startup", "写入启动目录实现自启动", 26, path)
            return
        if low.endswith(EXEC_EXT) and ("\\windows\\system32\\" in low
                                       or "\\syswow64\\" in low):
            self.hit("file.system32", "向系统目录写入可执行文件", 18, path)
            return
        if low.endswith("\\drivers\\etc\\hosts"):
            self.hit("file.hosts", "修改 hosts 文件", 18, path)
            return
        if low.endswith(SCRIPT_EXT) and any(m in low for m in TEMP_MARKERS):
            self.hit("file.script_drop", "释放脚本文件", 10, path, cap=2, cap_total=20)
            return
        if low.endswith(EXEC_EXT) and any(m in low for m in TEMP_MARKERS):
            self.hit("file.exe_drop", "释放可执行文件", 10, path, cap=2, cap_total=20)

    def on_registry(self, f: dict) -> None:
        obj = (f.get("TargetObject") or "")
        low = obj.lower()
        if not low:
            return
        if len(self.registry) < 60:
            self.registry.append({"path": obj,
                                  "type": f.get("EventType", ""),
                                  "image": f.get("Image", "")})
        self.counts["registry"] += 1

        if any(k in low for k in AUTORUN_KEYS):
            self.hit("reg.run_key", "写入注册表自启动项", 22, obj)
        elif "\\winlogon\\" in low and any(v in low for v in ("shell", "userinit", "taskman")):
            self.hit("reg.winlogon", "篡改 Winlogon 登录流程", 24, obj)
        elif "image file execution options" in low:
            self.hit("reg.ifeo", "设置 IFEO 劫持调试器", 20, obj)
        elif "disablerealtimemonitoring" in low or "disableantispyware" in low \
                or "disablebehaviormonitoring" in low:
            self.hit("reg.defender_off", "尝试关闭安全软件防护", 24, obj)
        elif low.endswith("\\policies\\system\\enablelua"):
            self.hit("reg.uac_off", "尝试关闭 UAC", 20, obj)
        elif "\\services\\" in low and (f.get("EventType") or "").lower() in ("createkey", "setvalue"):
            # Tcpip/Dnscache 这类服务键每次改网络都会重写，把它们算成
            # "创建服务"会让安装器白白背上持久化的罪名。
            if not any(s in low for s in NOISE_SERVICES):
                self.hit("reg.service", "创建或修改系统服务", 18, obj)

    def on_inject(self, f: dict, lsass: bool = False) -> None:
        if lsass:
            access = (f.get("GrantedAccess") or "").lower()
            if any(a in access for a in ("0x1010", "0x1410", "0x1fffff", "0x143a", "0x40")):
                self.hit("inj.lsass", "读取 lsass 进程内存（凭据窃取）", 26,
                         f"{f.get('SourceImage','')} access={access}")
            return
        self.counts["inject"] += 1
        self.hit("inj.remote_thread", "向其他进程注入远程线程", 14,
                 f"{f.get('SourceImage','')} -> {f.get('TargetImage','')}",
                 cap=2, cap_total=28)

    # -- finalize ----------------------------------------------------------
    def score(self) -> tuple:
        # A service key change is far too common to mean anything on its own
        # (Tcpip\Parameters shows up on every boot), so only real autorun
        # locations count as persistence.  On the network side a resolved
        # suspicious TLD is as good as a completed connection: most C2 ports
        # are filtered here, so waiting for net.external misses the chain.
        has_persist = any(k in self.hits for k in
                          ("reg.run_key", "file.startup", "reg.winlogon"))
        has_c2 = any(k in self.hits for k in
                     ("net.external", "net.bad_tld", "net.rare_port", "net.dga"))
        if has_persist and has_c2:
            self.hit("chain.persist_net", "自启动 + 可疑外连（典型驻留链）", 26,
                     "持久化与外连同时出现")

        # 银狐/白加黑加载器的标准三步：从临时目录启动、往系统目录丢载荷、
        # 注册服务做持久化。单看每步都能辩解（安装器也这么干），三步一起
        # 就只剩恶意软件了 —— 正常安装程序不会从 %TEMP% 里跑起来。
        if ("proc.temp_exec" in self.hits and "file.system32" in self.hits
                and "reg.service" in self.hits):
            self.hit("chain.sideload_install",
                     "临时目录启动 + 释放系统目录 + 注册服务（白加黑安装链）", 30,
                     "三步同时出现")
        if "proc.download" in self.hits and ("file.exe_drop" in self.hits
                                             or "file.script_drop" in self.hits):
            self.hit("chain.download_drop", "下载并落地载荷", 10,
                     "命令行下载 + 文件落地")

        # ---- ransomware: 批量改写 / 批量删除用户文档 ----
        n_w = len(self.user_writes)
        n_d = len(self.user_deletes)
        if n_w >= 5:
            self.hit("file.user_mass", "短时间内批量改写用户文档（疑似批量加密）",
                     min(34, 14 + (n_w // 3) * 2),
                     f"写入 {n_w} 个，例：{_bn(self.user_writes[0])}")
        if n_d >= 4:
            self.hit("del.user_mass", "短时间内批量删除用户文档", 24,
                     f"删除 {n_d} 个，例：{_bn(self.user_deletes[0])}")

        total = 0
        for h in self.hits.values():
            total += h["weight"]
        total = min(100, total)
        if total >= MALICIOUS_AT:
            verdict = "malicious"
        elif total >= SUSPICIOUS_AT:
            verdict = "suspicious"
        else:
            verdict = "clean"
        return verdict, total


def parse(evtx_path: str) -> dict:
    if evtx is None:
        return {"engine": "WINVM-1.0", "verdict": "unknown", "score": 0,
                "error": "python-evtx not installed"}
    if not os.path.exists(evtx_path) or os.path.getsize(evtx_path) == 0:
        return {"engine": "WINVM-1.0", "verdict": "unknown", "score": 0,
                "error": "no sysmon export received",
                "counts": {}, "indicators": [], "processes": [],
                "network": [], "files": [], "registry": [], "dns": [], "deletes": [], "terminates": []}

    sc = Scorer()
    records = 0
    truncated = False
    try:
        with evtx.Evtx(evtx_path) as log:
            for rec in log.records():
                records += 1
                if records > 40000:
                    truncated = True
                    break
                try:
                    eid, f = _data(rec.xml())
                except Exception:
                    continue
                if eid == 1:
                    sc.on_process(f)
                elif eid == 3:
                    sc.on_network(f)
                elif eid == 22:
                    sc.on_dns(f)
                elif eid == 11:
                    sc.on_file(f)
                elif eid in (12, 13, 14):
                    sc.on_registry(f)
                elif eid in (23, 26):
                    sc.on_delete(f)
                elif eid == 5:
                    sc.on_terminate(f)
                elif eid == 8:
                    sc.on_inject(f)
                elif eid == 10:
                    sc.on_inject(f, lsass=True)
    except Exception as exc:
        return {"engine": "WINVM-1.0", "verdict": "unknown", "score": 0,
                "error": f"evtx parse failed: {exc}",
                "counts": {}, "indicators": [], "processes": [],
                "network": [], "files": [], "registry": [], "dns": [], "deletes": [], "terminates": []}

    verdict, score = sc.score()
    inds = sorted(sc.hits.values(), key=lambda h: -h["weight"])
    for h in inds:
        h["name"] = h["desc"]
    return {
        "engine": "WINVM-1.0",
        "verdict": verdict,
        "score": score,
        "records": records,
        "truncated": truncated,
        "counts": dict(sc.counts),
        "indicators": inds[:14],
        "signals": [h["desc"] for h in inds[:5]],
        "processes": sc.processes[:20],
        "network": sc.network[:20],
        "files": sc.files[:20],
        "registry": sc.registry[:20],
        "dns": sc.dns[:20],
        "deletes": sc.deletes[:20],
        "terminates": sc.terminates[:20],
    }


if __name__ == "__main__":
    src = sys.argv[1] if len(sys.argv) > 1 else ""
    print(json.dumps(parse(src), ensure_ascii=False))
