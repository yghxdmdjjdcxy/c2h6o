#!/usr/bin/env python3
"""云拆包：认加壳、试 UPX 脱壳、把内嵌的 PE 抠出来。

只做静态层面的事，不执行样本；脱壳后的文件可以再走一次静态分析。
"""
from __future__ import annotations

import hashlib
import os
import struct
import subprocess

# 段名特征，命中基本可以确定是哪家的壳
SIGS = {
    'UPX': ['.upx0', '.upx1', 'UPX0', 'UPX1', 'UPX2'],
    'ASPack': ['.aspack', '.adata'],
    'MPRESS': ['.MPRESS1', '.MPRESS2'],
    'Themida': ['.themida', '.winlice'],
    'VMProtect': ['.vmp0', '.vmp1', '.vmp2'],
    'PECompact': ['pec1', 'pec2', '.pec'],
    'Enigma': ['.enigma1', '.enigma2'],
    'NSPack': ['.nsp0', '.nsp1', '.nsp2'],
    'Armadillo': ['.text1', '.adata'],
}

MAX_EMBED = 4


def detect_packer(data: bytes, pe) -> dict:
    """看段名和段熵，判断是不是加壳了。"""
    if not getattr(pe, 'is_pe', False):
        return {'packed': False}

    names = [s.name.strip('\x00').strip() for s in pe.sections]
    low = [n.lower() for n in names]

    packer = None
    for name, sig in SIGS.items():
        if any(x.lower() in low for x in sig):
            packer = name
            break

    hot = [s.name for s in pe.sections if s.raw_size > 4096 and s.entropy >= 7.4]
    entry_last = False
    try:
        last = max(pe.sections, key=lambda s: s.va)
        entry_last = pe.entrypoint >= last.va
    except Exception:  # noqa: BLE001 - 畸形节表直接忽略
        pass

    return {
        'packed': bool(packer or len(hot) >= 2 or entry_last),
        'packer': packer,
        'highEntropySections': hot[:6],
        'entryInLastSection': entry_last,
        'sectionNames': names[:12],
        'hint': ('疑似 ' + packer) if packer else ('多段高熵' if len(hot) >= 2 else None),
    }


def try_upx(path: str, workdir: str) -> str | None:
    """UPX 能脱就脱，脱不出来返回 None。"""
    out = os.path.join(workdir, 'upx.out')
    try:
        p = subprocess.run(['upx', '-d', '-q', '-o', out, path],
                           capture_output=True, timeout=60)
        if p.returncode == 0 and os.path.exists(out) and os.path.getsize(out) > 1024:
            return out
    except Exception:  # noqa: BLE001 - 没装 upx 或超时都不该影响主流程
        pass
    return None


def _pe_span(data: bytes, off: int) -> int:
    """给一个 MZ 起点，按节表算出这个 PE 大概占多少字节。"""
    try:
        import pefile
        pe = pefile.PE(data=data[off:], fast_load=True)
        end = max((s.PointerToRawData + s.SizeOfRawData) for s in pe.sections)
        return max(512, min(len(data) - off, end))
    except Exception:  # noqa: BLE001
        return 0


def find_embedded(data: bytes, limit: int = MAX_EMBED) -> list[dict]:
    """扫 MZ + e_lfanew 指向 PE\\0\\0 的内嵌可执行文件，返回切好的字节。"""
    found = []
    pos = 0x40          # 跳过文件自身头
    n = len(data)
    while len(found) < limit and pos < n - 0x40:
        i = data.find(b'MZ', pos)
        if i < 0:
            break
        pos = i + 2
        try:
            lfanew = struct.unpack_from('<I', data, i + 0x3c)[0]
            if lfanew < 0x40 or lfanew > 0x1000:
                continue
            if data[i + lfanew:i + lfanew + 4] != b'PE\0\0':
                continue
        except Exception:  # noqa: BLE001
            continue

        span = _pe_span(data, i)
        if span < 1024:
            continue

        blob = data[i:i + span]
        found.append({
            'offset': i,
            'size': len(blob),
            'data': blob,
            'sha256': hashlib.sha256(blob).hexdigest(),
        })
    return found
