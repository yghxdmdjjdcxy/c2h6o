#!/usr/bin/env python3
"""脚本类样本的静态行为识别。

ps1 / bat / cmd / vbs / js 这些不需要跑起来也能看出大半意图，
按危险动作归类打分，比纯 YARA 更贴合作战视角。
"""
from __future__ import annotations

import re

RULES = [
    ('网络下载', 18, r'(invoke-webrequest|\biwr\b|downloadstring|downloadfile|start-bitstransfer'
                    r'|bitsadmin|certutil\s+-urlcache|\bwget\b|\bcurl\b)'),
    ('编码混淆', 16, r'(-enc(?:odedcommand)?\s|frombase64string|\[convert\]::frombase64'
                    r'|\\x[0-9a-f]{2}|char\(\d+\))'),
    ('关闭防护', 22, r'(set-mppreference|add-mppreference|disablerealtimemonitoring'
                    r'|amsiinitfailed|defender|bypass)'),
    ('持久化', 14, r'(register-scheduledtask|schtasks|new-service|\bsc\s+create'
                  r'|currentversion\\run|startup)'),
    ('凭据窃取', 20, r'(mimikatz|sekurlsa|lsass|get-credential|\bpassword\b|vault)'),
    ('远程执行', 14, r'(enter-pssession|invoke-command|psexec|\bnet\s+use\b|winrm)'),
    ('隐藏窗口', 6, r'(-windowstyle\s+hidden|-w\s+hidden|wscript\.shell|createobject)'),
    ('进程创建', 6, r'(start-process|invoke-expression|\biex\b|cmd\s*/c|shell\s*\()'),
    # 删盘符根目录、删掉所有文件关联 —— 这类没有“误报”的余地，单独命中就该判恶意。
    # 正常脚本会删临时目录，但不会 rd /s /q c:\ 或 rd /s /q %systemdrive%。
    ('清空系统盘', 60, r'\b(?:rd|rmdir)\s+/s\s+/q\s+(?:[a-z]:\\|%systemdrive%|%windir%|%homedrive%)'),
    ('删除注册表关联', 30, r'\breg\s+delete\s+hkc[rs]'),
    ('结束系统进程', 14, r'taskkill[^\r\n]*explorer\.exe'),
    ('破坏/清除', 10, r'(remove-item|deltree|\bdel\s+/[fsq]|\brd\s+/s|format\s+[a-z]:|cipher\s+/w|vssadmin\s+delete)'),
]

SNIPPET = re.compile(r'.{0,80}(?:invoke-webrequest|downloadstring|frombase64string|set-mppreference'
                     r'|mimikatz|schtasks|bitsadmin|wscript\.shell).{0,80}', re.I | re.S)


def _decode(raw: bytes) -> str:
    for enc in ('utf-8', 'gbk', 'utf-16'):
        try:
            return raw.decode(enc)
        except Exception:  # noqa: BLE001
            continue
    return raw.decode('utf-8', 'ignore')


def analyze_script(path: str, ext: str) -> dict:
    raw = open(path, 'rb').read(4 * 1024 * 1024)
    text = _decode(raw)

    indicators = []
    score = 0
    for name, weight, pattern in RULES:
        hits = re.findall(pattern, text, re.I)
        if not hits:
            continue
        indicators.append({'name': name, 'count': len(hits), 'weight': weight})
        score += weight

    score = min(100, score)
    if score >= 55:
        verdict, tier = 'malicious', 'high'
    elif score >= 25:
        verdict, tier = 'suspicious', 'medium'
    else:
        verdict, tier = 'clean', 'low'

    snippets = []
    for m in SNIPPET.finditer(text):
        s = ' '.join(m.group(0).split())
        if s and s not in snippets:
            snippets.append(s[:180])
        if len(snippets) >= 4:
            break

    return {
        'engine': 'script-1.0',
        'kind': ext.lstrip('.'),
        'size': len(raw),
        'lines': text.count('\n') + 1,
        'indicators': indicators,
        'snippets': snippets,
        'score': score,
        'tier': tier,
        'verdict': verdict,
        'summary': ' / '.join(i['name'] for i in indicators[:4]) or '没发现明显危险动作',
    }
