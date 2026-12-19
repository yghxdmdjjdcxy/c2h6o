#!/usr/bin/env python3
"""Behavior event -> session feature extraction (mirrors C# BehaviorSession).

Reads raw behavior-events-*.jsonl captured by C2H6O.Service and produces one
JSON row per process session. Feature order is defined only by
shared/behavior-features.json so C# and Python stay in lockstep.
"""

import json
import os
from collections import defaultdict, OrderedDict
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCHEMA_PATH = os.path.join(ROOT, "shared", "behavior-features.json")

with open(SCHEMA_PATH, encoding="utf-8") as _f:
    FEATURE_NAMES = json.load(_f)

LOLBINS = {
    "mshta.exe", "regsvr32.exe", "rundll32.exe", "wmic.exe", "certutil.exe",
    "installutil.exe", "msbuild.exe", "bitsadmin.exe", "forfiles.exe", "pcalua.exe",
    "odbcad32.exe", "ieexec.exe", "msiexec.exe",
}
SCRIPT_HOSTS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "bash.exe", "wsl.exe",
}
INSTALLERS = {"msiexec.exe", "installutil.exe", "regsvr32.exe", "rundll32.exe"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe",
          "wps.exe", "acrobat.exe", "acrord32.exe", "foxitreader.exe"}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "opera.exe", "brave.exe"}
ARCHIVES = {"7zfm.exe", "winrar.exe", "winzip32.exe", "winzip64.exe", "bandizip.exe", "360zip.exe"}
DOC_EXTS = {".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pdf",
            ".txt", ".csv", ".md", ".jpg", ".jpeg", ".png", ".bmp", ".psd", ".ai",
            ".zip", ".rar", ".7z", ".mp4", ".mp3", ".sql", ".db", ".bak"}
RARE_PORTS = {4444, 1337, 31337, 6667, 6666, 9001, 5555, 8888, 4443, 2222}
SUSP_TLDS = (".top", ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu",
             ".buzz", ".cyou", ".rest", ".fit", ".shop", ".monster")
NOISE_SERVICES = ("\\services\\tcpip\\", "\\services\\dnscache\\", "\\services\\bam\\",
                  "\\services\\dam\\", "\\services\\vss\\", "\\services\\swprv\\",
                  "\\services\\dhcp\\", "\\services\\dnsclient\\", "\\services\\nlasvc\\",
                  "\\services\\bfe\\", "\\services\\mpssvc\\", "\\services\\wuauserv\\")
SCRIPT_TERMS = ("frombase64string", "invoke-expression", " iex ", "downloadstring", "downloadfile",
                "net.webclient", "invoke-webrequest", "bypass", "hidden", "amsi", "mimikatz",
                "lsass", "vssadmin delete shadows", "bcdedit", "shadowcopy delete")


def low(v):
    return (v or "").strip().lower()


def norm(p):
    return low(p).replace("/", "\\")


def bn(p):
    p = norm(p)
    return p.rsplit("\\", 1)[-1]


def in_temp(p):
    p = norm(p)
    return any(m in p for m in ("\\temp\\", "\\tmp\\", "\\downloads\\", "\\users\\public\\")) \
        or p.startswith("/tmp/") or p.startswith("/var/tmp/")


def in_appdata(p):
    return "\\appdata\\" in norm(p)


def in_programdata(p):
    return "\\programdata\\" in norm(p)


def in_system32(p):
    p = norm(p)
    return "\\windows\\system32\\" in p or "\\windows\\syswow64\\" in p


def in_startup(p):
    p = norm(p)
    return "\\start menu\\programs\\startup\\" in p or "\\startup\\" in p


def in_user_docs(p):
    p = norm(p)
    return any(m in p for m in ("\\documents\\", "\\desktop\\", "\\pictures\\", "\\downloads\\", "\\videos\\", "\\music\\"))


def is_doc(p):
    p = norm(p)
    return any(p.endswith(ext) for ext in DOC_EXTS)


def cmd_flags(cmd):
    c = low(cmd)
    if not c:
        return (0, 0, 0, 0, 0, 0, 0)
    encoded = ("-enc" in c) or ("-encodedcommand" in c) or ("frombase64string" in c)
    download = any(t in c for t in ("downloadstring", "downloadfile", "invoke-webrequest",
                                    "start-bitstransfer", "bitsadmin /transfer", " iwr ",
                                    " wget ", " curl "))
    bypass = any(t in c for t in ("-exec bypass", "-executionpolicy bypass", "-ep bypass", "executionpolicy unrestricted"))
    hidden = any(t in c for t in ("-w hidden", "-windowstyle hidden", " /hidden", "windowstyle hidden"))
    cradle = any(t in c for t in ("frombase64string", "net.webclient", "invoke-expression", " iex ", "downloadstring"))
    extra = any(t in c for t in ("certutil -urlcache", "regsvr32 /s /u /i:", "rundll32 javascript:",
                                 "mshta http", "vssadmin delete shadows", "wmic shadowcopy delete",
                                 "bcdedit", "mimikatz", "lsass"))
    return (len(c), int(encoded), int(download), int(bypass), int(hidden), int(cradle),
            sum(map(int, (encoded, download, bypass, hidden, cradle, extra))))


def script_terms(text):
    t = low(text)
    return sum(1 for term in SCRIPT_TERMS if term in t)


def is_private_ip(ip):
    if not ip:
        return True
    parts = ip.strip().split(".")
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


class Session:
    def __init__(self, ev, window_seconds=60):
        self.session_id = ev.get("sessionId") or ev.get("session_id") or os.urandom(8).hex()
        self.pid = int(ev.get("pid") or 0)
        self.ppid = int(ev.get("ppid") or 0)
        self.image = ev.get("image") or ""
        self.parent_image = ev.get("parentImage") or ev.get("parent_image") or ""
        self.command = ev.get("commandLine") or ev.get("command_line") or ""
        self.start = parse_ts(ev.get("ts") or ev.get("timestamp")) or datetime.now(timezone.utc)
        self.last = self.start
        self.window = max(10, min(300, window_seconds))
        self.ended = False
        self.event_count = 1
        self.process_starts = 1
        self.children = []
        self.file_write_count = self.file_delete_count = 0
        self.file_write_paths = set()
        self.file_write_temp = self.file_write_programdata = 0
        self.file_write_startup = self.file_write_system32 = self.file_write_user_docs = 0
        self.reg_writes = self.reg_run = self.reg_service = self.reg_policies = 0
        self.net_count = self.net_public = self.net_rare = 0
        self.net_remotes = set()
        self.dns_count = self.dns_susp_tld = self.dns_long = 0
        self.dns_names = set()
        self.image_loads = self.image_load_temp = 0
        self.script_events = self.script_terms = 0
        self.network_after_script = 0
        self.child_images = set()

    def touch(self, ts):
        if ts and ts > self.last:
            self.last = ts

    def add_child(self, ev):
        self.touch(parse_ts(ev.get("ts")))
        self.event_count += 1
        self.children.append(ev)
        img = ev.get("image") or ""
        self.child_images.add(img)

    def add(self, ev):
        self.touch(parse_ts(ev.get("ts")))
        self.event_count += 1
        kind = ev.get("kind") or ""
        target = ev.get("target") or ""
        if kind == "process_start":
            self.process_starts += 1
        elif kind == "process_exit" and int(ev.get("pid") or 0) == self.pid:
            self.ended = True
        elif kind in ("file_write", "file_rename"):
            self.file_write_count += 1
            if target:
                self.file_write_paths.add(target)
            if in_temp(target):
                self.file_write_temp += 1
            if in_programdata(target):
                self.file_write_programdata += 1
            if in_startup(target):
                self.file_write_startup += 1
            if in_system32(target):
                self.file_write_system32 += 1
            if in_user_docs(target) and is_doc(target):
                self.file_write_user_docs += 1
        elif kind == "file_delete":
            self.file_delete_count += 1
            if in_startup(target):
                self.file_write_startup += 1
        elif kind in ("registry_write", "registry_delete"):
            self.reg_writes += 1
            k = low(target)
            if "\\currentversion\\run" in k or "\\currentversion\\runonce" in k or "\\currentversion\\runservices" in k:
                self.reg_run += 1
            if "\\services\\" in k and not any(n in k for n in NOISE_SERVICES):
                self.reg_service += 1
            if "\\policies\\" in k:
                self.reg_policies += 1
        elif kind == "network_connect":
            self.net_count += 1
            ip = (ev.get("remoteIp") or ev.get("remote_ip") or "").strip()
            port = int(ev.get("remotePort") or ev.get("remote_port") or 0)
            endpoint = f"{ip}:{port}" if ip else target
            if endpoint:
                self.net_remotes.add(endpoint)
            if ip and not is_private_ip(ip):
                self.net_public += 1
            if port in RARE_PORTS:
                self.net_rare += 1
            if self.script_events > 0:
                self.network_after_script = 1
        elif kind == "dns_query":
            self.dns_count += 1
            host = (target or "").strip().rstrip(".")
            if host:
                self.dns_names.add(host)
            hl = host.lower()
            if any(hl.endswith(t) for t in SUSP_TLDS):
                self.dns_susp_tld += 1
            if hl.split(".")[0] and len(hl.split(".")[0]) >= 12:
                self.dns_long += 1
        elif kind == "image_load":
            self.image_loads += 1
            if in_temp(target):
                self.image_load_temp += 1
        elif kind == "script":
            self.script_events += 1
            self.script_terms += script_terms(ev.get("detail") or "")

    def is_child(self, ev):
        return int(ev.get("ppid") or 0) == self.pid

    def build_features(self):
        f = OrderedDict((name, 0.0) for name in FEATURE_NAMES)
        cmd = cmd_flags(self.command)
        duration = max(0.0, (self.last - self.start).total_seconds())
        child_imgs = [c.get("image") or "" for c in self.children]
        child_cmds = [c.get("commandLine") or c.get("command_line") or "" for c in self.children]
        child_lolbin = sum(1 for p in child_imgs if bn(p) in LOLBINS)
        child_script = sum(1 for p in child_imgs if bn(p) in SCRIPT_HOSTS)
        child_temp = sum(1 for p in child_imgs if in_temp(p))
        has_shell_child = 1 if child_script > 0 else 0
        has_encoded_child = 1 if any(cmd_flags(c)[1] or cmd_flags(c)[5] for c in child_cmds) else 0
        vals = {
            "duration_sec": round(duration, 3),
            "event_count": self.event_count,
            "process_start_count": self.process_starts,
            "child_process_count": len(self.children),
            "child_lolbin_count": child_lolbin,
            "child_script_host_count": child_script,
            "child_from_temp_count": child_temp,
            "parent_is_office": int(bn(self.parent_image) in OFFICE),
            "parent_is_browser": int(bn(self.parent_image) in BROWSERS),
            "parent_is_archive": int(bn(self.parent_image) in ARCHIVES),
            "parent_is_script_host": int(bn(self.parent_image) in SCRIPT_HOSTS),
            "image_from_temp": int(in_temp(self.image)),
            "image_from_appdata": int(in_appdata(self.image)),
            "image_from_programdata": int(in_programdata(self.image)),
            "image_from_system32": int(in_system32(self.image)),
            "image_is_lolbin": int(bn(self.image) in LOLBINS),
            "image_is_script_host": int(bn(self.image) in SCRIPT_HOSTS),
            "image_is_installer": int(bn(self.image) in INSTALLERS),
            "cmd_len": cmd[0],
            "cmd_encoded": cmd[1],
            "cmd_download": cmd[2],
            "cmd_bypass": cmd[3],
            "cmd_hidden": cmd[4],
            "cmd_cradle": cmd[5],
            "cmd_suspicious_count": cmd[6],
            "file_write_count": self.file_write_count,
            "file_write_unique": len(self.file_write_paths),
            "file_delete_count": self.file_delete_count,
            "file_write_temp": self.file_write_temp,
            "file_write_programdata": self.file_write_programdata,
            "file_write_startup": self.file_write_startup,
            "file_write_system32": self.file_write_system32,
            "file_write_user_docs": self.file_write_user_docs,
            "registry_write_count": self.reg_writes,
            "registry_run_key": self.reg_run,
            "registry_service_key": self.reg_service,
            "registry_policies": self.reg_policies,
            "network_connect_count": self.net_count,
            "network_unique_remote": len(self.net_remotes),
            "network_public_remote": self.net_public,
            "network_rare_port": self.net_rare,
            "dns_query_count": self.dns_count,
            "dns_unique": len(self.dns_names),
            "dns_suspicious_tld": self.dns_susp_tld,
            "dns_long_label": self.dns_long,
            "image_load_count": self.image_loads,
            "image_load_temp": self.image_load_temp,
            "script_event_count": self.script_events,
            "script_suspicious_terms": self.script_terms,
            "has_shell_child": has_shell_child,
            "has_encoded_child": has_encoded_child,
            "has_persist_write": int(self.reg_run > 0 or self.reg_service > 0 or self.file_write_startup > 0),
            "has_network_after_script": self.network_after_script,
        }
        for k, v in vals.items():
            f[k] = float(v)
        return f


def parse_ts(v):
    if not v:
        return None
    s = str(v).replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def sessions_from_events(events, window_seconds=60):
    """Replay raw events in timestamp order into finished session rows."""
    events = sorted(events, key=lambda e: parse_ts(e.get("ts")) or datetime.min.replace(tzinfo=timezone.utc))
    sessions = {}
    finished = []

    def finish(s, reason):
        f = s.build_features()
        finished.append({
            "sessionId": s.session_id,
            "start": s.start.isoformat(),
            "end": s.last.isoformat(),
            "endReason": reason,
            "pid": s.pid,
            "ppid": s.ppid,
            "image": s.image,
            "parentImage": s.parent_image,
            "commandLine": s.command,
            "features": dict(f),
        })

    for ev in events:
        kind = ev.get("kind") or ""
        pid = int(ev.get("pid") or 0)
        ppid = int(ev.get("ppid") or 0)
        if pid <= 4:
            continue
        if kind == "process_start":
            img = ev.get("image") or ""
            old = sessions.get(pid)
            if old is not None:
                if bn(old.image) == bn(img):
                    continue
                finish(old, "pid-reuse")
                del sessions[pid]
            s = Session(ev, window_seconds)
            sessions[pid] = s
            parent = sessions.get(ppid)
            if parent is not None and ppid != pid:
                parent.add_child(ev)
        elif kind == "process_exit":
            s = sessions.pop(pid, None)
            if s is not None:
                s.add(ev)
                finish(s, "exit")
        else:
            s = sessions.get(pid)
            if s is None:
                # events without a seen process_start are kept in a pseudo session
                s = Session({"ts": ev.get("ts"), "pid": pid, "ppid": ppid,
                             "image": ev.get("image") or "", "source": ev.get("source")}, window_seconds)
                sessions[pid] = s
            s.add(ev)

    for s in sorted(sessions.values(), key=lambda x: x.last):
        finish(s, "idle-timeout")
    return finished


def read_events(paths):
    events = []
    if isinstance(paths, str):
        paths = [paths]
    for path in paths:
        if os.path.isdir(path):
            files = sorted(os.path.join(path, f) for f in os.listdir(path) if f.startswith("behavior-events") and f.endswith(".jsonl"))
        else:
            files = [path]
        for fp in files:
            with open(fp, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
    return events
