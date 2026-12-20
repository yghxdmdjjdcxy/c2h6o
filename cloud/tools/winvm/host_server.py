#!/usr/bin/env python3
"""C2H6O Windows VM sandbox - host-side relay.

The guest reaches this server through QEMU user-mode NAT at 10.0.2.2:8899.
Exactly one job runs at a time; the orchestrator (run_sample.py) drives the
state machine:

    idle -> queued -> dispatched -> done

The guest agent polls /job.txt, downloads /in/<sha>, runs it, then POSTs the
exported Sysmon log to /up/<sha> and the completion flag to /done/<sha>.
"""

import hashlib
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT = "/data/sandbox"
IN_DIR = os.path.join(ROOT, "in")
OUT_DIR = os.path.join(ROOT, "out")
BIN_DIR = os.path.join(ROOT, "bin")
PORT = 8899

_lock = threading.Lock()

# Current job. sha/ext are set by queue_job(), state advances by the guest.
_job = {
    "sha": "",
    "ext": "",
    "args": "",
    "state": "idle",     # idle | queued | dispatched | done
    "queued_at": 0.0,
    "started_at": 0.0,
    "done_at": 0.0,
}
_hello = {"at": 0.0, "name": "", "ready": False}
_stats = {"hello": 0, "downloads": 0, "uploads": 0, "done": 0, "queued": 0}
_auto = {"sha": "", "helper": False, "actions": 0, "events": [], "diag": [],
         "last": "", "at": 0.0}


def queue_job(sha: str, ext: str, args: str = "") -> None:
    with _lock:
        _job.update(sha=sha, ext=ext, args=args, state="queued",
                    queued_at=time.time(), started_at=0.0, done_at=0.0)
        _auto.update(sha=sha, helper=False, actions=0, events=[], diag=[],
                     last="", at=0.0)


def job_state() -> dict:
    with _lock:
        return dict(_job)


def reset() -> None:
    with _lock:
        _job.update(sha="", ext="", args="", state="idle", done_at=0.0)


def _read(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "C2H6O-Sandbox-Relay"

    def log_message(self, fmt, *args):  # keep the journal readable
        if self.path.startswith(("/health", "/job.txt")):
            return
        super().log_message(fmt, *args)

    # ---------------- helpers ----------------
    def _send(self, code: int, body: bytes, ctype: str = "text/plain") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _body(self, limit: int = 64 * 1024 * 1024) -> bytes:
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return b""
        if n <= 0 or n > limit:
            return b""
        return self.rfile.read(n)

    # ---------------- GET ----------------
    def do_GET(self):
        path = self.path.split("?", 1)[0]

        if path == "/health":
            job = job_state()
            with _lock:
                auto = dict(_auto)
                auto["events"] = list(_auto["events"])
                auto["diag"] = list(_auto["diag"])
            return self._send(200, json.dumps({
                "job": job, "hello": _hello, "stats": _stats,
                "auto": auto,
            }).encode(), "application/json")

        if path == "/job.txt":
            with _lock:
                if _job["state"] in ("queued", "dispatched") and _job["sha"]:
                    _job["state"] = "dispatched"
                    line = f'{_job["sha"]}|{_job["ext"]}|{_job["args"]}'
                    return self._send(200, line.encode())
            return self._send(204, b"")

        if path == "/agent.bat":
            return self._send(200, _read(os.path.join(BIN_DIR, "agent.bat")))

        if path == "/sysmon.zip":
            return self._send(200, _read(os.path.join(BIN_DIR, "Sysmon.zip")),
                              "application/zip")

        if path == "/sysmon.xml":
            return self._send(200, _read(os.path.join(BIN_DIR, "sysmon.xml")))

        if path.startswith("/in/"):
            sha = path[4:].split(".")[0]
            if len(sha) != 64 or not all(c in "0123456789abcdef" for c in sha):
                return self._send(400, b"bad sha")
            fp = os.path.join(IN_DIR, sha)
            if not os.path.exists(fp):
                return self._send(404, b"missing")
            with _lock:
                _stats["downloads"] += 1
            return self._send(200, _read(fp), "application/octet-stream")

        return self._send(404, b"not found")

    # ---------------- POST ----------------
    def do_POST(self):
        full = self.path
        path = full.split("?", 1)[0]
        body = self._body()

        if path == "/queue":
            q = parse_qs(urlparse(full).query)
            sha = (q.get("sha") or [""])[0]
            ext = (q.get("ext") or [""])[0].lstrip(".")
            args = (q.get("args") or [""])[0]
            if len(sha) != 64 or not all(c in "0123456789abcdef" for c in sha):
                return self._send(400, b"bad sha")
            queue_job(sha, ext, args)
            with _lock:
                _stats["queued"] += 1
            return self._send(200, b"ok")

        if path == "/ready":
            with _lock:
                _hello["at"] = time.time()
                _hello["ready"] = b"failed" not in body
            if b"failed" in body:
                _hello["name"] = "provision-failed"
            return self._send(200, b"ok")

        if path == "/hello":
            q = parse_qs(urlparse(full).query)
            started = (q.get("started") or [""])[0]
            with _lock:
                _hello["at"] = time.time()
                _hello["name"] = body.decode(errors="replace")[:64]
                _stats["hello"] += 1
                # 复用已打通的 /hello 通道回传「样本已拉起」时刻
                if started and _job["sha"] == started and not _job["started_at"]:
                    _job["started_at"] = time.time()
            return self._send(200, b"ok")

        if path.startswith("/up/"):
            sha = path[4:]
            if len(sha) != 64:
                return self._send(400, b"bad sha")
            os.makedirs(OUT_DIR, exist_ok=True)
            fp = os.path.join(OUT_DIR, f"{sha}.evtx")
            with open(fp, "wb") as fh:
                fh.write(body)
            with _lock:
                _stats["uploads"] += 1
            return self._send(200, b"ok")

        if path.startswith("/started/"):
            # guest 在拉起样本前一刻打过来，截图与模拟安装都以这个时刻为准；
            # 大文件下载可能花十几秒，不能用 /in 下载开始时刻充数。
            sha = path[9:]
            with _lock:
                if _job["sha"] == sha:
                    _job["started_at"] = time.time()
            return self._send(200, b"ok")

        if path.startswith("/auto/"):
            # 客户机里的模拟安装助手回报一次 UI 操作（helper:start 表示已就绪）
            sha = path[6:]
            msg = body.decode("utf-8", errors="replace").strip()[:200]
            with _lock:
                if _job["sha"] == sha:
                    if msg.startswith("helper:"):
                        _auto["helper"] = True
                        _auto["mode"] = "guest-helper"
                    elif msg.startswith("diag:"):
                        _auto["diag"].append(msg)
                        if len(_auto["diag"]) > 30:
                            _auto["diag"] = _auto["diag"][-30:]
                    elif msg:
                        _auto["actions"] += 1
                        _auto["events"].append(msg)
                        if len(_auto["events"]) > 60:
                            _auto["events"] = _auto["events"][-60:]
                    _auto["last"] = msg
                    _auto["at"] = time.time()
            return self._send(200, b"ok")

        if path.startswith("/done/"):
            sha = path[6:]
            with _lock:
                if _job["sha"] == sha:
                    _job["state"] = "done"
                    _job["done_at"] = time.time()
                _stats["done"] += 1
            return self._send(200, b"ok")

        return self._send(404, b"not found")


def serve() -> None:
    os.makedirs(IN_DIR, exist_ok=True)
    os.makedirs(OUT_DIR, exist_ok=True)
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    srv.daemon_threads = True
    srv.serve_forever()


if __name__ == "__main__":
    serve()
