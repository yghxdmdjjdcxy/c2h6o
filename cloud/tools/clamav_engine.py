#!/usr/bin/env python3
"""C2H6O ClamAV 本地签名引擎适配（观察模式）。

通过 clamd 的 Unix socket + INSTREAM 扫描样本文件：
- 只把命中/未命中记录到分析报告的 `clamav` 字段；
- 不修改静态分析的 verdict / score / tier，也不触发自动隔离；
- clamd 离线、超时或样本超过流式上限时只记录状态，不影响主分析流程。
"""
from __future__ import annotations

import os
import socket
import struct
import time
from datetime import datetime, timezone

DEFAULT_SOCKET = "/var/run/clamav/clamd.ctl"
DEFAULT_TIMEOUT = 60.0
DEFAULT_MAX_BYTES = 128 * 1024 * 1024  # 与 clamd.conf 的 StreamMaxLength 保持一致
CHUNK = 64 * 1024

_version_cache: tuple[float, str | None] = (0.0, None)


def _enabled(enabled: bool | None) -> bool:
    if enabled is not None:
        return enabled
    v = os.environ.get("C2H6O_CLAMAV_ENABLED", "1").strip().lower()
    return v not in ("0", "false", "off", "no")


def _socket_path(socket_path: str | None) -> str:
    return socket_path or os.environ.get("C2H6O_CLAMAV_SOCKET", DEFAULT_SOCKET)


def _timeout(timeout: float | None) -> float:
    if timeout is not None:
        return timeout
    try:
        return float(os.environ.get("C2H6O_CLAMAV_TIMEOUT", str(DEFAULT_TIMEOUT)))
    except ValueError:
        return DEFAULT_TIMEOUT


def _max_bytes(max_bytes: int | None) -> int:
    if max_bytes is not None:
        return max_bytes
    try:
        return int(os.environ.get("C2H6O_CLAMAV_MAX_BYTES", str(DEFAULT_MAX_BYTES)))
    except ValueError:
        return DEFAULT_MAX_BYTES


def _read_reply(sock: socket.socket, limit: int = 8192) -> str:
    out = bytearray()
    while len(out) < limit:
        data = sock.recv(4096)
        if not data:
            break
        out.extend(data)
        if b"\0" in out:
            break
    return bytes(out).split(b"\0", 1)[0].decode("utf-8", "replace").strip()


def _command(path: str, command: bytes, timeout: float) -> str:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(path)
        s.sendall(command + b"\0")
        return _read_reply(s)
    finally:
        try:
            s.close()
        except OSError:
            pass


def engine_version(socket_path: str | None = None, timeout: float | None = None) -> str | None:
    """返回 clamd 版本串；缓存 60 秒避免每个样本都多开一次 socket。"""
    global _version_cache
    now = time.monotonic()
    if now - _version_cache[0] < 60 and _version_cache[1] is not None:
        return _version_cache[1]
    try:
        reply = _command(_socket_path(socket_path), b"zVERSION", min(_timeout(timeout), 3.0))
        if reply.startswith("ClamAV "):
            _version_cache = (now, reply)
            return reply
    except OSError:
        pass
    return None


def _base(sha256: str | None, mode: str = "observe") -> dict:
    return {
        "engine": "clamav",
        "mode": mode,
        "sha256": sha256,
        "scannedAt": datetime.now(timezone.utc).isoformat(),
    }


def scan_file(
    path: str,
    sha256: str | None = None,
    *,
    enabled: bool | None = None,
    socket_path: str | None = None,
    timeout: float | None = None,
    max_bytes: int | None = None,
    mode: str = "observe",
) -> dict:
    """流式送 clamd 扫描一个文件，返回可 JSON 序列化的观察结果。"""
    res = _base(sha256, mode)
    if not _enabled(enabled):
        res.update(status="disabled", detected=False, error="ClamAV 已关闭")
        return res

    try:
        size = os.path.getsize(path)
    except OSError as exc:
        res.update(status="error", detected=False, error=f"读取样本失败：{exc}")
        return res
    res["size"] = size

    limit = _max_bytes(max_bytes)
    if size > limit:
        res.update(status="skipped", detected=False,
                   error=f"文件 {size} 字节超过流式扫描上限 {limit} 字节")
        return res

    version = engine_version(socket_path, timeout)
    if version:
        res["engineVersion"] = version

    sock_path = _socket_path(socket_path)
    started = time.monotonic()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(_timeout(timeout))
    try:
        s.connect(sock_path)
        s.sendall(b"zINSTREAM\0")
        with open(path, "rb") as f:
            while True:
                chunk = f.read(CHUNK)
                if not chunk:
                    break
                s.sendall(struct.pack(">I", len(chunk)) + chunk)
        s.sendall(struct.pack(">I", 0))
        reply = _read_reply(s)
        elapsed = int((time.monotonic() - started) * 1000)
        res["durationMs"] = elapsed
        res["raw"] = reply[:400]

        low = reply.lower()
        if low.startswith("stream:") and low.endswith("found"):
            sig = reply[len("stream:"):].strip()
            if sig.lower().endswith("found"):
                sig = sig[:-len("found")].strip()
            res.update(status="hit", detected=True, signature=sig)
        elif low.startswith("stream:") and low.endswith("ok"):
            res.update(status="clean", detected=False)
        elif "error" in low:
            res.update(status="error", detected=False, error=reply[:300] or "clamd 返回错误")
        else:
            res.update(status="error", detected=False, error=f"无法识别的 clamd 返回：{reply[:200]}")
    except (FileNotFoundError, ConnectionRefusedError) as exc:
        res.update(status="offline", detected=False,
                   durationMs=int((time.monotonic() - started) * 1000),
                   error=f"clamd 未运行或 socket 不可达：{exc}")
    except (socket.timeout, TimeoutError) as exc:
        res.update(status="error", detected=False,
                   durationMs=int((time.monotonic() - started) * 1000),
                   error=f"clamd 扫描超时：{exc}")
    except OSError as exc:
        res.update(status="offline", detected=False,
                   durationMs=int((time.monotonic() - started) * 1000),
                   error=f"clamd 通信失败：{exc}")
    finally:
        try:
            s.close()
        except OSError:
            pass
    return res
