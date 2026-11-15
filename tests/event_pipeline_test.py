#!/usr/bin/env python3
"""c2h6o/tests/event_pipeline_test.py — 第 2 层端到端验收（协议 v1/v2）

链路：伪造生产者 → Unix domain socket → consumer → 帧解析/版本策略 → 解码校验 → 评分/攻击链。

覆盖用例：
  A. v2 consumer（生产模式）
     1) v2 正常事件（含命令行，构成真实攻击链）
     2) v1 记录 → 应被 v2 consumer **正常接受**（v1 是 v2 前缀）
     3) v2 超长命令行 → 必须置 CMD_TRUNCATED=True，且分析员可见
     4) magic 错误 → 拒绝且不崩溃
     5) version=3 → 拒绝且不崩溃
     6) 截断记录（流末尾残片）→ 拒绝且不崩溃
  B. v1 consumer（调试回放模式）
     v2 记录 → 必须**明确拒绝**并计入 unsupported_version（不得按 624 字节硬切）
  C. command_line_hash（v2 全文散列）
     同全文 hash 稳定；同 digest 前缀、末尾不同的长命令 hash 可区分；
     截断记录的 hash 必须是**全文** SHA-256，而不是前 255 字节的 hash

用法：python3 tests/event_pipeline_test.py [--consumer PATH]
"""

import argparse
import hashlib
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time

MAGIC = 0x43324836
V1, V2 = 1, 2
SIZE_V1, SIZE_V2 = 624, 912

# v1：<IHHIIQQII64s520s = 624
V1_FMT = "<IHHIIQQII64s520s"
# v2：v1 + 256 字节命令行 + 32 字节全文 SHA-256 = 912
V2_FMT = "<IHHIIQQII64s520s256s32s"

KIND_PROCESS_START = 0
KIND_PROCESS_EXIT = 1
KIND_FILE_WRITE = 2
KIND_SERVICE_INSTALL = 8


def pack(kind, seq, pid=1000, ppid=500, subject=b"demo.exe", obj=b"", flags=0,
         magic=MAGIC, version=V2, size=None, cmd=b"", digest=None, hash32=None):
    if size is None:
        size = SIZE_V1 if version == V1 else SIZE_V2
    subject = subject[:63]
    obj = obj[:519]
    if version == V1:
        return struct.pack(V1_FMT, magic, version, size, kind, flags, seq, seq * 1000,
                           pid, ppid, subject, obj)
    # 模拟内核侧行为：digest 存前 255 字节（字段含 NUL），hash 永远对**全文**算。
    # 调用方可显式传 digest/hash32 以便验证"同前缀不同全文"的区分能力。
    if digest is None:
        digest = cmd[:255]
    if hash32 is None:
        hash32 = hashlib.sha256(cmd).digest()
    # 截断标志以"实际是否放得下"为准，不信任调用方传的 cmd 长度
    if len(cmd) > 255:
        flags |= 0x2
    if digest is not None and len(digest) > 255:
        digest = digest[:255]
    return struct.pack(V2_FMT, magic, version, size, kind, flags, seq, seq * 1000,
                       pid, ppid, subject, obj, digest, hash32)


def wait_for_path(path, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(path):
            return True
        time.sleep(0.05)
    return False


def connect(path, timeout=5.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.connect(path)
            return s
        except OSError as exc:
            last = exc
            s.close()
            time.sleep(0.05)
    raise RuntimeError(f"无法连接 socket: {last}")


def run_scenario(consumer, protocol, payload, label):
    tmpdir = tempfile.mkdtemp(prefix="c2h6o-pipe-")
    sock_path = os.path.join(tmpdir, "events.sock")
    cmd = [consumer, "--listen", "unix:" + sock_path, "--explain"]
    if protocol:
        cmd += ["--protocol", protocol]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        if not wait_for_path(sock_path):
            proc.kill()
            out, err = proc.communicate(timeout=5)
            return None, out, err, -1
        s = connect(sock_path)
        s.sendall(payload)
        s.shutdown(socket.SHUT_WR)
        s.close()
        out, err = proc.communicate(timeout=15)
    except Exception:
        proc.kill()
        raise
    finally:
        try:
            os.unlink(sock_path)
        except OSError:
            pass
    print(f"--- {label} stdout ---")
    print(out.rstrip())
    if err.strip():
        print(f"--- {label} stderr ---")
        print(err.rstrip())
    return out, err, proc.returncode, 0


def parse_summary(out):
    line = None
    for ln in out.splitlines():
        if ln.startswith("summary "):
            line = ln[len("summary "):]
    if line is None:
        return None
    return {k: int(v) for k, v in (t.split("=", 1) for t in line.split())}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--consumer", default=os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__)),
                        ),
        "engine", "build", "c2h6o-consumer"))
    args = ap.parse_args()
    if not os.path.isfile(args.consumer):
        print(f"FAIL: consumer 不存在: {args.consumer}（先 make -C engine all）")
        return 1

    failures = []

    # ---------------- 场景 A：v2 consumer ----------------
    payload = b""
    # 1) v2 正常：vssadmin 命令行（经 command_line_digest 进入引擎）
    payload += pack(KIND_PROCESS_START, 1, subject=b"cmd.exe",
                    obj=b"C:\\Windows\\System32\\cmd.exe",
                    cmd=b"vssadmin delete shadows /all /quiet")
    # 2) v2 正常：写文件（collection）
    payload += pack(KIND_FILE_WRITE, 2, subject=b"cmd.exe",
                    obj=b"C:\\Users\\Public\\notes.enc")
    # 3) v2 正常：装服务（persistence）
    payload += pack(KIND_SERVICE_INSTALL, 3, subject=b"cmd.exe",
                    obj=b"HKLM\\SYSTEM\\CurrentControlSet\\Services\\evil")
    # 4) v1 记录：v2 consumer 必须接受（v1 是 v2 前缀）
    payload += pack(KIND_PROCESS_START, 4, subject=b"legacy.exe",
                    version=V1, size=SIZE_V1)
    # 5) v2 超长命令行（300 字节 → 截断到 255，置 CMD_TRUNCATED）
    payload += pack(KIND_PROCESS_EXIT, 5, subject=b"longcmd.exe",
                    cmd=b"A" * 300)
    # 6) magic 错误（完整 912 字节）
    payload += pack(KIND_PROCESS_START, 6, magic=0xDEADBEEF)
    # 7) version=3（完整 912 字节）
    payload += pack(KIND_PROCESS_START, 7, version=3)
    # 8) 截断：只发一条记录的前 100 字节
    payload += pack(KIND_PROCESS_START, 8)[:100]

    out, err, rc, open_fail = run_scenario(args.consumer, "v2", payload, "A: v2 consumer")
    if open_fail:
        print("FAIL: consumer 未创建 socket（A）")
        return 1

    s = parse_summary(out) or {}
    expect_a = {
        "valid": 5, "v1": 1, "v2": 4,
        "bad_magic": 1, "bad_version": 1, "bad_size": 0, "bad_kind": 0,
        "truncated": 1, "unsupported_version": 0, "cmd_truncated": 1,
    }
    for k, want in expect_a.items():
        if s.get(k, 0) != want:
            failures.append(f"A/{k}: 期望 {want} 实际 {s.get(k, 0)}")
    if rc != 0:
        failures.append(f"A: consumer 退出码 {rc}（期望 0，不得崩溃）")
    if "chains=1/1" not in out:
        failures.append("A: 未判出预期链路（chains=1/1 缺失）")
    if "hit impact.shadow_copy" not in out:
        failures.append("A: v2 命令行未能驱动 impact.shadow_copy（协议/解码断链）")
    if "[CMD_TRUNCATED]" not in out:
        failures.append("A: 超长命令行未标记 CMD_TRUNCATED（分析员无法区分完整/截断）")
    if "unsupported_version" in err:
        failures.append("A: v2 consumer 误拒 v1 记录（向前兼容失效）")

    # ---------------- 场景 C：command_line_hash（全文散列）----------------
    # 目的：证明"digest 相同但全文不同"可区分；同全文 hash 稳定；截断仍可关联。
    short_cmd = b"whoami /all"
    long_a = b"powershell.exe -EncodedCommand " + b"A" * 300
    long_b = b"powershell.exe -EncodedCommand " + b"A" * 299 + b"B"   # 仅末尾不同
    payload_c = b""
    payload_c += pack(KIND_PROCESS_START, 11, subject=b"a.exe", cmd=short_cmd)
    payload_c += pack(KIND_PROCESS_START, 12, subject=b"b.exe", cmd=short_cmd)
    payload_c += pack(KIND_PROCESS_START, 13, subject=b"c.exe", cmd=long_a)
    payload_c += pack(KIND_PROCESS_START, 14, subject=b"d.exe", cmd=long_b)

    out_c, err_c, rc_c, open_fail_c = run_scenario(args.consumer, "v2", payload_c,
                                                   "C: hash")
    if open_fail_c:
        print("FAIL: consumer 未创建 socket（C）")
        return 1
    sc = parse_summary(out_c) or {}
    expect_c = {"valid": 4, "v2": 4, "cmd_truncated": 2, "truncated": 0}
    for k, want in expect_c.items():
        if sc.get(k, 0) != want:
            failures.append(f"C/{k}: 期望 {want} 实际 {sc.get(k, 0)}")
    if rc_c != 0:
        failures.append(f"C: consumer 退出码 {rc_c}（期望 0）")

    hashes = {}
    for ln in out_c.splitlines():
        mm = re.match(r"event seq=(\d+) .* hash=([0-9a-f]{64})", ln)
        if mm:
            hashes[int(mm.group(1))] = mm.group(2)
    want_short = hashlib.sha256(short_cmd).hexdigest()
    if hashes.get(11) != want_short or hashes.get(12) != want_short:
        failures.append("C: 相同全文的 hash 不一致（跨事件无法关联）")
    want_a = hashlib.sha256(long_a).hexdigest()
    want_b = hashlib.sha256(long_b).hexdigest()
    if hashes.get(13) != want_a:
        failures.append("C: 截断记录 hash 不是全文 SHA-256（存成了截断文本的 hash）")
    if hashes.get(14) != want_b:
        failures.append("C: 改末尾字符后 hash 未变化（无法区分同前缀长命令）")
    if hashes.get(13) == hashes.get(14):
        failures.append("C: 同 digest 前缀的两条长命令 hash 相同（碰撞/未算全文）")
    if hashlib.sha256(long_a[:255]).hexdigest() == hashes.get(13):
        failures.append("C: hash 只覆盖了前 255 字节（不是全文）")
    if "[CMD_TRUNCATED]" not in out_c:
        failures.append("C: 长命令未标记 CMD_TRUNCATED")

    # ---------------- 场景 B：v1 consumer ----------------
    payload_b = b""
    payload_b += pack(KIND_PROCESS_START, 1, subject=b"legacy.exe",
                      version=V1, size=SIZE_V1)
    payload_b += pack(KIND_PROCESS_START, 2, subject=b"modern.exe",
                      cmd=b"vssadmin delete shadows")

    out_b, err_b, rc_b, open_fail_b = run_scenario(args.consumer, "v1", payload_b,
                                                   "B: v1 consumer")
    if open_fail_b:
        print("FAIL: consumer 未创建 socket（B）")
        return 1
    sb = parse_summary(out_b) or {}
    expect_b = {"valid": 1, "v1": 1, "v2": 0, "unsupported_version": 1, "truncated": 0}
    for k, want in expect_b.items():
        if sb.get(k, 0) != want:
            failures.append(f"B/{k}: 期望 {want} 实际 {sb.get(k, 0)}")
    if rc_b != 0:
        failures.append(f"B: consumer 退出码 {rc_b}（期望 0，明确拒绝而非崩溃）")
    if "unsupported_version" not in err_b:
        failures.append("B: v1 consumer 未记录 v2 拒绝原因（不得静默硬切）")

    if failures:
        print("event_pipeline_test: FAIL")
        for f in failures:
            print("  -", f)
        return 1

    print("event_pipeline_test: PASS")
    print("  A(v2 consumer): valid=5(v1=1,v2=4) bad_magic=1 bad_version=1 truncated=1 "
          "cmd_truncated=1，命令行驱动 impact 命中")
    print("  B(v1 consumer): v2 记录被明确拒绝（unsupported_version=1），无崩溃")
    print("  C(hash): 同全文 hash 稳定；同 digest 前缀、末尾不同的长命令 hash 可区分")
    return 0


if __name__ == "__main__":
    sys.exit(main())
