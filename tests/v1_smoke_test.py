#!/usr/bin/env python3
"""c2h6o/tests/v1_smoke_test.py — v1 唯一保留的 smoke 测试

策略（见 docs/event-format.md）：
  - v2 跑全量回归（10 例），v1 **只做 smoke**：一条 v1 记录能被 v2 consumer 解码即通过。
  - 不做链判定、不放入回归集；v1 的维护成本就是这一个脚本。
  - 2027-02-15 废弃 v1 时，删除本脚本与 event_codec 的 v1 解码分支。
"""

import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

MAGIC = 0x43324836
V1 = 1
SIZE_V1 = 624
V1_FMT = "<IHHIIQQII64s520s"

KIND_PROCESS_START = 0


def pack_v1(seq):
    return struct.pack(
        V1_FMT, MAGIC, V1, SIZE_V1, KIND_PROCESS_START, 0, seq, seq * 1000,
        1000, 500, b"legacy.exe", b"C:\\Windows\\System32\\cmd.exe")


def main():
    consumer = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__)),
                                            ), "engine", "build", "c2h6o-consumer")
    if not os.path.isfile(consumer):
        print(f"FAIL: consumer 不存在: {consumer}（先 make -C engine all）")
        return 1

    work = tempfile.mkdtemp(prefix="c2h6o-v1-smoke-")
    sock_path = os.path.join(work, "events.sock")
    proc = subprocess.Popen(
        [consumer, "--listen", "unix:" + sock_path, "--explain"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.time() + 5
        while time.time() < deadline and not os.path.exists(sock_path):
            time.sleep(0.05)
        if not os.path.exists(sock_path):
            print("FAIL: consumer 未创建 socket")
            proc.kill()
            return 1

        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(sock_path)
        s.sendall(pack_v1(1))
        s.shutdown(socket.SHUT_WR)
        s.close()

        out, err = proc.communicate(timeout=10)
    finally:
        proc.kill()
        try:
            os.unlink(sock_path)
        except OSError:
            pass

    summary = {}
    for line in out.splitlines():
        if line.startswith("summary "):
            for kv in line[len("summary "):].split():
                k, v = kv.split("=", 1)
                summary[k] = v

    failures = []
    if summary.get("valid") != "1" or summary.get("v1") != "1" or summary.get("v2") != "0":
        failures.append(f"v1 解码失败: summary={summary}")
    if proc.returncode != 0:
        failures.append(f"consumer 退出码 {proc.returncode}")
    # smoke 只验证"能解码"；不要求链判定结果，但不得崩溃、不得把 v1 当 v2。
    if "chains=" not in out:
        failures.append("consumer 未输出 chains= 行（可能中途崩溃）")

    print(out.rstrip())
    if err.strip():
        print(err.rstrip())

    if failures:
        print("v1_smoke_test: FAIL")
        for f in failures:
            print("  -", f)
        return 1
    print("v1_smoke_test: PASS（一条 v1 记录解码成功；不做链判定）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
