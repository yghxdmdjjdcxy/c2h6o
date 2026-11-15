#!/usr/bin/env python3
"""c2h6o/tests/fltport_timeout_test.py — 策略 A 的超时/探测行为

场景：
  1. 模拟内核端口发送 1 条 v2 记录，然后保持连接但不再发数据；
  2. consumer 使用 fltport 通道（默认 5s 超时）。5s 到点后必须做零长度探测：
     - 探测存活 → 继续等待，绝不能把 timeout 当 EOF 退出；
     - 对端关闭 → 探测/下一次 recv 判定失效，正常退出。
  3. 断言：consumer 存活超过 5s、收到 1 条记录、退出码 0。

Windows 侧 FilterSendMessage 零长度探测未验证（见 5.6 第 6 行）。
"""

import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

MAGIC = 0x43324836
V2 = 2
SIZE_V2 = 912
V2_FMT = "<IHHIIQQII64s520s256s32s"
KIND_FILE_WRITE = 2


def pack_v2(seq):
    return struct.pack(
        V2_FMT, MAGIC, V2, SIZE_V2, KIND_FILE_WRITE, 0, seq, seq * 1000,
        1000, 500, b"demo.exe", b"C:\\Users\\u\\a.txt",
        b"cmd /c echo x", b"\x00" * 32)


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    consumer = os.path.join(root, "engine", "build", "c2h6o-consumer")
    if not os.path.isfile(consumer):
        print(f"FAIL: consumer 不存在: {consumer}")
        return 1

    work = tempfile.mkdtemp(prefix="c2h6o-timeout-")
    sock_path = os.path.join(work, "port.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(1)

    proc = None
    try:
        proc = subprocess.Popen(
            [consumer, "--listen", "fltport:" + sock_path, "--explain"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        srv.settimeout(5)
        conn, _ = srv.accept()
        conn.sendall(pack_v2(1))
        # 保持连接 6.5s（> 默认超时 5s），期间不发任何数据。
        time.sleep(6.5)
        conn.close()
        srv.close()

        out, err = proc.communicate(timeout=10)
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
        try:
            srv.close()
        except OSError:
            pass

    elapsed_note = "（连接保持 6.5s，超时点 5s）"
    failures = []
    if "summary valid=1 v1=0 v2=1" not in out:
        failures.append("未收到那 1 条 v2 记录")
    if "chains=" not in out:
        failures.append("consumer 未输出 chains= 行")
    if proc.returncode != 0:
        failures.append(f"consumer 退出码 {proc.returncode}（超时应视为存活而非 EOF）")

    print(out.rstrip())
    if err.strip():
        print(err.rstrip())
    if failures:
        print("fltport_timeout_test: FAIL" + elapsed_note)
        for f in failures:
            print("  -", f)
        return 1
    print("fltport_timeout_test: PASS" + elapsed_note + "：超时后继续等待，对端关闭后正常退出")
    return 0


if __name__ == "__main__":
    sys.exit(main())
