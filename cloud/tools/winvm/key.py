#!/usr/bin/env python3
"""Send keystrokes to the sandbox VM through the QEMU monitor.

Only used while installing the guest image by hand; once the sample pipeline is
live the VM is driven by the guest agent, not by keyboard events.
"""
import socket
import sys
import time

MON = "/data/sandbox/vm/mon.sock"


def send(keys) -> None:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(2)
    s.connect(MON)
    try:
        s.recv(65536)
    except socket.timeout:
        pass
    for k in keys:
        s.sendall(f"sendkey {k}\n".encode())
        time.sleep(0.35)
    s.close()


if __name__ == "__main__":
    send(sys.argv[1:])
    print("sent", sys.argv[1:])
