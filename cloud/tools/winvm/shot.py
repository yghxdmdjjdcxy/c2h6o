#!/usr/bin/env python3
"""Grab the VM framebuffer through the QEMU monitor and save it as PNG."""
import socket
import sys
import time

from PIL import Image

MON = "/data/sandbox/vm/mon.sock"
PPM = "/data/sandbox/log/screen.ppm"
PNG = "/data/sandbox/log/screen.png"


def main() -> int:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(2)
    s.connect(MON)
    try:
        s.recv(65536)          # monitor banner
    except socket.timeout:
        pass
    s.sendall(f"screendump {PPM}\n".encode())
    time.sleep(1.2)
    s.close()
    im = Image.open(PPM)
    im.save(PNG)
    print(PNG, im.size)
    return 0


if __name__ == "__main__":
    sys.exit(main())
