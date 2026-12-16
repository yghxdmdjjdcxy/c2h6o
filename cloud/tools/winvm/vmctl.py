#!/usr/bin/env python3
"""QEMU lifecycle for the C2H6O Windows sandbox.

The guest is a Windows 10 Enterprise LTSC 2021 evaluation image installed
unattended.  IDE + e1000 are used deliberately: both drivers ship inside
Windows, so no virtio guest drivers are needed.  KVM is nested (the host is
itself a KVM guest) but /dev/kvm is exposed and works.

Snapshot discipline: once Sysmon and the guest agent are up, we `savevm clean`.
Every sample run is followed by `loadvm clean`, which restores RAM and disk to
that known-good state in a couple of seconds, so a sample can never persist.
"""

import json
import os
import re
import socket
import subprocess
import sys
import time

BASE = "/data/sandbox/vm"
DISK = os.path.join(BASE, "win10.qcow2")
MON = os.path.join(BASE, "mon.sock")
PIDFILE = os.path.join(BASE, "qemu.pid")
ISO = "/data/sandbox/iso/win10-ltsc-eval.iso"
UNATTEND = "/data/sandbox/iso/unattend.iso"
LOG = "/data/sandbox/log"

MEM = "3072"
# 宿主 8 核，之前只给 2 个 vCPU：「一核有难，八方围观」。给到 4 核后
# Windows 开机（服务并行启动）和样本自身（多线程加密/解压）都能吃到更多核。
SMP = os.environ.get("C2H6O_VM_SMP", "4")


def _common() -> list:
    return [
        "qemu-system-x86_64",
        "-enable-kvm",
        # Hyper-V enlightenments cut the syscall cost of a Windows guest on KVM
        # substantially; without them a 65s observation window feels twice as slow.
        # hv_synic/hv_stimer 是 2016+ 的合成定时器，Windows Server 2022 会用到。
        "-cpu", "host,hv_relaxed,hv_spinlocks=0x1fff,hv_vapic,hv_time,hv_vpindex,hv_synic,hv_stimer",
        "-m", MEM, "-smp", SMP,
        "-netdev", "user,id=n1",
        "-device", "e1000,netdev=n1",
        "-display", "none", "-vga", "std",
        # 无头运行，但屏幕挂在本地 5901，方便人工接管（noVNC 反代出去）
        "-vnc", "127.0.0.1:1",
        "-monitor", f"unix:{MON},server,nowait",
        "-pidfile", PIDFILE,
        "-rtc", "base=utc,clock=host",
    ]


def _disk_args(snapshot: bool = False, disk: str = "") -> list:
    # NVMe: stornvme ships in Windows Server 2022's WinPE, and unlike AHCI it
    # does not depend on the emulated chipset. Both PIIX3 IDE and ich9-ahci
    # ended in "we couldn't find any drives" on this nested-KVM host.
    #
    # snapshot=True puts a throwaway qcow2 overlay on top of the base image:
    # everything the sample writes dies with the VM.  We use this instead of
    # `savevm`/`loadvm` because QEMU's nvme device cannot take part in a VM
    # snapshot ("Device 'nvme' is not migratable"), and switching the disk to
    # AHCI now would risk INACCESSIBLE_BOOT_DEVICE on a working install.
    #
    # disk= 指向一个外部准备好的 qcow2（例如维护时叠在底座上的临时 overlay），
    # 用来把整机改动先落到可回滚的层里，验收后再 qemu-img commit 回底座。
    overlay = ",snapshot=on" if snapshot else ""
    return [
        "-drive", f"file={disk or DISK},if=none,id=d0,format=qcow2,cache=writeback{overlay}",
        "-device", "nvme,serial=c2h6o-sandbox,drive=d0",
    ]


def running() -> bool:
    if not os.path.exists(PIDFILE):
        return False
    try:
        pid = int(open(PIDFILE).read().strip())
        os.kill(pid, 0)
        return True
    except (ValueError, OSError):
        return False


def wait_monitor(timeout: float = 30.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if os.path.exists(MON):
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(2)
                s.connect(MON)
                s.close()
                return True
            except OSError:
                pass
        time.sleep(0.2)
    return False


def mon(cmd: str, timeout: float = 60.0) -> str:
    """Send one HMP command and wait for the prompt.

    The banner itself ends with "(qemu) ", so draining it first is essential --
    otherwise the read loop sees the prompt immediately and returns the command
    echo instead of the result.
    """
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(MON)
    try:
        try:
            s.recv(65536)          # banner, ends with "(qemu) "
        except socket.timeout:
            pass
        s.sendall((cmd + "\n").encode())
        buf = b""
        end = time.time() + timeout
        while time.time() < end:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
            if buf.rstrip().endswith(b"(qemu)"):
                break
    finally:
        s.close()
    text = buf.decode(errors="replace")
    # HMP 的 readline 回显很吵，去掉转义序列和字符级重复
    text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)
    return text


def create_disk(size: str = "40G") -> None:
    os.makedirs(BASE, exist_ok=True)
    if os.path.exists(DISK):
        return
    subprocess.run(["qemu-img", "create", "-f", "qcow2", DISK, size],
                   check=True, capture_output=True)


def start_install() -> dict:
    """Boot the installer: CD first, answer file on a second optical drive."""
    create_disk()
    cmd = _common() + _disk_args() + [
        # 光盘走 PIIX3 IDE：引导和 Setup 读安装源都验证过可用，缺驱动问题只出在硬盘上
        "-drive", f"file={ISO},media=cdrom,if=ide,index=2,readonly=on",
        "-drive", f"file={UNATTEND},media=cdrom,if=ide,index=3,readonly=on",
        # 第一次从光驱引导，之后的重启回落到硬盘，避免 Setup 反复从头开始
        "-boot", "once=d,order=c",
        "-serial", f"file:{LOG}/serial.log",
        "-daemonize",
    ]
    subprocess.run(cmd, check=True, capture_output=True)
    return {"started": True, "mode": "install"}


def start(snapshot: bool = False, disk: str = "", cdroms=None,
          allow_reboot: bool = False) -> dict:
    """Boot the installed system from disk.

    snapshot=True discards every write on shutdown -- the normal mode for
    running samples.
    disk / cdroms / allow_reboot 只给维护窗口用（装 Office、换 agent 这类要落盘
    到镜像的操作），普通样本运行一律走 snapshot。
    """
    if running():
        return {"started": False, "reason": "already running"}
    cmd = _common() + _disk_args(snapshot, disk) + [
        "-boot", "order=c",
    ]
    if not allow_reboot:
        # 样本执行期间不允许它自己重启机器；安装阶段不传这个参数
        cmd.append("-no-reboot")
    for iso in (cdroms or []):
        cmd += ["-drive", f"file={iso},media=cdrom,if=ide,index=2,readonly=on"]
    cmd += [
        "-serial", f"file:{LOG}/serial.log",
        "-daemonize",
    ]
    subprocess.run(cmd, check=True, capture_output=True)
    return {"started": True, "mode": "snapshot" if snapshot else "run"}


def stop(timeout: float = 25.0) -> dict:
    if not running():
        return {"stopped": False, "reason": "not running"}
    # 先走 ACPI 正常关机。以前直接 quit 等于拔电源，Windows 每次开机都会弹
    # 「意外关机原因」对话框，正好糊住桌面，运行时截图就全是那张图。
    try:
        mon("system_powerdown", timeout=5)
    except OSError:
        pass
    end = time.time() + timeout
    while time.time() < end and running():
        time.sleep(0.5)
    if running():
        try:
            mon("quit", timeout=5)
        except OSError:
            pass
        end = time.time() + 10
        while time.time() < end and running():
            time.sleep(0.3)
    if running():
        try:
            os.kill(int(open(PIDFILE).read().strip()), 9)
        except (ValueError, OSError):
            pass
    return {"stopped": True}


def snapshots() -> str:
    return mon("info snapshots")


def save(name: str = "clean") -> str:
    out = mon(f"savevm {name}", timeout=180)
    return out


def load(name: str = "clean") -> str:
    return mon(f"loadvm {name}", timeout=180)


def status() -> dict:
    return {
        "running": running(),
        "monitor": os.path.exists(MON),
        "disk": os.path.exists(DISK),
        "disk_size": os.path.getsize(DISK) if os.path.exists(DISK) else 0,
    }


if __name__ == "__main__":
    action = sys.argv[1] if len(sys.argv) > 1 else "status"
    rest = sys.argv[2:]

    def _start():
        disk = next((a.split("=", 1)[1] for a in rest if a.startswith("disk=")), "")
        cds = [a.split("=", 1)[1] for a in rest if a.startswith("cdrom=")]
        return start(snapshot="snapshot" in rest, disk=disk, cdroms=cds,
                     allow_reboot="reboot" in rest)

    ops = {
        "status": lambda: status(),
        "install": start_install,
        # `vmctl.py start snapshot` boots on a throwaway overlay
        "start": _start,
        "stop": stop,
        "save": lambda: {"out": save()},
        "load": lambda: {"out": load()},
        "snapshots": lambda: {"out": snapshots()},
    }
    if action not in ops:
        print(json.dumps({"error": f"unknown action {action}"}))
        sys.exit(2)
    try:
        print(json.dumps(ops[action](), ensure_ascii=False))
    except Exception as exc:  # surfaced to the orchestrator
        print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        sys.exit(1)
