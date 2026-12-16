#!/usr/bin/env python3
"""Run one sample inside the Windows VM and return a behavioural report.

Flow: boot a throwaway overlay -> queue the job on the relay -> wait for the
guest to report completion -> read the exported Sysmon log -> score it -> power
the VM off so every write disappears with the overlay.

We do not use savevm/loadvm: QEMU's nvme device cannot participate in a VM
snapshot, and this image only boots from NVMe.  A cold boot costs ~45s but the
cleanliness is unconditional -- including on timeout or a hung sample.
"""

import fcntl
import json
import os
import shutil
import socket
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import evtx_parse  # noqa: E402
import vmctl  # noqa: E402

BASE = "/data/sandbox"
IN_DIR = os.path.join(BASE, "in")
OUT_DIR = os.path.join(BASE, "out")
LOCK_PATH = os.path.join(BASE, "run.lock")
RELAY = "http://127.0.0.1:8899"
SHOTS_DIR = os.path.join(BASE, "shots")
MON_SOCK = os.path.join(BASE, "vm", "mon.sock")

# 采样时刻（相对样本开始执行）。6 张覆盖 65 秒观察窗口的关键节点。
SHOT_AT = (2, 5, 10, 16, 24, 34)   # 相对「样本被拉起」的那一刻

RUN_TIMEOUT = 130.0     # guest observes for 65s, then exports and uploads
BOOT_TIMEOUT = 200.0    # cold boot + logon + agent check-in
READY_TIMEOUT = BOOT_TIMEOUT   # kept for callers that pass it explicitly


def _http(path: str, method: str = "GET", data: bytes = None,
          timeout: float = 5.0):
    req = urllib.request.Request(RELAY + path, data=data, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def health() -> dict:
    try:
        return json.loads(_http("/health"))
    except Exception:
        return {}


def wait_ready(prev_hello: float = 0.0, timeout: float = BOOT_TIMEOUT) -> bool:
    end = time.time() + timeout
    began = time.time()
    tick = 0
    while time.time() < end:
        h = health()
        if h.get("hello", {}).get("at", 0) > prev_hello:
            return True
        tick += 1
        # Windows Server 开机必弹「意外关机原因」对话框，正好糊住桌面。
        # 样本还没启动，这里每 5 秒发一次 Esc 把它关掉，不会误伤样本窗口。
        if tick % 5 == 0 and time.time() - began < 70:
            for key in ("esc", "alt-f4", "alt-f4"):
                try:
                    vmctl.mon("sendkey " + key, timeout=5)
                except Exception:      # noqa: BLE001
                    pass
        time.sleep(1.0)
    return False


def wait_done(sha: str, timeout: float = RUN_TIMEOUT) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        h = health()
        job = h.get("job", {})
        if job.get("sha") == sha and job.get("state") == "done":
            return True
        time.sleep(1.0)
    return False


def boot_clean() -> bool:
    """Power-cycle onto a throwaway overlay and wait for the agent."""
    try:
        vmctl.stop()
    except Exception:
        pass
    time.sleep(0.5)
    # 以「这一轮开机」的时间为基准：agent 每次就绪都会 POST /ready 把 hello.at
    # 打成宿主当前时间。旧写法拿启动前读到的 hello.at 去比（relay 刚重启时是
    # 0，再 -1 就成了 -1），永远秒回 True，boot 的八十多秒全被算进观察超时，
    # 样本根本来不及跑完就超时成 unknown。
    t0 = time.time() - 1.0
    vmctl.start(snapshot=True)
    if not vmctl.wait_monitor(40):
        return False
    return wait_ready(t0, BOOT_TIMEOUT)


def run(sha: str, src_path: str, ext: str, args: str = "") -> dict:
    started = time.time()
    os.makedirs(IN_DIR, exist_ok=True)
    os.makedirs(OUT_DIR, exist_ok=True)

    lock = open(LOCK_PATH, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return _run_locked(sha, src_path, ext, args, started)
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()



def _screendump(dst_ppm: str) -> None:
    """直接问 QEMU monitor 要一帧，不经过 guest，样本卡死也拍得到。"""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(4)
    try:
        s.connect(MON_SOCK)
        try:
            s.recv(65536)
        except socket.timeout:
            pass
        s.sendall(("screendump %s\n" % dst_ppm).encode())
        time.sleep(0.9)
    finally:
        s.close()


def _shoot_loop(sha: str, stop: threading.Event, out: list) -> None:
    from PIL import Image

    d = os.path.join(SHOTS_DIR, sha)
    os.makedirs(d, exist_ok=True)
    for old in os.listdir(d):
        if old.endswith((".png", ".ppm")):
            try:
                os.remove(os.path.join(d, old))
            except OSError:
                pass

    # 等 guest 在拉起样本前打来的 started 时间戳，截图从那一刻开始计
    base = 0.0
    deadline = time.time() + 120
    while time.time() < deadline:
        if stop.is_set():
            return
        try:
            base = health().get("job", {}).get("started_at") or 0.0
        except Exception:          # noqa: BLE001
            base = 0.0
        if base:
            break
        time.sleep(0.4)
    if not base:
        base = time.time()

    for at in SHOT_AT:
        while time.time() - base < at:
            if stop.is_set():
                return
            time.sleep(0.25)
        ppm = os.path.join(d, "_tmp.ppm")
        png = os.path.join(d, "t%02ds.png" % at)
        try:
            _screendump(ppm)
            im = Image.open(ppm)
            im.load()
            # 纯黑/单色帧是 VM 还没出画面，留着没信息量
            probe = im.convert('L').resize((32, 24))
            if max(probe.getdata()) < 12:
                continue
            im.save(png)                      # PNG 无损，不缩放、不降质
            out.append({"at": round(time.time() - base, 1), "file": "t%02ds.png" % at,
                        "w": im.width, "h": im.height})
        except Exception as exc:              # noqa: BLE001
            out.append({"at": at, "error": str(exc)[:120]})
        finally:
            try:
                if os.path.exists(ppm):
                    os.remove(ppm)
            except OSError:
                pass

def _run_locked(sha, src_path, ext, args, started) -> dict:
    # 1. sample into the shared drop
    dst = os.path.join(IN_DIR, sha)
    if not os.path.exists(dst):
        shutil.copyfile(src_path, dst)

    stale = os.path.join(OUT_DIR, f"{sha}.evtx")
    if os.path.exists(stale):
        os.remove(stale)

    # 2. every sample gets a fresh boot on a discarded overlay
    if not boot_clean():
        return _fail(sha, started, "guest agent not responding after boot")
    t_booted = time.time()

    # 3. queue and wait
    t_run = time.time()
    _http("/queue?sha=%s&ext=%s&args=%s" % (sha, ext, args or ""), "POST", b"")
    shots: list = []
    stop = threading.Event()
    shooter = threading.Thread(target=_shoot_loop, args=(sha, stop, shots), daemon=True)
    shooter.start()
    completed = wait_done(sha, RUN_TIMEOUT)
    stop.set()
    shooter.join(10)

    # 4. collect whatever the guest produced
    report = evtx_parse.parse(stale) if os.path.exists(stale) else \
        evtx_parse.parse("")
    report["shots"] = shots
    report["vm"] = {
        "image": "Windows Server 2022 (KVM, cold boot)",
        "observation": 65,
        "boot_s": round(t_booted - started, 1),
        "waited": round(time.time() - t_run, 1),
        "completed": completed,
        "rollback": "overlay discarded",
    }
    if not completed:
        report["note"] = "guest did not confirm completion before timeout"

    # 5. power off -- the overlay and everything the sample touched is gone
    try:
        vmctl.stop()
    except Exception:
        pass

    report["elapsed"] = round(time.time() - started, 1)
    return report


def _fail(sha: str, started: float, reason: str) -> dict:
    return {
        "engine": "WINVM-1.0",
        "verdict": "unknown",
        "score": 0,
        "error": reason,
        "elapsed": round(time.time() - started, 1),
        "counts": {}, "indicators": [], "processes": [],
        "network": [], "files": [], "registry": [], "dns": [],
    }


if __name__ == "__main__":
    if len(sys.argv) < 4:
        print(json.dumps({"error": "usage: run_sample.py <sha> <path> <ext>"}))
        sys.exit(2)
    sha_in = sys.argv[1]
    path_in = sys.argv[2]
    ext_in = sys.argv[3].lstrip(".").lower()
    args_in = sys.argv[4] if len(sys.argv) > 4 else ""
    out = run(sha_in, path_in, ext_in, args_in)
    print(json.dumps(out, ensure_ascii=False))
