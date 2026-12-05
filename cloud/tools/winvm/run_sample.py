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
import sys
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

RUN_TIMEOUT = 115.0     # guest observes for 65s, then exports and uploads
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
    while time.time() < end:
        h = health()
        if h.get("hello", {}).get("at", 0) > prev_hello:
            return True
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
    time.sleep(1)
    vmctl.start(snapshot=True)
    if not vmctl.wait_monitor(40):
        return False
    # the relay keeps the previous run's hello timestamp; a fresh boot must
    # produce a strictly newer one
    prev = health().get("hello", {}).get("at", 0.0)
    return wait_ready(prev - 1, BOOT_TIMEOUT)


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

    # 3. queue and wait
    t_run = time.time()
    _http("/queue?sha=%s&ext=%s&args=%s" % (sha, ext, args or ""), "POST", b"")
    completed = wait_done(sha, RUN_TIMEOUT)

    # 4. collect whatever the guest produced
    report = evtx_parse.parse(stale) if os.path.exists(stale) else \
        evtx_parse.parse("")
    report["vm"] = {
        "image": "Windows Server 2022 (KVM, cold boot)",
        "observation": 65,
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
