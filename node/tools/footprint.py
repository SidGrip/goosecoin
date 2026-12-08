"""Footprint budgets (R5): the wallet must stay small. Checks, against node/footprint.json:

  - the size of each release binary;
  - the peak memory of the wallets' headless start (--check), Linux only;
  - with --window (Linux, needs a screen, e.g. under xvfb-run): the memory of the wallet a person runs, its
    real window open for 30 s, counted as the PSS of the wallet and every process it starts (the WebKitGTK
    web and network processes), summed, at its peak.

    python3 tools/footprint.py target/release [--window] [--write]
    python3 tools/footprint.py target/release --shipped     the release program only: its size, and on Linux its window

--write prints the measured numbers and never fails over budget (a window run that saw no real window still
fails). Exit 1 over budget.
"""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
EXE = ".exe" if os.name == "nt" else ""
WINDOW_SECONDS = 30


def peak_kb(cmd):
    import resource  # Linux and macOS only

    before = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120, check=True)
    after = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    return max(after, before)  # ru_maxrss of children is the largest child so far: run each in order


def tree(root):
    """The process root and every process under it (Linux /proc)."""
    kids = {}
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        try:
            with open(f"/proc/{p}/stat") as f:
                ppid = int(f.read().rsplit(")", 1)[1].split()[1])
        except (OSError, IndexError, ValueError):
            continue
        kids.setdefault(ppid, []).append(int(p))
    out, todo = [], [root]
    while todo:
        p = todo.pop()
        out.append(p)
        todo.extend(kids.get(p, []))
    return out


def pss_kb(pid):
    try:
        with open(f"/proc/{pid}/smaps_rollup") as f:
            for line in f:
                if line.startswith("Pss:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return 0


def stop(proc):
    """Stop the wallet and every process under it: TERM, a moment, then KILL what is left."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for p in tree(proc.pid) if proc.poll() is None else []:
            try:
                os.kill(p, sig)
            except OSError:
                pass
        try:
            os.killpg(proc.pid, sig)  # helpers that outlived the wallet keep its process group
        except OSError:
            pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            continue
        if sig == signal.SIGTERM:
            time.sleep(1)  # helpers leave when the wallet does; anything still in the group gets KILL


def window_pss_kb(cmd):
    """Peak summed PSS of a wallet window and its helper processes over WINDOW_SECONDS."""
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    peak, own, helpers = 0, 0, 0
    try:
        end = time.monotonic() + WINDOW_SECONDS
        while time.monotonic() < end:
            if proc.poll() is not None:
                sys.exit(f"the wallet window closed by itself (exit {proc.returncode}) before {WINDOW_SECONDS} s")
            pids = tree(proc.pid)
            sizes = [pss_kb(p) for p in pids]
            own = max(own, sizes[0])
            helpers = max(helpers, sum(1 for k in sizes[1:] if k > 0))
            peak = max(peak, sum(sizes))
            time.sleep(0.25)
    finally:
        stop(proc)
    print(f"window: {helpers} helper process(es) at most, peak summed PSS over {WINDOW_SECONDS} s")
    # a measure that missed the processes would pass any budget: the wallet and at least the web and network
    # processes must have been read
    if own == 0 or helpers < 2:
        sys.exit(f"the window measure saw too little (wallet {own} kB, {helpers} helper process(es)): not a real window run")
    return peak


def main():
    bin_dir = sys.argv[1]
    shipped = "--shipped" in sys.argv
    window = "--window" in sys.argv or (shipped and sys.platform.startswith("linux"))
    budgets = json.load(open(os.path.join(HERE, "..", "footprint.json")))
    app = os.path.join(bin_dir, "goosecoin-wallet" + EXE)
    got = {}
    for name in budgets["binary_bytes"]:
        if shipped and name != "goosecoin-wallet":
            continue  # a release ships only the wallet program
        got["binary_bytes/" + name] = os.path.getsize(os.path.join(bin_dir, name + EXE))
    with tempfile.TemporaryDirectory() as d:
        if not shipped:
            # the smallest first: a child's peak can only be read as the largest so far
            got["check_peak_kb/light"] = peak_kb([app, "--data", d + "/m", "--pool", "http://127.0.0.1:9", "--light", "--check"])
            got["check_peak_kb/own_node"] = peak_kb([app, "--data", d + "/f", "--own-node", "--check"])
        if window:
            if not sys.platform.startswith("linux"):
                sys.exit("--window measures through /proc: Linux only")
            if not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
                sys.exit("--window needs a screen: run under xvfb-run -a")
            got["window_pss_kb/light"] = window_pss_kb([app, "--data", d + "/w", "--light", "--pool", "http://127.0.0.1:9"])
    bad = []
    for k, v in got.items():
        kind, name = k.split("/")
        limit = budgets[kind][name]
        print(f"{k}: {v:,} (budget {limit:,}){'  OVER' if v > limit else ''}")
        if v > limit:
            bad.append(k)
    if bad and "--write" not in sys.argv:
        print("over budget: " + ", ".join(bad))
        sys.exit(1)


main()
