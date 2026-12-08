"""Real node processes on the loopback address, and chains that the test builds itself."""
import os
import signal
import socket
import subprocess
import sys
import threading
import time

from goose3 import codec
from goose3.params import params_for_test

from harness import call, wait_until

POSTER = "127.0.0.9"        # the test is not one of the peers: another address, as in real life
CHAIN3 = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
NET = "goosecoin-3-test"
# the machine's clock may be before the genesis time of the test network: every node of a test is
# told a clock that is after all the blocks the tests build (an hour of blocks and then some)
OFFSET = lambda: params_for_test().GENESIS_TIME + 19_500 - int(time.time())


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Relay:
    """A TCP relay that a test can switch off, to cut two halves of a network apart."""

    def __init__(self, target_port):
        self.target, self.on = target_port, True
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.conns = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        self.sock.settimeout(0.2)
        while not self.stop.is_set():
            try:
                c, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            if not self.on:
                c.close()
                continue
            try:
                u = socket.create_connection(("127.0.0.1", self.target), timeout=5)
            except OSError:
                c.close()
                continue
            self.conns += [c, u]
            for a, b in ((c, u), (u, c)):
                threading.Thread(target=self._pipe, args=(a, b), daemon=True).start()

    def _pipe(self, a, b):
        try:
            while not self.stop.is_set():
                d = a.recv(65536)
                if not d or not self.on:
                    break
                b.sendall(d)
        except OSError:
            pass
        for x in (a, b):
            try:
                x.close()
            except OSError:
                pass

    def cut(self):
        self.on = False
        for c in self.conns:
            try:
                c.close()
            except OSError:
                pass
        self.conns = []

    def join(self):
        self.on = True

    def close(self):
        self.stop.set()
        self.cut()
        self.sock.close()


class Proc:
    """One `python3 -m goosenode` process."""

    def __init__(self, tmp, name, *, public=True, alone=False, peers=(), port=None, extra=(), sync_every=0.3,
                 rate_scale=50, net=NET):
        self.name = name
        self.data = os.path.join(str(tmp), name)
        self.port = port or free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.args = [sys.executable, "-m", "goosenode", "--net", net, "--data", self.data,
                     "--listen", f"127.0.0.1:{self.port}", "--clock-offset", str(OFFSET()),
                     "--sync-every", str(sync_every), "--rate-scale", str(rate_scale), "--allow-private-peers"]
        if public:
            self.args.append("--public")
        if alone:
            self.args.append("--alone")
        for p in peers:
            self.args += ["--peer", p]
        self.args += list(extra)
        self.proc = None
        self.log_path = os.path.join(str(tmp), name + ".log")

    def start(self, wait=15):
        os.makedirs(os.path.dirname(self.data), exist_ok=True)
        self.log = open(self.log_path, "ab")
        env = dict(os.environ)
        env.setdefault("GOOSENODE_LOG", "INFO")
        self.proc = subprocess.Popen(self.args, cwd=CHAIN3, stdout=subprocess.PIPE, stderr=self.log, env=env)
        line = b""
        end = time.monotonic() + wait
        while time.monotonic() < end:
            line = self.proc.stdout.readline()
            if line.startswith(b"listening") or not line:
                break
        assert line.startswith(b"listening"), (self.name, line, self.read_log())
        return self

    def read_log(self):
        try:
            return open(self.log_path, "rb").read()[-60000:].decode("latin-1")
        except OSError:
            return ""

    def kill(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGKILL)
        self.wait()

    def stop(self, sig=signal.SIGTERM, timeout=15):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(sig)
        return self.wait(timeout)

    def wait(self, timeout=15):
        if self.proc is None:
            return None
        try:
            rc = self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            rc = self.proc.wait()
        for f in (self.proc.stdout, self.log):
            try:
                f.close()
            except Exception:
                pass
        return rc

    # ---- reading
    def status(self):
        r = call(self.port, "GET", "/api/status")
        return r[2] if r and r[0] == 200 else None

    def tip(self):
        s = self.status()
        return None if s is None else (int(s["height"]), s["tip"])

    def state_root(self):
        s = self.status()
        r = call(self.port, "GET", "/api/block?height=" + s["height"])
        return codec.decode_header(bytes.fromhex(r[2]["header"])).state_root.hex()

    def waiting(self):
        r = call(self.port, "GET", "/api/waiting")
        return [t["id"] for t in r[2]["txs"]]

    def post_block(self, b):
        r = call(self.port, "POST", "/p2p/block", {"block": b.hex()}, source=POSTER)
        return r[2]["status"] if r and r[0] == 200 else r

    def post_blocks(self, blocks):
        return [self.post_block(b) for b in blocks]

    def post_tx(self, tx):
        r = call(self.port, "POST", "/api/tx", {"tx": tx.encode().hex()}, source=POSTER)
        return r[2]

    def has_height(self, h, tip=None):
        t = self.tip()
        return t is not None and t[0] == h and (tip is None or t[1] == tip)


def tip_id(params, block):
    return codec.block_id(params, block[:codec.HEADER_LEN]).hex()


def converge(nodes, height, tip, seconds=30):
    ok = wait_until(lambda: all(n.has_height(height, tip) for n in nodes), seconds, 0.1)
    if not ok:                     # leave what is needed to see why (stacks of every thread, the logs)
        for n in nodes:
            if n.proc and n.proc.poll() is None:
                n.proc.send_signal(signal.SIGUSR1)
        time.sleep(1)
        for n in nodes:
            print("=====", n.name, n.tip())
            print(n.read_log())
    return ok


class Net:
    """Collects processes and relays so that a test cleans up."""

    def __init__(self, tmp):
        self.tmp, self.procs, self.relays = tmp, [], []

    def node(self, name, **kw):
        n = Proc(self.tmp, name, **kw)
        self.procs.append(n)
        return n

    def relay(self, target_port):
        r = Relay(target_port)
        self.relays.append(r)
        return r

    def close(self):
        for n in self.procs:
            try:
                n.stop(timeout=10)
            except Exception:
                pass
        for r in self.relays:
            r.close()
        assert all(n.proc is None or n.proc.poll() is not None for n in self.procs)
