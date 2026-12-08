"""A private goosecoin-3-test network on one machine: plain nodes, a goose pool, members that
mine for it and miners alone, each a `python3 -m goosenode` process on 127.0.0.1.

    python3 chain3/testnet/run_local.py [--nodes 2] [--members 2] [--solo 1] [--threads 1]
                                        [--first-state FILE] [--out DIR] [--every 10]
                                        [--test-param BLOCK_TIME=10 ...] [--duration SECONDS]

The first plain node is the seed (public, `--alone`); the other plain nodes and the pool node are
public and ask the seed; each member is a home node that asks the pool node and mines for it; each
miner alone is a home node that asks the seed. Every node writes its log to `<out>/logs/<name>.log`
and keeps its files in `<out>/data/<name>`. A status line is printed every `--every` seconds:
the height of every node, whether all tips agree, the pool's members, sessions, blocks and
shares, the shares each member had accepted, and the balances of POOL, VAULT, the members and the
miners alone. Ctrl-C stops every node cleanly; started again with the same `--out`, the network
goes on where it stopped.

The wallets are test wallets made from small numbers (their keys are public: this is a test
network only). The members' sign-ins are signed here with them, for 24 hours, and signed again and
given to the member nodes (`/local/pool`) every 12 hours.

The machine's clock is before the first block of goosecoin-3-test (GENESIS_TIME, 2027-01-15), so
the nodes are told a clock that starts a minute after it (`--clock-offset`). The offset is kept in
`<out>/clock.json` so that a later run goes on with the same clock."""
import argparse
import http.client
import json
import os
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN3 = os.path.dirname(HERE)
sys.path.insert(0, CHAIN3)

from goose3 import chain as gchain, crypto  # noqa: E402
from goose3.params import POOL, VAULT, get_params  # noqa: E402
from goosenode.mine.pool import signin_context, signin_message  # noqa: E402

NET = "goosecoin-3-test"
SIGNIN_SECONDS = 24 * 3600 - 300
RESIGN_SECONDS = 12 * 3600
OPERATOR, MEMBER0, SOLO0 = 3000, 1000, 2000


def parse():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--nodes", type=int, default=2, help="plain public nodes, the seed included (default 2)")
    ap.add_argument("--members", type=int, default=2, help="nodes that mine for the goose pool (default 2)")
    ap.add_argument("--solo", type=int, default=1, help="nodes that mine alone (default 1)")
    ap.add_argument("--threads", type=int, default=1, help="threads that mine on each mining node (default 1)")
    ap.add_argument("--first-state", metavar="FILE", help="the state file of the first block, for every node")
    ap.add_argument("--out", default="testnet-run", help="the folder of logs and data (default ./testnet-run)")
    ap.add_argument("--base-port", type=int, default=18470, help="the first port; the others follow (default 18470)")
    ap.add_argument("--every", type=float, default=10.0, help="seconds between status lines (default 10)")
    ap.add_argument("--duration", type=float, default=0.0, help="stop after this many seconds (default: at Ctrl-C)")
    ap.add_argument("--pool-name", default="localpool", help="the name the members sign in for (default localpool)")
    ap.add_argument("--sync-every", type=float, default=1.0, help="how often a node asks its peers (default 1)")
    ap.add_argument("--test-param", action="append", default=[], metavar="NAME=N",
                    help="a variant of goosecoin-3-test for every node, e.g. BLOCK_TIME=10 (a network of its own)")
    a = ap.parse_args()
    if a.nodes < 1 or a.members < 0 or a.solo < 0 or not 1 <= a.threads <= 64:
        ap.error("at least one plain node; members, solo and threads not negative")
    return a


class Node:
    def __init__(self, run, name, port, *, public, alone=False, peers=(), extra=()):
        self.name, self.port = name, port
        self.url = f"http://127.0.0.1:{port}"
        self.data = os.path.join(run.out, "data", name)
        self.log_path = os.path.join(run.out, "logs", name + ".log")
        self.args = [sys.executable, "-m", "goosenode", "--net", NET, "--data", self.data,
                     "--listen", f"127.0.0.1:{port}", "--clock-offset", str(run.offset),
                     "--sync-every", str(run.args.sync_every), "--rate-scale", "50", "--allow-private-peers"]
        if public:
            self.args.append("--public")
        if alone:
            self.args.append("--alone")
        for p in peers:
            self.args += ["--peer", p]
        if run.args.first_state:
            self.args += ["--first-state", os.path.abspath(run.args.first_state)]
        for t in run.args.test_param:
            self.args += ["--test-param", t]
        self.args += list(extra)
        self.proc = None
        self.dead_told = False
        self.address = None              # the address a mining node is paid at
        self.signed_at = None

    def start(self):
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
        os.makedirs(os.path.dirname(self.data), exist_ok=True)
        self.log = open(self.log_path, "ab")
        env = dict(os.environ)
        env.setdefault("GOOSENODE_LOG", "INFO")
        self.proc = subprocess.Popen(self.args, cwd=CHAIN3, stdout=subprocess.PIPE, stderr=self.log, env=env)
        end = time.monotonic() + 60
        while time.monotonic() < end:
            line = self.proc.stdout.readline()
            if line.startswith(b"listening") or not line:
                break
        if self.proc.poll() is not None:
            raise SystemExit(f"{self.name} did not start; see {self.log_path}")
        return self

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)

    def wait(self):
        if self.proc is None:
            return
        try:
            self.proc.wait(20)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.log.close()

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    # ---- asking it
    def ask(self, method, path, body=None, local=False):
        h = {"Host": f"127.0.0.1:{self.port}"}
        if local:
            try:
                with open(os.path.join(self.data, "local-token")) as f:
                    h["X-Goose-Token"] = f.read().strip()
            except OSError:
                return None
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        try:
            c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            c.request(method, path, body=data, headers=h)
            r = c.getresponse()
            out = json.loads(r.read() or b"{}")
            c.close()
            return out
        except (OSError, ValueError, http.client.HTTPException):
            return None


class Run:
    def __init__(self, args):
        self.args = args
        self.out = os.path.abspath(args.out)
        os.makedirs(self.out, exist_ok=True)
        over = {}
        for t in args.test_param:
            k, _, v = t.partition("=")
            over[k] = int(v)
        self.params = get_params(NET, **over)
        if args.first_state:
            # the same parameters the nodes build from the file (goosenode/__main__.py), so that the
            # sign-ins carry the CHAIN_ID of this network
            from goose3 import statefile
            from goosenode.__main__ import _file_height
            with open(args.first_state, "rb") as f:
                data = f.read()
            h = _file_height(data)
            base = get_params(NET, genesis_height=h, **over) if h is not None else self.params
            state, h = statefile.read_state(base, data)
            self.params = get_params(NET, genesis_height=h, first_state=state, **over)
        self.offset = self._offset()
        self.nodes = []
        self.members = []
        self.solos = []
        self.pool = None
        self.t0 = time.monotonic()

    def _offset(self):
        path = os.path.join(self.out, "clock.json")
        try:
            with open(path) as f:
                return int(json.load(f)["offset"])
        except (OSError, ValueError, KeyError):
            pass
        off = max(0, self.params.GENESIS_TIME + 60 - int(time.time()))
        with open(path, "w") as f:
            json.dump({"offset": off}, f)
        return off

    def now(self):
        return int(time.time()) + self.offset

    def signin(self, n):
        w = gchain.Wallet.from_int(n)
        expiry = self.now() + SIGNIN_SECONDS
        sig = crypto.sign(w.sk, signin_message(self.params, self.args.pool_name, expiry), signin_context(self.params))
        return {"addr": w.addr.hex(), "pk": w.pk.hex(), "expiry": str(expiry), "sig": sig.hex()}

    def start(self):
        a, port = self.args, self.args.base_port
        seed = Node(self, "seed", port, public=True, alone=True).start()
        self.nodes.append(seed)
        for i in range(2, a.nodes + 1):
            port += 1
            self.nodes.append(Node(self, f"node{i}", port, public=True, peers=[seed.url]).start())
        port += 1
        op = gchain.Wallet.from_int(OPERATOR).addr
        self.pool = Node(self, "pool", port, public=True, peers=[seed.url],
                         extra=["--pool-name", a.pool_name, "--pool-operator", op.hex()]).start()
        self.pool.address = op
        for i in range(1, a.members + 1):
            port += 1
            n = MEMBER0 + i
            f = os.path.join(self.out, f"signin-member{i}.json")
            with open(f, "w") as fh:
                json.dump(self.signin(n), fh)
            m = Node(self, f"member{i}", port, public=False, peers=[self.pool.url],
                     extra=["--join-pool", self.pool.url, "--signin", f, "--threads", str(a.threads)])
            m.address, m.signed_at, m.wallet_n = gchain.Wallet.from_int(n).addr, time.monotonic(), n
            self.members.append(m.start())
        plain = self.nodes[-1]
        for i in range(1, a.solo + 1):
            port += 1
            w = gchain.Wallet.from_int(SOLO0 + i)
            s = Node(self, f"solo{i}", port, public=False, peers=[plain.url],
                     extra=["--mine", w.addr.hex(), "--threads", str(a.threads)])
            s.address = w.addr
            self.solos.append(s.start())
        with open(os.path.join(self.out, "wallets.json"), "w") as f:
            json.dump({"note": "test wallets of a private test network: Wallet.from_int(n), public keys",
                       "pool_operator": {"n": OPERATOR, "addr": op.hex()},
                       "members": [{"name": m.name, "n": m.wallet_n, "addr": m.address.hex()} for m in self.members],
                       "solo": [{"name": s.name, "n": SOLO0 + i + 1, "addr": s.address.hex()}
                                for i, s in enumerate(self.solos)],
                       "POOL": POOL.hex(), "VAULT": VAULT.hex()}, f, indent=1)
        print(f"{len(self.everyone())} nodes on {NET}{' (variant ' + ', '.join(self.args.test_param) + ')' if self.args.test_param else ''}; "
              f"logs in {os.path.join(self.out, 'logs')}", flush=True)
        for n in self.everyone():
            print(f"  {n.name:8s} {n.url}" + (f"  paid at {n.address.hex()}" if n.address is not None else ""), flush=True)

    def everyone(self):
        return self.nodes + [self.pool] + self.members + self.solos

    def stop(self):
        for n in reversed(self.everyone()):
            n.stop()
        for n in reversed(self.everyone()):
            n.wait()

    # ---- the status line
    def coins(self, units):
        c = self.params.COIN
        return f"{units // c}.{units % c:0{len(str(c)) - 1}d}"

    def balance(self, node, addr):
        r = node.ask("GET", "/api/account?addr=" + addr.hex())
        b = None if not r else r.get("balance")
        return int(b) if isinstance(b, str) and b.isdigit() else None

    def status_line(self):
        parts = []
        tips = []
        for n in self.everyone():
            if not n.alive():
                if not n.dead_told:
                    n.dead_told = True
                    print(f"!! {n.name} has stopped (exit {n.proc.returncode}); see {n.log_path}", flush=True)
                parts.append(f"{n.name}=dead")
                continue
            s = n.ask("GET", "/api/status")
            if not s or not isinstance(s.get("tip"), str) or not isinstance(s.get("height"), str):
                parts.append(f"{n.name}=?")             # no answer, or an error object (busy, too many requests)
                continue
            tips.append(s["tip"])
            parts.append(f"{n.name}={s['height']}" + ("" if s.get("ready") else "(not ready)"))
        agree = "yes" if tips and len(set(tips)) == 1 and len(tips) == len(self.everyone()) else "no"
        line = [f"[{int(time.monotonic() - self.t0):>6}s] " + " ".join(parts), f"tips agree: {agree}"]
        ps = self.pool.ask("GET", "/local/status", local=True)
        pm = (ps or {}).get("pool_mode")
        if isinstance(pm, dict):
            line.append(f"pool: members {pm.get('members', '?')} sessions {pm.get('sessions', '?')} "
                        f"blocks {pm.get('blocks_found', '?')} shares {pm.get('shares', '?')}")
        acc = []
        for m in self.members:
            s = m.ask("GET", "/local/status", local=True) if m.alive() else None
            mm = (s or {}).get("member")
            if isinstance(mm, dict):
                al = [a.get("kind", "?") if isinstance(a, dict) else str(a) for a in mm.get("alarms") or ()]
                acc.append(f"{m.name} {mm.get('accepted', '?')}" + (f" alarms {','.join(al)}" if al else ""))
            else:
                acc.append(f"{m.name} ?")
        if acc:
            line.append("accepted: " + ", ".join(acc))
        ref = next((n for n in self.everyone() if n.alive()), None)
        if ref is not None:
            bal = []
            for label, addr in [("POOL", POOL), ("VAULT", VAULT)] + [(n.name, n.address) for n in self.members + self.solos]:
                b = self.balance(ref, addr)
                bal.append(f"{label} {'?' if b is None else self.coins(b)}")
            line.append(" ".join(bal))
        print(" | ".join(line), flush=True)

    def resign(self):
        """A new sign-in for a member every 12 hours (a sign-in is good for at most 24)."""
        for m in self.members:
            if m.alive() and time.monotonic() - m.signed_at >= RESIGN_SECONDS:
                r = m.ask("POST", "/local/pool", {"url": self.pool.url, "hello": self.signin(m.wallet_n)}, local=True)
                if r and r.get("ok"):
                    m.signed_at = time.monotonic()
                    print(f"{m.name}: a new sign-in for 24 hours", flush=True)


def main():
    args = parse()
    run = Run(args)
    stop = []
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    try:
        run.start()
        end = time.monotonic() + args.duration if args.duration > 0 else None
        nxt = time.monotonic() + args.every
        while not stop and (end is None or time.monotonic() < end):
            time.sleep(0.2)
            if time.monotonic() >= nxt:
                nxt += args.every
                run.status_line()
                run.resign()
    finally:
        print("stopping every node", flush=True)
        run.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
