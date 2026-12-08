"""Runs the pool scenarios of chain3/goosenode/mine/scenarios (brief, "Scenarios"; CORE-Q1).

    python3 -m goosenode.mine.scenario [files...]        (from chain3/; every pool-*.jsonl when
    none is named)

CORE-Q1: the core's `scenario.py` knows no hook for more calls (its README names none), and the
brief forbids changing
it. So this runner is a second one, in the same format: JSON lines, a header, then one step for
each call with the
result it must give and the tip of the core after it. A second program (the Rust node) can run
the same files.

Header: `scenario` (the name, also the file name), `about`, `net` (a file of spec/vectors/nets),
`params` (as in the
core's scenarios), `limits` (the core's `Limits`), `pool_limits` (this pool's `PoolLimits`),
`min_work`, `pool` (the
name of the pool, default "pool.example"), `operator` (the pool's address, hex),
`first_extranonce` (the pool's
counter starts after it).

A session name and a job name are the pool's own: a result writes "*" for them (any text is
right) and a step may
bind one to a name with `"bind": {"s1": "session"}`; a later argument that is the text "$s1"
means it.

| call | args | result |
|---|---|---|
| `hello` | `addr`, `pk`, `sig` (hex), `expiry`, `peer`, `now` | the dict of Pool.hello |
| `work` | `session`, `now` | the dict of Pool.work (bytes as hex) |
| `share` | `session`, `job`, `nonce`, `now` | the dict of Pool.share |
| `tick` | `now` | `events` (a block: kind, height, id hex, addr hex, time) |
| `status` | `now` | members, shares, blocks_found, window (list of [addr hex, count]), sessions |
| `restart` | | {} : the pool is closed and opened again over the same folder |
| `core_block` | `bytes` (hex), `now`, `peer` | the core's `status` word |
| `core_headers` | `headers` (list of hex), `now`, `peer` | the core's `status` word |
| `tip_split` | | `split`: the split of the block at the core's tip, [[addr hex, weight]] |
| `has_account` | `addr` | `value`: the tip's state holds that address |
"""
import json
import os
import random
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCENARIOS = os.path.join(HERE, "scenarios")
BYTE_KEYS = ("header", "target", "share_target", "id")
WILD = ("session", "job")


def hexify(x):
    if isinstance(x, (bytes, bytearray)):
        return bytes(x).hex()
    if isinstance(x, dict):
        return {str(k): hexify(v) for k, v in sorted(x.items(), key=lambda kv: str(kv[0]))}
    if isinstance(x, (list, tuple)):
        return [hexify(v) for v in x]
    return x


class Run:
    """One scenario's node and pool. `do(call, args)` gives the result as JSON values (session
    and job as they are)."""

    def __init__(self, header, work, nets=None):
        from goose3 import codec
        from goosenode import Core, Limits
        from goosenode.scenario import NETS, load_params
        from goosenode.mine.pool import Pool, PoolLimits
        self.codec, self.Pool = codec, Pool
        self.header = header
        p, fs = load_params(header, nets or NETS)
        self.p = p
        lim = Limits().with_(**{k: int(v) for k, v in header.get("limits", {}).items()})
        self.core = Core(p, os.path.join(work, "node"), first_state=fs, min_work=int(header.get("min_work", 0)),
                         limits=lim)
        self.core.debug = True
        self.plimits = PoolLimits().with_(**{k: int(v) for k, v in header.get("pool_limits", {}).items()})
        self.name = header.get("pool", "pool.example")
        self.operator = bytes.fromhex(header["operator"])
        self.pool_dir = os.path.join(work, "pool")
        self.first_xn = int(header.get("first_extranonce", 1000))
        self.vars = {}
        self.pool = None
        self._open()

    def _open(self):
        self.pool = self.Pool(self.p, self.core, self.operator, self.pool_dir, self.name, self.plimits,
                              rng=random.Random(1), first_extranonce=self.first_xn)
        self.pool.debug = True

    def close(self):
        if self.pool is not None:
            self.pool.close()
        self.core.close()

    def sub(self, v):
        if isinstance(v, str) and v.startswith("$"):
            return self.vars[v[1:]]
        return v

    def tip(self):
        return {"height": self.core.tip.height, "id": self.core.tip.id.hex()}

    def do(self, call, a):
        a = {k: self.sub(v) for k, v in a.items()}
        pool, core = self.pool, self.core
        if call == "hello":
            return hexify(pool.hello(bytes.fromhex(a["addr"]), bytes.fromhex(a["pk"]), a["expiry"],
                                     bytes.fromhex(a["sig"]), a["peer"], a["now"]))
        if call == "work":
            return hexify(pool.work(a["session"], a["now"]))
        if call == "share":
            return hexify(pool.share(a["session"], a["job"], a["nonce"], a["now"]))
        if call == "tick":
            return {"events": hexify(pool.tick(a["now"]))}
        if call == "status":
            s = pool.status(a["now"])
            return {"members": s["members"], "shares": s["shares"], "blocks_found": s["blocks_found"],
                    "sessions": s["sessions"], "window": hexify([[x, n] for x, n in s["window"]])}
        if call == "restart":
            pool.close()
            self._open()
            return {}
        if call == "core_block":
            return {"value": core.offer_block(a.get("peer"), bytes.fromhex(a["bytes"]), a["now"]).status}
        if call == "core_headers":
            return {"value": core.offer_headers(a.get("peer"), [bytes.fromhex(h) for h in a["headers"]],
                                                a["now"]).status}
        if call == "tip_split":
            blk = core.block(core.tip.id)
            body = self.codec.decode_body(self.p, self.codec.decode_header(blk[:194]).version, blk[194:])
            return {"split": [[x.hex(), w] for x, w in body.split]}
        if call == "has_account":
            return {"value": bytes.fromhex(a["addr"]) in core.tip.state.accounts}
        raise ValueError(f"unknown call {call!r}")


def matches(got, want, path=""):
    """`want` equals `got`, where "*" in `want` means any text."""
    if want == "*":
        return isinstance(got, str)
    if isinstance(want, dict):
        return isinstance(got, dict) and got.keys() == want.keys() and all(matches(got[k], want[k]) for k in want)
    if isinstance(want, list):
        return isinstance(got, list) and len(got) == len(want) and all(matches(g, w) for g, w in zip(got, want))
    return got == want


def run_file(path, nets=None):
    rows = [json.loads(x) for x in open(path) if x.strip()]
    header, steps = rows[0], rows[1:]
    work = tempfile.mkdtemp(prefix="poolscenario")
    fails = []
    run = Run(header, work, nets)
    try:
        for i, s in enumerate(steps):
            got = run.do(s["call"], s["args"])
            for name, key in s.get("bind", {}).items():
                run.vars[name] = got[key]
            if not matches(got, s["result"]):
                fails.append((i + 2, f"{s['call']}: result {json.dumps(got)[:300]} != {json.dumps(s['result'])[:300]}"))
            if run.tip() != s["tip"]:
                fails.append((i + 2, f"{s['call']}: tip {run.tip()} != {s['tip']}"))
    finally:
        run.close()
        shutil.rmtree(work, ignore_errors=True)
    return header["scenario"], len(steps), fails


def files():
    return sorted(os.path.join(SCENARIOS, f) for f in os.listdir(SCENARIOS) if f.startswith("pool-") and f.endswith(".jsonl"))


def main(argv):
    t = time.time()
    bad, n, steps = 0, 0, 0
    for path in argv or files():
        name, k, fails = run_file(path)
        n, steps = n + 1, steps + k
        if fails:
            bad += 1
            print(f"FAIL {name}")
            for line, what in fails[:5]:
                print(f"    line {line}: {what}")
    print(f"{n} scenarios, {steps} steps, {bad} failed, {time.time() - t:.1f} s")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.path[:0] = [os.path.normpath(os.path.join(HERE, "..", ".."))]
    sys.exit(main(sys.argv[1:]))
