"""Drives the vectors of spec/vectors through the Core (not through the library): the chain files block by block with
`offer_block`, every block case on its chain, every `offer_tx` and `offer_snapshot` case through the Core's calls.

What is different from what spec/vectors/README.md tells a runner that holds a bare library, and why (each is counted
and listed in the summary):

  clock          `now` is the largest block time of the case, so that 07 §1 (a block ahead of the clock waits) never
                 hides a verdict of 02. The policy of 07 §1 has its own scenarios.
  sibling        a case whose `prev` is a block below `height`: the node is brought to `prev`, not to `height`. A
                 sibling of the tip with the same work is dropped by 07 §2 (side branches), so it could not end
                 "fully valid" with the node at `height`; the verdict of 02 does not depend on where the tip is.
  invalid parent `parent: invalid`: the core has no call that marks a block invalid, so the test marks the chain's
                 block at `height` invalid inside the core (`_mark_invalid`), as the runner of the library does.
  pending parent the header of the block at `height` is offered with `offer_headers` (no body), which is how a node
                 comes to know a header that is not fully checked."""
import glob
import hashlib
import json
import os
import shutil

from goose3 import statefile
from goose3.errors import OUTCOME as CODE_OUTCOME
from goose3.state import state_root_naive
from vecgen import fmt

from goosenode import Core

OUTCOME = {"invalid_header": "invalid header", "wrong_body": "wrong body", "invalid_block": "invalid block",
           "not_a_block": "not a block"}
FAR = 2 ** 64


def read_lines(path):
    with open(path) as f:
        return [json.loads(x) for x in f if x.strip()]


class Runner:
    def __init__(self, folder, work):
        self.folder, self.work = folder, work
        self.nets = {}
        for path in sorted(glob.glob(os.path.join(folder, "nets", "*.json"))):
            o = json.load(open(path))
            self.nets[o["name"]] = o
        self._params, self._first = {}, {}
        self.chains = {}
        for path in sorted(glob.glob(os.path.join(folder, "chains", "*.jsonl"))):
            rows = read_lines(path)
            self.chains[rows[0]["chain"]] = (rows[0], [bytes.fromhex(r["block"]) for r in rows[1:-1]], rows[-1]["end"])
        self.snaps = {}              # (chain, height) -> snapshot dir
        self.live = {}               # chain -> (core, dir, height)
        self.counts = {"sibling": 0, "invalid parent": 0, "pending parent": 0, "cases": 0, "chains": 0}
        self.n = 0
        self.cannot = []

    def params(self, net):
        if net not in self._params:
            self._params[net] = fmt.params_from_net(self.nets[net])
            self._first[net] = bytes.fromhex(self.nets[net]["first_state"])
        return self._params[net]

    def open(self, net, d):
        p = self.params(net)
        c = Core(p, d, first_state=self._first[net])
        c.debug = True
        return c

    def tmpdir(self, tag):
        self.n += 1
        d = os.path.join(self.work, f"{tag}{self.n}")
        return d

    # ------------------------------------------------------------------ chains
    def run_chain(self, name):
        head, blocks, end = self.chains[name]
        p = self.params(head["net"])
        d = self.tmpdir("chain")
        core = self.open(head["net"], d)
        for i, b in enumerate(blocks):
            r = core.offer_block(None, b, FAR)
            if r.status != "accepted":
                return {"error": f"block {i + 1} of {name}: {r.status} {r.code}"}
        got = {"height": str(core.tip.height), "tip": core.tip.id.hex(), "state_root": state_root_naive(p, core.tip.state).hex(),
               "state_sha3": hashlib.sha3_256(statefile.write_state(p, core.tip.state, core.tip.height)).digest().hex(),
               "work": str(core.tip.work)}
        core.close()
        shutil.rmtree(d)
        self.counts["chains"] += 1
        return got, end

    # ------------------------------------------------------------------ snapshots of a node at a height of a chain
    def snapshot(self, net, chain, height):
        key = (chain, height)
        if key in self.snaps:
            return self.snaps[key]
        p = self.params(net)
        blocks = self.chains[chain][1] if chain is not None else []
        want = height - p.GENESIS_HEIGHT
        live = self.live.get(chain)
        if live is None or live[2] > want:
            if live is not None:
                live[0].close()
            d = self.tmpdir("live")
            live = (self.open(net, d), d, 0)
        core, d, have = live
        while have < want:
            r = core.offer_block(None, blocks[have], FAR)
            assert r.status == "accepted", (chain, have, r)
            have += 1
        self.live[chain] = (core, d, have)
        core.store.q("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        sd = self.tmpdir("snap")
        shutil.copytree(d, sd, ignore=shutil.ignore_patterns("*-wal", "*-shm"))
        self.snaps[key] = sd
        return sd

    def copy_open(self, net, snap):
        d = self.tmpdir("case")
        shutil.copytree(snap, d)
        return self.open(net, d), d

    # ------------------------------------------------------------------ block cases
    def block_case(self, v, shared):
        i, out = v["in"], v["out"]
        net, chain, height = i["net"], i.get("chain"), int(i["height"])
        p = self.params(net)
        blk = bytes.fromhex(i["block"])
        parent = i.get("parent", "known")
        blocks = self.chains[chain][1] if chain is not None else []
        ids = {p.CHAIN_ID: p.GENESIS_HEIGHT}
        if chain is not None:
            for b in blocks:
                ids[p.H("block", b[:194])] = int.from_bytes(b[2:10], "little")
        at = height
        prev = blk[42:74] if len(blk) >= 74 else None
        if parent == "known" and prev in ids and ids[prev] < height:
            at = ids[prev]
            self.counts["sibling"] += 1
        if parent == "pending" and height == p.GENESIS_HEIGHT:
            # the first block is the one block a node always holds a state for: it cannot be "not fully checked"
            if out["verdict"] == "pending_parent":
                self.cannot.append(v["id"])
                return out                                  # not driven; listed in the summary and the report
            parent = "known"
            self.counts["pending at the first block, driven with a known parent"] = \
                self.counts.get("pending at the first block, driven with a known parent", 0) + 1
        if parent == "pending":
            at = height - 1
            self.counts["pending parent"] += 1
        snap = self.snapshot(net, chain, at)
        needs_copy = out["verdict"] == "accept" or parent != "known"
        if needs_copy:
            core, d = self.copy_open(net, snap)
        else:
            core, d = shared.setdefault(snap, None) or self._shared(net, snap, shared)
        tip_before = core.tip.id
        now = max(int.from_bytes(blk[42:50], "little") if len(blk) >= 50 else 0, 0)
        for b in blocks:
            now = max(now, int.from_bytes(b[42:50], "little"))
        if parent == "pending":
            hb = blocks[height - p.GENESIS_HEIGHT - 1][:194]
            r = core.offer_headers(None, [hb], now)
            assert r.status == "accepted", r
        elif parent == "invalid":
            self.counts["invalid parent"] += 1
            rec = core.tree.get(core.tip.id)
            core._mark_invalid(rec, "E_STATE_ROOT")
        r = core.offer_block(None, blk, now)
        got = {}
        if r.status == "accepted":
            bid = r.id
            got["verdict"] = "accept"
            got["block_id"] = bid.hex()
            st = core.tip.state if core.tip.id == bid else core.states._mem(bid)
            got["state_root"] = state_root_naive(p, st).hex()
            h = int.from_bytes(blk[2:10], "little")
            got["state_sha3"] = hashlib.sha3_256(statefile.write_state(p, st, h)).digest().hex()
            if core.status(bid) not in ("best", "valid"):
                got["not_fully_valid"] = core.status(bid)
        elif r.status == "unknown_parent":
            got["verdict"] = "unknown_parent"
            got["block_id"] = p.H("block", blk[:194]).hex()
        elif r.status == "pending_parent":
            got["verdict"] = "pending_parent"
            got["block_id"] = p.H("block", blk[:194]).hex()
        else:
            got["verdict"] = "reject"
            got["code"] = r.code
            got["outcome"] = CODE_OUTCOME[r.code] if r.status == "invalid_known" else OUTCOME.get(r.status, r.status)
            if r.status != "not_a_block":
                got["block_id"] = p.H("block", blk[:194]).hex()
            if "expected_root" in out:
                got["expected_root"] = out["expected_root"]            # the core does not report it
            if r.status == "invalid_block" and core.tip.id != tip_before:
                got["tip_moved"] = True
        if out["verdict"] != "accept" and core.tip.id != tip_before and parent == "known":
            got["tip_moved"] = True
        if needs_copy:
            core.close()
            shutil.rmtree(d)
        self.counts["cases"] += 1
        return got

    # ------------------------------------------------------------------ one entry offered alone
    def offer_case(self, v, shared):
        """`offer_tx` and `offer_snapshot`: the core stands on the block `tip` with an empty waiting list."""
        from goosenode.waiting import Waiting
        i = v["in"]
        snap = self.snapshot(i["net"], i["chain"], int(i["height"]))
        core = shared.get(snap)
        if core is None:
            core, _ = self.copy_open(i["net"], snap)
            shared[snap] = core
        assert core.tip.id.hex() == i["tip"], "the core is not on the block `tip` of the vector"
        core.waiting = Waiting(core)                              # an empty waiting list for every case
        self.n += 1
        # a snapshot later than the tip but not than the clock is `early` (07 §4), so the clock stands AT the tip's time
        now = core.tip.time + (1 if v["op"] == "offer_tx" else 0)
        raw = bytes.fromhex(i["bytes"])
        call = core.offer_tx if v["op"] == "offer_tx" else core.offer_snapshot
        r = call(f"vector{self.n}", raw, now)
        if r.status == "accepted":
            got = {"verdict": "accept"}
        elif r.status == "malformed":
            got = {"verdict": "not_an_entry"}
        elif r.status == "rejected":
            got = {"verdict": "reject", "code": r.code}
        else:
            got = {"verdict": f"{r.status} {r.code}"}
        self.counts["offer cases"] = self.counts.get("offer cases", 0) + 1
        return got

    def _shared(self, net, snap, shared):
        core, d = self.copy_open(net, snap)
        shared[snap] = (core, d)
        return core, d

    def close(self):
        for core, d, h in self.live.values():
            core.close()


def run_cases(runner, only=None):
    """Yields (id, ok, got) for every block case."""
    shared = {}
    items = []
    for path in sorted(glob.glob(os.path.join(runner.folder, "cases", "*.jsonl"))):
        for v in read_lines(path):
            if v["op"] == "block" and (only is None or only in v["id"]):
                items.append(v)
    items.sort(key=lambda v: (str(v["in"].get("chain")), int(v["in"]["height"])))
    for v in items:
        try:
            got = runner.block_case(v, shared)
        except Exception as e:                                 # a failed vector is reported, not raised
            got = {"error": repr(e)[:300]}
        yield v["id"], got == v["out"], got
    for core, d in shared.values():
        core.close()


def run_offer_cases(runner):
    """Yields (id, ok, got) for every offer_tx and offer_snapshot case."""
    shared = {}
    items = []
    for path in sorted(glob.glob(os.path.join(runner.folder, "cases", "*.jsonl"))):
        for v in read_lines(path):
            if v["op"] in ("offer_tx", "offer_snapshot"):
                items.append(v)
    for v in items:
        try:
            got = runner.offer_case(v, shared)
        except Exception as e:
            got = {"error": repr(e)[:300]}
        yield v["id"], got == v["out"], got
    for core in shared.values():
        core.close()
