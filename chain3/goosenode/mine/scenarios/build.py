"""Writes the pool scenario files of this folder (from chain3/: python3 -m
goosenode.mine.scenarios.build [--check]).

Each scenario is a function that drives a live pool through `Rec` and says what it expects at the
points that matter; `Rec`
writes every call with the result the pool really gave. Session and job names are the pool's own
(written "*" and bound to
names). Nonces are found with the cheap proof of work of the test network and every signature is
deterministic, so the
files are the same every time: tests/nodemine/test_pool_scenarios.py writes them again and
compares the bytes."""
import hashlib
import json
import os
import shutil
import struct
import sys
import tempfile

from goose3 import chain as gchain, crypto
from goose3.params import BURN, MAX, POOL
from goosenode.mine import scenario as sc
from goosenode.mine.pool import signin_context, signin_message

HERE = os.path.dirname(os.path.abspath(__file__))
NOW = 1_900_000_000
NET = "goosecoin-3-test"
NAME = "pool.example"
BASE = {"START_TARGET": "%064x" % (MAX >> 10), "POW_LIMIT": "%064x" % (MAX >> 4)}
OPERATOR = gchain.Wallet.from_int(9000)


class Rec:
    def __init__(self, name, about, params=None, limits=None, pool_limits=None, min_work=0):
        h = {"scenario": name, "about": about, "net": NET, "params": dict(BASE, **(params or {})),
             "operator": OPERATOR.addr.hex(), "pool": NAME, "first_extranonce": 1000}
        if limits:
            h["limits"] = limits
        if pool_limits:
            h["pool_limits"] = pool_limits
        if min_work:
            h["min_work"] = min_work
        self.name, self.header = name, h
        self.work = tempfile.mkdtemp(prefix="poolbuild")
        self.run = sc.Run(h, self.work)
        self.p = self.run.p
        self.lines = []
        self.ws = {}
        self.sess = {}               # wallet number -> list of (variable name, extranonce)
        self.nonces = {}

    # ------------------------------------------------------------ the generic call
    def call(self, call, expect=None, note=None, bind=None, **args):
        res = self.run.do(call, args)
        shown = json.loads(json.dumps(res))
        for k in ("session", "job"):
            if isinstance(shown.get(k), str):
                shown[k] = "*"
        for k, v in (expect or {}).items():
            assert shown.get(k) == v, f"{self.name}: {call} {k}: {shown.get(k)!r} != {v!r} ({note}); got {str(shown)[:200]}"
        for var, key in (bind or {}).items():
            self.run.vars[var] = res[key]
        line = {"call": call, "args": args, "result": shown, "tip": self.run.tip()}
        if bind:
            line["bind"] = bind
        if note:
            line["note"] = note
        self.lines.append(line)
        return res

    # ------------------------------------------------------------ people
    def wallet(self, n):
        w = self.ws.get(n)
        if w is None:
            w = self.ws[n] = gchain.Wallet.from_int(n)
        return w

    def signed(self, n, expiry, name=NAME):
        w = self.wallet(n)
        return crypto.sign(w.sk, signin_message(self.p, name, expiry), signin_context(self.p))

    def hello(self, n, var=None, expiry=None, now=NOW, peer=None, name=NAME, expect=None, note=None, addr=None,
              sig=None):
        w = self.wallet(n)
        expiry = now + 3600 if expiry is None else expiry
        sig = self.signed(n, expiry, name) if sig is None else sig
        return self.call("hello", expect=expect, note=note, bind={var: "session"} if var else None,
                         addr=(w.addr if addr is None else addr).hex(), pk=w.pk.hex(), sig=sig.hex(), expiry=expiry,
                         peer=peer or f"peer{n}", now=now)

    def work_of(self, var, now=NOW, expect=None, bind_job=None, note=None):
        return self.call("work", expect=expect, note=note, bind={bind_job: "job"} if bind_job else None,
                         session="$" + var, now=now)

    @staticmethod
    def target_int(header_hex):
        return int.from_bytes(bytes.fromhex(header_hex)[50:82], "big")

    def share(self, var, w, job, now=NOW, kind="share", expect=None, bind=None, note=None, skip=()):
        """kind: "share" (meets the share target, is no block), "block", or "miss" (does not meet
        the share target)."""
        hdr = w["header"].hex() if isinstance(w["header"], bytes) else w["header"]
        st = int(w["share_target"].hex() if isinstance(w["share_target"], bytes) else w["share_target"], 16)
        tt = self.target_int(hdr)
        key = (self.run.vars[var], self.run.vars[job])
        skip = set(skip) | self.nonces.get(key, set())            # a nonce is handed in once for a job
        if kind == "block":
            n = self.nonce_for_exact(hdr, lambda v: v <= tt, skip)
        elif kind == "miss":
            n = self.nonce_for_exact(hdr, lambda v: v > st, skip)
        else:
            n = self.nonce_for_exact(hdr, lambda v: tt < v <= st, skip)
        self.nonces.setdefault(key, set()).add(n)
        return self.call("share", expect=expect, note=note, bind=bind, session="$" + var, job="$" + job,
                         nonce=n, now=now)

    def nonce_for_exact(self, hdr, cond, skip=()):
        base = bytes.fromhex(hdr)[:186]
        pre = self.p.prefix("pow-test")
        n = 0
        while True:
            v = int.from_bytes(hashlib.sha3_256(pre + base + struct.pack("<Q", n)).digest(), "big")
            if n not in skip and cond(v):
                return n
            n += 1

    def side_chain(self, upto_blocks, extra, miner_n=70):
        """Blocks of a chain that shares the first `upto_blocks` of the core's chain and then
        goes `extra` blocks on."""
        c = gchain.Chain(self.p)
        core = self.run.core
        for h in range(1, upto_blocks + 1):
            c.accept(core.block(core.id_at(h)))
        out = []
        for _ in range(extra):
            out.append(c.extend(self.wallet(miner_n).addr, extranonce=77))
        return out

    def save(self, outdir):
        self.run.close()
        shutil.rmtree(self.work, ignore_errors=True)
        out = [json.dumps(self.header, sort_keys=True)] + [json.dumps(x, sort_keys=True) for x in self.lines]
        return os.path.join(outdir, self.name + ".jsonl"), ("\n".join(out) + "\n").encode()


# ===================================================================================== PH:
# sign-in

def ph1():
    r = Rec("pool-PH-1-a-sign-in-is-checked-for-signature-address-expiry-and-the-pool",
            "PH-1: signature under NET_ID/pool for this pool, A(pk) = addr, not reserved, expiry in (now, now + 24 h]")
    r.hello(1, "s1", expect={"ok": True, "extranonce": 1001, "until": NOW + 3600}, note="a good sign-in")
    r.hello(2, name="other.example", expect={"ok": False, "error": "not_allowed"}, note="signed for another pool")
    r.hello(3, sig=r.signed(3, NOW + 3601), expect={"ok": False, "error": "not_allowed"},
            note="signed for another expiry")
    r.hello(4, addr=r.wallet(5).addr, expect={"ok": False, "error": "not_allowed"}, note="the key is not the address' key")
    for i, a in enumerate((BURN, POOL)):
        r.hello(6, addr=a, peer=f"res{i}", expect={"ok": False, "error": "not_allowed"}, note="reserved address")
    r.hello(7, expiry=NOW, expect={"ok": False, "error": "bad_request"}, note="expiry not later than now")
    r.hello(8, expiry=NOW + 86401, expect={"ok": False, "error": "bad_request"}, note="more than 24 hours ahead")
    r.hello(9, expiry=NOW + 86400, expect={"ok": True}, note="exactly 24 hours is allowed")
    return r


def ph2():
    r = Rec("pool-PH-2-sign-ins-are-bounded-before-the-check-per-peer-per-address-and-in-all",
            "PH-2: 2 sign-ins a minute for a peer, 4 live sessions for an address (the oldest ends), SESSIONS_MAX in all",
            pool_limits={"SESSIONS_MAX": 6})
    bad = bytes(2420)
    for i, want in enumerate(("not_allowed", "not_allowed", "too_many", "too_many")):
        r.hello(1, sig=bad, peer="same", now=NOW + i, expect={"error": want})
    r.hello(1, sig=bad, peer="same", now=NOW + 60, expect={"error": "not_allowed"}, note="a minute later")
    for i in range(4):
        r.hello(2, f"a{i}", expiry=NOW + 3600 + i, now=NOW + 100 + 10 * i, peer=f"q{i}", expect={"ok": True})
    r.hello(2, expiry=NOW + 3604, now=NOW + 150, peer="q4", expect={"error": "busy"},
            note="a fifth: none has been silent for 90 s, so none is ended")
    r.hello(2, "a4", expiry=NOW + 3605, now=NOW + 900, peer="q5", expect={"ok": True})
    r.work_of("a0", NOW + 900, expect={"error": "no_session"}, note="the one silent longest (90 s) ended")
    r.work_of("a1", NOW + 900, expect={"ok": True})
    r.hello(3, "b1", now=NOW + 920, expect={"ok": True})
    r.hello(4, "b2", now=NOW + 921, expect={"ok": True})
    r.hello(5, now=NOW + 922, expect={"error": "busy"}, note="6 sessions in all: a new one is refused")
    r.hello(2, "a5", expiry=NOW + 3700, now=NOW + 1100, peer="q9", expect={"ok": True},
            note="but an address at its own limit replaces one silent for 90 s")
    return r


def ph3():
    r = Rec("pool-PH-3-the-same-sign-in-again-gives-the-same-session-without-a-second-check",
            "PH-3: (addr, expiry, sig) again while its session lives answers the same session and extranonce")
    a = r.hello(1, "s1", expiry=NOW + 3600, peer="p", expect={"ok": True})
    for i in range(1, 6):
        b = r.hello(1, expiry=NOW + 3600, peer="p", now=NOW + i, expect={"ok": True, "extranonce": 1001},
                    note="more than 2 a minute from one peer: cached, so not counted")
        assert b["session"] == a["session"]
    r.hello(1, expiry=NOW + 3601, peer="p", now=NOW + 7, expect={"ok": True, "extranonce": 1002},
            note="another expiry is another sign-in: a second check")
    return r


def ph4():
    r = Rec("pool-PH-4-every-session-has-an-extranonce-of-its-own",
            "PH-4: no two live sessions share an extranonce; the extranonce is in the header of the work")
    seen = set()
    for i in range(1, 6):
        a = r.hello(i, f"s{i}", expect={"ok": True})
        assert a["extranonce"] not in seen
        seen.add(a["extranonce"])
    ws = [r.work_of(f"s{i}", NOW + 1, expect={"ok": True}) for i in range(1, 6)]
    for w, i in zip(ws, range(1001, 1006)):
        assert struct.unpack_from("<Q", bytes.fromhex(w["header"]), 178)[0] == i
    r.run.pool._end(r.run.pool._sessions[r.run.vars["s1"]], "scenario", NOW + 2)
    r.hello(1, "s6", expiry=NOW + 3700, now=NOW + 3, expect={"ok": True, "extranonce": 1006},
            note="after a session ended its extranonce is not given again")
    return r


# ===================================================================================== PW: work

def pw1():
    r = Rec("pool-PW-1-one-template-for-all-sessions-new-at-the-tip-and-every-15-seconds",
            "PW-1: all sessions share one template (only the extranonce differs); a new one when the tip changes and at most every 15 s (half a block time)")
    r.hello(1, "s1", expect={"ok": True})
    r.hello(2, "s2", expect={"ok": True})
    a = r.work_of("s1", NOW, expect={"ok": True, "height": 1}, bind_job="j1")
    b = r.work_of("s2", NOW, expect={"ok": True})
    assert a["header"][:356] == b["header"][:356] and a["header"] != b["header"]
    c = r.work_of("s1", NOW + 14, expect={"ok": True}, note="14 s: the same template")
    assert c["job"] == a["job"]
    d = r.work_of("s1", NOW + 15, expect={"ok": True}, note="15 s: a new one with the new clock")
    assert d["job"] != a["job"] and d["header"][84:100] != a["header"][84:100]
    blk = gchain.Chain(r.p).extend(r.wallet(70).addr, extranonce=5)
    r.call("core_block", expect={"value": "accepted"}, bytes=blk.hex(), now=NOW + 31, peer="x")
    e = r.work_of("s1", NOW + 31, expect={"ok": True, "height": 2}, note="the tip changed: at once")
    assert bytes.fromhex(e["header"])[10:42] == r.run.core.tip.id
    return r


def pw2():
    r = Rec("pool-PW-2-the-last-3-templates-of-the-tip-stay-valid",
            "PW-2: a share for one of the last 3 templates counts; for an older one or another tip it is old_job")
    r.hello(1, "s1", expect={"ok": True})
    ws = []
    for i in range(5):
        ws.append(r.work_of("s1", NOW + 30 * i, expect={"ok": True}, bind_job=f"j{i}"))
    for i in (0, 1):
        r.call("share", expect={"error": "old_job", "ok": False}, session="$s1", job=f"$j{i}", nonce=1, now=NOW + 125)
    for i in (2, 3, 4):
        r.share("s1", ws[i], f"j{i}", NOW + 125, expect={"ok": True, "block": False}, note="still valid")
    blk = gchain.Chain(r.p).extend(r.wallet(70).addr, extranonce=5)
    r.call("core_block", expect={"value": "accepted"}, bytes=blk.hex(), now=NOW + 126, peer="x")
    r.call("share", expect={"error": "old_job"}, session="$s1", job="$j4", nonce=2, now=NOW + 127,
           note="the tip moved: every job is old")
    return r


def pw3():
    r = Rec("pool-PW-3-the-share-target-is-64-times-the-target",
            "PW-3: share_target = min(POW_LIMIT, 64 x target)", params={"START_TARGET": "%064x" % (MAX >> 12)})
    r.hello(1, "s1", expect={"ok": True})
    w = r.work_of("s1", NOW, expect={"ok": True})
    t, s = int(w["target"], 16), int(w["share_target"], 16)
    assert t == MAX >> 12 and s == 64 * t < MAX >> 4
    return r


def pw4():
    r = Rec("pool-PW-4-no-work-while-the-node-is-not-ready",
            "PW-4: while the core is catching up (its tip has less work than min_work) the pool hands out no work",
            min_work=10 ** 12)
    r.hello(1, "s1", expect={"ok": True}, note="signing in is allowed")
    r.work_of("s1", NOW, expect={"ok": False, "error": "not_ready"})
    return r


# ===================================================================================== PS: shares

def ps1():
    r = Rec("pool-PS-1-cheap-checks-first-then-one-hash",
            "PS-1: the session lives, the job is known and current, the nonce is new, and only then one hash")
    r.call("share", expect={"error": "no_session"}, session="nope", job="1.nope", nonce=1, now=NOW)
    r.hello(1, "s1", expect={"ok": True})
    r.hello(2, "s2", expect={"ok": True})
    w1 = r.work_of("s1", NOW, expect={"ok": True}, bind_job="j1")
    w2 = r.work_of("s2", NOW, expect={"ok": True}, bind_job="j2")
    r.call("share", expect={"error": "old_job"}, session="$s1", job="$j2", nonce=1, now=NOW, note="another session's job")
    r.call("share", expect={"error": "old_job"}, session="$s1", job="9.zz", nonce=1, now=NOW)
    r.call("share", expect={"error": "bad_request"}, session="$s1", job="$j1", nonce=-1, now=NOW)
    r.call("share", expect={"error": "bad_request"}, session="$s1", job="$j1", nonce=2 ** 64, now=NOW)
    r.share("s1", w1, "j1", NOW, expect={"ok": True, "block": False})
    n = sorted(r.nonces[(r.run.vars["s1"], r.run.vars["j1"])])[0]
    r.call("share", expect={"error": "duplicate"}, session="$s1", job="$j1", nonce=n, now=NOW)
    r.share("s2", w2, "j2", NOW, expect={"ok": True, "block": False})
    return r


def ps2():
    r = Rec("pool-PS-2-bad-shares-cost-points-20-end-the-session-10-shares-a-second",
            "PS-2: low_share; 20 bad shares in 10 minutes end the session and bar the address 10 minutes; at most 10 hashes a second")
    r.hello(1, "s1", expect={"ok": True})
    r.hello(2, "s2", expect={"ok": True})
    w = r.work_of("s1", NOW, expect={"ok": True}, bind_job="j1")
    for i in range(19):
        r.share("s1", w, "j1", NOW + i // 2, kind="miss", expect={"ok": False, "error": "low_share"})
    r.work_of("s1", NOW + 10, expect={"ok": True}, note="19 bad shares: the session lives")
    r.share("s1", w, "j1", NOW + 10, kind="miss", expect={"error": "low_share"})
    r.work_of("s1", NOW + 11, expect={"error": "no_session"}, note="the 20th ended it")
    r.hello(1, now=NOW + 12, peer="peer1", expect={"error": "not_allowed"}, note="the peer is barred for 10 minutes")
    r.hello(1, "s4", now=NOW + 12, peer="other", expect={"ok": True}, note="the address is not")
    r.hello(1, "s3", now=NOW + 10 + 600, peer="peer1", expiry=NOW + 5000, expect={"ok": True}, note="the peer is allowed again")
    w2 = r.work_of("s2", NOW + 700, expect={"ok": True}, bind_job="k2")
    hdr = w2["header"].hex() if isinstance(w2["header"], bytes) else w2["header"]
    st = int(w2["share_target"].hex() if isinstance(w2["share_target"], bytes) else w2["share_target"], 16)
    misses = []                                         # twelve nonces that miss the share target
    for _ in range(12):
        misses.append(r.nonce_for_exact(hdr, lambda v: v > st, set(misses)))
    got = []
    for n in misses:
        res = r.call("share", session="$s2", job="$k2", nonce=n, now=NOW + 700)
        got.append(res.get("error"))
    assert got.count("too_many") == 2 and got[10] == "too_many"
    r.call("share", expect={"error": "low_share"}, session="$s2", job="$k2", nonce=misses[10], now=NOW + 701,
           note="the refused nonces were not used up, and the next second is free")
    return r


def ps3():
    r = Rec("pool-PS-3-a-share-that-meets-the-block-target-is-a-block",
            "PS-3: the header and the body go to the core; the block is on the tip, the share is counted")
    r.hello(1, "s1", expect={"ok": True})
    w = r.work_of("s1", NOW, expect={"ok": True}, bind_job="j1")
    r.share("s1", w, "j1", NOW, kind="block", expect={"ok": True, "block": True}, note="a block")
    r.call("tick", now=NOW)
    r.call("status", expect={"blocks_found": 1, "shares": 1}, now=NOW)
    r.call("tip_split", expect={"split": []}, note="no share was in the window when the template was built")
    return r


def ps4():
    r = Rec("pool-PS-4-shares-of-many-sessions-are-all-checked",
            "PS-4: shares of 8 sessions are checked and counted (the pool checks them on a fixed number of VMs; "
            "that number is not seen through these calls and is tested apart)")
    for i in range(1, 9):
        r.hello(i, f"s{i}", expect={"ok": True})
    for i in range(1, 9):
        w = r.work_of(f"s{i}", NOW, expect={"ok": True}, bind_job=f"j{i}")
        r.share(f"s{i}", w, f"j{i}", NOW, expect={"ok": True, "block": False})
    r.call("status", expect={"shares": 8, "members": 8, "sessions": 8}, now=NOW)
    return r


# ===================================================================================== PP: the
# split

def block_by(r, var, now, bound):
    w = r.work_of(var, now, expect={"ok": True}, bind_job=bound)
    return r.share(var, w, bound, now, kind="block", expect={"ok": True, "block": True})


def pp1():
    r = Rec("pool-PP-1-the-window-is-the-last-shares-and-weights-are-counts",
            "PP-1: the window is the last WINDOW accepted shares by address; a member's weight is its count in it",
            pool_limits={"WINDOW": 8})
    r.hello(1, "s1", expect={"ok": True})
    r.hello(2, "s2", expect={"ok": True})
    for k in range(3):
        w1 = r.work_of("s1", NOW + k, expect={"ok": True}, bind_job=f"a{k}")
        r.share("s1", w1, f"a{k}", NOW + k, expect={"ok": True})
        r.share("s1", w1, f"a{k}", NOW + k, expect={"ok": True})
        w2 = r.work_of("s2", NOW + k, expect={"ok": True}, bind_job=f"b{k}")
        r.share("s2", w2, f"b{k}", NOW + k, expect={"ok": True})
    st = r.call("status", now=NOW + 3)
    assert st["shares"] == 8 and dict((a, n) for a, n in st["window"]) == {r.wallet(1).addr.hex(): 5, r.wallet(2).addr.hex(): 3}
    r.call("status", expect={"shares": 8}, now=NOW + 3, note="of 9 shares the first one fell out")
    return r


def pp2():
    r = Rec("pool-PP-2-newcomers-come-in-over-the-following-blocks-oldest-first",
            "PP-2: at most MAX_NEW_MEMBERS addresses that the state does not hold; the others wait with their shares in the window",
            params={"MAX_NEW_MEMBERS": 2})
    for i in range(1, 6):
        r.hello(i, f"s{i}", expect={"ok": True})
    for i in range(1, 6):
        w = r.work_of(f"s{i}", NOW, expect={"ok": True}, bind_job=f"j{i}")
        r.share(f"s{i}", w, f"j{i}", NOW, expect={"ok": True, "block": False})
    addr = lambda i: r.wallet(i).addr.hex()
    order = [1, 2, 3, 4, 5]
    t = NOW
    for blk in range(3):
        t += 31
        block_by(r, "s1", t, f"f{blk}")
        sp = r.call("tip_split")["split"]
        got = sorted(int(x) for x, _ in [(i, 0) for i in order if addr(i) in [a for a, _ in sp]])
        want = [order[2 * blk], order[2 * blk + 1]] if blk < 2 else [5]
        new = [i for i in got if i not in order[:2 * blk]]
        assert new == sorted(want) if blk < 2 else new == [5], (blk, sp)
    for i in order:
        r.call("has_account", expect={"value": True}, addr=addr(i))
    r.call("tip_split", note="the last block: the third block brings in the last newcomer")
    return r


def pp3():
    r = Rec("pool-PP-3-at-most-MAX_SPLIT-members-with-weights-from-1-and-an-empty-split-pays-the-operator",
            "PP-3: members by count, at most MAX_SPLIT, addresses in order; without shares the block pays its miner, the operator",
            params={"MAX_SPLIT": 3, "MAX_NEW_MEMBERS": 3})
    for i in range(1, 6):
        r.hello(i, f"s{i}", expect={"ok": True})
    block_by(r, "s1", NOW, "first")
    r.call("tip_split", expect={"split": []}, note="no share was in the window: an empty split, the operator is the miner")
    r.call("has_account", expect={"value": True}, addr=OPERATOR.addr.hex())
    t = NOW + 31
    for i, n in ((2, 5), (3, 4), (4, 3), (5, 2), (1, 1)):
        for k in range(n):
            w = r.work_of(f"s{i}", t, expect={"ok": True}, bind_job=f"j{i}{k}")
            r.share(f"s{i}", w, f"j{i}{k}", t, expect={"ok": True})
    t += 31
    block_by(r, "s1", t, "second")
    sp = r.call("tip_split", note="3 newcomers at most: the three whose first share is oldest")["split"]
    assert len(sp) == 3 and [a for a, _ in sp] == sorted(a for a, _ in sp)
    t += 31
    block_by(r, "s1", t, "third")
    sp = r.call("tip_split", note="5 candidates, MAX_SPLIT 3: the most shares stay (a tie: the older first share)")["split"]
    assert len(sp) == 3 and {a for a, _ in sp} == {r.wallet(i).addr.hex() for i in (1, 2, 3)}, sp
    assert [a for a, _ in sp] == sorted(a for a, _ in sp)
    return r


def pp4():
    r = Rec("pool-PP-4-the-operator-is-in-the-split-only-through-shares-of-its-own",
            "PP-4: no fee and no free place for the pool's address; its own shares count like anyone's")
    r.hello(1, "s1", expect={"ok": True})
    w = r.work_of("s1", NOW, expect={"ok": True}, bind_job="j1")
    r.share("s1", w, "j1", NOW, expect={"ok": True})
    r.share("s1", w, "j1", NOW, expect={"ok": True})
    block_by(r, "s1", NOW + 31, "j2")
    sp = r.call("tip_split")["split"]
    assert [a for a, _ in sp] == [r.wallet(1).addr.hex()] and sp[0][1] == 2
    r.hello(9000, "op", now=NOW + 40, expect={"ok": True}, note="the operator signs in like a member")
    for k in range(2):
        w = r.work_of("op", NOW + 70, expect={"ok": True}, bind_job=f"o{k}")
        r.share("op", w, f"o{k}", NOW + 70 + k, expect={"ok": True})
    block_by(r, "s1", NOW + 120, "j3")
    sp = dict((a, wt) for a, wt in r.call("tip_split")["split"])
    assert sp[OPERATOR.addr.hex()] == 2
    return r


def pp5():
    r = Rec("pool-PP-5-the-window-and-the-blocks-found-survive-a-restart",
            "PP-5: after a restart the window, the count of blocks and so the next split are as before")
    r.hello(1, "s1", expect={"ok": True})
    r.hello(2, "s2", expect={"ok": True})
    for i in (1, 2):
        for k in range(3):
            w = r.work_of(f"s{i}", NOW, expect={"ok": True}, bind_job=f"j{i}{k}")
            r.share(f"s{i}", w, f"j{i}{k}", NOW, expect={"ok": True})
    block_by(r, "s1", NOW + 31, "jb")
    before = r.call("status", now=NOW + 32)
    r.call("restart")
    after = r.call("status", now=NOW + 32)
    assert after["sessions"] == 0 and {k: v for k, v in before.items() if k != "sessions"} == {
        k: v for k, v in after.items() if k != "sessions"} and after["blocks_found"] == 1
    r.hello(2, "s9", expiry=NOW + 3700, now=NOW + 40, peer="again", expect={"ok": True},
            note="the sessions are not kept: a miner signs in again")
    block_by(r, "s9", NOW + 80, "jc")
    sp = r.call("tip_split")["split"]
    assert dict(sp)[r.wallet(1).addr.hex()] >= 3
    return r


def pp6():
    r = Rec("pool-PP-6-a-reorg-takes-nothing-back",
            "PP-6: shares count when accepted; a block that is given up later changes no window and no count")
    r.hello(1, "s1", expect={"ok": True})
    w = r.work_of("s1", NOW, expect={"ok": True}, bind_job="j1")
    r.share("s1", w, "j1", NOW, expect={"ok": True})
    block_by(r, "s1", NOW + 31, "j2")
    before = r.call("status", now=NOW + 40)
    before_tip = r.run.core.tip.id.hex()
    side = r.side_chain(0, 2)
    r.call("core_headers", expect={"value": "accepted"}, headers=[b[:194].hex() for b in side], now=NOW + 41, peer="x")
    for b in side:
        r.call("core_block", bytes=b.hex(), now=NOW + 42, peer="x")
    assert r.run.core.tip.height == 2 and r.run.core.tip.id != bytes.fromhex(before_tip)
    after = r.call("status", now=NOW + 43)
    assert before == after and after["blocks_found"] == 1
    return r


ALL = [ph1, ph2, ph3, ph4, pw1, pw2, pw3, pw4, ps1, ps2, ps3, ps4, pp1, pp2, pp3, pp4, pp5, pp6]


def write_all(outdir):
    return [fn().save(outdir) for fn in ALL]


def main(argv):
    check = "--check" in argv
    bad = 0
    for path, data in write_all(HERE):
        if check:
            if not os.path.exists(path) or open(path, "rb").read() != data:
                print("differs:", path)
                bad += 1
        else:
            with open(path, "wb") as fh:
                fh.write(data)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.path[:0] = [os.path.normpath(os.path.join(HERE, "..", "..", ".."))]
    sys.exit(main(sys.argv[1:]))
