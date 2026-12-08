"""Edges of the rules that small blocks reach: versions, body size, time, split shapes, payout days, new members, parents.
Every height of a short chain is swept with several valid variants of its block, so the days, the windows, the
hold and the drip of 03 run through their edges on several networks."""
from .scn import Scn, forge, reseal
from goose3 import codec
from goose3.chain import make_body
from goose3.codec import Body
from goose3.params import POOL, VAULT


def gen(w, ctx, nets):
    tiny(w, nets)
    versions(w, nets)
    for name, count in (("short", 42), ("short-unsorted-oracles", 24), ("deep", 34), ("odd-economy", 34), ("late-start", 22),
                        ("small-limits", 34), ("deep-three-oracles", 30), ("goosecoin-3-test", 0)):
        if count:
            sweep(w, nets[name], count)
    parents(w, nets)
    members_more(w, nets)
    limits(w, nets)
    funds(w, nets)


def tiny(w, nets):
    S = Scn(w, nets["tiny-body"], "tiny-body")
    S.note = "MAX_BODY_BYTES = 121 on the empty network"
    p = S.p
    A = "edge"
    ad = lambda i: bytes([0x50 + i]) * 32            # noqa: E731
    three = [(ad(i), 1) for i in range(3)]
    four = [(ad(i), 1) for i in range(4)]
    S.case(A, "body-size/exactly-at-limit", S.build(split=three), "02 §4.1: len(body) = MAX_BODY_BYTES = 121 is allowed", expect="accept")
    S.case(A, "body-size/two-entries", S.build(split=three[:2]), "02 §4.1: a smaller body", expect="accept")
    for i, (label, blk) in enumerate((("four-entries", S.build(split=four, allow_invalid=True)),)):
        S.case(A, "E_BODY_SIZE/" + label, blk, "02 §4.1: 157 bytes over the limit of 121", expect="E_BODY_SIZE")
    for ln in (122, 123, 130, 157, 200, 500, 1000, 4000):
        S.case(A, f"E_BODY_SIZE/zeros-{ln}", forge(S, raw_body=bytes(ln)), "02 §4.1: the length alone decides, whatever the bytes", expect="E_BODY_SIZE")
    S.case(A, "E_BODY_SIZE/before-root", reseal(S, forge(S, raw_body=bytes(150)), body_root=bytes(32)), "02 §4.1 comes before 02 §4.3", expect="E_BODY_SIZE")
    S.case(A, "E_BODY/at-limit-zeros", forge(S, raw_body=bytes(121)), "02 §4.1 passes, 02 §4.2 does not frame zeros", expect="E_BODY")
    S.run_to(S.height + 3)
    S.finish()


def versions(w, nets):
    for name, first in (("late-start", 77), ("short-versions", 0), ("short-versions-three", 0)):
        S = Scn(w, nets[name], "ver-" + name)
        S.note = "blocks on both sides of the height where the version changes"
        p = S.p
        sched = p.VERSION_SCHEDULE
        edges = [h for h, _ in sched[1:]]
        A = "edge"
        top = max(edges) + 3
        while S.height < top:
            h = S.height + 1
            v = p.version_at(h)
            S.case(A, f"version/{name}/h{h}-right", S.build(), f"02 §2.5: version {v} at height {h}", expect="accept")
            if abs(min(edges, key=lambda e: abs(e - h)) - h) <= 2:
                for wv in sorted({v - 1, v + 1, 0, 255}):
                    if wv != v:
                        S.case(A, f"E_VERSION/{name}-h{h}-v{wv}", S.build(version=wv), f"02 §2.5: version {wv} at height {h}, where {v} is right", expect="E_VERSION")
            S.extend()
        S.finish()


def sweep(w, net, count):
    """Valid blocks of several kinds at every height, so that one chain runs through payout days and windows."""
    S = Scn(w, net, "sweep-" + net.name)
    S.note = "empty blocks and blocks with a split or a new miner, one kind to a height"
    p = S.p
    A = "edge"
    W = S.W
    old = [x.addr for x in W[:6]] or [bytes([0x91]) * 32]
    kinds = ("empty", "two-split", "new-miner", "split-weights", "old-miner", "time-plus-1", "time-plus-gap")
    for i in range(count):
        h = S.height + 1
        pt = S.chain.headers.tip_time
        day = h % p.DAY_BLOCKS
        variants = {
            "empty": lambda: S.build(),
            "two-split": lambda: S.build(split=[(old[0], 1), (bytes([0x92]) * 32, 3)]),
            "new-miner": lambda: S.build(miner=bytes([0x93, i % 256]) + bytes(30)),
            "split-weights": lambda: S.build(split=[(old[-1], 1), (bytes([0x94]) * 32, 5), (old[0], 2)]),
            "old-miner": lambda: S.build(miner=old[-1]),
            "time-plus-1": lambda: S.build(time=pt + 1),
            "time-plus-gap": lambda: S.build(time=pt + 6000),
        }
        pick = [kinds[(i + j) % len(kinds)] for j in range(2)]
        for kind in pick:
            S.case(A, f"sweep/{net.name}/h{h}-{kind}", variants[kind](), f"02 §6, 03 §2 to §4: height {h}, day position {day} of {p.DAY_BLOCKS}, a block of kind {kind}", expect=None)
        # the block that stays
        kw = {}
        if i % 3 == 1:
            kw = dict(split=[(old[0], 1), (bytes([0x92]) * 32, 3)])
        elif i % 5 == 4:
            kw = dict(miner=bytes([0x93, i % 256]) + bytes(30))
        if i % 7 == 3 and S.chain.headers.next_target() >= p.START_TARGET >> 3:
            kw["time"] = pt + 1
        S.extend(**kw)
    S.finish()


def parents(w, nets):
    S = Scn(w, nets["short"], "parents")
    S.note = "a few valid blocks"
    S.run_to(S.height + 4)
    A = "edge"
    base = S.build()
    for i in range(6):
        S.case(A, f"E_PARENT/invalid-parent-{i}", S.build(miner=bytes([0x60 + i]) * 32), "02 §2: the parent is known to be invalid", parent="invalid", expect="E_PARENT")
    S.case(A, "E_PARENT/invalid-parent-with-split", S.build(split=[(bytes([0x61]) * 32, 1)]), "02 §2", parent="invalid", expect="E_PARENT")
    S.case(A, "E_PARENT/bad-time-first", S.build(time=S.chain.headers.tip_time + 1 - 1), "02 §2.6 comes after 02 §2.4 which needs the parent: the parent is checked first", parent="invalid", expect=None)
    S.case(A, "pending/with-split", S.build(split=[(bytes([0x61]) * 32, 1)]), "02 §2: the parent has a header and no state", parent="pending", expect="pending_parent")
    S.case(A, "pending/empty", base, "02 §2", parent="pending", expect="pending_parent")
    S.case(A, "pending/bad-split", S.build(split=[(POOL, 1)]), "02 §5.1 runs before the block waits", parent="pending", expect="E_SPLIT")
    S.case(A, "pending/new-members-not-seen", S.build(split=[(bytes([0x70 + i]) * 32, 1) for i in range(20)]), "02 §6.1 needs the state", parent="pending", expect=None)
    for i in range(3):
        S.case(A, f"unknown/prev-{i}", reseal(S, base, prev=bytes([0x10 + i]) * 32), "02 §2: nobody knows this parent", expect="unknown_parent")
    S.finish()


def members_more(w, nets):
    S = Scn(w, nets["short"], "members-more")
    S.note = "MAX_NEW_MEMBERS = 16 on the empty network"
    p = S.p
    A = "edge"
    ad = lambda i: bytes([0xA0, i]) + bytes(30)            # noqa: E731
    for k in (15, 16, 17, 18, 20, 30, 64):
        want = "accept" if k <= p.MAX_NEW_MEMBERS else "E_NEW_MEMBERS"
        S.case(A, f"members/{k}-new", S.build(split=[(ad(i), 1) for i in range(k)]), f"02 §6.1: {k} new members, the limit is {p.MAX_NEW_MEMBERS}", expect=want)
    S.extend(split=[(ad(i), 1) for i in range(16)])
    for k in (0, 1, 16, 17):
        # 16 old and k new, in a split of at most MAX_SPLIT
        want = "accept" if k <= p.MAX_NEW_MEMBERS else "E_NEW_MEMBERS"
        S.case(A, f"members/16-old-{k}-new", S.build(split=[(ad(i), 1) for i in range(16)] + [(ad(100 + i), 1) for i in range(k)]), f"02 §6.1: the old members do not count", expect=want)
    S.case(A, "E_SPLIT/max-split-plus-1", S.build(split=[(ad(i % 250), 1) for i in range(p.MAX_SPLIT + 1)]), "02 §4: more than MAX_SPLIT entries", expect=None)
    S.finish()


def limits(w, nets):
    from . import nets as N
    from goose3.chain import make_snapshot
    S = Scn(w, nets["small-limits"], "limits-counts")
    S.note = "every MAX_* count at its edge on the small-limits network"
    p = S.p
    A = "edge"
    ad = lambda i: bytes([0xC0, i]) + bytes(30)            # noqa: E731
    new = lambda i: bytes([0xD0, i]) + bytes(30)           # noqa: E731
    n0 = S.state.get(S.W[1].addr).nonce
    entries = lambda k: [S.W[1].send(p, S.W[4].addr, 1000, p.MIN_FEE, nonce=n0 + i) for i in range(k)]      # noqa: E731
    for k in range(0, p.MAX_TXS + 2):          # 2,509 bytes each: MAX_TXS + 2 of them would pass MAX_BODY_BYTES (12,000)
        S.case(A, f"limits/txs-{k}", S.build(txs=entries(k)), f"01 §8 rule 5: {k} transactions, MAX_TXS = {p.MAX_TXS}", expect=None)
    for k in range(0, p.MAX_SPLIT + 3):
        S.case(A, f"limits/split-{k}", S.build(split=[(S.W[i % 8].addr if i < 8 else ad(i), 1) for i in range(k)]), f"01 §8 rule 5: {k} split entries, MAX_SPLIT = {p.MAX_SPLIT}", expect=None)
    for wt in (1, p.MAX_WEIGHT - 1, p.MAX_WEIGHT, p.MAX_WEIGHT + 1, 2**32 - 1, 0):
        S.case(A, f"limits/weight-{wt}", S.build(split=[(S.W[0].addr, wt)]), f"01 §8 rule 5: weight {wt}, MAX_WEIGHT = {p.MAX_WEIGHT}", expect=None)
    h = S.height + 1
    for k in range(0, p.MAX_SNAP_CONFIRMS + 3):
        sn = make_snapshot(p, S.chain.headers.tip_time + p.BLOCK_TIME, h - 1, [(100 + i, new(i), 0) for i in range(k)], (), None, keys=S.keys)
        S.case(A, f"limits/confirms-{k}", S.build(snapshots=[sn]), f"01 §8 rule 5: {k} confirms, MAX_SNAP_CONFIRMS = {p.MAX_SNAP_CONFIRMS}", expect=None)
    for k in range(0, p.MAX_SNAP_ENTRIES + 3):
        sn = make_snapshot(p, S.chain.headers.tip_time + p.BLOCK_TIME, h - 1, (), [(1 + i % 6, 10 + i, 1) for i in range(k)], None, keys=S.keys)
        S.case(A, f"limits/entries-{k}", S.build(snapshots=[sn]), f"01 §8 rule 5: {k} entries, MAX_SNAP_ENTRIES = {p.MAX_SNAP_ENTRIES}", expect=None)
    S.finish()


def funds(w, nets):
    """The largest send a balance allows (amount + fee is the balance), and one more."""
    for name in ("deep", "odd-economy"):
        S = Scn(w, nets[name], "funds-" + name)
        S.note = "the edge of the balance"
        p = S.p
        A = "edge"
        for i in (0, 1, 3, 4, 5, 6):
            wl = S.W[i]
            bal = S.state.get(wl.addr).balance
            if bal < p.MIN_FEE + 2:
                S.case(A, f"funds/{name}-w{i}-balance-{bal}", S.build(txs=[wl.send(p, S.W[8].addr, 1, p.MIN_FEE, nonce=S.state.get(wl.addr).nonce)]), "02 §6.4 b: a balance of 1", expect=None)
                continue
            nonce = S.state.get(wl.addr).nonce

            def tryamt(a):
                blk = S.build(txs=[wl.send(p, S.W[8].addr, a, p.MIN_FEE, nonce=nonce)])
                return blk, S.verdict(blk)[1]
            lo, hi = 1, bal
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if tryamt(mid)[1]["verdict"] == "accept":
                    lo = mid
                else:
                    hi = mid - 1
            for d in (-1, 0, 1, 2):
                a = lo + d
                if a >= 1:
                    blk, _ = tryamt(a)
                    S.case(A, f"funds/{name}-w{i}-max{d:+d}", blk, f"02 §6.4 b: the largest amount with the fee (account {i}, balance {bal}) is {lo}", expect="accept" if d <= 0 else "E_TX_FUNDS")
        S.finish()


