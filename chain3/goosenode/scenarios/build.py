"""Writes the scenario files of this folder (run from chain3/: python3 -m goosenode.scenarios.build [--check]).

Each scenario is a function that drives a live Core through `Rec` and says what it expects at the points that matter; `Rec`
writes every call with the result it really gave. The files are committed; tests/node/test_node_scenarios.py runs this
builder again and checks that it writes the same bytes (blocks are mined with the cheap proof of work of the test network
and every signature is deterministic)."""
import json
import os
import shutil
import sys
import tempfile

from goose3 import chain as gchain, codec, statefile
from goose3.params import BURN
from goose3.pow import meets_target, pow_hash
from goose3.state import Account, State

from goosenode import scenario as sc

HERE = os.path.dirname(os.path.abspath(__file__))
NOW = 1_900_000_000
EASY = (1 << 256) - 1 >> 4
FAST = {"START_TARGET": "%064x" % EASY, "POW_LIMIT": "%064x" % EASY}
NET = "goosecoin-3-test"


def wallets(n, base=100):
    return [gchain.Wallet.from_int(base + i) for i in range(n)]


class Rec:
    def __init__(self, name, about, params=None, limits=None, checkpoints=(), min_work=0, rich=None, over=None):
        self.name, self.about = name, about
        h = {"scenario": name, "about": about, "net": NET, "params": dict(FAST, **(over or {}))}
        if params:
            h["params"].update(params)
        if limits:
            h["limits"] = limits
        if checkpoints:
            h["checkpoints"] = [[hgt, i.hex()] for hgt, i in checkpoints]
        if min_work:
            h["min_work"] = min_work
        if rich:
            base_p = sc.load_params(h)[0]
            h["first_state"] = rich_state(base_p, rich["n"], rich.get("balance", 10 ** 9), rich.get("base", 1000)).hex()
        self.header = h
        self.p, _ = sc.load_params(h)
        self.work = tempfile.mkdtemp(prefix="build")
        self.core = sc.open_core(h, os.path.join(self.work, "node"))
        self.lines = []

    def call(self, call, expect=None, note=None, **args):
        res = sc.hexify(sc.do(self.core, call, args))
        for k, v in (expect or {}).items():
            assert res.get(k) == v, f"{self.name}: {call} {k}: {res.get(k)!r} != {v!r} ({note})"
        line = {"call": call, "args": args, "result": res, "tip": sc.tip_of(self.core)}
        if note:
            line["note"] = note
        self.lines.append(line)
        return res

    # ---- the calls, with bytes given as bytes
    def block(self, b, now=NOW, peer="p", **kw):
        return self.call("offer_block", peer=peer, bytes=b.hex(), now=now, **kw)

    def headers(self, bs, now=NOW, peer="p", **kw):
        return self.call("offer_headers", peer=peer, headers=[b[:194].hex() for b in bs], now=now, **kw)

    def body(self, b, now=NOW, peer="p", **kw):
        return self.call("offer_body", peer=peer, id=self.bid(b).hex(), body=b[194:].hex(), now=now, **kw)

    def tx(self, t, now=NOW, peer="p", **kw):
        return self.call("offer_tx", peer=peer, bytes=t.encode().hex(), now=now, **kw)

    def snap(self, s, now=NOW, peer="p", **kw):
        return self.call("offer_snapshot", peer=peer, bytes=s.encode().hex(), now=now, **kw)

    def bid(self, b):
        return codec.block_id(self.p, b[:194])

    def feed(self, blocks, now=NOW, **kw):
        for b in blocks:
            self.block(b, now, expect={"status": "accepted"}, **kw)

    def status(self, b, **kw):
        return self.call("status", id=self.bid(b).hex(), **kw)

    def save(self, outdir):
        self.core.close()
        shutil.rmtree(self.work, ignore_errors=True)
        out = [json.dumps(self.header, sort_keys=True)] + [json.dumps(x, sort_keys=True) for x in self.lines]
        data = ("\n".join(out) + "\n").encode()
        path = os.path.join(outdir, self.name + ".jsonl")
        return path, data


def rich_state(p, n, balance, base):
    ws = wallets(n, base)
    accounts = {}
    for w in ws:
        a = Account()
        a.balance = balance
        accounts[w.addr] = a
    st = State.from_accounts(accounts, mined=balance * n, sci=p.genesis_state().sci)
    return statefile.write_state(p, st, p.GENESIS_HEIGHT)


# ---------------------------------------------------------------------------------------------- chains

def plain(p, n, miners=None, chain=None, tag=0, time_step=None):
    ws = miners or wallets(4)
    c = chain or gchain.Chain(p)
    out = []
    for i in range(n):
        m = ws[i % len(ws)]
        t = None if time_step is None else c.headers.tip_time + time_step
        out.append(c.extend(m.addr, split=[(m.addr, 1)], extranonce=tag, time=t))
    return c, out


def fork(p, parent, upto, n, tag=1, time_step=None):
    c = gchain.Chain(p)
    for b in parent.blocks[:upto]:
        c.accept(b)
    m = gchain.Wallet.from_int(900 + tag)
    out = []
    for i in range(n):
        t = None if time_step is None else c.headers.tip_time + time_step
        out.append(c.extend(m.addr, extranonce=tag, time=t))
    return c, out


def bad_pow(p, block, skip=0):
    """The block with a nonce that does not meet the target (the `skip`-th such nonce above the real one)."""
    h = codec.decode_header(block[:194])
    n = h.nonce + 1
    while True:
        h2 = h.with_(nonce=n)
        if not meets_target(pow_hash(p, h2.encode(), h2.height), h2.target):
            if skip == 0:
                return h2.encode() + block[194:]
            skip -= 1
        n += 1


def mined(p, tmpl_header_hex, body_hex):
    hdr = codec.decode_header(bytes.fromhex(tmpl_header_hex) + bytes(8))
    return gchain.mine(p, hdr).encode() + bytes.fromhex(body_hex)


def tm(b):
    """The time of a block."""
    return codec.decode_header(b[:194]).time


SCENARIOS = []


def scenario(f):
    SCENARIOS.append(f)
    return f


# ---------------------------------------------------------------------------------------------- F: blocks from the future

def _future(c, ahead, tag=0):
    return c.build(wallets(1)[0].addr, time=c.headers.tip_time + ahead, extranonce=1000 * tag + 1)


@scenario
def f1():
    r = Rec("F-1-a-block-more-than-120-s-ahead-is-held-until-the-clock-has-caught-up",
            "07 §1: a block whose time is more than FUTURE_LIMIT ahead of the clock is kept aside; tick connects it.")
    c, bl = plain(r.p, 3)
    r.feed(bl, now=tm(bl[-1]))
    now = tm(bl[-1])
    b = _future(c, 300)
    r.block(b, now, expect={"status": "held", "penalised": False})
    r.status(b, expect={"value": "held"})
    r.call("tick", now=now + 100, expect={"events": []}, note="the block is still more than 120 s ahead")
    r.call("tick", now=now + 180, note="its time is now within 120 s of the clock: it is connected")
    r.status(b, expect={"value": "best"})
    r.call("waiting_txs", expect={"value": []})
    return r


@scenario
def f1_edge():
    r = Rec("F-1-exactly-120-s-ahead-is-connected-at-once",
            "07 §1: 'more than' 120 s: a block 120 s ahead is not held.")
    c, bl = plain(r.p, 2)
    r.feed(bl, now=tm(bl[-1]))
    now = tm(bl[-1])
    r.block(_future(c, 120), now, expect={"status": "accepted"})
    r.block(_future(c, 121 + 60, tag=1), now, note="a sibling of the tip at the same height is judged by 07 §2, after the time rule")
    return r


@scenario
def f1_header_first():
    r = Rec("F-1-a-block-is-held-only-after-its-header-passed-02-2-and-3",
            "07 §1: a future block with a failing proof of work or a failing check of 02 §2 is refused, not held.")
    c, bl = plain(r.p, 2)
    r.feed(bl, now=tm(bl[-1]))
    now = tm(bl[-1])
    b = _future(c, 500)
    r.block(bad_pow(r.p, b), now, expect={"status": "invalid_header", "code": "E_POW"})
    r.block(c.build(wallets(1)[0].addr, time=c.headers.tip_time, allow_invalid=True), now,
            expect={"status": "invalid_header", "code": "E_TIME"}, note="time not above the parent's: 2.6, even though ahead of nothing")
    r.block(b, now, expect={"status": "held"})
    return r


@scenario
def f2():
    r = Rec("F-2-holding-never-marks-a-block-invalid-and-never-costs-points",
            "07 §1: a held block is not remembered as bad and its sender is not penalised; it can be offered again.")
    c, bl = plain(r.p, 2)
    r.feed(bl, now=tm(bl[-1]))
    now = tm(bl[-1])
    b = _future(c, 400)
    r.block(b, now, peer="q0", expect={"status": "held", "penalised": False})
    for k in (1, 2):
        r.block(b, now + k, peer=f"q{k}", expect={"status": "known", "penalised": False}, note="offered again by others: nothing changes")
    r.headers([b], now, expect={"penalised": False})
    r.status(b, expect={"value": "held"})
    r.call("tick", now=now + 400, note="connected later: the id was never marked bad")
    r.status(b, expect={"value": "best"})
    return r


@scenario
def f3():
    r = Rec("F-3-a-block-more-than-2-hours-ahead-is-not-kept",
            "07 §1: more than 2 hours ahead: not kept at all; the node can fetch it again later.")
    c, bl = plain(r.p, 2)
    r.feed(bl, now=tm(bl[-1]))
    now = tm(bl[-1])
    b = _future(c, 7300)
    r.block(b, now, expect={"status": "too_far", "penalised": False})
    r.status(b, expect={"value": "unknown"})
    r.call("tick", now=now + 8000, note="the block was not kept: tick has nothing to connect")
    r.status(b, expect={"value": "unknown"})
    r.block(b, now + 7300 - 100, expect={"status": "accepted"}, note="offered again when the clock is near: connected")
    return r


@scenario
def f4():
    r = Rec("F-4-the-hold-list-is-bounded-and-the-block-furthest-ahead-goes-first",
            "07 §1: at most 64 blocks, one per id; this scenario sets the bound to 3 (limits HOLD_MAX).",
            limits={"HOLD_MAX": 3})
    c, bl = plain(r.p, 2)
    r.feed(bl, now=tm(bl[-1]))
    now = tm(bl[-1])
    bs = [_future(c, 200 + 100 * i, tag=i) for i in range(4)]            # 200, 300, 400, 500 ahead
    for b in bs[:3]:
        r.block(b, now, expect={"status": "held"})
    r.block(bs[2], now, expect={"status": "known"}, note="the same id twice: still one entry")
    r.block(bs[3], now, expect={"status": "hold_full", "penalised": False}, note="the furthest ahead is the newcomer: dropped")
    early = _future(c, 150, tag=7)
    r.block(early, now, expect={"status": "held"}, note="the list was full: the furthest ahead (400) goes")
    r.status(bs[2], expect={"value": "header"}, note="its header stays known, without a body")
    r.status(bs[0], expect={"value": "held"})
    return r


@scenario
def f5():
    r = Rec("F-5-the-clock-check-uses-the-middle-value-of-at-least-8-outgoing-peers",
            "07 §1: warns when the own clock is more than 60 s from the middle; changes nothing else.")
    c, bl = plain(r.p, 2)
    r.feed(bl, now=tm(bl[-1]))
    now = 1_000_000
    for i in range(7):
        r.call("peer_connected", peer=f"o{i}", outgoing=True, now=now)
        r.call("peer_clock", peer=f"o{i}", clock=now + 10 * i, now=now)
    r.call("clock_warning", now=now, expect={"value": None}, note="7 peers: not enough")
    r.call("peer_connected", peer="i0", outgoing=False, now=now)
    r.call("peer_clock", peer="i0", clock=now + 10 ** 6, now=now)
    r.call("clock_warning", now=now, expect={"value": None}, note="an incoming peer does not count")
    r.call("peer_connected", peer="o7", outgoing=True, now=now)
    r.call("peer_clock", peer="o7", clock=now + 70, now=now)
    r.call("clock_warning", now=now, expect={"value": None}, note="8 peers, clocks 0..60 and 70 above: the lower middle is +30")
    r.call("clock_warning", now=now + 91, expect={"value": None}, note="the own clock moving on is not a difference: what was kept is their_clock - now")
    r.call("clock_warning", now=now + 3600, expect={"value": None})
    for i in range(8):
        r.call("peer_clock", peer=f"o{i}", clock=now - 100 + 10 * i, now=now)
    r.call("clock_warning", now=now, expect={"value": 70}, note="kept: -100..-30, the lower middle -70 (index 3): own clock 70 ahead")
    r.call("ready", now=now, expect={"value": True}, note="the warning changes nothing else")
    t = r.call("template", miner=wallets(1)[0].addr.hex(), split=[], now=NOW, expect={"code": None})
    assert t["header"]
    return r


# ---------------------------------------------------------------------------------------------- V: verdicts

@scenario
def v1():
    r = Rec("V-1-a-header-is-stored-with-its-verdict-and-never-checked-again",
            "07 §5: the outcome of 02 §2 and §3 is stored by block id; a body for a known header costs 02 §4 only.")
    c, bl = plain(r.p, 3)
    r.headers(bl, expect={"status": "accepted"})
    r.headers(bl, note="the same headers again: known, nothing is checked a second time")
    for b in bl:
        r.body(b, expect={"status": "accepted"})
    r.block(bl[1], expect={"status": "known"}, note="a block that is known is not checked again")
    return r


@scenario
def v2():
    r = Rec("V-2-a-wrong-body-says-nothing-about-the-block",
            "02 §1 and 07 §5: a body that does not match its header is dropped and costs points; the real body is accepted after.")
    c, bl = plain(r.p, 3)
    r.headers(bl, expect={"status": "accepted"})
    junk = bl[0][194:][:-1] + bytes([bl[0][-1] ^ 1])
    r.call("offer_body", peer="m", id=r.bid(bl[0]).hex(), body=junk.hex(), now=NOW, expect={"status": "wrong_body"})
    r.call("offer_body", peer="m", id=r.bid(bl[0]).hex(), body="", now=NOW, expect={"status": "wrong_body"}, note="an empty body")
    r.status(bl[0], expect={"value": "header"})
    r.body(bl[0], peer="n", expect={"status": "accepted"})
    r.body(bl[1], expect={"status": "accepted"})
    r.block(bl[2][:194] + junk, expect={"status": "wrong_body"}, note="the same in a whole block")
    r.block(bl[2], expect={"status": "accepted"})
    return r


def _invalid(p, upto):
    c, bl = plain(p, upto)
    w = wallets(4)[0]
    poor = gchain.Wallet.from_int(777)
    tx = codec.Send(poor.addr, w.addr, 1, p.MIN_FEE, 0, poor.pk, bytes(2420))
    bad = c.build(w.addr, txs=[tx], allow_invalid=True, state_root_=bytes(32))
    hdr = codec.decode_header(bad[:194])
    c2 = gchain.Chain(p, state=c.state, headers=c.headers.copy())
    c2.headers.append_header(hdr, codec.block_id(p, bad[:194]))
    child = c2.build(w.addr, allow_invalid=True, state_root_=bytes(32))
    return bl, bad, child


@scenario
def v3():
    r = Rec("V-3-an-invalid-block-is-remembered-and-what-is-built-on-it-is-e-parent",
            "02 §1: a block whose header and body break a rule is remembered for good; its children are E_PARENT.")
    bl, bad, child = _invalid(r.p, 4)
    r.feed(bl)
    r.block(bad, expect={"status": "invalid_block", "code": "E_TX_FUNDS"})
    r.status(bad, expect={"value": "invalid"})
    r.block(bad, expect={"status": "invalid_known", "code": "E_TX_FUNDS"}, note="remembered with its code")
    r.block(child, expect={"code": "E_PARENT"})
    r.headers([child], note="its header is known now")
    return r


@scenario
def v3_stored():
    r = Rec("V-3-headers-stored-before-their-parent-turned-out-invalid-become-e-parent",
            "02 §1: a header taken while its parent was not yet checked is refused with E_PARENT once the parent is invalid.")
    bl, bad, child = _invalid(r.p, 3)
    r.feed(bl)
    r.headers([bad, child], expect={"status": "accepted"}, note="both headers pass 02 §2 and §3")
    r.body(child, expect={"status": "pending_parent"})
    r.body(bad, expect={"status": "invalid_block", "code": "E_TX_FUNDS"})
    r.status(child, expect={"value": "invalid"})
    r.headers([child], expect={"status": "invalid_known", "code": "E_PARENT"}, note="remembered as E_PARENT, not with its parent's code")
    return r


@scenario
def v4():
    r = Rec("V-4-a-header-that-fails-02-2-is-not-stored-and-one-that-fails-the-work-is-remembered",
            "07 §5: 02 §2 costs nothing and is not stored; a failed proof of work is remembered by id.")
    c, bl = plain(r.p, 4)
    r.feed(bl[:2])
    h = codec.decode_header(bl[2][:194])
    cheap = h.with_(time=codec.decode_header(bl[1][:194]).time).encode()
    r.call("offer_headers", peer="p", headers=[cheap.hex()], now=NOW, expect={"status": "invalid_header", "code": "E_TIME"})
    r.call("status", id=codec.block_id(r.p, cheap).hex(), expect={"value": "unknown"}, note="not stored")
    bp = bad_pow(r.p, bl[2])
    r.block(bp, expect={"status": "invalid_header", "code": "E_POW"})
    r.call("status", id=codec.block_id(r.p, bp[:194]).hex(), expect={"value": "unknown"})
    r.block(bp, expect={"code": "E_POW"}, note="offered again: the same verdict from the list of bad headers")
    r.block(bl[2], expect={"status": "accepted"}, note="the real block has another id")
    return r


@scenario
def v4_bounded():
    r = Rec("V-4-the-list-of-bad-headers-is-bounded-and-forgets-the-oldest-first",
            "07 §5: bounded; this scenario sets the bound to 2 (limits BAD_HEADERS).", limits={"BAD_HEADERS": 2})
    c, bl = plain(r.p, 6)
    r.feed(bl[:2])
    bad = [bad_pow(r.p, bl[2], skip=i) for i in range(3)]
    for b in bad:
        r.block(b, expect={"status": "invalid_header", "code": "E_POW"})
    r.block(bad[2], expect={"code": "E_POW"}, note="the newest is remembered")
    r.block(bad[0], expect={"code": "E_POW"}, note="the oldest was forgotten: checked (and failed) again")
    return r


@scenario
def v5():
    r = Rec("V-5-cheap-first-no-proof-of-work-for-a-header-whose-parent-is-unknown",
            "07 §5: length, decoding, 'do I know it', 'do I know its parent', 02 §2, and only then the proof of work.")
    c, bl = plain(r.p, 6)
    r.feed(bl[:2])
    r.call("offer_block", peer="p", bytes="00" * 100, now=NOW, expect={"status": "not_a_block", "code": "E_SIZE"})
    far = bad_pow(r.p, bl[4])
    r.block(far, expect={"status": "unknown_parent"}, note="a bad proof of work is not even looked at: the parent is unknown")
    r.block(bad_pow(r.p, bl[2]), expect={"status": "invalid_header", "code": "E_POW"}, note="known parent: now it is looked at")
    return r


@scenario
def v6():
    r = Rec("V-6-headers-with-an-unknown-parent-are-kept-per-peer-and-in-all-longest-waiting-first-out",
            "07 §5: at most 8 per peer and 64 in all; this scenario sets 2 and 3 (limits ORPHANS_PER_PEER, ORPHANS_TOTAL).",
            limits={"ORPHANS_PER_PEER": 2, "ORPHANS_TOTAL": 3})
    c, bl = plain(r.p, 8)
    for b in bl[2:5]:
        r.headers([b], peer="a", expect={"status": "unknown_parent"})
    r.headers(bl[5:6], peer="b", expect={"status": "unknown_parent"})
    r.headers(bl[6:7], peer="c", expect={"status": "unknown_parent"}, note="the total is 3: the entry that waited longest goes")
    r.headers(bl[:2], peer="a", expect={"status": "accepted"})
    r.headers(bl[2:3], note="the parent of the next entries is known: they take the normal path")
    return r


@scenario
def v6_connect():
    r = Rec("V-6-when-the-parent-becomes-known-the-header-takes-the-normal-path",
            "07 §5: an orphan header is taken when its parent arrives; no body is kept for it.")
    c, bl = plain(r.p, 4)
    r.block(bl[1], expect={"status": "unknown_parent"})
    r.block(bl[0], expect={"status": "accepted"})
    r.status(bl[1], expect={"value": "header"}, note="its header was kept, its body was not")
    r.call("wanted", now=NOW)
    return r


@scenario
def v7():
    eb = 2881
    r = Rec("V-7-a-lone-header-on-a-stored-branch-is-checked-whatever-its-epoch",
            "07 §5 (RandomX keys) with §2: a header on a stored block that is not the tip is a sequence of one, so its proof "
            "of work is checked at once, also in an epoch the tip is not near. The test network has EPOCH_BLOCKS = 2881, the least 06 §1 allows.",
            over={"EPOCH_BLOCKS": str(eb)})
    c, bl = plain(r.p, 2 * eb)
    r.headers(bl[:3000], expect={"status": "accepted"}, note="heights 1 to 3000 (a batch holds at most 3,000): epochs 0 and 1, the tip is at 0")
    r.headers(bl[3000:2 * eb - 1], expect={"status": "accepted"}, note="heights 3001 to 5761: epoch 1")
    far = bl[2 * eb - 1]
    r.headers([far], expect={"status": "accepted"}, note="height 5762 is epoch 2 = e + 2: checked all the same")
    r.status(far, expect={"value": "header"})
    return r


@scenario
def v7_exception():
    eb = 2881
    r = Rec("V-7-a-side-sequence-that-passed-steps-1-to-3-is-checked-whatever-the-epochs",
            "07 §5, the one exception: the proofs of work of the side sequence are checked in order from the fork's.",
            over={"EPOCH_BLOCKS": str(eb)})
    c, bl = plain(r.p, 6)
    r.feed(bl[:5])
    f, own = fork(r.p, c, 0, 2 * eb + 4, tag=3, time_step=3000)
    r.headers(own[:3000], expect={"status": "accepted"}, note="epochs 0 and 1 while the tip is in epoch 0 (a batch holds at most 3,000)")
    r.headers(own[3000:], expect={"status": "accepted"}, note="epochs 1 and 2, on the side headers just stored")
    return r


@scenario
def v8():
    r = Rec("V-8-a-body-that-breaks-a-check-before-the-state-is-refused-without-waiting-for-the-parent",
            "02 §2 (pending parent): checks 2.1 to 5.7 run at once; the rest runs when the parent's state exists.")
    c, bl = plain(r.p, 3)
    r.headers(bl[:2], expect={"status": "accepted"})
    r.body(bl[1], expect={"status": "pending_parent"}, note="the body is fine, the parent has no body yet")
    cc = gchain.Chain(r.p)
    cc.accept(bl[0])
    cc.accept(bl[1])
    w = wallets(1)[0]
    dup = cc.build(w.addr, split=[(w.addr, 1), (w.addr, 1)], allow_invalid=True, body=codec.Body([(w.addr, 1), (w.addr, 1)], (), []))
    r.headers([dup], expect={"status": "accepted"})
    r.body(dup, expect={"status": "invalid_block", "code": "E_CANON"}, note="not canonical: refused at once, parent unchecked")
    r.body(bl[0], expect={"status": "accepted"})
    r.status(bl[1], expect={"value": "best"})
    return r


# ---------------------------------------------------------------------------------------------- B: the best chain

@scenario
def b1():
    r = Rec("B-1-on-equal-work-the-chain-seen-first-stays",
            "07 §2: the node follows the fully valid chain with the most work; on equal work, the one it had first.")
    c, bl = plain(r.p, 3)
    f, own = fork(r.p, c, 0, 2, tag=1)
    r.block(bl[0], expect={"status": "accepted"})
    r.block(own[0], expect={"status": "dropped", "penalised": False}, note="a competing block of equal work: dropped (B-3)")
    r.headers(own, expect={"status": "accepted"}, note="the sequence from the fork point has more work")
    r.body(own[0], expect={"status": "accepted"})
    r.call("status", id=r.bid(bl[0]).hex(), expect={"value": "best"}, note="equal work: the first stays")
    r.body(own[1], expect={"status": "accepted"})
    r.call("status", id=r.bid(own[1]).hex(), expect={"value": "best"}, note="more work: the node switches")
    r.call("status", id=r.bid(bl[0]).hex(), expect={"value": "valid"}, note="the old block is fully valid, on a side branch")
    return r


@scenario
def b2():
    r = Rec("B-2-headers-come-one-at-a-time-or-as-a-batch-of-at-most-the-limit",
            "Brief B-2: this scenario sets the batch limit to 3 (limits MAX_HEADERS_PER_OFFER).",
            limits={"MAX_HEADERS_PER_OFFER": 3})
    c, bl = plain(r.p, 7)
    r.headers(bl[:4], expect={"status": "malformed"}, note="four are more than the limit")
    r.headers(bl[:3], expect={"status": "accepted"})
    r.headers(bl[3:4], expect={"status": "accepted"}, note="one at a time")
    r.headers(bl[4:7], expect={"status": "accepted"})
    return r


@scenario
def b3_nothing_stored():
    r = Rec("B-3-a-sequence-with-not-more-work-than-the-tip-is-dropped-with-nothing-stored",
            "07 §2, side branches: step 3 of the brief; no proof of work, no storage, no penalty.")
    c, bl = plain(r.p, 12)
    r.feed(bl)
    f, own = fork(r.p, c, 4, 8, tag=1)
    r.headers(own, expect={"status": "dropped", "penalised": False, "relay": False})
    r.call("status", id=r.bid(own[0]).hex(), expect={"value": "unknown"})
    r.call("wanted", now=NOW, expect={"wanted": []})
    f, own = fork(r.p, c, 4, 12, tag=1)
    cut = [b[:194] for b in own]
    h = codec.decode_header(cut[6])
    cut[6] = h.with_(height=h.height + 5).encode()
    r.call("offer_headers", peer="p", headers=[x.hex() for x in cut], now=NOW,
           expect={"status": "invalid_header", "code": "E_HEIGHT"}, note="a failure of 02 §2 inside a sequence: step 2")
    r.call("status", id=r.bid(own[0]).hex(), expect={"value": "unknown"})
    return r


@scenario
def b3_pow():
    r = Rec("B-3-the-first-failed-proof-of-work-drops-the-whole-sequence",
            "07 §2, side branches: the headers before the failure can be cheap ones; nothing of the sequence is stored.")
    c, bl = plain(r.p, 10)
    r.feed(bl)
    f, own = fork(r.p, c, 4, 10, tag=1)
    seq = [b[:194] for b in own]
    seq[6] = bad_pow(r.p, own[6])[:194]
    r.call("offer_headers", peer="p", headers=[x.hex() for x in seq], now=NOW,
           expect={"status": "invalid_header", "code": "E_POW"})
    r.call("status", id=r.bid(own[0]).hex(), expect={"value": "unknown"}, note="the good headers before the failure are not stored")
    r.call("status", id=codec.block_id(r.p, seq[6]).hex(), expect={"value": "unknown"})
    r.headers(own, expect={"status": "accepted"}, note="the real sequence has more work and every proof of work passes")
    return r


@scenario
def b3_deep():
    r = Rec("B-3-ST-4-a-branch-below-what-the-reorg-limit-allows-is-refused-before-any-proof-of-work",
            "07 §2, the reorg limit counts work; this scenario sets the limit to 10 (limits REORG_LIMIT).",
            limits={"REORG_LIMIT": 10})
    c, bl = plain(r.p, 40)
    r.feed(bl)
    f, own = fork(r.p, c, 10, 60, tag=1)
    r.headers(own, expect={"status": "refused_deep", "penalised": False})
    r.call("alarms", note="the operator is told")
    f, own = fork(r.p, c, 34, 12, tag=1)
    r.headers(own, expect={"status": "accepted"}, note="6 blocks below the tip: within the limit")
    return r


@scenario
def b3_single():
    r = Rec("B-3-a-single-block-that-competes-with-the-tip-is-dropped",
            "Brief B-3: a block that forks off is a sequence of one; the branch is learned only when it is ahead.")
    c, bl = plain(r.p, 10)
    r.feed(bl)
    f, own = fork(r.p, c, 9, 2, tag=1)
    r.block(own[0], expect={"status": "dropped", "penalised": False})
    r.block(own[1], expect={"status": "unknown_parent"}, note="its child alone only waits")
    r.headers(own, expect={"status": "accepted"})
    r.body(own[0], expect={"status": "accepted"})
    r.call("status", id=r.bid(bl[9]).hex(), expect={"value": "best"}, note="equal work: the first stays")
    r.body(own[1], expect={"status": "accepted"})
    r.call("status", id=r.bid(own[1]).hex(), expect={"value": "best"})
    return r


@scenario
def b3_by_block():
    r = Rec("B-3-a-fork-learned-block-by-block-is-taken-only-as-a-sequence-from-the-fork-point",
            "07 §2: a competing block of equal work alone is dropped; the block on top of it alone waits for its parent; "
            "the two headers as one sequence from the fork point are taken, their bodies are wanted, and the node moves.")
    c, bl = plain(r.p, 6)
    r.feed(bl)
    f, own = fork(r.p, c, 5, 2, tag=1)                      # a block at height 6 (equal work) and its child at 7
    r.call("peer_connected", peer="p", outgoing=True, now=NOW)
    r.block(own[0], expect={"status": "dropped", "penalised": False}, note="equal work: not stored")
    r.status(own[0], expect={"value": "unknown"})
    r.block(own[1], expect={"status": "unknown_parent", "want": [r.bid(own[0]).hex()]}, note="its parent is unknown: asked for")
    r.headers(own, expect={"status": "accepted"}, note="the two headers as one sequence from the fork point have more work")
    w = r.call("wanted", now=NOW, note="both bodies are wanted")
    assert [k for k, _ in w["wanted"]] == [r.bid(own[0]).hex(), r.bid(own[1]).hex()]
    r.body(own[0], expect={"status": "accepted"}, note="equal work: the first chain stays")
    r.call("status", id=r.bid(bl[5]).hex(), expect={"value": "best"})
    r.body(own[1], expect={"status": "accepted"})
    r.call("status", id=r.bid(own[1]).hex(), expect={"value": "best"}, note="the node is on the new branch")
    r.call("status", id=r.bid(bl[5]).hex(), expect={"value": "valid"})
    return r


@scenario
def b3_ext_ahead():
    r = Rec("B-3-a-header-on-a-stored-branch-that-is-ahead-is-taken-one-at-a-time",
            "07 §2 'Side branches': headers that build on a stored block are judged like a sequence; while the branch is ahead of the tip each one gets in alone.")
    c, bl = plain(r.p, 8)
    f, own = fork(r.p, c, 2, 12, tag=1)
    r.feed(bl[:6])
    r.headers(own[:6], expect={"status": "accepted"}, note="height 8 against a tip of 6")
    for b in own[6:]:
        r.headers([b], expect={"status": "accepted"})
    r.call("wanted", now=NOW)
    return r


@scenario
def b3_ext_behind():
    r = Rec("B-3-a-header-on-a-stored-branch-that-is-behind-is-dropped-and-nothing-is-stored",
            "07 §2: one more cheap block on a branch that lost is dropped like any sequence that is behind; no hash, no points.")
    c, bl = plain(r.p, 16)
    f, own = fork(r.p, c, 4, 12, tag=1)
    r.feed(bl[:10])
    r.headers(own[:8], expect={"status": "accepted"}, note="4 + 8 = 12 against a tip of 10")
    r.feed(bl[10:14])
    r.headers(own[8:9], expect={"status": "dropped", "penalised": False, "relay": False}, note="13 against a tip of 14")
    r.block(own[8], expect={"status": "dropped", "penalised": False}, note="a whole block is a sequence of one as well")
    r.status(own[8], expect={"value": "unknown"})
    r.headers(own[8:12], expect={"status": "accepted"}, note="a sequence that puts the branch ahead is taken")
    return r


@scenario
def b3_ext_deep():
    r = Rec("B-3-a-header-on-a-stored-branch-is-judged-by-the-reorg-limit-before-its-proof-of-work",
            "07 §2 and §5: the limit is judged for it too, with fork the last block the stored branch has in common with the chain. This scenario sets the limit to 15 (limits REORG_LIMIT).",
            limits={"REORG_LIMIT": 15})
    c, bl = plain(r.p, 40)
    f, own = fork(r.p, c, 20, 30, tag=1)
    r.feed(bl[:22])
    r.headers(own[:5], expect={"status": "accepted"}, note="the fork is 2 below the tip")
    r.feed(bl[22:40])
    r.headers(own[5:6], expect={"status": "refused_deep", "penalised": False}, note="the tip is 20 above the fork now")
    r.call("alarms")
    return r


@scenario
def b3_side_bound():
    r = Rec("B-3-what-is-kept-of-side-branches-is-bounded-the-weakest-leaf-goes-first",
            "07 §2: this scenario sets the bound to 6 blocks (limits SIDE_BLOCKS).", limits={"SIDE_BLOCKS": 6})
    c, bl = plain(r.p, 3)
    fa, a = fork(r.p, c, 0, 4, tag=1)
    fb, b = fork(r.p, c, 0, 5, tag=2)
    fc, cc = fork(r.p, c, 0, 6, tag=3)
    r.feed(bl)
    r.headers(a, expect={"status": "accepted"}, note="4 kept blocks")
    r.headers(b, expect={"status": "accepted"},
              note="the chain with the most work, ahead of the tip, is the way forward and does not count: 4 count")
    r.headers(cc, expect={"status": "accepted"},
              note="c is the way forward now; a and b count, 9: the branch with less work is cut from its end")
    for x in a:
        r.status(x)
    for x in b + cc:
        r.status(x, expect={"value": "header"})
    r.status(bl[2], expect={"value": "best"}, note="never a block of the best chain")
    return r


@scenario
def b4_invalid():
    r = Rec("B-4-if-a-block-in-the-branch-is-invalid-the-part-before-it-still-counts",
            "Brief B-4: the valid part of a branch before an invalid block is taken when it has more work than the tip.")
    c, bl = plain(r.p, 8)
    r.feed(bl)
    f, own = fork(r.p, c, 2, 8, tag=1)
    bad = f.build(wallets(1)[0].addr, allow_invalid=True, state_root_=bytes(32))
    seq = own + [bad]
    r.headers(seq, expect={"status": "accepted"})
    for b in seq:
        r.body(b)
    r.status(bad, expect={"value": "invalid"})
    r.call("status", id=r.bid(own[-1]).hex(), expect={"value": "best"})
    return r


@scenario
def b6():
    r = Rec("B-6-a-header-at-a-checkpoint-height-with-another-id-is-refused-with-everything-built-on-it",
            "07 §2: checkpoints are applied to headers, before any proof of work.")
    c, bl = plain(r.p, 12)
    f, own = fork(r.p, c, 3, 8, tag=1)
    r2 = Rec("B-6-a-header-at-a-checkpoint-height-with-another-id-is-refused-with-everything-built-on-it", r.about,
             checkpoints=[(5, r.bid(bl[4]))])
    r2.feed(bl[:8])
    r2.headers(own, expect={"status": "checkpoint", "penalised": False}, note="the sequence has more work but its height-5 header has another id")
    r2.headers(own[3:4], note="built on the refused header")
    r2.block(own[2], expect={"status": "checkpoint"})
    r2.call("status", id=r2.bid(own[2]).hex(), expect={"value": "unknown"})
    r.core.close()
    return r2


@scenario
def b7():
    r = Rec("B-7-until-the-tip-has-the-minimum-work-the-node-is-catching-up",
            "07 §2: not ready, and the reorg limit does not apply; work is reached by checked blocks only.",
            min_work=16 * 5, limits={"REORG_LIMIT": 3})
    c, bl = plain(r.p, 12)
    r.call("ready", now=NOW, expect={"value": False})
    r.feed(bl[:4])
    r.call("ready", now=NOW, expect={"value": False})
    f, own = fork(r.p, c, 0, 8, tag=1)
    r.headers(own, expect={"status": "accepted"}, note="catching up: the reorg limit (3) is not applied to a fork 4 blocks down")
    for b in own:
        r.body(b)
    r.call("ready", now=NOW, expect={"value": True})
    r.call("template", miner=wallets(1)[0].addr.hex(), split=[], now=NOW, expect={"code": None})
    return r


@scenario
def b8():
    r = Rec("B-8-wanted-names-at-most-3-peers-and-never-one-whose-ask-is-open",
            "07 §5 'missing bodies': and a header without a body for 24 hours is forgotten.")
    c, bl = plain(r.p, 5)
    r.headers(bl[:2], peer="a")
    for p in "abcdef":
        r.call("peer_connected", peer=p, outgoing=True, now=NOW)
    w = r.call("wanted", now=NOW)
    b1_ = r.bid(bl[0]).hex()
    assert dict((k, v) for k, v in w["wanted"])[b1_][0] == "a" and all(len(v) <= 3 for _, v in w["wanted"])
    for p in dict((k, v) for k, v in w["wanted"])[b1_]:
        r.call("asked", peer=p, id=b1_, now=NOW)
    r.call("wanted", now=NOW + 1, note="three peers are out for the first body")
    r.call("peer_gone", peer="a")
    r.call("wanted", now=NOW + 2, note="one slot is free: a peer that was not asked, never one whose ask is open")
    r.call("peer_connected", peer="a", outgoing=True, now=NOW + 3)
    r.call("wanted", now=NOW + 3, note="a is a new connection: it may be asked again")
    r.body(bl[0], now=NOW + 100)
    r.headers(bl[2:5])
    r.call("tick", now=NOW + 24 * 3600 - 1)
    r.status(bl[2], expect={"value": "header"})
    r.call("tick", now=NOW + 24 * 3600 + 1, note="no body for 24 hours: forgotten with what was built on it")
    r.status(bl[2], expect={"value": "unknown"})
    r.status(bl[4], expect={"value": "unknown"})
    r.status(bl[0], expect={"value": "best"})
    r.headers(bl[1:5], now=NOW + 24 * 3600 + 5, expect={"status": "accepted"}, note="learned again")
    return r


@scenario
def b9():
    r = Rec("B-9-headers-that-fail-only-the-version-and-would-have-more-work-raise-the-alarm",
            "07 §5 versions (fix round 2026-12-01): an alarm while a newer-version chain has more work than the tip; it "
            "stops building blocks only while that chain is more than VERSION_LEAD (6) blocks ahead, and it goes away "
            "by itself when the tip has caught up.")
    p2 = r.p.replace(VERSION_SCHEDULE=((0, 1), (5, 2)))
    c2, nb = plain(p2, 14)
    f, own = fork(r.p, c2, 4, 8, tag=1)
    r.feed(nb[:4])
    r.call("ready", now=NOW, expect={"value": True})
    r.headers(nb[4:5], expect={"status": "invalid_header", "code": "E_VERSION", "penalised": False},
              note="one newer-version header on the tip: one block of work more than the tip")
    r.call("alarms", expect={"value": [{"kind": "version", "key": "version"}]})
    r.call("ready", now=NOW, expect={"value": True}, note="listed, not blocking: one cheap header does not stop anyone")
    r.call("template", miner=wallets(1)[0].addr.hex(), split=[], now=NOW, expect={"code": None})
    r.headers(nb[4:12], expect={"status": "invalid_header", "code": "E_VERSION", "penalised": False},
              note="the newer-version chain has grown to 8 blocks above the tip")
    r.call("ready", now=NOW, expect={"value": False}, note="more than 6 blocks ahead: the network has moved on")
    r.call("template", miner=wallets(1)[0].addr.hex(), split=[], now=NOW, expect={"code": "NOT_READY"})
    r.feed(own[:4], now=NOW)
    r.call("ready", now=NOW, expect={"value": True}, note="our tip moved: 4 blocks behind, listed again, not blocking")
    r.call("alarms", expect={"value": [{"kind": "version", "key": "version"}]})
    r.feed(own[4:8], now=NOW)
    r.call("alarms", expect={"value": []}, note="the tip has as much work as the newer-version chain: the alarm is over")
    r.call("ready", now=NOW, expect={"value": True})
    return r


# ---------------------------------------------------------------------------------------------- W: the waiting list

def _sends(p, w, n, fee=None, start=0, to=BURN, amount=1000):
    return [w.send(p, to, amount, (fee(i) if fee else p.MIN_FEE), nonce=start + i) for i in range(n)]


@scenario
def w1():
    r = Rec("W-1-an-entry-is-judged-against-the-state-and-the-same-senders-waiting-entries",
            "07 §4: the nonce continues the sequence and the balance covers all of them.", rich={"n": 3, "balance": 3_100_000})     # with the 0.01 GOOSE fee: two sends fit, the third does not
    p, ws = r.p, wallets(3, 1000)
    w = ws[0]
    r.tx(w.send(p, BURN, 30_000, p.MIN_FEE, nonce=0), expect={"status": "accepted"})
    r.tx(w.send(p, BURN, 30_000, p.MIN_FEE, nonce=1), expect={"status": "accepted"})
    r.tx(w.send(p, BURN, 60_000, p.MIN_FEE, nonce=2), expect={"status": "rejected", "code": "E_TX_FUNDS", "penalised": False})
    r.tx(w.send(p, BURN, 10, p.MIN_FEE, nonce=3), expect={"status": "rejected", "code": "E_TX_NONCE"}, note="a gap")
    r.tx(w.send(p, BURN, 10, p.MIN_FEE, nonce=2), expect={"status": "accepted"})
    r.tx(ws[1].send(p, BURN, 80_000, p.MIN_FEE, nonce=0), expect={"status": "accepted"}, note="another sender does not see them")
    r.call("offer_tx", peer="p", bytes="01" + "00" * 40, now=NOW, expect={"status": "malformed"})
    return r


@scenario
def w2():
    r = Rec("W-2-bounds-per-sender-total-and-24-hours-lowest-fee-first",
            "07 §4: this scenario sets 2 per sender and 4 in all (limits WAIT_PER_SENDER, WAIT_TXS).", rich={"n": 6},
            limits={"WAIT_PER_SENDER": 2, "WAIT_TXS": 4})
    p, ws = r.p, wallets(6, 1000)
    f = p.MIN_FEE
    a = _sends(p, ws[0], 3, fee=lambda i: f + 40 - i)
    r.tx(a[0], expect={"status": "accepted"})
    r.tx(a[1], expect={"status": "accepted"})
    r.tx(a[2], expect={"status": "limited", "code": "SENDER_FULL"})
    b = _sends(p, ws[1], 2, fee=lambda i: f + 100 + i)
    for t in b:
        r.tx(t, expect={"status": "accepted"})
    r.tx(ws[2].send(p, BURN, 5, f + 39, nonce=0), expect={"status": "too_cheap"}, note="not above the lowest fee")
    r.tx(ws[2].send(p, BURN, 5, f + 50, nonce=0), expect={"status": "accepted"}, note="above it: the lowest (a's second) goes")
    r.call("waiting_txs")
    r.call("tick", now=NOW + 86400 - 1)
    r.call("tick", now=NOW + 86400 + 1, note="gone after 24 hours")
    r.call("waiting_txs", expect={"value": []})
    return r


@scenario
def w3():
    r = Rec("W-3-same-sender-and-nonce-replaces-only-with-a-higher-fee",
            "07 §4.", rich={"n": 2})
    p, ws = r.p, wallets(2, 1000)
    f = p.MIN_FEE
    t1 = ws[0].send(p, BURN, 1000, f + 10, nonce=0)
    r.tx(t1, expect={"status": "accepted"})
    r.tx(ws[0].send(p, BURN, 2000, f + 10, nonce=0), expect={"status": "too_cheap"}, note="the same fee: no")
    r.tx(ws[0].send(p, BURN, 2000, f + 11, nonce=0), expect={"status": "accepted"}, note="a higher fee replaces it")
    r.call("waiting_txs")
    return r


@scenario
def w4():
    r = Rec("W-4-a-new-block-leaves-the-entries-of-other-senders-alone",
            "Brief W-4 and W-8: after a block, entries it held are gone and the senders it touched are judged again.",
            rich={"n": 4})
    p, ws = r.p, wallets(4, 1000)
    c = gchain.Chain(p)
    mine = _sends(p, ws[0], 2)
    for w in ws[:3]:
        for t in (mine if w is ws[0] else _sends(p, w, 2)):
            r.tx(t, expect={"status": "accepted"})
    r.block(c.extend(ws[3].addr, txs=mine), expect={"status": "accepted"})
    r.call("waiting_txs", note="the two sends of the first sender are gone, the four of the others stay")
    return r


@scenario
def w6():
    r = Rec("W-6-admin-entries-at-most-8-in-the-order-of-their-nonce-and-they-do-not-expire",
            "07 §4 and §7: this scenario sets the bound to 3 (limits WAIT_ADMIN).", rich={"n": 2}, limits={"WAIT_ADMIN": 3})
    p = r.p
    admin = gchain.admin_wallet()
    e = [admin.admin_entry(p, i, i) for i in range(4)]
    r.tx(gchain.Wallet.from_int(55).admin_entry(p, 0), expect={"code": "E_ADMIN_SIG"})
    r.tx(e[1], expect={"status": "rejected", "code": "E_ADMIN_NONCE"})
    for t in e[:3]:
        r.tx(t, expect={"status": "accepted"})
    r.tx(e[3], expect={"status": "limited", "code": "ADMIN_FULL"})
    r.call("tick", now=NOW + 30 * 86400)
    r.call("waiting_txs")
    return r


def _snap(p, t, base_height, user=1):
    return gchain.make_snapshot(p, t, base_height, [(user, bytes([user]) * 32, 0)], [(user, 5000, p.SCI_TEAM)])


@scenario
def w7():
    r = Rec("W-7-one-waiting-snapshot-the-latest-export-then-the-highest-base-height-then-the-first-seen",
            "07 §4; and a snapshot that stops passing is dropped.", rich={"n": 2})
    p, ws = r.p, wallets(2, 1000)
    c, bl = plain(p, 10, miners=ws)
    r.feed(bl)
    t = tm(bl[-1])
    s1 = _snap(p, t - 100, 3)
    r.snap(s1, expect={"status": "accepted"})
    r.snap(_snap(p, t - 200, 5), expect={"status": "dropped"}, note="an older export")
    r.snap(_snap(p, t - 100, 4), expect={"status": "accepted"}, note="same export, higher base height")
    r.snap(_snap(p, t - 100, 4, user=2), expect={"status": "dropped"}, note="same: the first seen stays")
    s4 = _snap(p, t - 50, 1)
    r.snap(s4, expect={"status": "accepted"})
    r.call("offer_snapshot", peer="p", bytes="beef", now=NOW, expect={"status": "malformed"})
    r.snap(_snap(p, NOW + 10 ** 6, 0), expect={"status": "rejected", "code": "E_SNAP_TIME"}, note="later than the node's clock")
    r.call("waiting_snapshot", expect={"value": s4.encode().hex()})
    r.block(c.extend(ws[0].addr, snapshots=[_snap(p, t, 4, user=3)]), expect={"status": "accepted"})
    r.call("waiting_snapshot", expect={"value": None}, note="the block's snapshot makes the waiting one stale")
    return r


@scenario
def f15():
    r = Rec("F-15-next-target-and-knows-two-reads-for-the-mining-part",
            "07 §2/§3 reads: the target the header chain demands of a block on a parent (02 §2.7), and whether the state the next block reads holds an address (02 §6.1).",
            rich={"n": 2})
    p, ws = r.p, wallets(3, 3000)
    c = gchain.Chain(p)
    r.call("next_target", id=p.CHAIN_ID.hex(), expect={"value": "%064x" % c.headers.next_target()},
           note="the first block: the first state's block is held")
    bl = []
    for i, t in enumerate((60, 30, 90, 20, 200, 60)):
        b = c.extend(ws[0].addr, split=[(ws[0].addr, 1)], time=c.headers.tip_time + t)
        bl.append(b)
        r.call("next_target", id=r.bid(b).hex(), expect={"value": None}, note="a block the node has not been offered: not held")
        r.block(b, expect={"status": "accepted"})
        r.call("next_target", id=r.bid(b).hex(), expect={"value": "%064x" % c.headers.next_target()},
               note="what a block on it must carry (04 §2)")
    r.call("next_target", id=("ab" * 32), expect={"value": None}, note="an id the node has never seen")
    ahead = c.extend(ws[1].addr, split=[(ws[1].addr, 1)])
    r.headers([ahead], expect={"status": "accepted"})
    r.call("next_target", id=r.bid(ahead).hex(), expect={"value": "%064x" % c.headers.next_target()},
           note="a header without its body counts: the header has passed")
    r.call("knows", addr=ws[0].addr.hex(), expect={"value": True}, note="a miner of the tip chain")
    r.call("knows", addr=ws[2].addr.hex(), expect={"value": False}, note="an address the state does not hold")
    r.call("knows", addr=wallets(1, 1000)[0].addr.hex(), expect={"value": True}, note="an address of the first state")
    r.call("knows", addr="00" * 32, expect={"value": False}, note="the burn address is no account")
    return r


@scenario
def b5():
    r = Rec("B-5-W-8-after-a-switch-the-entries-of-the-blocks-given-up-wait-again",
            "Brief B-5: entries of given-up blocks are offered again; what the new blocks hold is taken out.", rich={"n": 4})
    p, ws = r.p, wallets(4, 1000)
    a = gchain.Chain(p)
    mine = _sends(p, ws[0], 2)
    shared = _sends(p, ws[1], 1)
    a1 = a.extend(ws[3].addr, txs=mine + shared)
    a2 = a.extend(ws[3].addr)
    r.feed([a1, a2])
    b = gchain.Chain(p)
    b1 = b.extend(ws[2].addr, txs=shared, extranonce=9)
    b2 = b.extend(ws[2].addr, extranonce=9)
    b3 = b.extend(ws[2].addr, extranonce=9)
    stayed = ws[3].send(p, BURN, 1000, p.MIN_FEE, nonce=0)
    r.tx(stayed, expect={"status": "accepted"})
    r.headers([b1, b2, b3], expect={"status": "accepted"})
    for x in (b1, b2, b3):
        r.block(x)
    r.call("waiting_txs", note="the two sends of the given-up blocks wait again, the one the new chain holds does not")
    r.call("waiting_ids", expect={"value": [p.H("txid", t.core).hex() for t in [stayed] + mine]},
           note="the one that stayed first, then those that came back, in the order of the blocks given up and their place in them")
    return r


@scenario
def w1_whole_balance():
    r = Rec("W-1-a-send-of-the-whole-balance-is-taken-and-one-unit-more-is-refused",
            "07 §4 and 03 §3.1: an entry is judged against the state the next block starts from; "
            "a send may spend the whole balance (amount + fee), not one unit more.",
            rich=dict(n=1, balance=5_140_000, base=1000))
    p, w = r.p, wallets(1, 1000)[0]
    from goose3 import offer
    amount = 5_140_000 - p.MIN_FEE
    assert offer.send_cost(p, r.core.tip.state, w.addr, amount, p.MIN_FEE) == (5_140_000, True)
    r.tx(w.send(p, BURN, amount + 1, p.MIN_FEE, nonce=0), expect={"status": "rejected", "code": "E_TX_FUNDS"},
         note="one unit more than the balance")
    t = w.send(p, BURN, amount, p.MIN_FEE, nonce=0)
    r.tx(t, expect={"status": "accepted"}, note="exactly the balance: amount + fee")
    res = _template(r, expect={"code": None})
    r.block(mined(p, res["header"], res["body"]), expect={"status": "accepted"}, note="the block takes it")
    return r


# ---------------------------------------------------------------------------------------------- P: building a block

def _template(r, now=NOW, split=None, miner=None, **kw):
    m = (miner or wallets(1, 500)[0].addr)
    return r.call("template", miner=m.hex(), split=[[a.hex(), w] for a, w in (split if split is not None else [(m, 1)])], now=now, **kw)


@scenario
def p1():
    r = Rec("P-1-time-is-the-later-of-the-clock-and-the-parent-time-plus-one",
            "07 §3: and the target is the next target of the parent.", rich={"n": 2})
    c, bl = plain(r.p, 5)
    r.feed(bl)
    t = tm(bl[-1])
    for now in (t - 1000, t, t + 1, t + 7, t + 10 ** 6):
        res = _template(r, now=now, expect={"code": None})
        assert int.from_bytes(bytes.fromhex(res["header"])[42:50], "little") == max(now, t + 1)
    blk = mined(r.p, res["header"], res["body"])
    r.block(blk, now=t + 10 ** 6, expect={"status": "accepted"}, note="a block made from the template is accepted")
    return r


@scenario
def p2():
    r = Rec("P-2-the-waiting-snapshot-goes-in-if-it-passes-and-its-export-is-not-later-than-the-block-time",
            "07 §3.", rich={"n": 2})
    p, ws = r.p, wallets(2, 1000)
    c, bl = plain(p, 10, miners=ws)
    r.feed(bl)
    t = tm(bl[-1])
    _template(r, now=t + 1)
    s = _snap(p, t - 100, 3)
    r.snap(s, expect={"status": "accepted"})
    res = _template(r, now=t + 1, expect={"code": None})
    assert s.encode().hex() in res["body"]
    r.block(mined(p, res["header"], res["body"]), expect={"status": "accepted"})
    return r


@scenario
def p3():
    r = Rec("P-3-admin-entries-first-then-sends-by-fee", "07 §3.", rich={"n": 3})
    p, ws = r.p, wallets(3, 1000)
    f = p.MIN_FEE
    admin = gchain.admin_wallet()
    e = [admin.admin_entry(p, i, i) for i in range(2)]
    a = [ws[0].send(p, BURN, 1000, f + x, nonce=i) for i, x in enumerate((5, 900, 3))]
    b = [ws[1].send(p, BURN, 1000, f + 100, nonce=i) for i in range(2)]
    for t in (a[0], a[1], b[0], a[2], b[1], e[0], e[1]):
        r.tx(t, expect={"status": "accepted"})
    res = _template(r, expect={"code": None}, note="b's two (fee 100) go before a's nonce 0 (fee 5); a's nonce 1 (fee 900) cannot pass nonce 0")
    r.block(mined(p, res["header"], res["body"]), expect={"status": "accepted"})
    r.call("waiting_txs", expect={"value": []})
    return r


@scenario
def p4():
    r = Rec("P-4-more-newcomers-than-MAX_NEW_MEMBERS-is-an-error-not-a-cut-split",
            "07 §3.", rich={"n": 2})
    p = r.p
    new = [bytes([i + 1]) * 32 for i in range(p.MAX_NEW_MEMBERS + 1)]
    _template(r, split=[(a, 1) for a in new], expect={"code": "E_NEW_MEMBERS", "header": None})
    ok = _template(r, split=[(a, 1) for a in new[:p.MAX_NEW_MEMBERS]], expect={"code": None})
    r.block(mined(p, ok["header"], ok["body"]), expect={"status": "accepted"})
    _template(r, split=[(BURN, 1)], expect={"code": "E_SPLIT"})
    return r


@scenario
def p5():
    r = Rec("P-5-the-template-passes-the-library-and-its-state-root-is-the-blocks",
            "07 §3: every entry is judged again against the running view as it goes in.", rich={"n": 3})
    p, ws = r.p, wallets(3, 1000)
    for i, w in enumerate(ws):
        r.tx(w.send(p, BURN, 1000 * (i + 1), p.MIN_FEE + i, nonce=0), expect={"status": "accepted"})
    res = _template(r, expect={"code": None})
    r.block(mined(p, res["header"], res["body"]), expect={"status": "accepted"})
    r.call("waiting_txs", expect={"value": []})
    return r


# ---------------------------------------------------------------------------------------------- F-14: planted bugs

@scenario
def w6_default():
    r = Rec("W-6-the-default-bound-for-admin-entries-is-8", "07 §4: eight admin entries wait, the ninth is refused.", rich={"n": 2})
    p = r.p
    admin = gchain.admin_wallet()
    for i in range(9):
        t = admin.admin_entry(p, i, i)
        r.tx(t, expect={"status": "accepted"} if i < 8 else {"status": "limited", "code": "ADMIN_FULL"})
    return r


@scenario
def b2_batch():
    r = Rec("B-2-a-batch-of-3000-headers-is-taken-3001-is-too-many", "07 §5: the largest header sequence of one offer is 3,000.")
    r.call("offer_headers", peer="p", headers=["00"] * 3001, now=NOW, expect={"status": "malformed", "code": "TOO_MANY", "penalised": True})
    res = r.call("offer_headers", peer="p", headers=["00"] * 3000, now=NOW)
    assert res["code"] != "TOO_MANY"
    return r


@scenario
def b8_once():
    r = Rec("B-8-an-ask-that-failed-frees-the-body-and-the-same-peer-is-asked-again-only-after-a-wait-that-doubles",
            "07 §5: three peers at a time for one body; after an ask that failed (or had no answer in time) peers never "
            "asked come first, and the same peer is asked again after 10 s, 20 s, ... at most 120 s (fix round 2026-12-01).")
    c, bl = plain(r.p, 2)
    r.headers(bl[:1], peer="a")
    for q in "abcde":
        r.call("peer_connected", peer=q, outgoing=True, now=NOW)
    i = r.bid(bl[0]).hex()
    r.call("wanted", now=NOW, expect={"wanted": [[i, ["a", "b", "c"]]]})
    for q in "abc":
        r.call("asked", peer=q, id=i, now=NOW)
    r.call("wanted", now=NOW + 119, expect={"wanted": []}, note="three asks are open")
    r.call("wanted", now=NOW + 120, expect={"wanted": [[i, ["d", "e"]]]},
           note="the time for an answer passed: d and e were never asked and come first; a, b, c wait 10 s")
    for q in "de":
        r.call("asked", peer=q, id=i, now=NOW + 120)
    r.call("wanted", now=NOW + 130, expect={"wanted": [[i, ["a"]]]}, note="a's wait is over; one slot is free")
    r.call("asked", peer="a", id=i, now=NOW + 130)
    r.call("ask_failed", peer="a", id=i, now=NOW + 131)
    r.call("ask_failed", peer="d", id=i, now=NOW + 131)
    r.call("wanted", now=NOW + 131, expect={"wanted": [[i, ["b", "c"]]]}, note="two asks failed: b and c, whose waits are over")
    r.call("wanted", now=NOW + 140, expect={"wanted": [[i, ["b", "c"]]]}, note="d waits 10 s, a now 20 s")
    r.call("wanted", now=NOW + 151, expect={"wanted": [[i, ["a", "b"]]]}, note="a's wait is over too; e's ask is still open")
    return r


@scenario
def b8_held():
    r = Rec("B-8-the-body-of-a-held-block-is-not-wanted", "07 §1 and §5: the body is here, the block waits for the clock.")
    c, bl = plain(r.p, 2)
    r.feed(bl, now=tm(bl[-1]))
    now = tm(bl[-1])
    far = _future(c, 300)
    r.call("peer_connected", peer="a", outgoing=True, now=now)
    r.headers([far], now=now, expect={"status": "accepted"})
    i = r.bid(far).hex()
    r.call("wanted", now=now, expect={"wanted": [[i, ["a"]]]}, note="the header is here, the body is not")
    r.body(far, now=now, expect={"status": "held"})
    r.call("wanted", now=now + 1000, expect={"wanted": []}, note="the body is here: held for the clock, not wanted")
    return r


@scenario
def b6_lone():
    c0, bl0 = plain(sc.load_params({"net": NET, "params": FAST})[0], 4)
    r = Rec("B-6-a-lone-header-at-a-checkpoint-height-with-another-id-is-refused",
            "07 §2: the checkpoint test applies to a header that extends the tip as well.", checkpoints=[(3, c0.headers.ids[3])])
    p = r.p
    r.feed(bl0[:2])
    f, own = fork(p, c0, 2, 1, tag=5)
    r.headers(own, expect={"status": "checkpoint", "penalised": False})
    r.headers(bl0[2:3], expect={"status": "accepted"})
    return r


@scenario
def b9_equal():
    r = Rec("B-9-headers-that-fail-only-the-version-raise-the-alarm-only-with-more-work-than-the-tip",
            "07 §5 versions: equal work is no alarm, more is.")
    p2 = r.p.replace(VERSION_SCHEDULE=((0, 1), (5, 2)))
    c2, nb = plain(p2, 8)
    c, bl = plain(r.p, 6)
    r.feed(bl)
    r.headers(nb[4:6], expect={"status": "invalid_header", "code": "E_VERSION", "penalised": False}, note="two headers, as much work as the tip has above 4")
    r.call("alarms", expect={"value": []})
    r.headers(nb[4:7], expect={"status": "invalid_header", "code": "E_VERSION"})
    r.call("alarms", expect={"value": [{"kind": "version", "key": "version"}]})
    return r


@scenario
def b7_edge():
    r = Rec("B-7-a-tip-with-exactly-the-minimum-work-is-not-catching-up",
            "07 §2: catching up is the tip's work below the minimum.", min_work=16 * 3)
    c, bl = plain(r.p, 4)
    r.feed(bl[:2])
    r.call("ready", now=NOW, expect={"value": False})
    r.feed(bl[2:3])
    r.call("ready", now=NOW, expect={"value": True}, note="the work of the tip is the minimum: ready")
    return r


@scenario
def b3_limit_edge():
    r = Rec("B-3-a-fork-exactly-at-the-reorg-limit-is-taken-one-more-block-is-refused",
            "07 §2: refused if the node's work above the fork is more than REORG_LIMIT times the fork block's own work.",
            limits={"REORG_LIMIT": 3})
    c, bl = plain(r.p, 8)
    r.feed(bl[:4])
    f, own = fork(r.p, c, 1, 6, tag=2)
    r.headers(own[:4], expect={"status": "accepted"}, note="the node has 3 blocks above the fork: exactly 3 times the work of the fork block; taken")
    r.feed(bl[4:5])
    r.headers(own[4:5], expect={"status": "refused_deep"}, note="4 blocks above the fork: more than 3 times; refused")
    return r


@scenario
def b3_limit_at_the_switch():
    r = Rec("B-3-the-reorg-limit-is-judged-again-when-a-side-branch-would-become-the-best-chain",
            "07 §2: headers taken within the limit; by the time the bodies are there the node's chain has grown past it.",
            limits={"REORG_LIMIT": 3})
    c, bl = plain(r.p, 8)
    r.feed(bl[:4])
    f, own = fork(r.p, c, 1, 6, tag=4)
    r.headers(own, expect={"status": "accepted"}, note="the node has 3 above the fork: within the limit")
    r.feed(bl[4:6])
    for b in own[:5]:
        r.body(b)
    r.body(own[5], note="6 against 5, but the node has 5 above the fork now: more than 3 times")
    r.call("alarms", expect={"value": [{"kind": "reorg", "key": r.bid(bl[0]).hex()}]}, note="the operator is told; the node stays on its chain")
    assert r.lines[-1]["tip"]["height"] == 6
    return r


@scenario
def w1_signature():
    r = Rec("W-1-a-send-with-a-wrong-signature-is-refused-and-costs-points",
            "07 §4 and §5: every signature is checked once; E_TX_SIG is a fault of the sender's bytes.", rich={"n": 2})
    p, ws = r.p, wallets(2, 1000)
    r.tx(ws[0].send(p, BURN, 1000, p.MIN_FEE, nonce=0, sign=False), expect={"status": "rejected", "code": "E_TX_SIG", "penalised": True})
    r.call("waiting_txs", expect={"value": []})
    return r


@scenario
def w2_equal_fee():
    base_r = Rec("W-2-equal-fees-never-push-each-other-out", "07 §4: the newcomer must beat the fee it takes the place of.", rich={"n": 5})
    p, ws = base_r.p, wallets(5, 1000)
    f = p.MIN_FEE
    s0 = ws[0].send(p, BURN, 1000, f + 50, nonce=0)
    s1 = ws[0].send(p, BURN, 1000, f + 5, nonce=1)
    t0 = ws[1].send(p, BURN, 1000, f + 6, nonce=0)
    big, small = len(s0.encode()), len(s1.encode())
    base_r.core.close()
    shutil.rmtree(base_r.work, ignore_errors=True)
    r = Rec("W-2-equal-fees-never-push-each-other-out", "07 §4: the newcomer must beat the fee it takes the place of; this scenario "
            "sets WAIT_BYTES so that two small entries and one large fit.", rich={"n": 5}, limits={"WAIT_BYTES": 2 * big + small})
    r.tx(s0, expect={"status": "accepted"})
    r.tx(s1, expect={"status": "accepted"})
    r.tx(t0, expect={"status": "accepted"})
    r.tx(ws[2].send(p, BURN, 1000, f + 5, nonce=0), expect={"status": "too_cheap", "code": "FULL"}, note="an equal fee to the lowest: no")
    r.tx(ws[2].send(p, BURN, 1000, f + 6, nonce=0), expect={"status": "too_cheap", "code": "FULL"},
         note="it needs two places: the lowest (f+5) would go, then the next has f+6, not below its own: nothing leaves")
    r.call("waiting_txs", expect={"value": [s0.encode().hex(), s1.encode().hex(), t0.encode().hex()]})
    return r


@scenario
def w2_later_nonces_leave():
    r = Rec("W-2-an-entry-that-leaves-takes-the-same-senders-later-nonces-with-it",
            "07 §4: a full list; and an entry dropped after 24 hours takes them too.", rich={"n": 5}, limits={"WAIT_TXS": 4})
    p, ws = r.p, wallets(5, 1000)
    f = p.MIN_FEE
    a = [ws[0].send(p, BURN, 1000, f + 10 + 30 * i, nonce=i) for i in range(3)]       # nonce 0 is the cheapest
    b = ws[1].send(p, BURN, 1000, f + 500, nonce=0)
    for t in a + [b]:
        r.tx(t, expect={"status": "accepted"})
    r.tx(ws[2].send(p, BURN, 1000, f + 11, nonce=0), expect={"status": "accepted"}, note="a's nonce 0 leaves, and nonces 1 and 2 with it")
    r.call("waiting_txs", expect={"value": [b.encode().hex(), ws[2].send(p, BURN, 1000, f + 11, nonce=0).encode().hex()]})
    return r


@scenario
def w2_expiry_later_nonces():
    r = Rec("W-2-an-entry-dropped-for-its-age-takes-the-same-senders-later-nonces-with-it",
            "07 §4: 24 hours by each entry's own time; a replacement starts its own 24 hours.", rich={"n": 4})
    p, ws = r.p, wallets(4, 1000)
    f = p.MIN_FEE
    c1 = ws[0].send(p, BURN, 1000, f + 20, nonce=0)
    c2 = ws[0].send(p, BURN, 1000, f + 20, nonce=1)
    d = ws[1].send(p, BURN, 1000, f + 20, nonce=0)
    r.tx(c1, now=NOW, expect={"status": "accepted"})
    r.tx(c2, now=NOW + 20000, expect={"status": "accepted"})
    r.tx(d, now=NOW + 20000, expect={"status": "accepted"})
    r.call("tick", now=NOW + 86400 - 1, expect={"events": []})
    r.call("waiting_txs", expect={"value": [c1.encode().hex(), c2.encode().hex(), d.encode().hex()]})
    r.call("tick", now=NOW + 86400, note="c1 is 24 hours old: it goes, and c2 with it though c2 is younger")
    r.call("waiting_txs", expect={"value": [d.encode().hex()]})
    higher = ws[1].send(p, BURN, 1000, f + 30, nonce=0)
    r.tx(higher, now=NOW + 30000, expect={"status": "accepted"}, note="a replacement")
    r.call("tick", now=NOW + 20000 + 86400)
    r.call("waiting_txs", expect={"value": [higher.encode().hex()]}, note="the replacement has its own 24 hours")
    r.call("tick", now=NOW + 30000 + 86400)
    r.call("waiting_txs", expect={"value": []})
    return r


@scenario
def p3_equal_fee():
    r = Rec("P-3-sends-of-equal-fee-go-in-the-order-they-were-taken", "07 §3.", rich={"n": 4})
    p, ws = r.p, wallets(4, 1000)
    f = p.MIN_FEE
    t = [ws[i].send(p, BURN, 1000 + i, f + 10, nonce=0) for i in (2, 0, 1)]
    for x in t:
        r.tx(x, expect={"status": "accepted"})
    res = _template(r, expect={"code": None})
    body = codec.decode_body(r.p, 1, bytes.fromhex(res["body"]))
    assert [x.encode() for x in body.txs] == [x.encode() for x in t]
    r.block(mined(p, res["header"], res["body"]), expect={"status": "accepted"})
    return r


@scenario
def b5_bounds():
    r = Rec("B-5-after-a-switch-the-bounds-hold-and-the-lowest-fee-leaves-first",
            "07 §4 'After a switch': what comes back counts as taken at the switch; this scenario sets WAIT_TXS to 3.",
            rich={"n": 6, "balance": 10 ** 8}, limits={"WAIT_TXS": 3})
    p, ws = r.p, wallets(6, 1000)
    a = gchain.Chain(p)
    gone = [ws[0].send(p, BURN, 10, p.MIN_FEE + 1000 * (i + 1), nonce=i) for i in range(3)]
    r.block(a.extend(ws[5].addr, txs=gone), expect={"status": "accepted"})
    mine = [w.send(p, BURN, 10, p.MIN_FEE + 10 * (i + 1), nonce=0) for i, w in enumerate(ws[1:4])]
    for t in mine:
        r.tx(t, expect={"status": "accepted"})
    b = gchain.Chain(p)
    b1 = b.extend(ws[4].addr, extranonce=7)
    b2 = b.extend(ws[4].addr, extranonce=7)
    r.headers([b1, b2], expect={"status": "accepted"})
    r.body(b1)
    r.body(b2)
    r.call("waiting_txs", expect={"value": [g.encode().hex() for g in gone]}, note="the three of the highest fees stay, the three waiting ones with the lowest fees went")
    return r


@scenario
def w7_early():
    r = Rec("W-7-a-snapshot-later-than-the-tip-but-not-than-the-clock-is-kept-aside",
            "07 §4 'kept aside': status early, no points, no relay; judged again after every new tip; the template carries it "
            "when the block's time has caught up.", rich={"n": 2})
    p, ws = r.p, wallets(2, 1000)
    c, bl = plain(p, 10, miners=ws)
    r.feed(bl)
    t = tm(bl[-1])
    s = _snap(p, t + 30, 3)
    r.snap(s, now=t + 60, expect={"status": "early", "code": None, "penalised": False, "relay": False})
    r.snap(s, now=t + 60, expect={"status": "known"}, note="the same bytes again")
    r.snap(_snap(p, t + 10 ** 6, 3), now=t + 60, expect={"status": "rejected", "code": "E_SNAP_TIME"}, note="later than the clock")
    r.call("waiting_snapshot", expect={"value": None})
    res = _template(r, now=t + 60, expect={"code": None})
    assert s.encode().hex() in res["body"]
    r.block(c.extend(ws[0].addr, time=t + 40), now=t + 60, expect={"status": "accepted"})
    r.call("waiting_snapshot", expect={"value": s.encode().hex()}, note="the new tip is later than the export: it takes the waiting place")
    return r


@scenario
def w7_bad_address():
    r = Rec("W-7-a-snapshot-with-a-reserved-confirm-address-costs-points-one-with-bad-signers-does-not",
            "07 §5 'Penalties': E_SNAP_ADDR is for the sender to pay; signers and signatures depend on the node's state.", rich={"n": 2})
    p, ws = r.p, wallets(2, 1000)
    c, bl = plain(p, 10, miners=ws)
    r.feed(bl)
    t = tm(bl[-1])
    bad = gchain.make_snapshot(p, t - 100, 3, [(1, bytes(32), 0)], [(1, 5000, p.SCI_TEAM)])
    r.snap(bad, expect={"status": "rejected", "code": "E_SNAP_ADDR", "penalised": True})
    return r


@scenario
def t_not_ready():
    r = Rec("P-1-no-template-while-the-node-is-not-ready", "07 §3: a refused template with the code NOT_READY.", min_work=16 * 100)
    _template(r, expect={"code": "NOT_READY", "header": None, "body": None})
    return r


def write_all(outdir, only=None):
    out = []
    for f in SCENARIOS:
        r = f()
        path, data = r.save(outdir)
        out.append((path, data))
    return out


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
    sys.exit(main(sys.argv[1:]))
