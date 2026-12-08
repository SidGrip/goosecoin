"""02 §2 to §4: size, header, work, body size, framing, root, canon, split."""
import random
import struct

from . import prim
from .fmt import hx
from .scn import Scn, forge, reseal, unmined
from goose3 import codec
from goose3.chain import make_body
from goose3.codec import Body, Header
from goose3.params import BURN, MAX, POOL, VAULT
from goose3.state import state_root


def gen(w, ctx, nets):
    rng = random.Random(20260301)
    S = Scn(w, nets["deep"], "deep-header")
    S.note = "a few valid blocks on the deep network"
    p = S.p
    g = S.height
    send = lambda wl, to, amt, **k: wl.send(p, to, amt, k.pop("fee", p.MIN_FEE), **k)     # noqa: E731
    A = "header"
    # ---- accepted baselines, at the first block
    S.case(A, "accept/empty-block", S.build(), "02 §1: an empty block on the first block is valid", expect="accept")
    S.case(A, "accept/solo-miner-new-address", S.build(miner=bytes([0x77]) * 32), "02 §6.1: the miner is new and counts as one new member", expect="accept")
    S.case(A, "accept/time-plus-1", S.build(time=S.chain.headers.tip_time + 1), "02 §2.6: time one above the parent's is valid", expect="accept")
    S.case(A, "accept/time-max", S.build(time=2**64 - 1), "02 §10: no rule limits how far time runs ahead; 2^64 - 1 is valid", expect="accept")
    S.case(A, "accept/time-far", S.build(time=S.chain.headers.tip_time + 10**9), "02 §10: a time far ahead is valid", expect="accept")
    # ---- E_SIZE
    for ln in (0, 1, 2, 31, 32, 100, 150, 192, 193):
        S.case(A, f"E_SIZE/length-{ln}", bytes(ln), f"02 §2.1: {ln} bytes are less than a header: not a block, no id", expect="E_SIZE")
    S.case(A, "E_SIZE/random-193", rng.randbytes(193), "02 §2.1: 193 random bytes", expect="E_SIZE")
    S.case(A, "E_SIZE/header-cut-by-one", S.build()[:193], "02 §2.1: a valid block cut to 193 bytes", expect="E_SIZE")
    S.case(A, "E_SIZE/ones", b"\xff" * 100, "02 §2.1", expect="E_SIZE")
    # the first check wins: a 193 byte input is E_SIZE whatever it holds
    S.case(A, "E_BODY/length-194-empty-body", S.build()[:194], "02 §1: a block of exactly 194 bytes has an empty body, which cannot be framed; its root is not the one in the header", expect=None)
    # ---- E_TARGET: 2.2 and 2.7
    base = S.build()
    nt = S.chain.headers.next_target()
    for label, t in (("zero", 0), ("pow-limit-plus-1", p.POW_LIMIT + 1), ("max", MAX), ("above-limit-x2", min(MAX, p.POW_LIMIT * 2)),
                     ("pow-limit-plus-2", p.POW_LIMIT + 2), ("2-pow-255", 1 << 255), ("pow-limit-times-16", min(MAX, p.POW_LIMIT * 16))):
        S.case(A, "E_TARGET/2.2-" + label, reseal(S, base, target=t.to_bytes(32, "big")),
               "02 §2.2: the target must be between 1 and POW_LIMIT", expect="E_TARGET")
    assert nt == p.START_TARGET
    for label, t in (("next-plus-1", nt + 1), ("next-minus-1", nt - 1), ("half", nt // 2), ("one", 1), ("quarter", nt // 4), ("next-plus-2", nt + 2),
                     ("next-minus-2", nt - 2), ("next-over-2", (nt + 1) // 2)):
        if t == nt or t > p.POW_LIMIT:
            continue
        S.case(A, "E_TARGET/2.7-" + label, reseal(S, base, target=t.to_bytes(32, "big")),
               "02 §2.7: the target must equal next_target(P), which is START_TARGET for the first blocks", expect="E_TARGET")
    S.case(A, "E_TARGET/2.7-target-and-size-order", reseal(S, base, target=(nt + 1).to_bytes(32, "big"))[:194] + b"", "02 §2.7: a header only, a bad target is found before the body is looked at", expect="E_TARGET")
    # ---- E_MINER
    for label, m in (("burn", BURN), ("pool", POOL), ("vault", VAULT), ("reserved-3", bytes(31) + b"\x03"), ("reserved-last", bytes(31) + b"\xff")):
        S.case(A, "E_MINER/" + label, S.build(miner=m), "02 §2.3: the miner is not reserved", expect="E_MINER")
    for label, m in (("first-31-zero-not", bytes(30) + b"\x01\x00"), ("one-in-first-byte", b"\x01" + bytes(31))):
        S.case(A, "accept/miner-" + label, S.build(miner=m), "02 §2.3: an address whose first 31 bytes are not all zero is fine", expect="accept")
    # ---- E_PARENT
    for label, blk in (("empty", S.build()), ("send", S.build(txs=[send(S.W[0], S.W[6].addr, 5000)])), ("new-miner", S.build(miner=bytes([9]) * 32)),
                       ("time-far", S.build(time=2**64 - 1)), ("bad-height", reseal(S, S.build(), height=g + 5)),
                       ("bad-version", reseal(S, S.build(), version=9)), ("bad-time", reseal(S, S.build(), time=0))):
        S.case(A, "E_PARENT/" + label, blk, "02 §2: a parent known to be invalid; a header that passes 2.1 to 2.3 gets E_PARENT before any later check", parent="invalid",
               expect="E_PARENT" if label not in () else None)
    S.case(A, "E_PARENT/size-first", bytes(100), "02 §2.1 comes before the parent lookup", parent="invalid", expect="E_SIZE")
    S.case(A, "E_PARENT/target-first", reseal(S, base, target=bytes(32)), "02 §2.2 comes before the parent lookup", parent="invalid", expect="E_TARGET")
    S.case(A, "E_PARENT/miner-first", S.build(miner=POOL), "02 §2.3 comes before the parent lookup", parent="invalid", expect="E_MINER")
    # ---- unknown parent and pending parent
    S.case(A, "unknown_parent/prev-changed", reseal(S, base, prev=bytes([7]) * 32), "02 §2: the parent is not known", expect="unknown_parent")
    S.case(A, "unknown_parent/prev-zero", reseal(S, base, prev=bytes(32)), "02 §2: prev of zero bytes names no known block", expect="unknown_parent")
    S.case(A, "unknown_parent/prev-last-bit", reseal(S, base, prev=base[10:42][:-1] + bytes([base[41] ^ 1])), "02 §2: prev differs from the parent's id in one bit", expect="unknown_parent")
    S.case(A, "unknown_parent/miner-first", reseal(S, S.build(miner=POOL), prev=bytes([7]) * 32), "02 §2.3 is checked before the parent is looked up", expect="E_MINER")
    S.case(A, "pending_parent/valid", base, "02 §2: the parent's header is known and there is no state: the later checks wait", parent="pending", expect="pending_parent")
    S.case(A, "pending_parent/empty-with-send", S.build(txs=[send(S.W[0], S.W[6].addr, 5000)]), "02 §2: checks 2.4 to 5.7 run, then the block waits", parent="pending", expect="pending_parent")
    S.case(A, "pending_parent/bad-height", reseal(S, base, height=g + 3), "02 §2.4 runs without the state", parent="pending", expect="E_HEIGHT")
    S.case(A, "pending_parent/bad-time", reseal(S, base, time=S.chain.headers.tip_time), "02 §2.6 runs without the state", parent="pending", expect="E_TIME")
    S.case(A, "pending_parent/bad-pow", unmined(S, base), "02 §3.1 runs without the state", parent="pending", expect="E_POW")
    S.case(A, "pending_parent/bad-body-root", reseal(S, base, body_root=bytes(32)), "02 §4.3 runs without the state", parent="pending", expect="E_BODY_ROOT")
    S.case(A, "pending_parent/bad-amount", S.build(txs=[S.W[0].send(p, S.W[6].addr, 0, p.MIN_FEE)]), "02 §5.4 a runs without the state", parent="pending", expect="E_TX_AMOUNT")
    S.case(A, "pending_parent/wrong-funds-is-not-seen", S.build(txs=[S.W[6].send(p, S.W[0].addr, 10**9, p.MIN_FEE)]), "02 §6.4 b needs the state, so the block only waits", parent="pending", expect="pending_parent")
    S.case(A, "pending_parent/bad-state-root-not-seen", reseal(S, base, state_root=bytes([5]) * 32), "02 §7.1 needs the state", parent="pending", expect="pending_parent")
    S.case(A, "pending_parent/bad-canon", S.build(body=Body(split=[(POOL, 1)])), "02 §5.1 runs without the state", parent="pending", expect="E_SPLIT")
    # ---- E_HEIGHT
    for label, hh in (("parent-plus-2", g + 2), ("parent", g), ("parent-minus-1", g - 1), ("zero", 0), ("max", 2**64 - 1), ("parent-plus-100", g + 100),
                      ("genesis-plus-3", g + 3), ("2-pow-32", 2**32), ("one", 1)):
        S.case(A, "E_HEIGHT/" + label, reseal(S, base, height=hh), "02 §2.4: the height is the parent's plus one", expect="E_HEIGHT")
    # ---- E_VERSION on the net with a second version, and on a net with one version
    for label, v in (("0", 0), ("2", 2), ("3", 3), ("255", 255), ("65535", 65535)):
        S.case(A, "E_VERSION/one-version-net-" + label, reseal(S, base, version=v), "02 §2.5: header.version must equal version_at(height)", expect="E_VERSION")
    # ---- E_TIME
    pt = S.chain.headers.tip_time
    for label, tt in (("equal-to-parent", pt), ("parent-minus-1", pt - 1), ("zero", 0), ("one", 1), ("parent-minus-60", pt - 60), ("genesis-time", p.GENESIS_TIME)):
        S.case(A, "E_TIME/" + label, S.build(time=tt), "02 §2.6: the time is above the parent's", expect="E_TIME")
    # ---- E_POW
    for i in range(10):
        blk = S.build(extranonce=i)
        S.case(A, f"E_POW/extranonce-{i}", unmined(S, blk), "02 §3.1: be(pow_hash) <= be(target) fails", expect="E_POW")
    # ---- E_BODY_ROOT
    good = S.build(txs=[send(S.W[0], S.W[6].addr, 5000)])
    hdr = codec.decode_header(good[:194])
    for label, root in (("zero", bytes(32)), ("bit-0", bytes([hdr.body_root[0] ^ 1]) + hdr.body_root[1:]),
                        ("last-bit", hdr.body_root[:-1] + bytes([hdr.body_root[-1] ^ 128])), ("other-body", codec.body_root(p, Body())),
                        ("all-ones", b"\xff" * 32), ("state-root", hdr.state_root), ("miner", hdr.miner)):
        S.case(A, "E_BODY_ROOT/" + label, reseal(S, good, body_root=root), "02 §4.3: the body does not hash to the header's body_root", expect="E_BODY_ROOT")
    S.case(A, "E_BODY_ROOT/body-changed-after", good[:194] + good[194:-1] + bytes([good[-1] ^ 1]), "02 §4.3: one bit of the body changed after the header was made", expect=None)
    S.case(A, "E_BODY_ROOT/other-txs", reseal(S, good, body_root=codec.body_root(p, make_body(txs=[S.W[0].send(p, S.W[6].addr, 5001, p.MIN_FEE, nonce=0)]))), "02 §4.3: the root of another body", expect="E_BODY_ROOT")
    S.case(A, "E_BODY_ROOT/body-appended-byte", good + b"\x00", "02 §4.2 or §4.3: a byte after the last transaction (framing rule 4)", expect="E_BODY")
    # ---- body-level cases from the primitive bodies: framing, canon
    bodies = [(a, b, c) for a, b, c, v, nt in prim.body_cases(nets, random.Random(20260303)) if nt == "small-limits" and v == 1]
    L = Scn(w, nets["small-limits"], "limits-header")
    L.note = "the limits network, for body cases"
    LP = L.p
    A = "header"
    # ---- E_BODY_SIZE and the order
    L.case(A, "E_BODY_SIZE/over-limit-by-one", forge(L, raw_body=bytes(LP.MAX_BODY_BYTES + 1)), "02 §4.1: len(body) <= MAX_BODY_BYTES", expect="E_BODY_SIZE")
    L.case(A, "E_BODY_SIZE/over-limit-big", forge(L, raw_body=bytes(LP.MAX_BODY_BYTES + 5000)), "02 §4.1", expect="E_BODY_SIZE")
    L.case(A, "E_BODY_SIZE/over-limit-by-1000", forge(L, raw_body=bytes(LP.MAX_BODY_BYTES + 1000)), "02 §4.1", expect="E_BODY_SIZE")
    L.case(A, "E_BODY/exactly-at-limit", forge(L, raw_body=bytes(LP.MAX_BODY_BYTES)), "02 §4.1 passes at the limit; the bytes cannot be framed (sci_version 0)", expect="E_BODY")
    L.case(A, "E_BODY/limit-minus-1", forge(L, raw_body=bytes(LP.MAX_BODY_BYTES - 1)), "02 §4.1 passes; the framing fails", expect="E_BODY")
    for ln in (2 * LP.MAX_BODY_BYTES, 3 * LP.MAX_BODY_BYTES, LP.MAX_BODY_BYTES + 77):
        L.case(A, f"E_BODY_SIZE/{ln}", forge(L, raw_body=bytes(ln)), "02 §4.1", expect="E_BODY_SIZE")
    for vid, raw, note in bodies:
        res = __import__('vecgen.ops', fromlist=['x']).op_body(ctx, {"net": "small-limits", "version": "1", "bytes": hx(raw)})
        if res["ok"] is False and res["code"] == "E_BODY":
            blk = forge(L, raw_body=raw, root=bytes(32))
        else:
            blk = forge(L, raw_body=raw, root=bytes.fromhex(res["body_root"]))
        L.case("body", vid, blk, note + " (as the body of a block)")
    L.finish()
    S.finish()
