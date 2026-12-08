"""Single blocks on deep first states: many cases on one state, so that one network serves them all. Each case is a block
offered on the first block of its network; a payout day, a snapshot or an admin entry that a wrong
implementation computes differently shows in the verdict or in the state root that the block carries."""
import json
import random

from . import nets as N
from .scn import Scn
from . import ops
from .fmt import hx
from goose3 import codec, crypto
from goose3.chain import make_snapshot
from goose3.params import POOL, VAULT, params_for_test

U64 = (1 << 64) - 1
A = lambda i: bytes([0x40 + i]) + bytes([i]) * 31          # noqa: E731  an address that is in no state unless the case says so


def hole_net(w, nets, name, note, h0, accounts=None, users=(), oracle="public3", over=None, next_oracles=None, last_export=0,
             admin_nonce=0, miner=None):
    kw = dict(N.SHORT)
    kw.update(over or {})
    o = N.oracle_set(oracle)
    p = params_for_test(GENESIS_HEIGHT=h0, VERSION_SCHEDULE=((h0, 1),), **kw)
    p = p.replace(ORACLE_K=o[0], ORACLE_KEYS=tuple(pk for pk, _ in o[1]))
    first = N.first_state(p, o, accounts or {}, users, h0, next_oracles=next_oracles, last_export=last_export,
                          admin_nonce=admin_nonce)
    net = N.Net(name, p, first, o, note)
    w.text(f"nets/{name}.json", json.dumps(net.obj, sort_keys=True, indent=1) + "\n")
    nets[name] = net
    return net


def user(uid, addr, booked, since=0, milli=0, team=0, at=0, move_to=bytes(32), move_at=0):
    return N.mkuser(uid, addr, since=since, elig=booked[-1][1], booked=booked, milli=milli, team=team, at=at,
                    move_to=move_to, move_at=move_at)


def snapshot(S, confirms=(), entries=(), **kw):
    h = S.height + 1
    return make_snapshot(S.p, S.state.sci.last_export + 1, h - 1, confirms, entries, keys=S.keys, **kw)


def gen(w, ctx, nets):
    snaps(w, nets)
    all_three(w, nets)
    payouts(w, nets)
    admin_entries(w, nets)
    drip(w, nets)
    framed(w, ctx, nets)


# ---------------------------------------------------------------- snapshots: rebinding, free addresses, saturation
def snaps(w, nets):
    h0 = 100
    users = [user(1, A(1), [(72, 0)], since=72),                 # h - since is 29 at the block of height 101, 30 one block later
             user(4, A(4), [(50, 0)], since=50),                 # old enough for a confirm with how 1
             user(9, A(8), [(0, 0), (40, U64 - 5)], milli=10, team=79, at=40),
             user(5, A(5), [(40, 0)], since=40, move_at=101),     # a wait that may be left at height 101 exactly
             user(6, A(6), [(40, 0)], since=40, move_at=102)]     # one block too early at height 101
    net = hole_net(w, nets, "hole-snap", "short rules, the first block at height 101 over users that were bound 29 and 50 blocks ago, "
                   "and a user whose eligibility is 5 below 2^64 - 1", h0, {}, users)
    S = Scn(w, net, "hole-snap")
    S.note = "single blocks on the first state, and one block more"
    p = S.p
    cap = p.CAP_MILLI
    bl = lambda s: S.build(snapshots=[s])               # noqa: E731
    area = "hole"
    S.case(area, "rebind/how1-one-block-early", bl(snapshot(S, [(1, A(2), 1)])),
           "08 §4.2 e: how 1 needs h - since >= REBIND_BLOCKS; here h = 101, since = 72, so h - since = 29", expect="E_SNAP_CONFIRM")
    S.case(area, "rebind/how1-late-enough-user-4", bl(snapshot(S, [(4, A(2), 1)])),
           "08 §4.2 e: how 1 for a user bound at 50: h - since = 51 (control)", expect="accept")
    S.case(area, "free/how0-new-user-to-an-address-no-account-holds", bl(snapshot(S, [(2, A(9), 0)])),
           "08 §4.2 e: any address that is not reserved and no other user's may be linked (there is no blacklist)", expect="accept")
    S.case(area, "free/how1-move-to-an-address-no-account-holds", bl(snapshot(S, [(4, A(9), 1)])),
           "08 §4.2 e: the same for a move", expect="accept")
    S.case(area, "elig/rise-saturates-at-2-pow-64-minus-1", bl(snapshot(S, [], [(9, 10 + cap, 79)])),
           "08 §4.2 h, 08 §5: eligibility is 5 below 2^64 - 1 and the total rises by CAP_MILLI: elig + rise is capped at 2^64 - 1, not wrapped",
           expect="accept")
    S.case(area, "elig/rise-small", bl(snapshot(S, [], [(9, 10 + 1, 79)])), "08 §5: the same user with a rise of 1 (control)", expect="accept")
    S.case(area, "move-at/how0-ask-at-exactly-move-at", bl(snapshot(S, [(5, A(2), 0)])),
           "08 §4.2 e: how 0 for a user whose move_at is 101, at height 101", expect="accept")
    S.case(area, "move-at/how0-ask-one-block-before-move-at", bl(snapshot(S, [(6, A(2), 0)])),
           "08 §4.2 e: how 0 for a user whose move_at is 102, at height 101", expect="E_SNAP_CONFIRM")
    h = S.height + 1
    mk = lambda base: S.build(snapshots=[make_snapshot(p, S.state.sci.last_export + 1, base, [], [], keys=S.keys)])   # noqa: E731
    S.case(area, "base/equal-to-h", mk(h), "08 §4.2 c: base_height = h is not below h", expect="E_SNAP_TIME")
    S.case(area, "base/h-minus-1", mk(h - 1), "08 §4.2 c: base_height = h - 1", expect="accept")
    S.case(area, "base/oldest-allowed", mk(h - p.SNAP_AGE_BLOCKS), "08 §4.2 c: h - base_height = SNAP_AGE_BLOCKS", expect="accept")
    S.case(area, "base/one-too-old", mk(h - p.SNAP_AGE_BLOCKS - 1), "08 §4.2 c: h - base_height = SNAP_AGE_BLOCKS + 1", expect="E_SNAP_TIME")
    S.extend()
    S.case(area, "rebind/how1-exactly-at-rebind", bl(snapshot(S, [(1, A(2), 1)])),
           "08 §4.2 e: one block later h - since = 30 = REBIND_BLOCKS", expect="accept")
    S.finish()


def all_three(w, nets):
    S = Scn(w, nets["short"], "hole-three")
    S.note = "the 2-of-3 oracle set, all three of which sign"
    area = "hole"
    for label, pos in (("last-signature-3-of-3", 2), ("first-signature-3-of-3", 0), ("middle-signature-3-of-3", 1)):
        s = snapshot(S)
        assert s.signers == 0b111
        s.sigs[pos] = bytes(len(s.sigs[pos]))
        s._raw = None
        S.case(area, "E_SNAP_SIG/" + label, S.build(snapshots=[s]),
               f"08 §4.2 d, 08 §3.2: all 3 bits of signers are set and the signature at position {pos} is broken; every signer counts, not only the first k",
               expect="E_SNAP_SIG")
    S.case(area, "accept/all-three-sign", S.build(snapshots=[snapshot(S)]), "08 §4.2 d: all 3 sign (control)", expect="accept")
    S.finish()


# ---------------------------------------------------------------- payout days
def payout_users(p, extra=()):
    return [user(1, A(1), [(0, 0), (89, 1000), (90, 2000), (100, 4000)]),
            user(2, A(2), [(0, 0), (100, 1000)])] + list(extra)


def payouts(w, nets):
    h0 = 109
    base = dict(N.SHORT)
    p0 = params_for_test(**base)
    floor = p0.FLOOR_MILLI
    extra = [user(3, A(3), [(0, 0), (100, floor)]),                             # a gain of exactly FLOOR_MILLI
             user(4, A(4), [(95, 500), (100, 1500)], since=95),                 # the earliest booking is above the boundary and has elig > 0
             user(5, A(5), [(0, 0), (100, 5000)])]
    accs = {POOL: N.acc(10 ** 6), VAULT: N.acc(10 ** 6)}
    net = hole_net(w, nets, "hole-payout", "short rules over a payout day (the first block is height 110): five users with gains, "
                   "one of exactly FLOOR_MILLI, one whose first booking is above the boundary", h0, accs, payout_users(p0, extra))
    S = Scn(w, net, "hole-payout")
    S.note = "the payout day at the first block"
    S.case("hole", "payout/five-users", S.build(), "03 §2.3, §2.4, 08 §6: the payout day of height 110", expect="accept")
    S.case("hole", "payout/five-users-with-split", S.build(split=[(A(6), 1)]), "03 §4.1: the same payout day with a member in the split", expect="accept")
    S.finish()
    # a pool so small that every share is 0
    net = hole_net(w, nets, "hole-payout-tiny-pool", "as hole-payout with a pool of 1 coin and two users: every share rounds to 0",
                   h0, {POOL: N.acc(1), VAULT: N.acc(10 ** 6)}, payout_users(p0, extra[:1])[:2])
    S = Scn(w, net, "hole-payout-tiny-pool")
    S.note = "the payout day over a pool of 1"
    S.case("hole", "payout/pool-of-1-every-share-0", S.build(), "03 §2.4, §4.4: no one is paid, and the coin stays in the pool", expect="accept")
    S.finish()
    # three equal gains over a pool of 2: every share is 0, so nothing leaves the pool
    net = hole_net(w, nets, "hole-payout-no-share", "as hole-payout with a pool of 2 coins and three users with equal gains: every share is 0",
                   h0, {POOL: N.acc(2), VAULT: N.acc(10 ** 6)}, [user(i, A(i), [(0, 0), (100, floor)]) for i in (1, 2, 3)])
    S = Scn(w, net, "hole-payout-no-share")
    S.note = "the payout day over a pool of 2 and three equal gains"
    S.case("hole", "payout/pool-of-2-no-share-left", S.build(),
           "03 §2.4: gains exist but no share is left, so there is no pool payout: the 2 coins stay in the pool (it only gains what the block itself adds)",
           expect="accept")
    S.finish()
    # shares as products above 2^64
    wide = dict(MAX_SUPPLY=1 << 56)
    net = hole_net(w, nets, "hole-payout-wide", "as hole-payout with MAX_SUPPLY 2^56 and a pool of 2^55, so that budget * gain needs more than 64 bits",
                   h0, {POOL: N.acc(1 << 55), VAULT: N.acc(1)}, payout_users(p0), over=wide)
    S = Scn(w, net, "hole-payout-wide")
    S.note = "the payout day over a pool of 2^55"
    S.case("hole", "payout/pool-2-pow-55", S.build(), "03 §2.4: share = budget * gain // total in whole numbers of any size", expect="accept")
    S.finish()
    # CAP_MILLI near 2^63: the total of gains above 2^64
    cps = (1 << 32) - 1
    bt = ((1 << 63) - 1) // (cps * 20)
    pc = params_for_test(**dict(base, CAP_MILLI_PER_SEC=cps, BLOCK_TIME=bt))
    cap = pc.CAP_MILLI
    us = [user(i, A(i), [(0, 0), (100, cap)]) for i in range(1, 5)]
    net = hole_net(w, nets, "hole-payout-cap", "as hole-payout with CAP_MILLI just below 2^63 and four users each with a gain of CAP_MILLI, so that "
                   "the total of the gains is above 2^64", h0, {POOL: N.acc(10 ** 6), VAULT: N.acc(10 ** 6)}, us,
                   over=dict(CAP_MILLI_PER_SEC=cps, BLOCK_TIME=bt))
    S = Scn(w, net, "hole-payout-cap")
    S.note = "the payout day with gains of CAP_MILLI"
    S.case("hole", "payout/four-gains-of-cap-milli", S.build(), "03 §2.3: the total of the gains is a number of any size", expect="accept")
    S.finish()


# ---------------------------------------------------------------- admin entries
def admin_entries(w, nets):
    h0 = 100
    users = [user(1, A(1), [(0, 0)], move_to=A(9), move_at=110), user(2, A(8), [(0, 0)])]
    net = hole_net(w, nets, "hole-admin", "short rules, the first block at height 101, a user with a move waiting to an address that no account holds, "
                   "and a user paid at an address that no account holds", h0, {}, users)
    S = Scn(w, net, "hole-admin")
    S.note = "admin entries on the first state"
    p = S.p
    area = "hole"
    ks = sorted(crypto.wallet_keys(bytes(31) + bytes([120 + i]))[0] for i in range(4))
    S.case(area, "oracle-set/two-entries-in-one-block", S.build(txs=[S.T.oracle_set(p, 0, 2, ks[:3]), S.T.oracle_set(p, 1, 2, ks[1:])]),
           "02 §6.7, 03 §3.5: two oracle set entries in one block; the later one is the one that waits", expect="accept")
    S.case(area, "oracle-set/one-entry", S.build(txs=[S.T.oracle_set(p, 0, 2, ks[:3])]), "03 §3.5: one entry (control)", expect="accept")
    S.finish()


# ---------------------------------------------------------------- a vault drip with a long drip
def drip(w, nets):
    h0 = 3000
    over = dict(VAULT_DRIP_BLOCKS=4000, HOLD_BLOCKS=4000, MAX_SUPPLY=1 << 56)
    accs = {A(6): N.acc(held=[(1 << 55, h0 + 1 - 517)]), A(7): N.acc(1 << 55)}
    net = hole_net(w, nets, "hole-drip", "short rules with VAULT_DRIP_BLOCKS = HOLD_BLOCKS = 4000 and MAX_SUPPLY 2^56: a tranche of 2^55 that "
                   "dripped for 517 blocks, so that size * (blocks + 1) needs more than 64 bits", h0, accs, over=over)
    S = Scn(w, net, "hole-drip")
    S.note = "a block in the middle of a long drip"
    S.case("hole", "drip/tranche-2-pow-55-mid-drip", S.build(), "03 §4.8: due = size * (k + 1) // VAULT_DRIP_BLOCKS in whole numbers of any size", expect="accept")
    S.finish()


def framed(w, ctx, nets):
    """Entries that frame (the "tx" and "snapshot" vector says ok) and that a block refuses: ok of those two ops is the framing of
    01 §8 and of 08 §3.2 only, and the content rules of 02 §5 and §6 are those of the block vectors."""
    S = Scn(w, nets["short"], "framed")
    S.note = "entries that frame and are refused by content"
    rng = random.Random(20260301)
    p = S.p
    a1, a2 = N.wallet(1), N.wallet(2)
    sig = lambda: rng.randbytes(crypto.SIG_BYTES)                                 # noqa: E731

    def okeys():
        """Three sorted random keys for a canonical 2-of-3 set: the first from the shared generator, where the
        one key of the old 1-key set came from, and two from a generator of their own, so that every draw
        after them (and so every other vector here) stays the same."""
        extra = random.Random(20260301 + 1)
        return sorted([rng.randbytes(1312), extra.randbytes(1312), extra.randbytes(1312)])
    items = [
        ("send-from-account-that-does-not-exist-random-signature", "tx", codec.Send(a1.addr, a2.addr, 5, 10_000, 0, a1.pk, sig()), "02 §6.4 b"),
        ("send-wrong-nonce-random-signature", "tx", codec.Send(a2.addr, a1.addr, 5, 10_000, 3, None, sig()), "02 §6.4"),
        ("send-from-a-reserved-address-nonce-1", "tx", codec.Send(VAULT, a2.addr, 5, 10_000, 1, None, sig()), "02 §5.4"),
        ("oracle-set-random-signature", "tx", codec.OracleSet(0, 2, okeys(), sig()), "02 §6.7"),
        ("snapshot-random-signatures", "snapshot", codec.Snapshot(S.chain.headers.tip_time + 1, 0, [], [], 0b11, [sig(), sig()]), "08 §4.2"),
    ]
    deep = Scn(w, nets["deep"], "framed-deep")
    deep.note = "entries that frame and are refused for their signature, on the deep network"
    W0 = deep.W[0]
    items_deep = [
        ("send-funded-sender-random-signature", "tx", codec.Send(W0.addr, a2.addr, 5, 10_000, 0, W0.pk, sig()), "02 §6.4 c"),
    ]
    for scn, its in ((S, items), (deep, items_deep)):
        for nm, what, obj, where in its:
            raw = obj.encode()
            inp = {"net": scn.net.name, "bytes": hx(raw)}
            out = ops.SIMPLE[what](ctx, inp)
            assert out["ok"], nm
            blk = scn.build(txs=[obj]) if what == "tx" else scn.build(snapshots=[obj])
            o = scn.case("framed", nm, blk, f"{where}: the entry frames (see vector {what}/framed-{nm}, ok true) and the block that holds it is refused", expect=None)
            assert o["verdict"] == "reject", (nm, o)
            w.add("prim/layout.jsonl", {"id": f"{what}/framed-{nm}", "op": what, "in": inp, "out": out,
                                        "note": f"01 §8: the entry frames, so ok is true; its content is refused by {where} (see block/framed/{nm}: {o['code']})"})
    deep.finish()
    S.finish()
