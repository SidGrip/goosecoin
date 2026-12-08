"""Random families: seeded random chains (the simulation of the tests), written whole to chains/, and mutated
copies of their blocks sealed again, each offered with whatever verdict the library gives."""
import copy
import json
import os
import random
import struct
import sys

from . import nets as N
from .fmt import hx, n
from .scn import Scn
from goose3 import codec
from goose3.chain import mine
from goose3.codec import Body, Send

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "tests")))

FAMILIES = (
    # name, seed, parameter changes, extra keys
    ("fam-a", 11, dict(SPREAD_DAYS=2, MIN_ACCOUNTS=3, FLOOR_MILLI=100, CAP_MILLI_PER_SEC=1), {}),
    ("fam-b", 12, dict(SPREAD_DAYS=3, DAY_BLOCKS=6, WINDOW_DAYS=3, VAULT_DRIP_BLOCKS=7, HOLD_BLOCKS=13, MIN_ACCOUNTS=2, FLOOR_MILLI=50, CAP_MILLI_PER_SEC=2), {}),
    ("fam-c", 13, dict(SPREAD_DAYS=1, DAY_BLOCKS=7, WINDOW_DAYS=2, MIN_FEE=1_000, MIN_ACCOUNTS=2, FLOOR_MILLI=80, CAP_MILLI_PER_SEC=1), {}),
    ("fam-d", 14, dict(DAY_BLOCKS=5, WINDOW_DAYS=4, REBIND_BLOCKS=12, SNAP_AGE_BLOCKS=6, ORACLE_DELAY_BLOCKS=9, MIN_ACCOUNTS=2, FLOOR_MILLI=60, CAP_MILLI_PER_SEC=1), dict(admin=True)),
    ("fam-e", 15, dict(SPREAD_DAYS=254, DAY_BLOCKS=9, WINDOW_DAYS=2, EMISSION_K=500, MIN_ACCOUNTS=1, FLOOR_MILLI=30, CAP_MILLI_PER_SEC=1), {}),
)


def gen(w, ctx, nets):
    from . import cases_eco
    for name, seed, pk, extra in FAMILIES:
        cf = dict(name=name, blocks=300, seed=seed, h0=120, p=pk, cfg={}, light=True, send_p=0.04,
                  note=f"a seeded random chain (seed {seed}) of small blocks: random splits, a few sends, snapshots", **extra)
        E = cases_eco.build(w, nets, cf)
        w.seeds.append(seed)
        S = E.S
        S.covers = {k: str(v) for k, v in sorted(E.cov.items())}
        mutate(w, S, random.Random(seed * 7919))
        S.finish()


# ---------------------------------------------------------------- mutations

def _sends(b):
    return [i for i, t in enumerate(b.txs) if isinstance(t, Send)]


def _with_sig(b):
    return [i for i, t in enumerate(b.txs) if hasattr(t, "sig")]


def m_amount(b, r):
    i = _sends(b)
    if not i:
        return False
    t = b.txs[r.choice(i)]
    t.amount += 1
    t._raw = None


def m_fee(b, r):
    i = _sends(b)
    if not i:
        return False
    t = b.txs[r.choice(i)]
    t.fee += 1
    t._raw = None


def m_fee_down(b, r):
    i = _sends(b)
    if not i or b.txs[i[0]].fee == 0:
        return False
    t = b.txs[i[0]]
    t.fee -= 1
    t._raw = None


def m_nonce(b, r):
    i = _sends(b)
    if not i:
        return False
    t = b.txs[r.choice(i)]
    t.nonce += 1
    t._raw = None


def m_to(b, r):
    i = _sends(b)
    if not i:
        return False
    t = b.txs[r.choice(i)]
    t.to = t.to[:31] + bytes([t.to[31] ^ 1])
    t._raw = None


def m_txsig(b, r):
    i = _with_sig(b)
    if not i:
        return False
    t = b.txs[r.choice(i)]
    k = r.randrange(len(t.sig))
    t.sig = t.sig[:k] + bytes([t.sig[k] ^ (1 << r.randrange(8))]) + t.sig[k + 1:]
    t._raw = None


def m_tx_drop(b, r):
    if not b.txs:
        return False
    del b.txs[r.randrange(len(b.txs))]


def m_tx_dup(b, r):
    if not b.txs:
        return False
    i = r.randrange(len(b.txs))
    b.txs.insert(i, copy.deepcopy(b.txs[i]))


def m_tx_swap(b, r):
    if len(b.txs) < 2:
        return False
    i = r.randrange(len(b.txs) - 1)
    b.txs[i], b.txs[i + 1] = b.txs[i + 1], b.txs[i]


def m_split_weight(b, r):
    if not b.split:
        return False
    i = r.randrange(len(b.split))
    a, wt = b.split[i]
    b.split[i] = (a, wt + 1)


def m_split_zero(b, r):
    if not b.split:
        return False
    i = r.randrange(len(b.split))
    b.split[i] = (b.split[i][0], 0)


def m_split_drop(b, r):
    if not b.split:
        return False
    del b.split[r.randrange(len(b.split))]


def m_split_dup(b, r):
    if not b.split:
        return False
    i = r.randrange(len(b.split))
    b.split.insert(i, b.split[i])


def m_split_swap(b, r):
    if len(b.split) < 2:
        return False
    b.split[0], b.split[1] = b.split[1], b.split[0]


def m_split_addr(b, r):
    if not b.split:
        return False
    a, wt = b.split[0]
    b.split[0] = (a[:31] + bytes([a[31] ^ 1]), wt)


def _snap(b):
    return b.snapshots[0] if b.snapshots else None


def _touch(s):
    s._raw = None


def m_s_milli(b, r):
    s = _snap(b)
    if s is None or not s.entries:
        return False
    i = r.randrange(len(s.entries))
    u, m, t = s.entries[i]
    s.entries[i] = (u, m + 1, t)
    _touch(s)


def m_s_user(b, r):
    s = _snap(b)
    if s is None or not s.confirms:
        return False
    i = r.randrange(len(s.confirms))
    u, a, h = s.confirms[i]
    s.confirms[i] = (u + 1, a, h)
    _touch(s)


def m_s_how(b, r):
    s = _snap(b)
    if s is None or not s.confirms:
        return False
    i = r.randrange(len(s.confirms))
    u, a, h = s.confirms[i]
    s.confirms[i] = (u, a, (h + 1) % 3)
    _touch(s)


def m_s_export(b, r):
    s = _snap(b)
    if s is None:
        return False
    s.export_time += 1
    _touch(s)


def m_s_export_down(b, r):
    s = _snap(b)
    if s is None:
        return False
    s.export_time -= 1
    _touch(s)


def m_s_base(b, r):
    s = _snap(b)
    if s is None:
        return False
    s.base_height -= 1
    _touch(s)


def m_s_sig(b, r):
    s = _snap(b)
    if s is None or not s.sigs:
        return False
    i = r.randrange(len(s.sigs))
    g = s.sigs[i]
    k = r.randrange(len(g))
    s.sigs[i] = g[:k] + bytes([g[k] ^ (1 << r.randrange(8))]) + g[k + 1:]
    _touch(s)


def m_s_signers(b, r):
    s = _snap(b)
    if s is None:
        return False
    s.signers ^= 1 << r.randrange(3)
    _touch(s)


def m_s_drop_sig(b, r):
    s = _snap(b)
    if s is None or not s.sigs:
        return False
    s.sigs.pop()
    _touch(s)


def m_s_drop_confirm(b, r):
    s = _snap(b)
    if s is None or not s.confirms:
        return False
    del s.confirms[r.randrange(len(s.confirms))]
    _touch(s)


def m_s_dup_confirm(b, r):
    s = _snap(b)
    if s is None or not s.confirms:
        return False
    i = r.randrange(len(s.confirms))
    s.confirms.insert(i, s.confirms[i])
    _touch(s)


def m_s_swap_confirm(b, r):
    s = _snap(b)
    if s is None or len(s.confirms) < 2:
        return False
    s.confirms[0], s.confirms[1] = s.confirms[1], s.confirms[0]
    _touch(s)


def m_s_drop_entry(b, r):
    s = _snap(b)
    if s is None or not s.entries:
        return False
    del s.entries[r.randrange(len(s.entries))]
    _touch(s)


def m_s_dup_entry(b, r):
    s = _snap(b)
    if s is None or not s.entries:
        return False
    i = r.randrange(len(s.entries))
    s.entries.insert(i, s.entries[i])
    _touch(s)


def m_s_swap_entry(b, r):
    s = _snap(b)
    if s is None or len(s.entries) < 2:
        return False
    s.entries[0], s.entries[1] = s.entries[1], s.entries[0]
    _touch(s)


def m_s_file_hash(b, r):
    s = _snap(b)
    if s is None:
        return False
    s.file_hash = bytes([1]) + s.file_hash[1:]
    _touch(s)


def m_s_remove(b, r):
    if not b.snapshots:
        return False
    b.snapshots = []


MUTATORS = (m_amount, m_fee, m_fee_down, m_nonce, m_to, m_txsig, m_tx_drop, m_tx_dup, m_tx_swap, m_split_weight, m_split_zero,
            m_split_drop, m_split_dup, m_split_swap, m_split_addr, m_s_milli, m_s_user, m_s_how, m_s_export, m_s_export_down,
            m_s_base, m_s_sig, m_s_signers, m_s_drop_sig, m_s_drop_confirm, m_s_dup_confirm, m_s_swap_confirm, m_s_drop_entry,
            m_s_dup_entry, m_s_swap_entry, m_s_file_hash, m_s_remove)


def seal(S, hdr, body_bytes, root):
    from .scn import reseal
    h = hdr.with_(body_root=root)
    if S.p.START_TARGET >> 6 <= h.target_int <= S.p.POW_LIMIT:
        h = mine(S.p, h)
    return h.encode() + body_bytes


def raw_mutations(blk):
    """(label, body bytes) pairs that break the bytes of the body of `blk` itself."""
    body = blk[194:]
    out = [("cut-last-byte", body[:-1]), ("extra-byte", body + b"\x00"), ("extra-ff", body + b"\xff"),
           ("cut-half", body[:len(body) // 2]), ("first-byte-flip", bytes([body[0] ^ 1]) + body[1:])]
    nt = len(body)
    return out


def mutate(w, S, rng):
    p = S.p
    heights = sorted(S.states)
    A = "family"
    done = 0
    for h in heights[1:]:
        if h % 12:
            continue
        blk = S.blocks[h - p.GENESIS_HEIGHT - 1]
        hdr = codec.decode_header(blk[:194])
        try:
            body0 = codec.frame_body(p, hdr.version, blk[194:])
        except Exception:
            continue
        if not body0.txs and not body0.snapshots and len(body0.split) < 2:
            if h % 5:
                continue
        big = bool(body0.snapshots)
        # the size limits below were set when a snapshot carried one signature; every oracle set is 2 of 3 now
        # (01 §7.4), so the signatures past the first do not count against them
        size = len(blk) - sum(max(0, len(sn.sigs) - 1) * 2420 for sn in body0.snapshots)
        if size > 5_000:
            continue
        picks = [m for m in MUTATORS]
        rng.shuffle(picks)
        made = 0
        want = 3 if size < 2_500 else (2 if size < 4_000 else 1)
        for m in picks:
            if made >= want:
                break
            b = copy.deepcopy(body0)
            if m(b, rng) is False:
                continue
            b._sections = None
            try:
                bb = b.encode()
                root = codec.body_root(p, b)
            except Exception:
                continue
            if bb == blk[194:]:
                continue
            mb = seal(S, hdr, bb, root)
            S.case(A, f"{S.name}/h{h}/{m.__name__[2:]}", mb, f"02 §4 to §7: block {h} of {S.name} with one change ({m.__name__[2:]}), body root and work made again", at=h - 1)
            made += 1
        if not big and h % 3 == 0:
            lab, rb = rng.choice(raw_mutations(blk))
            S.case(A, f"{S.name}/h{h}/raw-{lab}", hdr.encode() + rb, f"02 §4: the bytes of the body of block {h} changed ({lab}), header left as it was", at=h - 1)
        # the same block with a changed header field, sealed again
        if True:
            opts = (("time-equal-parent", dict(time=hdr.time - S.p.BLOCK_TIME)), ("miner-flip", dict(miner=hdr.miner[:31] + bytes([hdr.miner[31] ^ 1]))),
                    ("state-root-flip", dict(state_root=hdr.state_root[:31] + bytes([hdr.state_root[31] ^ 1]))))
            for lab, patch in (opts[(h // 12) % 3],):
                nh = hdr.with_(**patch)
                if S.p.START_TARGET >> 6 <= nh.target_int <= S.p.POW_LIMIT:
                    nh = mine(S.p, nh)
                S.case(A, f"{S.name}/h{h}/header-{lab}", nh.encode() + blk[194:], f"02 §2: block {h} with the header field changed ({lab}), work made again", at=h - 1)
