"""02 §9: the order of the checks. Two faults in one block: the code of the one that comes first in the order of 02 wins.
Every pair of a chosen set of faults is offered; the rank of a fault is the place of its code in 02 §9."""
import itertools

from .scn import Scn, reseal, unmined
from goose3 import codec, crypto
from goose3.chain import make_snapshot, make_body
from goose3.errors import REASON_CODES
from goose3.params import POOL, VAULT

# header faults: a patch of the header, then mined again
HEADER = {
    "target": ("E_TARGET", lambda S: dict(target=bytes(32))),
    "miner": ("E_MINER", lambda S: dict(miner=POOL)),
    "height": ("E_HEIGHT", lambda S: dict(height=S.height + 3)),
    "version": ("E_VERSION", lambda S: dict(version=9)),
    "time": ("E_TIME", lambda S: dict(time=S.chain.headers.tip_time)),
    "body_root": ("E_BODY_ROOT", lambda S: dict(body_root=bytes([3]) * 32)),
    "state_root": ("E_STATE_ROOT", lambda S: dict(state_root=bytes([4]) * 32)),
}
# body faults, each in a part of the body
BODY = ("split", "tx_amount", "tx_addr", "snap_addr", "new_members", "tx_nonce", "tx_funds", "tx_sig",
        "snap_time", "snap_signers", "snap_confirm", "snap_user", "snap_sig")
CODE = {"split": "E_SPLIT", "tx_amount": "E_TX_AMOUNT", "tx_fee": "E_TX_FEE", "tx_addr": "E_TX_ADDR", "tx_key": "E_TX_KEY",
        "snap_addr": "E_SNAP_ADDR", "new_members": "E_NEW_MEMBERS", "tx_nonce": "E_TX_NONCE", "tx_funds": "E_TX_FUNDS",
        "tx_sig": "E_TX_SIG", "snap_time": "E_SNAP_TIME", "snap_signers": "E_SNAP_SIGNERS", "snap_confirm": "E_SNAP_CONFIRM",
        "snap_user": "E_SNAP_USER", "snap_sig": "E_SNAP_SIG"}
for k, (c, _) in HEADER.items():
    CODE[k] = c
RANK = {c: i for i, c in enumerate(REASON_CODES)}


def gen(w, ctx, nets):
    S = Scn(w, nets["small-limits"], "order-pairs")
    S.note = "valid blocks only at the start; the pairs of faults are offered on the first block"
    p = S.p
    W = S.W
    A = "order"
    MF = p.MIN_FEE
    new = lambda i: bytes([0xB0 + i]) * 32          # noqa: E731

    def tx_for(f):
        if f == "tx_amount":
            return W[5].send(p, W[6].addr, 0, MF, nonce=0)
        if f == "tx_fee":
            return W[5].send(p, W[6].addr, 1000, 0, nonce=0)
        if f == "tx_addr":
            return W[5].send(p, VAULT, 1000, MF, nonce=0)
        if f == "tx_key":
            t = W[5].send(p, W[6].addr, 1000, MF, nonce=0)
            t.pk = W[6].pk
            t._raw = None
            return t
        if f == "tx_nonce":
            return W[7].send(p, W[6].addr, 1000, MF, nonce=9)
        if f == "tx_funds":
            return W[6].send(p, W[5].addr, 10**9, MF, nonce=0)
        if f == "tx_sig":
            t = W[1].send(p, W[6].addr, 1000, MF, nonce=2)
            t.sig = bytes([t.sig[0] ^ 1]) + t.sig[1:]
            t._raw = None
            return t

    def snapshot_for(faults):
        confirms, entries, kw = [], [], {}
        if "snap_addr" in faults:
            confirms.append((50, POOL, 0))
        if "snap_confirm" in faults:
            confirms.append((51, new(1), 2))
        if "snap_user" in faults:
            entries.append((999, 1, 1))
        if "snap_time" in faults:
            kw["export"] = 0
        if "snap_signers" in faults:
            kw["signers"] = ()
        h = S.height + 1
        sn = make_snapshot(p, kw.get("export", S.chain.headers.tip_time + p.BLOCK_TIME), h - 1, confirms, entries,
                           kw.get("signers"), keys=S.keys)
        if "snap_sig" in faults and sn.sigs:
            sn.sigs = [bytes([sn.sigs[0][0] ^ 1]) + sn.sigs[0][1:]] + sn.sigs[1:]
            sn._raw = None
        return sn

    def make(faults):
        faults = set(faults)
        txs = [tx_for(f) for f in sorted((f for f in faults if f.startswith("tx_")), key=lambda f: RANK[CODE[f]])]
        split = [(new(i), 1) for i in range(3)] if "new_members" in faults else []
        if "split" in faults:
            split = split + [(POOL, 1)]
        snaps = [snapshot_for(faults)] if any(f.startswith("snap_") for f in faults) else []
        blk = S.build(split=split, snapshots=snaps, txs=txs)
        hp = {}
        for f in faults:
            if f in HEADER:
                hp.update(HEADER[f][1](S))
        if hp:
            blk = reseal(S, blk, **hp)
        return blk
    # single faults first, then every pair
    names = list(HEADER) + list(BODY)
    for f in names:
        out = S.case(A, f"single/{f}", make([f]), f"02 §9: the fault {f} alone gives {CODE[f]}", expect=CODE[f])
    for a, b in itertools.combinations(names, 2):
        want = min((CODE[a], CODE[b]), key=lambda c: RANK[c])
        # a body root that does not match is found after the other header checks and before the body ones
        blk = make([a, b])
        S.case(A, f"pair/{a}+{b}", blk, f"02 §9: faults {a} and {b} together: the code that comes first in the order is {want}", expect=want)
    S.finish()
