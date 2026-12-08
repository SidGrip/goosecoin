"""Scenarios: a chain on one network, valid blocks that are kept, and blocks that are only offered. Every offered
block becomes a vector whose verdict is whatever goose3 says; a scenario that means a particular reason code says
which, and the generator stops if the library says another."""
import hashlib

from . import ops
from .fmt import hx, n, line
from goose3 import codec, crypto, statefile
from goose3.chain import Chain, Wallet, admin_wallet, make_body, make_snapshot, mine
from goose3.codec import Body, Header, OracleSet, Send, Snapshot
from goose3.errors import BlockError
from goose3.params import MAX, POOL, VAULT, BURN
from goose3.state import state_root, state_root_naive


class Scn:
    def __init__(self, w, net, name, fresh=True):
        self.w, self.net, self.p, self.name = w, net, net.p, name
        self.chain = Chain(self.p)
        self.states = {self.p.GENESIS_HEIGHT: (self.chain.state, self.chain.headers.copy())}
        self.blocks = []
        self.counts = {}
        self.W = []
        for i, wl in enumerate(net.wallets):
            x = Wallet(wl.secret)
            x.nonce = self.chain.state.get(x.addr).nonce
            self.W.append(x)
        self.T = admin_wallet()
        self.miner = self.W[0].addr if self.W else bytes([0xAA]) * 32
        self.keys = net.oracle[1]              # [(pk, sk)] of the oracle set of the first state, in order

    # ---- the chain
    @property
    def height(self):
        return self.chain.height

    @property
    def state(self):
        return self.chain.state

    def extend(self, **kw):
        kw.setdefault("miner", self.miner)
        miner = kw.pop("miner")
        blk = self.chain.extend(miner, **kw)
        self.blocks.append(blk)
        self.states[self.chain.height] = (self.chain.state, self.chain.headers.copy())
        return blk

    def run_to(self, h, **kw):
        while self.height < h:
            self.extend(**kw)

    def build(self, **kw):
        kw.setdefault("miner", self.miner)
        miner = kw.pop("miner")
        kw.setdefault("allow_invalid", True)
        return self.chain.build(miner, **kw)

    # ---- offered blocks
    def verdict(self, blk, parent="known", at=None):
        h = self.height if at is None else at
        st, hd = self.states[h]
        return h, ops.offer(self.p, st, hd, blk, parent)

    def case(self, area, label, blk, note, expect=None, parent="known", at=None):
        """Offer `blk` on the block at height `at` (the tip by default). `expect` is "accept", a reason code,
        or "unknown_parent" / "pending_parent"."""
        h, out = self.verdict(blk, parent, at)
        if expect is not None:
            got = out.get("code") if out["verdict"] == "reject" else out["verdict"]
            if got != expect:
                import os
                if not os.environ.get("VEC_SOFT"):
                    raise AssertionError(f"{area}/{label}: wanted {expect}, got {out}")
                print("MISMATCH", area, label, "wanted", expect, "got", got, flush=True)
        k = (area, label)
        vid = f"block/{area}/{label}"
        self.w.add(f"cases/{area}.jsonl", {"id": vid, "op": "block", "in": self._in(h, blk, parent), "out": out, "note": note})
        return out

    def _in(self, h, blk, parent):
        d = {"net": self.net.name, "chain": self.name, "height": n(h), "block": hx(blk), "parent": parent}
        return d

    # ---- the chain file
    def finish(self):
        p = self.p
        rows = [{"chain": self.name, "net": self.net.name, "blocks": n(len(self.blocks)),
                 "note": self.note if hasattr(self, "note") else "valid blocks"}]
        if getattr(self, "covers", None):
            rows[0]["covers"] = self.covers
        for i, b in enumerate(self.blocks):
            rows.append({"h": n(p.GENESIS_HEIGHT + 1 + i), "block": hx(b)})
        st, hd = self.chain.state, self.chain.headers
        rows.append({"end": {"height": n(hd.tip_height), "tip": hx(hd.tip_id), "state_root": hx(state_root_naive(p, st)),
                             "state_sha3": hx(hashlib.sha3_256(statefile.write_state(p, st, hd.tip_height)).digest()),
                             "work": n(hd.work)}})
        self.w.files[f"chains/{self.name}.jsonl"] = [line(r) for r in rows]
        self.w.count_only(f"chains/{self.name}.jsonl", 1)


def forge(S, body=None, patch=None, raw_body=None, remine=True, root=None, at=None, **kw):
    """A block on the tip of S (or on the block at height `at`) that need not be valid. `patch` changes header
    fields afterwards (and mines again); `raw_body` replaces the body bytes (the header then carries `root`)."""
    h = S.height if at is None else at
    st, hd = S.states[h]
    ch = Chain(S.p, st, hd.copy())
    miner = kw.pop("miner", S.miner)
    if raw_body is None:
        blk = ch.build(miner, body=body or Body(), allow_invalid=True, **kw)
    else:
        hdr = Header(version=S.p.version_at(h + 1), height=h + 1, prev=hd.tip_id, time=hd.tip_time + S.p.BLOCK_TIME,
                     target=hd.next_target().to_bytes(32, "big"), miner=miner,
                     body_root=bytes(32) if root is None else root, state_root=bytes(32), fmt=S.p.HEADER_FORMAT)
        blk = mine(S.p, hdr).encode() + raw_body
    if patch:
        hl = S.p.HEADER_LEN
        hdr = codec.decode_header(blk[:hl], S.p.HEADER_FORMAT).with_(**patch)
        if remine and S.p.START_TARGET >> 6 <= hdr.target_int <= S.p.POW_LIMIT:
            hdr = mine(S.p, hdr)
        blk = hdr.encode() + blk[hl:]
    return blk


def unmined(S, blk, nonce=None):
    """The same block with a nonce for which the work check fails (E_POW)."""
    hl, f = S.p.HEADER_LEN, S.p.HEADER_FORMAT
    hdr = codec.decode_header(blk[:hl], f)
    t = hdr.target_int
    pre = S.p.prefix("pow-test")
    at, size = codec.nonce_span(f)
    enc = hdr.encode()
    head, tail = enc[:at], enc[at + size:]
    import struct
    pack = struct.Struct("<I" if size == 4 else "<Q").pack
    order = "little" if f == 2 else "big"
    nn = hdr.nonce if nonce is None else nonce
    while int.from_bytes(hashlib.sha3_256(pre + head + pack(nn) + tail).digest(), order) <= t:
        nn += 1
    return hdr.with_(nonce=nn).encode() + blk[hl:]


def reseal(S, blk, at=None, **patch):
    """`blk` with its header fields patched and mined again."""
    hl = S.p.HEADER_LEN
    hdr = codec.decode_header(blk[:hl], S.p.HEADER_FORMAT).with_(**patch)
    if S.p.START_TARGET >> 6 <= hdr.target_int <= S.p.POW_LIMIT:
        hdr = mine(S.p, hdr)
    return hdr.encode() + blk[hl:]
