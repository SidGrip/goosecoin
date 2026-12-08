"""What each operation of the vectors does, written once on top of goose3. The generator fills the "out" of
a vector with it; the runner compares it with the "out" in the file. It holds no scenario."""
import hashlib
import struct

from . import fmt
from .fmt import hx, n
from goose3 import codec, crypto, records, statefile
from goose3 import offer as goose_offer
from goose3.block import apply_block_ex
from goose3.difficulty import next_target_at
from goose3.errors import BlockError, CodecError, ParamError, PendingParent, StateFileError, UnknownParent
from goose3.hashing import H, address_of
from goose3.params import is_reserved
from goose3.pow import meets_target, pow_hash, randomx_hash, work_of_target
from goose3.state import (Account, User, ext_root, held_hash_naive, leaf_bytes, leaf_hash_naive,
                          state_root_naive, user_bytes, user_hash_naive)
from array import array


def b(s):
    return bytes.fromhex(s)


class Ctx:
    """Resolves a network name to Params (cached). `objs` maps a name to the network object."""

    def __init__(self, objs):
        self.objs = objs
        self._p = {}

    def params(self, name):
        if name not in self._p:
            self._p[name] = fmt.params_from_net(self.objs[name])
        return self._p[name]


def pairs(lst):
    return [[n(x), n(y)] for x, y in lst]


def flat(lst):
    return array("Q", [int(v) for pr in lst for v in pr])


# ---------------------------------------------------------------- primitives

def op_hash(c, i):
    return {"hash": hx(H(i["net_id"], i["kind"], b(i["data"])))}


def op_address(c, i):
    return {"addr": hx(address_of(b(i["pk"])))}


def op_addr_class(c, i):
    a = b(i["addr"])
    return {"class": "reserved" if is_reserved(a) else "plain"}


def op_wallet_keys(c, i):
    pk, _ = crypto.wallet_keys(b(i["secret"]))
    return {"pk": hx(pk), "addr": hx(address_of(pk))}


def op_mldsa_sign(c, i):
    _, sk = crypto.wallet_keys(b(i["secret"]))
    return {"sig": hx(crypto.sign(sk, b(i["msg"]), b(i["ctx"])))}


def op_mldsa_verify(c, i):
    return {"ok": crypto.verify(b(i["pk"]), b(i["msg"]), b(i["ctx"]), b(i["sig"]))}


def op_work(c, i):
    return {"work": n(work_of_target(int(i["target"], 16)))}


def op_pow(c, i):
    p = c.params(i["net"])
    hb = b(i["header"])
    h = pow_hash(p, hb, int(i["height"]) if "height" in i else None)
    return {"pow_hash": hx(h), "meets": meets_target(h, b(i["target"]), p.HEADER_FORMAT)}


def op_next_target(c, i):
    p = c.params(i["net"])
    t, tm = {}, {}
    for h, time, target in i["blocks"]:
        tm[int(h)], t[int(h)] = int(time), int(target, 16)
    return {"target": fmt.target_hex(next_target_at(p, int(i["height"]), t.__getitem__, tm.__getitem__))}


def op_net(c, i):
    return fmt.net_out(c.params(i["net"]))


def op_net_same_id(c, i):
    a, b_ = c.params(i["a"]), c.params(i["b"])
    return {"same_chain_id": a.CHAIN_ID == b_.CHAIN_ID, "same_params_hash": a.PARAMS_HASH == b_.PARAMS_HASH,
            "same_first_state_root": a.genesis_state_root == b_.genesis_state_root,
            "same_version_schedule": a.VERSION_SCHEDULE == b_.VERSION_SCHEDULE}


def op_net_bad(c, i):
    try:
        p = fmt.params_from_net(i["net"])
        p.PARAMS_HASH
    except (ParamError, StateFileError, ValueError, KeyError):
        return {"ok": False}
    return {"ok": True}


# ---------------------------------------------------------------- layouts

HEADER_FIELDS = ("version", "height", "prev", "time", "target", "miner", "body_root", "state_root", "extranonce",
                 "nonce")


def op_header(c, i):
    """`net_id` reads the bytes as a format-1 header; `net` (a network name) in the format of that network."""
    raw = b(i["bytes"])
    if "net" in i:
        p = c.params(i["net"])
        net_id, fmt_ = p.NET_ID, p.HEADER_FORMAT
    else:
        net_id, fmt_ = i["net_id"], 1
    try:
        h = codec.decode_header(raw, fmt_)
    except CodecError:
        return {"ok": False}
    out = {"ok": True, "block_id": hx(H(net_id, "block", raw))}
    for f in HEADER_FIELDS:
        v = getattr(h, f)
        out[f] = hx(v) if isinstance(v, bytes) else n(v)
    return out


def frame_single(p, tx_bytes, what):
    """A transaction or snapshot framed alone, as the only entry of an otherwise empty body."""
    if what == "tx":
        data = struct.pack("<I", 0) + b"\x01" + struct.pack("<I", 0) + struct.pack("<I", 1) + tx_bytes
    else:
        data = struct.pack("<I", 0) + b"\x01" + struct.pack("<I", 1) + tx_bytes + struct.pack("<I", 0)
    return codec.frame_body(p, 1, data)


def op_tx(c, i):
    p = c.params(i["net"])
    raw = b(i["bytes"])
    try:
        body = frame_single(p, raw, "tx")
    except CodecError:
        return {"ok": False}
    if len(body.txs) != 1 or body.txs[0].encode() != raw:
        return {"ok": False}
    t = body.txs[0]
    out = {"ok": True, "tx_hash": hx(t.tx_hash(p)), "txid": hx(t.txid(p))}
    if t.type == codec.TX_SEND:
        out.update(type="send", **{"from": hx(t.sender)}, to=hx(t.to), amount=n(t.amount), fee=n(t.fee), nonce=n(t.nonce),
                   sig=hx(t.sig))
        if t.pk is not None:
            out["pk"] = hx(t.pk)
    else:
        out.update(type="oracle_set", n=n(t.n), k=n(t.k), keys=[hx(k) for k in t.keys], sig=hx(t.sig))
    return out


def op_snapshot(c, i):
    p = c.params(i["net"])
    raw = b(i["bytes"])
    try:
        body = frame_single(p, raw, "snapshot")
    except CodecError:
        return {"ok": False}
    if len(body.snapshots) != 1 or body.snapshots[0].encode() != raw:
        return {"ok": False}
    s = body.snapshots[0]
    return {"ok": True, "ver": n(s.ver), "kind": n(s.kind), "project": n(s.project), "export_time": n(s.export_time),
            "base_height": n(s.base_height), "file_hash": hx(s.file_hash),
            "confirms": [{"user_id": n(u), "addr": hx(a), "how": n(h)} for u, a, h in s.confirms],
            "entries": [{"user_id": n(u), "milli": n(m), "team": n(t)} for u, m, t in s.entries], "signers": n(s.signers),
            "sigs": [hx(x) for x in s.sigs]}


def op_body(c, i):
    p = c.params(i["net"])
    raw = b(i["bytes"])
    try:
        body = codec.frame_body(p, int(i["version"]), raw)
    except CodecError:
        return {"ok": False, "code": "E_BODY"}
    root = hx(codec.body_root(p, body))
    try:
        codec.check_content(p, body)
    except CodecError:
        return {"ok": False, "code": "E_CANON", "body_root": root}
    return {"ok": True, "body_root": root}


def op_request(c, i):
    p = c.params(i["net"])
    try:
        r = records.decode_request(b(i["bytes"]))
    except records.RecordError:
        return {"layout_ok": False}
    ok, agree_ok = records.verify_request(p, r)
    out = {"layout_ok": True, "ver": n(r.ver), "project": n(r.project), "user_id": n(r.user_id), "addr": hx(r.addr),
           "made": n(r.made), "agreed": n(r.agreed), "sig_ok": ok, "agreement_ok": agree_ok}
    if "current_addr" in i:
        out["agreement_counts"] = records.agreement_counts(r, b(i["current_addr"]))
    return out


def op_keep(c, i):
    p = c.params(i["net"])
    try:
        k = records.decode_keep(b(i["bytes"]))
    except records.RecordError:
        return {"layout_ok": False}
    return {"layout_ok": True, "ver": n(k.ver), "project": n(k.project), "user_id": n(k.user_id), "addr": hx(k.addr),
            "made": n(k.made), "sig_ok": records.verify_keep(p, k)}


# ---------------------------------------------------------------- state

def op_state_file(c, i):
    p = c.params(i["net"])
    raw = b(i["bytes"])
    try:
        st, h = statefile.read_state(p, raw, b(i["expect_root"]) if "expect_root" in i else None)
    except StateFileError as e:
        return {"ok": False, "info": {"item": n(e.item)}}
    out = {"ok": True, "height": n(h), "root": hx(state_root_naive(p, st)), "ext_root": hx(ext_root(p, st.sci, True)),
           "leaves": [hx(leaf_hash_naive(p, a, st.accounts[a])) for a in st.sorted_keys]}
    assert statefile.write_state(p, st, h) == raw
    return out


def op_leaf(c, i):
    p = c.params(i["net"])
    a = Account()
    a.balance, a.nonce = int(i["balance"]), int(i["nonce"])
    a.vesting, a.held = flat(i["vesting"]), flat(i["held"])
    a.presence = array("Q", [int(x) for x in i["presence"]])
    addr = b(i["addr"])
    hh = held_hash_naive(p, a.held)
    lb = leaf_bytes(addr, a, hh)
    return {"held_hash": hx(hh), "leaf_bytes": hx(lb), "leaf_hash": hx(p.H("leaf", lb))}


def op_user_hash(c, i):
    p = c.params(i["net"])
    u = i["user"]
    user = User(int(u["user_id"]), b(u["addr"]), int(u["since"]), b(u["move_to"]), int(u["move_at"]), int(u["milli"]),
                int(u["team"]), int(u["at"]), int(u["elig"]), flat(u["booked"]))
    return {"bytes": hx(user_bytes(user)), "hash": hx(user_hash_naive(p, user))}


# ---------------------------------------------------------------- blocks

def offer(p, state, headers, blk, parent="known"):
    """The verdict on one offered block, as the "out" of a block vector."""
    hl = p.HEADER_LEN
    bid = hx(p.H("block", blk[:hl])) if len(blk) >= hl else None
    try:
        ns, hdr, _ = apply_block_ex(p, None if parent == "pending" else state, headers, blk,
                                    parent_invalid=(parent == "invalid"))
    except BlockError as e:
        out = {"verdict": "reject", "code": e.code, "outcome": e.outcome}
        if e.code == "E_STATE_ROOT":
            # the root the header should have carried: the state root after the block's own transition
            from goose3.chain import compute_next_state
            hdr = codec.decode_header(blk[:hl], p.HEADER_FORMAT)
            body = codec.frame_body(p, hdr.version, blk[hl:])
            out["expected_root"] = hx(state_root_naive(p, compute_next_state(p, state, hdr, body)))
    except UnknownParent:
        out = {"verdict": "unknown_parent"}
    except PendingParent:
        out = {"verdict": "pending_parent"}
    else:
        return {"verdict": "accept", "block_id": bid, "state_root": hx(state_root_naive(p, ns)),
                "state_sha3": hx(hashlib.sha3_256(statefile.write_state(p, ns, hdr.height)).digest())}
    if bid is not None:
        out["block_id"] = bid
    return out


class ChainStore:
    """The chains of a folder, applied block by block with the full check, remembering every state."""

    def __init__(self, ctx, chains):
        self.ctx, self.chains = ctx, chains      # chains: name -> (header line, [block bytes], end line)
        self.mem = {}

    def at(self, net, chain, height):
        p = self.ctx.params(net)
        if chain is None:
            return p.genesis_state(), self._headers(p, 0)
        key = (net, chain)
        if key not in self.mem:
            self.mem[key] = [(p.genesis_state(), self._headers(p, 0))]
        mem = self.mem[key]
        blocks = self.chains[chain][1]
        want = height - p.GENESIS_HEIGHT
        while len(mem) <= want:
            st, hd = mem[-1]
            blk = blocks[len(mem) - 1]
            ns, hdr, bid = apply_block_ex(p, st, hd, blk)
            hd2 = hd.copy()
            hd2.append_header(hdr, bid)
            mem.append((ns, hd2))
        return mem[want]

    @staticmethod
    def _headers(p, _):
        from goose3.difficulty import HeaderChain
        return HeaderChain(p)


def op_block(c, i, store):
    p = c.params(i["net"])
    st, hd = store.at(i["net"], i.get("chain"), int(i["height"]))
    return offer(p, st, hd, b(i["block"]), i.get("parent", "known"))


def _offer(c, i, store, what):
    p = c.params(i["net"])
    st, hd = store.at(i["net"], i.get("chain"), int(i["height"]))
    if hx(hd.tip_id) != i["tip"]:
        raise ValueError("the block of that height of the chain is not the tip named")
    try:
        if what == "tx":
            goose_offer.check_tx(p, st, hd.tip_height, b(i["bytes"]))
        else:
            goose_offer.check_snapshot(p, st, hd.tip_height, hd.tip_time, b(i["bytes"]))
    except CodecError:
        return {"verdict": "not_an_entry"}
    except BlockError as e:
        return {"verdict": "reject", "code": e.code}
    return {"verdict": "accept"}


def op_offer_tx(c, i, store):
    return _offer(c, i, store, "tx")


def op_offer_snapshot(c, i, store):
    return _offer(c, i, store, "snapshot")


STORE_OPS = {"block": op_block, "offer_tx": op_offer_tx, "offer_snapshot": op_offer_snapshot}
SIMPLE = {name[3:]: f for name, f in globals().items() if name.startswith("op_") and name[3:] not in STORE_OPS}


def op_hex(c, i):
    try:
        return {"ok": True, "bytes": hx(codec.from_hex(i["text"]))}
    except CodecError:
        return {"ok": False}


SIMPLE["hex"] = op_hex
