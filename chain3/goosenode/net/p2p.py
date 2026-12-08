"""The /p2p/ calls (INTERFACE §2). A call that needs only the tip is answered from one value of
`core.tip` and what the server itself knows, and never waits for the core thread."""
import hashlib
import struct

from . import wire
from .calls import hexs, no_args, read_body, read_query, result_obj, run
from .jobs import BLOCKS, ENTRIES, READS
from .server import Route
from .wire import Refused

PROTO = 1


def versions_hash(params):
    """INTERFACE §2: SHA3-256("goosecoin|versions|" || u32(count) || count x (u64 height || u16 version))."""
    vs = params.VERSION_SCHEDULE
    data = b"goosecoin|versions|" + struct.pack("<I", len(vs))
    for h, v in vs:
        data += struct.pack("<QH", h, v)
    return hashlib.sha3_256(data).digest()


def info_obj(ctx):
    tip = ctx.core.tip
    v = ctx.view
    return {"ok": True, "proto": PROTO, "net_id": ctx.params.NET_ID, "chain_id": ctx.params.CHAIN_ID.hex(),
            "versions": ctx.versions.hex(), "height": str(tip.height), "tip": tip.id.hex(),
            "work": str(tip.work), "time": str(ctx.clock.now()), "ready": ctx.ready_now(v),
            "agent": ctx.agent}


def info(ctx, req):
    no_args(req)
    return 200, info_obj(ctx)


def locate(ctx, req):
    a = read_body(ctx, req, {"ids": lambda v, k: wire.hexlist(v, k, exact=32, maxitems=ctx.lim.LOCATE_IDS_MAX)})
    r = run(ctx, READS, lambda core: core.locate(a["ids"]))
    if r is None:
        raise wire.bad("ids")
    return 200, {"ok": True, "id": bytes(r[0]).hex(), "height": str(r[1])}


def headers_get(ctx, req):
    a = read_query(ctx, req, {"from": lambda v, k: wire.decimal(v, k, 19),
                              "count": lambda v, k: wire.decimal(v, k, 5, ctx.lim.HEADERS_MAX)})
    if a["count"] == 0:
        return 200, {"ok": True, "headers": []}
    hs = run(ctx, READS, lambda core: core.headers_from(a["from"], a["count"]))
    return 200, {"ok": True, "headers": [h.hex() for h in hs]}


def block_get(ctx, req):
    a = read_query(ctx, req, {"id": lambda v, k: wire.hexbytes(v, k, exact=32)})
    b = run(ctx, READS, lambda core: core.block(a["id"]))
    if b is None:
        raise Refused("not_found", "no body for that block", 404)
    return 200, {"ok": True, "block": b.hex()}


def blocks_get(ctx, req):
    a = read_query(ctx, req, {"from": lambda v, k: wire.decimal(v, k, 19),
                              "bytes": lambda v, k: wire.decimal(v, k, 8, ctx.lim.BLOCKS_BYTES_MAX)})
    if not ctx.server.room(req.addr, 2 * a["bytes"] + 4096):
        raise Refused("busy", "too many large answers are waiting", 503)
    bs = run(ctx, READS, lambda core: core.blocks_from(a["from"], max(a["bytes"], 1)))
    return 200, {"ok": True, "blocks": [b.hex() for b in bs]}


def headers_post(ctx, req):
    a = read_body(ctx, req, {"headers": lambda v, k: wire.hexlist(v, k, exact=194, maxitems=ctx.lim.HEADERS_MAX,
                                                                  minitems=1)})
    peer = ctx.peer_id(req.addr)
    res = run(ctx, BLOCKS, lambda core: core.offer_headers(peer, a["headers"], ctx.clock.now()))
    ctx.after(req.addr, res, "headers", a["headers"])
    return 200, result_obj(res, {"want": [w.hex() for w in res.want]})


def block_post(ctx, req):
    a = read_body(ctx, req, {"block": lambda v, k: wire.hexbytes(v, k, maxlen=ctx.params.MAX_BODY_BYTES + 194)})
    peer = ctx.peer_id(req.addr)
    res = run(ctx, BLOCKS, lambda core: core.offer_block(peer, a["block"], ctx.clock.now()))
    ctx.after(req.addr, res, "block", a["block"])
    return 200, result_obj(res)


def tx_post(ctx, req):
    a = read_body(ctx, req, {"tx": lambda v, k: wire.hexbytes(v, k, maxlen=ctx.lim.BODY_ENTRY // 2)})
    peer = ctx.peer_id(req.addr)
    res = run(ctx, ENTRIES, lambda core: core.offer_tx(peer, a["tx"], ctx.clock.now()))
    ctx.after(req.addr, res, "tx", a["tx"])
    return 200, result_obj(res, {"id": hexs(res.id)})


def snapshot_post(ctx, req):
    a = read_body(ctx, req, {"snapshot": lambda v, k: wire.hexbytes(v, k, maxlen=ctx.lim.BODY_ENTRY // 2)})
    peer = ctx.peer_id(req.addr)
    res = run(ctx, ENTRIES, lambda core: core.offer_snapshot(peer, a["snapshot"], ctx.clock.now()))
    ctx.after(req.addr, res, "snapshot", a["snapshot"])
    return 200, result_obj(res, {"id": hexs(res.id)})


def waiting_get(ctx, req):
    no_args(req)
    ids, snap = ctx.waiting_listing()
    return 200, {"ok": True, "txs": [i.hex() for i in ids[:ctx.lim.WAITING_MAX]], "snapshot": hexs(snap)}


def tx_get(ctx, req):
    a = read_query(ctx, req, {"id": lambda v, k: wire.hexbytes(v, k, exact=32)})
    raw = ctx.waiting_tx(a["id"])
    if raw is None:
        raise Refused("not_found", "that entry does not wait", 404)
    return 200, {"ok": True, "tx": raw.hex()}


def snapshot_get(ctx, req):
    no_args(req)
    raw = ctx.waiting_snapshot_bytes()
    return 200, {"ok": True, "snapshot": hexs(raw)}


def peers_get(ctx, req):
    no_args(req)
    return 200, {"ok": True, "peers": ctx.peers_for_answer()}


def routes(ctx):
    L = ctx.lim
    rs = [
        Route("GET", "/p2p/info", info),
        Route("POST", "/p2p/locate", locate, L.BODY_SMALL),
        Route("GET", "/p2p/headers", headers_get),
        Route("GET", "/p2p/block", block_get),
        Route("GET", "/p2p/blocks", blocks_get),
        Route("POST", "/p2p/headers", headers_post, L.BODY_MAX),
        Route("POST", "/p2p/block", block_post, L.BODY_MAX),
        Route("POST", "/p2p/tx", tx_post, L.BODY_ENTRY),
        Route("POST", "/p2p/snapshot", snapshot_post, L.BODY_ENTRY),
        Route("GET", "/p2p/waiting", waiting_get),
        Route("GET", "/p2p/tx", tx_get),
        Route("GET", "/p2p/snapshot", snapshot_get),
        Route("GET", "/p2p/peers", peers_get),
    ]
    for r in rs:
        r.check = ctx.p2p_gate          # a node that is not public answers /p2p/ to nobody
    return rs
