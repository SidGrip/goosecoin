"""Building a block (07 §3, brief P-1 to P-5).

`build_template(core, miner, split, now, extranonce)` returns a `Template`: the 186 bytes of a header that lacks only its
nonce, and the body bytes. It reads the tip and the waiting list; it does not change the chain. An entry that no longer
passes when it is tried is taken out of the waiting list (P-5). A template that the rules library refuses is a fault of
the node (NodeFault): it is never handed out. A split that the rules refuse (more newcomers than MAX_NEW_MEMBERS, a
reserved address, ...) is not a fault: the template carries the reason code in `.code` and no bytes (P-4)."""
import heapq

from goose3 import codec
from goose3.state import View, state_root

from . import lib
from .lib import BlockError, CodecError
from .waiting import SEND

U64_MAX = 2 ** 64 - 1
HEADER_NO_NONCE = 186


class Template(tuple):
    """(header_without_nonce, body); both None when `.code` says why there is none."""

    def __new__(cls, header=None, body=None, code=None, error=None):
        self = super().__new__(cls, (header, body))
        self.code, self.error = code, error
        return self

    @property
    def ok(self):
        return self.code is None


def _refused(code, error):
    return Template(None, None, code, error)


def build_template(core, miner, split, now, extranonce=0):
    p = core.params
    tip = core.tip
    if not core.ready(now):                                              # 07 §3: catching up or a version alarm: no template
        return _refused("NOT_READY", "the node is catching up or under a version alarm")
    if tip.time >= U64_MAX:                                              # P-1: a parent with time 2^64 - 1 is never built on
        return _refused("E_TIME", "the parent has time 2^64 - 1")
    time = max(int(now), tip.time + 1)                                   # P-1
    rec = core.tree.get(tip.id)
    parent = core.tree.view_of(rec)
    h = tip.height + 1
    split = sorted((bytes(a), int(w)) for a, w in split)
    hdr = codec.Header(version=p.version_at(h), height=h, prev=tip.id, time=time,
                       target=parent.next_target().to_bytes(32, "big"), miner=miner,
                       body_root=bytes(32), state_root=bytes(32), extranonce=extranonce)
    # P-4: the split and the header on their own, so that a refusal of the split is told apart from a fault
    try:
        empty = codec.Body(split, (), ())
        lib.template_state(p, tip.state, parent, hdr.with_(body_root=codec.body_root(p, empty)), empty)
    except BlockError as e:
        return _refused(e.code, f"the split or the miner is refused: {e.code}")
    except CodecError as e:
        return _refused("E_BODY", f"the split cannot be framed: {e}")

    waiting = core.waiting
    view = View(lib.next_state(p, tip.state, tip.height))               # 01 §9: S' for S in a version's first block (N-O10)
    size = len(codec.Body(split, (), ()).encode())
    snaps = []
    # P-2
    cands = []                                                           # the waiting one and the one kept aside (07 §3, §4)
    for slot in (waiting.snap, waiting.aside):
        if slot is None:
            continue
        try:
            lib.check_snapshot(p, tip.state, tip.height, time, slot[0])   # with the block's own time, against the parent's state
        except (BlockError, CodecError):
            continue
        cands.append(slot)
    if cands:
        best = max(cands, key=waiting._rank)
        snaps.append(best[1])
        size = len(codec.Body(split, snaps, ()).encode())
    txs = []
    room = {"n": p.MAX_TXS, "size": size}

    def put(e):
        """Judge `e` against the running view; True when it went in."""
        if len(txs) >= room["n"] or room["size"] + len(e.raw) > p.MAX_BODY_BYTES:
            return False
        try:
            tx = lib.check_tx(p, tip.state, tip.height, e.raw, view=view, sig_checked=True)
        except (BlockError, CodecError):
            waiting._remove(e)                                           # P-5: with the same sender's later nonces
            if e.kind == SEND:
                for n, later in sorted(waiting.by_sender.get(e.key, {}).items()):
                    if n > e.nonce:
                        waiting._remove(later)
            return None
        txs.append(tx)
        room["size"] += len(e.raw)
        return True

    for e in list(waiting.admin):                                        # P-3: admin entries in the order of their nonce
        put(e)
    queues = {}
    for e in waiting.by_seq.values():
        queues.setdefault(e.key, []).append(e)
    heap = []
    for s, q in queues.items():
        q.sort(key=lambda x: x.nonce)
        heap.append((-q[0].fee, q[0].seq, s, 0))
    heapq.heapify(heap)
    while heap and len(txs) < p.MAX_TXS:                                 # P-3: sends by fee, a sender's nonces in order
        _, _, s, i = heapq.heappop(heap)
        q = queues[s]
        if not put(q[i]):
            continue                                                     # left out or failed: the sender's later entries no longer follow
        if i + 1 < len(q):
            nxt = q[i + 1]
            heapq.heappush(heap, (-nxt.fee, nxt.seq, s, i + 1))
    body = codec.Body(split, snaps, txs)
    try:
        hdr = hdr.with_(body_root=codec.body_root(p, body))
        ns = lib.template_state(p, tip.state, parent, hdr, body)         # P-5: every check of 02 but 3.1 and 7.1
    except (BlockError, CodecError) as e:
        raise lib.NodeFaultError(f"the rules library refused a template that was built from judged entries: {e}") from None
    hdr = hdr.with_(state_root=state_root(p, ns))
    return Template(hdr.encode()[:HEADER_NO_NONCE], body.encode())
