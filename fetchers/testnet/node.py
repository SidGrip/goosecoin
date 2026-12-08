"""The test network's chain node (PROTOCOL.md §4).

One process that mines goosecoin-3-test blocks (cheap pow-test hash) at one block per BLOCK_TIME of
virtual time, includes waiting snapshots, and serves the best chain to the fetchers. Control
endpoints under /ctl/ let the harness shape the run: the split of the next blocks, admin
transactions, reorganisations, lagging views and pausing.

    python3 fetchers/testnet/node.py CONF.json
"""
import json, sys, threading, time, traceback

from common import Clock, JsonHandler, make_params, serve

from goose3 import BlockError
from goose3 import apply_block_ex
from goose3 import codec
from goose3.chain import Wallet, compute_next_state, make_body, mine
from goose3.codec import Header
from goose3.difficulty import HeaderChain
from goose3.state import state_root


class Node:
    def __init__(self, conf):
        self.conf = conf
        self.p = make_params(conf)
        self.clock = Clock.from_conf(conf["clock"])
        self.lock = threading.RLock()
        self.miner = Wallet.from_int(conf.get("miner_secret", 777)).addr
        g = self.p.genesis_state()
        self.states = [g]                       # states[i] = state after height GENESIS_HEIGHT + i
        self.headers = HeaderChain(self.p)
        self.blocks = [None]                    # block bytes per height (None for the first block)
        self.split = []                         # [(addr, weight)] for the next blocks
        self.pending_snaps = []                 # [(arrived, Snapshot)]
        self.pending_txs = []                   # [tx objects]
        self.views = {}                         # view name -> lag in blocks
        self.paused = False
        self.included = []                      # [{height, export_time, ...}]
        self.log = open(conf.get("log", "/dev/null"), "a", buffering=1)
        self.extranonce = 0

    # ------------------------------------------------------------------ chain
    @property
    def tip(self):
        return self.headers.tip_height

    def state_at(self, h):
        return self.states[h - self.p.GENESIS_HEIGHT]

    def _build(self, snapshots, txs, t):
        p = self.p
        h = self.tip + 1
        body = make_body(self.split, snapshots, txs)
        self.extranonce += 1
        hdr = Header(version=p.version_at(h), height=h, prev=self.headers.tip_id, time=t,
                     target=self.headers.next_target().to_bytes(32, "big"), miner=self.miner,
                     body_root=codec.body_root(p, body), state_root=bytes(32), extranonce=self.extranonce)
        ns = compute_next_state(p, self.state_at(self.tip), hdr, body)
        hdr = mine(p, hdr.with_(state_root=state_root(p, ns)))
        return codec.encode_block(hdr, body)

    def _accept(self, blk):
        ns, hdr, bid = apply_block_ex(self.p, self.state_at(self.tip), self.headers, blk)
        self.headers.append_header(hdr, bid)
        self.states.append(ns)
        self.blocks.append(blk)
        return hdr, ns

    def mine_one(self, use_snapshots=True):
        with self.lock:
            t = max(int(self.clock.now()), self.headers.tip_time + 1)
            h = self.tip + 1
            S = self.state_at(self.tip)
            chosen = None
            if use_snapshots:
                keep = []
                for arrived, sn in sorted(self.pending_snaps, key=lambda x: -x[1].export_time):
                    if sn.export_time <= S.sci.last_export or h - sn.base_height > self.p.SNAP_AGE_BLOCKS:
                        continue                # can never pass again on this chain: drop
                    keep.append((arrived, sn))
                    if chosen is None:
                        try:
                            self._build([sn], self.pending_txs, t)
                            chosen = sn
                        except BlockError as e:
                            self.log.write(json.dumps({"ev": "snap_fails", "h": h, "export_time": sn.export_time,
                                                       "base": sn.base_height, "code": e.code}) + "\n")
                self.pending_snaps = keep
            txs = list(self.pending_txs)
            try:
                blk = self._build([chosen] if chosen else [], txs, t)
            except BlockError as e:
                self.log.write(json.dumps({"ev": "txs_fail", "h": h, "code": e.code}) + "\n")
                txs = []
                self.pending_txs = []
                blk = self._build([chosen] if chosen else [], [], t)
            hdr, ns = self._accept(blk)
            self.pending_txs = [x for x in self.pending_txs if x not in txs]
            if chosen is not None:
                self.pending_snaps = [x for x in self.pending_snaps if x[1] is not chosen]
                rec = {"height": h, "export_time": chosen.export_time, "base_height": chosen.base_height,
                       "signers": chosen.signers, "confirms": [[u, a.hex(), w] for u, a, w in chosen.confirms],
                       "entries": [[u, m, tm] for u, m, tm in chosen.entries],
                       "file_hash": chosen.file_hash.hex(), "core_hash": _sha(chosen.core)}
                self.included.append(rec)
                self.log.write(json.dumps(dict(ev="included", **{k: rec[k] for k in
                               ("height", "export_time", "base_height", "signers", "core_hash")},
                               confirms=len(chosen.confirms), entries=len(chosen.entries))) + "\n")
            self.log.write(json.dumps({"ev": "block", "h": h, "time": t, "txs": len(txs),
                                       "snap": chosen is not None}) + "\n")
            return h

    def reorg(self, depth, extra=1, drop_snapshots=True):
        """Replace the top `depth` blocks by `depth + extra` new ones (more work, so they win)."""
        with self.lock:
            cut = self.tip - depth
            if cut < self.p.GENESIS_HEIGHT:
                raise ValueError("too deep")
            n = cut - self.p.GENESIS_HEIGHT + 1
            self.states = self.states[:n]
            self.blocks = self.blocks[:n]
            self.headers = self.headers.truncated(cut)
            self.included = [r for r in self.included if r["height"] <= cut]
            for _ in range(depth + extra):
                self.mine_one(use_snapshots=not drop_snapshots)
            self.log.write(json.dumps({"ev": "reorg", "depth": depth, "new_tip": self.tip}) + "\n")
            return self.tip

    def loop(self):
        p = self.p
        while True:
            try:
                if not self.paused:
                    # one block per BLOCK_TIME of virtual time, never ahead of the clock
                    due = self.headers.tip_time + p.BLOCK_TIME
                    if self.clock.now() >= due or self.tip == p.GENESIS_HEIGHT:
                        self.mine_one()
                        continue
            except Exception:
                traceback.print_exc()
            time.sleep(0.02)

    def view_tip(self, view):
        return max(self.p.GENESIS_HEIGHT, self.tip - self.views.get(view, 0))


def _sha(b):
    import hashlib
    return hashlib.sha3_256(b).hexdigest()


NODE = None


class H(JsonHandler):
    def r_tip(self, rest, q):
        n = NODE
        with n.lock:
            h = n.view_tip(q.get("view", ""))
            self._send(200, {"height": h, "id": n.headers.id_at(h).hex(), "time": n.headers.time_at(h)})

    def r_block(self, rest, q):
        n = NODE
        with n.lock:
            h = int(rest)
            if h <= n.p.GENESIS_HEIGHT or h > n.view_tip(q.get("view", "")):
                return self._send(404, {"error": "no block at that height"})
            self._send(200, {"height": h, "id": n.headers.id_at(h).hex(), "prev": n.headers.id_at(h - 1).hex(),
                             "hex": n.blocks[h - n.p.GENESIS_HEIGHT].hex()})

    def r_blocks(self, rest, q):
        n = NODE
        with n.lock:
            a = int(q.get("from", n.p.GENESIS_HEIGHT + 1))
            b = min(n.view_tip(q.get("view", "")), a + int(q.get("max", 200)) - 1)
            out = [{"height": h, "id": n.headers.id_at(h).hex(), "prev": n.headers.id_at(h - 1).hex(),
                    "hex": n.blocks[h - n.p.GENESIS_HEIGHT].hex()} for h in range(max(a, n.p.GENESIS_HEIGHT + 1), b + 1)]
            self._send(200, {"blocks": out})

    def r_snapshot(self, rest, q):
        n = NODE
        raw = self._body()
        try:
            obj = json.loads(raw)
            b = bytes.fromhex(obj["hex"])
        except Exception:
            b = raw
        try:
            sn = _decode_snapshot(n.p, b)
        except Exception as e:
            return self._send(400, {"error": "not a snapshot: %r" % e})
        with n.lock:
            if any(x[1].encode() == sn.encode() for x in n.pending_snaps):
                return self._send(200, {"result": "known"})
            n.pending_snaps.append((time.time(), sn))
            n.log.write(json.dumps({"ev": "snap_in", "export_time": sn.export_time, "base": sn.base_height,
                                    "signers": sn.signers, "core_hash": _sha(sn.core),
                                    "from": self.headers.get("X-Goose-From", "")}) + "\n")
        self._send(200, {"result": "waiting"})

    def r_included(self, rest, q):
        with NODE.lock:
            self._send(200, {"included": NODE.included})

    def r_users(self, rest, q):
        n = NODE
        with n.lock:
            S = n.state_at(n.tip)
            out = {}
            for uid in S.sci.sorted_ids:
                u = S.sci.user(uid)
                out[uid] = {"addr": u.addr.hex(), "since": u.since, "move_to": u.move_to.hex(),
                            "move_at": u.move_at, "milli": u.milli, "team": u.team, "at": u.at,
                            "elig": u.elig, "booked": [[u.booked[i], u.booked[i + 1]] for i in range(0, len(u.booked), 2)]}
            self._send(200, {"height": n.tip, "last_export": S.sci.last_export, "users": out})

    # control
    def c_split(self, rest, q):
        obj = json.loads(self._body())
        with NODE.lock:
            NODE.split = sorted((bytes.fromhex(a), int(w)) for a, w in obj["members"])
        self._send(200, {"ok": True})

    def c_tx(self, rest, q):
        obj = json.loads(self._body())
        from goose3.codec import _Reader, _frame_tx
        tx = _frame_tx(_Reader(bytes.fromhex(obj["hex"])))
        with NODE.lock:
            NODE.pending_txs.append(tx)
        self._send(200, {"ok": True})

    def c_reorg(self, rest, q):
        obj = json.loads(self._body())
        tip = NODE.reorg(int(obj["depth"]), int(obj.get("extra", 1)), bool(obj.get("drop_snapshots", True)))
        self._send(200, {"tip": tip})

    def c_view(self, rest, q):
        obj = json.loads(self._body())
        with NODE.lock:
            NODE.views[obj["view"]] = int(obj["lag"])
        self._send(200, {"ok": True})

    def c_pause(self, rest, q):
        obj = json.loads(self._body())
        NODE.paused = bool(obj.get("paused", True))
        self._send(200, {"ok": True})

    def c_mine(self, rest, q):
        obj = json.loads(self._body() or b"{}")
        hs = [NODE.mine_one() for _ in range(int(obj.get("n", 1)))]
        self._send(200, {"tip": hs[-1] if hs else NODE.tip})

    def c_clear_snaps(self, rest, q):
        with NODE.lock:
            NODE.pending_snaps = []
        self._send(200, {"ok": True})


def _decode_snapshot(p, b):
    """A snapshot's bytes on their own, via the science section decoder."""
    from goose3.codec import _Reader, _frame_snapshot
    r = _Reader(b)
    sn = _frame_snapshot(r)
    if r.pos != r.end:
        raise ValueError("bytes left over")
    return sn


H.routes_get = {"/tip": H.r_tip, "/block/": H.r_block, "/blocks": H.r_blocks, "/included": H.r_included,
                "/state/users": H.r_users}
H.routes_post = {"/snapshot": H.r_snapshot, "/ctl/split": H.c_split, "/ctl/tx": H.c_tx,
                 "/ctl/reorg": H.c_reorg, "/ctl/view": H.c_view, "/ctl/pause": H.c_pause,
                 "/ctl/mine": H.c_mine, "/ctl/clear_snapshots": H.c_clear_snaps}


def main():
    global NODE
    conf = json.load(open(sys.argv[1]))
    NODE = Node(conf)
    host, port = conf["listen"].split(":")
    serve(H, host, int(port))
    print("node listening on", conf["listen"], flush=True)
    NODE.loop()


if __name__ == "__main__":
    main()
