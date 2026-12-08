"""The fetcher's own copy of the chain (PROTOCOL section 4): every block applied with goose3.apply_block_ex."""
from goose3 import apply_block_ex
from goose3.block import decode_block
from goose3.difficulty import HeaderChain

from .net import get_json


class ChainView:
    KEEP_STATES = 400

    def __init__(self, params, node_url, view):
        self.p = params
        self.node = node_url.rstrip("/")
        self.view = view
        self.g0 = params.GENESIS_HEIGHT
        self.hc = HeaderChain(params)
        self.states = {self.g0: params.genesis_state()}
        self.flagged = []                  # heights of blocks that hold a snapshot that took effect
        self.changed = False

    # ------------------------------------------------------------ reading
    @property
    def tip(self):
        return self.hc.tip_height

    @property
    def tip_time(self):
        return self.hc.tip_time

    def state(self, h=None):
        return self.states[self.tip if h is None else h]

    def id_at(self, h):
        if h < self.g0 or h > self.tip:
            return None
        return self.hc.id_at(h)

    def last_flagged(self):
        return self.flagged[-1] if self.flagged else None

    def flagged_above(self, h):
        return bool(self.flagged) and self.flagged[-1] > h

    def last_export(self):
        return self.state().sci.last_export

    # ------------------------------------------------------------ following the node
    def _url(self, path):
        sep = "&" if "?" in path else "?"
        return "%s%s%sview=%s" % (self.node, path, sep, self.view)

    async def sync(self):
        """Bring the copy to the node's tip for this view. Returns True if anything changed."""
        changed = False
        for _ in range(100):
            tip = await get_json(self._url("/tip"))
            if tip["id"] == self.hc.tip_id.hex() and tip["height"] == self.tip:
                return changed
            if tip["height"] > self.tip:
                blocks = (await get_json(self._url("/blocks?from=%d&max=60" % (self.tip + 1))))["blocks"]
                if blocks and blocks[0]["prev"] == self.hc.tip_id.hex():
                    for b in blocks:
                        self._apply(b)
                    changed = True
                    continue
            # a reorganisation, or a view that went back: find the last common block, cut back to it
            h = min(self.tip, tip["height"])
            while h > self.g0:
                b = await get_json(self._url("/block/%d" % h))
                if b["id"] == self.hc.id_at(h).hex():
                    break
                h -= 1
            if h < self.tip:
                self._cut(h)
                changed = True
        return changed

    def _cut(self, h):
        if h not in self.states:
            # deeper than the states kept (REORG_LIMIT allows more than KEEP_STATES): start again from the
            # first block, and the next sync applies the node's chain from there
            self.hc = HeaderChain(self.p)
            self.states = {self.g0: self.p.genesis_state()}
            self.flagged = []
            return
        self.hc = self.hc.truncated(h)
        for x in [k for k in self.states if k > h]:
            del self.states[x]
        self.flagged = [x for x in self.flagged if x <= h]

    def _apply(self, b):
        h = b["height"]
        raw = bytes.fromhex(b["hex"])
        parent = self.states[h - 1]
        ns, hdr, bid = apply_block_ex(self.p, parent, self.hc, raw)
        if bid.hex() != b["id"]:
            raise ValueError("block id differs from the node's")
        _, body = decode_block(self.p, raw)
        flag = bool(body.snapshots)                 # there is no blacklist any more (g, 2026-12-02)
        self.hc.append_header(hdr, bid)
        self.states[h] = ns
        if flag:
            self.flagged.append(h)
        old = h - self.KEEP_STATES
        if old in self.states:
            del self.states[old]

    # ------------------------------------------------------------ 08 section 9, State used
    def choose_base(self, base_step, base_depth):
        """The newest multiple of base_step that is at least base_depth below the tip, not below
        GENESIS_HEIGHT and not below the newest flagged block; None if there is none yet."""
        x = self.tip - base_depth
        if x < self.g0:
            return None
        m = x // base_step * base_step
        if m < self.g0:
            return None
        f = self.last_flagged()
        if f is not None and m < f:
            return None
        return m
