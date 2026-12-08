"""States of recent blocks, state files, replay (brief ST-1 to ST-3, S-4, S-6).

In memory: the first state for ever, the tip's state and the states of the KEEP_STATES blocks below
it on the best chain (`window`), and a few states of side-branch blocks (`side`). Any other state of
a fully valid block is found from the nearest state file at or below it on its own chain, plus
`lib.apply` (full checks, always) on the blocks between."""
import logging
from collections import OrderedDict

from goose3 import statefile
from goose3.errors import BlockError, NodeFault, StateFileError

from . import lib

log = logging.getLogger("goosenode")
SIDE_STATES = 4


class States:
    def __init__(self, params, store, tree, limits, first_state):
        self.params, self.store, self.tree, self.limits = params, store, tree, limits
        self.first = first_state
        self.first_id = params.CHAIN_ID
        self.window = OrderedDict()          # block id -> state, best chain, newest last
        self.side = OrderedDict()            # block id -> state, least recently used first
        self.files = {}                      # block id -> (height, name): the listed state files
        self.bad_files = set()
        self.warnings = []

    def warn(self, text):
        self.warnings.append(text)
        del self.warnings[:-64]
        log.warning(text)

    # ------------------------------------------------------------ lookup
    def _mem(self, bid):
        if bid == self.first_id:
            return self.first
        s = self.window.get(bid)
        if s is not None:
            return s
        s = self.side.get(bid)
        if s is not None:
            self.side.move_to_end(bid)
        return s

    def remember_side(self, bid, state):
        self.side[bid] = state
        self.side.move_to_end(bid)
        while len(self.side) > SIDE_STATES:
            self.side.popitem(last=False)

    def get(self, rec):
        """The state after the fully valid block `rec` (ST-2)."""
        s = self._mem(rec.id)
        if s is not None:
            return s
        chain = []
        cur = rec
        base = None
        while True:
            base = self._mem(cur.id)
            if base is None and cur.id in self.files and cur.id not in self.bad_files:
                base = self._load_file(cur)
            if base is not None:
                break
            chain.append(cur)
            if cur.height <= self.params.GENESIS_HEIGHT:
                raise NodeFault("no state to start from")
            cur = self.tree.get(cur.parent)
            if cur is None:
                raise NodeFault("a block of the chain is missing from the store")
        if not chain:
            return base
        view = self.tree.view_of(cur)
        state = base
        for r in reversed(chain):
            state, view = self.apply(state, view, r)
        return state

    def apply(self, state, view, rec):
        """The state after `rec`, from the state after its parent and the parent's view. Full checks."""
        body = self.store.body(rec.id)
        if body is None:
            raise NodeFault("the body of a fully valid block is missing from the store")
        try:
            ns, hdr, bid = lib.apply(self.params, state, view, rec.raw + body)
        except BlockError as e:
            raise NodeFault(f"a stored block no longer applies: {e}") from None
        return ns, view.extended(rec.id, rec.time, rec.target)

    def _load_file(self, rec):
        height, name = self.files[rec.id]
        try:
            with open(self.store.state_path(name), "rb") as f:
                data = f.read()
            state, h = statefile.read_state(self.params, data, expect_root=rec.raw[146:178])
            if h != rec.height:
                raise StateFileError(6, "height")
            return state
        except (OSError, StateFileError) as e:
            self.bad_files.add(rec.id)
            self.warn(f"state file {name} is damaged and skipped: {e}")
            return None

    # ------------------------------------------------------------ the window of the best chain
    def set_tip(self, rec, state):
        self.window[rec.id] = state
        self.window.move_to_end(rec.id)
        while len(self.window) > self.limits.KEEP_STATES + 1:
            self.window.popitem(last=False)

    def rebuild_window(self, tip_rec, tip_state):
        """After a switch: the states of the tip and of the KEEP_STATES blocks below it (ST-1). One replay at most."""
        recs = [tip_rec]
        while len(recs) < self.limits.KEEP_STATES + 1 and recs[-1].height > self.params.GENESIS_HEIGHT:
            recs.append(self.tree.get(recs[-1].parent))
        new = OrderedDict()
        have = {r.id: self._mem(r.id) for r in recs}
        have[tip_rec.id] = tip_state
        # the lowest block whose state we hold, then forward
        start = next((i for i in range(len(recs) - 1, -1, -1) if have[recs[i].id] is not None), None)
        if start is None:
            start = len(recs) - 1
            have[recs[start].id] = self.get(recs[start])
        state = have[recs[start].id]
        view = self.tree.view_of(recs[start]) if start > 0 else None
        new[recs[start].id] = state
        for i in range(start - 1, -1, -1):
            r = recs[i]
            if have[r.id] is not None:
                state = have[r.id]
                view = view.extended(r.id, r.time, r.target) if view is not None else None
            else:
                state, view = self.apply(state, view, r)
            new[r.id] = state
        self.window = new

    # ------------------------------------------------------------ state files (S-4)
    def file_name(self, rec):
        return f"state-{rec.height}-{rec.id.hex()[:16]}"

    def write_file(self, rec, state):
        """Written, synced and renamed here; the caller lists it in the same transaction that makes the
        block part of the best chain, and then calls `listed`. Returns the name, or None if one exists."""
        if rec.id in self.files or rec.height % self.limits.STATE_EVERY != 0 or rec.height <= self.params.GENESIS_HEIGHT:
            return None
        name = self.file_name(rec)
        self.store.write_file_durably(name, statefile.write_state(self.params, state, rec.height))
        return name

    def listed(self, rec, name):
        self.files[rec.id] = (rec.height, name)
        self.bad_files.discard(rec.id)

    def load_listed(self):
        for bid, h, name in self.store.statefiles():
            self.files[bid] = (h, name)
