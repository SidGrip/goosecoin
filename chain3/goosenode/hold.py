"""Lists that hold what cannot be used yet, each with a bound (brief V-6, V-7, F-4).

`Orphans`: headers with an unknown parent (07 §5). At most `per_peer` for one peer and `total` in all; when full, the entry that has been in
it longest goes first. No body is kept for any of them.

`Held`: blocks from the future (07 §1): at most `max` ids; when full, the one furthest ahead goes first."""
from collections import OrderedDict


class Orphans:
    def __init__(self, per_peer, total):
        self.per_peer, self.total = per_peer, total
        self.entries = OrderedDict()       # id -> (peer, header bytes, kind, wanted parent id)
        self.count = {}                    # peer -> number of entries
        self.by_parent = {}                # parent id -> set of ids (kind "parent")

    def __len__(self):
        return len(self.entries)

    def __contains__(self, bid):
        return bid in self.entries

    def _remove(self, bid):
        peer, hb, kind, parent = self.entries.pop(bid)
        self.count[peer] -= 1
        if not self.count[peer]:
            del self.count[peer]
        if kind == "parent":
            s = self.by_parent.get(parent)
            if s is not None:
                s.discard(bid)
                if not s:
                    del self.by_parent[parent]
        return peer, hb, kind, parent

    def add(self, bid, peer, hb, kind, parent):
        """Returns True if the entry is kept (it always is: an older one makes room)."""
        if bid in self.entries:
            return False
        # per peer: the peer's own oldest entry goes first
        if self.count.get(peer, 0) >= self.per_peer:
            oldest = next(b for b, e in self.entries.items() if e[0] == peer)
            self._remove(oldest)
        while len(self.entries) >= self.total:
            self._remove(next(iter(self.entries)))
        self.entries[bid] = (peer, hb, kind, parent)
        self.count[peer] = self.count.get(peer, 0) + 1
        if kind == "parent":
            self.by_parent.setdefault(parent, set()).add(bid)
        return True

    def take_children(self, parent):
        """The entries waiting for `parent`, removed, oldest first."""
        ids = self.by_parent.get(parent)
        if not ids:
            return []
        order = [b for b in self.entries if b in ids]
        return [(b,) + self._remove(b) for b in order]

    def drop_peer_less(self, bid):
        if bid in self.entries:
            self._remove(bid)


class Held:
    def __init__(self, maximum):
        self.max = maximum
        self.times = {}                    # block id -> its time

    def __len__(self):
        return len(self.times)

    def __contains__(self, bid):
        return bid in self.times

    def add(self, bid, time):
        """Returns the id that is dropped to make room (possibly `bid` itself), or None."""
        if bid in self.times:
            return None
        self.times[bid] = time
        if len(self.times) > self.max:
            far = max(self.times, key=lambda b: (self.times[b], b))
            del self.times[far]
            return far
        return None

    def remove(self, bid):
        self.times.pop(bid, None)

    def due(self, horizon):
        """Ids whose time is at most `horizon`, earliest first."""
        return [b for b in sorted(self.times, key=lambda b: (self.times[b], b)) if self.times[b] <= horizon]
