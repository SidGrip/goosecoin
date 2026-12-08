"""What is kept of side branches (07 §2 "What is kept of side branches"): the headers and bodies that are not on the
node's chain, as a bounded set. The leaf with the least chain work goes first; a leaf is a block that no kept block builds
on. Invalid blocks are not in it (their verdicts are remembered for good and each cost a proof of work). Never a block of
the best chain: only blocks that are not on it are ever added."""


class SideSet:
    def __init__(self):
        self.items = {}              # id -> [parent, work, size]  (insertion order = the order the node took them)
        self.size = 0

    def __len__(self):
        return len(self.items)

    def add(self, bid, parent, work, size):
        old = self.items.get(bid)
        if old is not None:
            self.size += size - old[2]
            old[2] = size
            return
        self.items[bid] = [parent, work, size]
        self.size += size

    def set_size(self, bid, size):
        e = self.items.get(bid)
        if e is not None:
            self.size += size - e[2]
            e[2] = size

    def remove(self, bid):
        e = self.items.pop(bid, None)
        if e is not None:
            self.size -= e[2]

    def over(self, max_blocks, max_bytes):
        return len(self.items) > max_blocks or self.size > max_bytes

    def weakest_leaf(self, skip=frozenset()):
        """The leaf with the least chain work (of equal work the one taken last), not one of `skip`; None if there is
        none."""
        parents = {e[0] for e in self.items.values()}
        best, key = None, None
        for n, (bid, e) in enumerate(self.items.items()):
            if bid in parents or bid in skip:
                continue
            k = (e[1], -n)
            if key is None or k < key:
                best, key = bid, k
        return best

    def heaviest(self):
        """The id with the most chain work (of equal work the one taken first), or None."""
        best, work = None, None
        for bid, e in self.items.items():
            if work is None or e[1] > work:
                best, work = bid, e[1]
        return best

    def work(self, bid):
        e = self.items.get(bid)
        return None if e is None else e[1]

    def chain_down(self, bid):
        """`bid` and its ancestors as far as they are kept here."""
        out = set()
        while bid in self.items and bid not in out:
            out.add(bid)
            bid = self.items[bid][0]
        return out
