"""The peers a node knows, their points, and whom to ask (brief: "Peers and sync").

At most PEERS_OUT peers are asked (outgoing). The ones the operator named come first and are
always kept; the rest are filled up from `peers` answers. A peer that fails PEER_FAILS times in a
row or reaches PEER_POINTS points is replaced. The last operator-named peer is never dropped for
being slow or unreachable, only for being on another chain."""
import collections
import random
import threading

from . import wire

DAY = 24 * 3600


class Peer:
    __slots__ = ("url", "scheme", "host", "port", "named", "ip", "fails", "points", "last_ok", "info",
                 "next_poll", "busy", "news", "news_bytes", "other_chain", "connected", "first_seen",
                 "asked_bad", "last_seen_mono", "empty")

    def __init__(self, url, named, parsed, now):
        self.url, self.named = url, named
        self.scheme, self.host, self.port = parsed
        self.ip = None
        self.fails = 0
        self.points = 0
        self.last_ok = None
        self.info = None
        self.next_poll = now
        self.busy = False
        self.news = collections.deque()
        self.news_bytes = 0
        self.other_chain = False
        self.connected = False          # told to the core with peer_connected
        self.first_seen = now
        self.asked_bad = 0
        self.last_seen_mono = None
        self.empty = 0                  # polls in a row that claimed more work and gave no headers for it

    def public_only(self, allow_private):
        """Learned addresses must resolve to a public address; named ones are the operator's."""
        return not self.named and not allow_private


class Peers:
    def __init__(self, limits, clock, allow_private=False, rng=None):
        self.lim, self.clock, self.allow_private = limits, clock, allow_private
        self.rng = rng or random.Random()
        self._lock = threading.Lock()
        self.known = {}                 # url -> Peer, every one we may try (bounded)
        self.active = []                # urls, at most PEERS_OUT, the ones asked
        self.removed = collections.OrderedDict()   # urls dropped, so that they are not learned again at once

    # ------------------------------------------------------------ adding
    def add_named(self, url):
        parsed = wire.peer_address(url)
        if parsed is None:
            raise ValueError(f"not a peer address: {url!r}")
        with self._lock:
            p = self.known.get(url)
            if p is None:
                p = Peer(url, True, parsed, self.clock.mono())
                self.known[url] = p
            else:
                p.named = True
            self._fill()
            return p

    def learn(self, url):
        """From a `peers` answer. Returns True if it is a new candidate."""
        parsed = wire.peer_address(url)
        if parsed is None:
            return False
        with self._lock:
            if url in self.known or url in self.removed:
                return False
            if len(self.known) >= self.lim.PEERS_KNOWN:
                victim = next((u for u, q in self.known.items() if not q.named and u not in self.active), None)
                if victim is None:
                    return False
                del self.known[victim]
            self.known[url] = Peer(url, False, parsed, self.clock.mono())
            self._fill()
            return True

    def _fill(self):
        """With the lock held: named peers first, then learned ones, up to PEERS_OUT."""
        self.active = [u for u in self.active if u in self.known]
        want = self.lim.PEERS_OUT
        cands = sorted((p for p in self.known.values() if p.url not in self.active and not p.other_chain),
                       key=lambda p: (not p.named, p.points, p.fails, p.first_seen))
        for p in cands:
            if len(self.active) >= want:
                break
            self.active.append(p.url)

    # ------------------------------------------------------------ reading
    def get(self, url):
        with self._lock:
            return self.known.get(url)

    def active_peers(self):
        with self._lock:
            return [self.known[u] for u in self.active if u in self.known]

    def due(self, mono):
        """Peers whose turn it is and that are not busy."""
        with self._lock:
            return [self.known[u] for u in self.active
                    if u in self.known and not self.known[u].busy and self.known[u].next_poll <= mono]

    def count(self):
        with self._lock:
            return len(self.active)

    def snapshot_list(self):
        with self._lock:
            return [{"address": p.url, "ok": p.fails == 0 and p.last_ok is not None,
                     "height": None if not p.info else p.info.get("height"),
                     "seen": None if p.last_ok is None else int(self.clock.now() - (self.clock.mono() - p.last_ok))}
                    for p in (self.known[u] for u in self.active if u in self.known)]

    def addresses_for_answer(self, is_public_ip):
        """At most 32 addresses of public nodes this node reached itself in the last day."""
        now = self.clock.mono()
        out = []
        with self._lock:
            for p in self.known.values():
                if p.last_ok is None or now - p.last_ok > DAY or p.other_chain:
                    continue
                if p.ip is None or not (self.allow_private or is_public_ip(p.ip)):
                    continue
                out.append(p.url)
                if len(out) >= self.lim.PEERS_ANSWER_MAX:
                    break
        return out

    def by_ip(self, ip):
        with self._lock:
            for p in self.known.values():
                if p.ip == ip and p.url in self.active:
                    return p
        return None

    # ------------------------------------------------------------ outcomes
    def ok(self, p, ip=None):
        with self._lock:
            p.fails = 0
            p.last_ok = self.clock.mono()
            if ip:
                p.ip = ip

    def fail(self, p, points=0):
        """Returns True if the peer was replaced (dropped from the asked set)."""
        with self._lock:
            p.fails += 1
            p.points += points
            return self._maybe_drop(p)

    def penalise(self, p, points):
        with self._lock:
            p.points += points
            return self._maybe_drop(p)

    def mark_other_chain(self, p):
        with self._lock:
            p.other_chain = True
            self._drop(p)

    def _last_named(self, p):
        return p.named and not any(q.named and q is not p and not q.other_chain for q in self.known.values())

    def _maybe_drop(self, p):
        if p.fails < self.lim.PEER_FAILS and p.points < self.lim.PEER_POINTS:
            return False
        if self._last_named(p):
            return False                 # never the last named peer, for being slow or bad
        self._drop(p)
        return True

    def _drop(self, p):
        if p.url in self.active:
            self.active.remove(p.url)
        if not p.named or p.other_chain:
            self.known.pop(p.url, None)
        if not p.named:
            self.removed[p.url] = True
            while len(self.removed) > 1024:
                self.removed.popitem(last=False)
        else:
            p.fails = 0
            p.points = 0 if not p.other_chain else p.points
        self._fill()

    def backoff(self, p, mono):
        """When to ask a failing peer again: 5 seconds, doubled for every failure, at most 60."""
        p.next_poll = mono + min(60.0, self.lim.SYNC_EVERY * (2 ** min(p.fails, 4)))

    def schedule(self, p, mono):
        """The next poll. A peer that claimed more work than ours and gave no headers for it
        (`empty`) is asked less often: the wait doubles each time, up to a minute (INTERFACE §2)."""
        if p.empty:
            p.next_poll = mono + min(60.0, self.lim.SYNC_EVERY * (2 ** min(p.empty, 8)))
            return
        p.next_poll = mono + self.lim.SYNC_EVERY * (0.8 + 0.4 * self.rng.random())

    # ------------------------------------------------------------ news
    def post_news(self, kind, payload, exclude_ip=None, exclude=None):
        """Put news on the queue of every asked peer except the one it came from: `exclude`, the
        peer it was fetched from, or the peer at `exclude_ip` when the post came from outside. When
        the queue of a peer is full (by count or bytes) the oldest news goes: a slow peer learns by
        asking."""
        with self._lock:
            targets = [self.known[u] for u in self.active if u in self.known and not self.known[u].other_chain]
        n = 0
        # only for a public address that names one peer: behind one router or on one machine,
        # several nodes share an address and the sender cannot be told from the others
        from .client import is_public
        same = [p for p in targets if exclude_ip is not None and p.ip == exclude_ip and is_public(exclude_ip)]
        skip = same[0] if len(same) == 1 else None
        for p in targets:
            if p is skip or p is exclude:
                continue
            size = len(payload) if isinstance(payload, (bytes, bytearray)) else 0
            with self._lock:
                p.news.append((kind, payload, size))
                p.news_bytes += size
                while len(p.news) > self.lim.PEER_QUEUE or p.news_bytes > 8 * 1024 * 1024:
                    _, _, s = p.news.popleft()
                    p.news_bytes -= s
            n += 1
        return n

    def take_news(self, p, limit=16):
        with self._lock:
            out = []
            while p.news and len(out) < limit:
                k, pl, s = p.news.popleft()
                p.news_bytes -= s
                out.append((k, pl))
            return out
