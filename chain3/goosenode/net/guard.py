"""Per-address tables: rate limits and penalty points (INTERFACE §6). The tables are the
server's. Each has a bound and drops the oldest address when full. A lock guards the
dictionaries only; no socket is touched while it is held."""
import threading
from collections import OrderedDict


class Guard:
    def __init__(self, limits, clock, log=None):
        self.lim, self.clock, self.log = limits, clock, log
        self._lock = threading.Lock()
        self._read = OrderedDict()      # addr -> [tokens, last]
        self._post = OrderedDict()
        self._pool = OrderedDict()      # /pool/ calls (INTERFACE §6): a bucket of their own
        self._points = OrderedDict()    # addr -> points
        self._banned = OrderedDict()    # addr -> until (monotonic)

    def _bucket(self, table, addr, rate, now):
        cap = rate * self.lim.BURST_FACTOR
        b = table.get(addr)
        if b is None:
            b = [cap, now]
            table[addr] = b
            while len(table) > self.lim.TABLE_ADDRS:
                table.popitem(last=False)
        else:
            table.move_to_end(addr)
        return b, cap

    def allow(self, addr, is_post):
        """True if a request of that kind from `addr` is within its rate (one token is taken).
        `is_post` is True for a POST, False for a read, or "pool" for a call of pool mode."""
        now = self.clock.mono()
        with self._lock:
            if is_post == "pool":
                table, rate = self._pool, self.lim.RATE_POOL
            elif is_post:
                table, rate = self._post, self.lim.RATE_POST
            else:
                table, rate = self._read, self.lim.RATE_READ
            b, cap = self._bucket(table, addr, rate, now)
            b[0] = min(cap, b[0] + (now - b[1]) * rate)
            b[1] = now
            if b[0] >= 1.0:
                b[0] -= 1.0
                return True
            return False

    def is_banned(self, addr):
        with self._lock:
            until = self._banned.get(addr)
            if until is None:
                return False
            if self.clock.mono() >= until:
                del self._banned[addr]
                self._points.pop(addr, None)
                return False
            return True

    def add_points(self, addr, points):
        """Points from the core's `penalty`. Returns True if this call banned the address."""
        if points <= 0:
            return False
        with self._lock:
            p = self._points.get(addr, 0) + points
            self._points[addr] = p
            self._points.move_to_end(addr)
            while len(self._points) > self.lim.TABLE_ADDRS:
                self._points.popitem(last=False)
            if p >= self.lim.BAN_POINTS and addr not in self._banned:
                self._banned[addr] = self.clock.mono() + self.lim.BAN_SECONDS
                while len(self._banned) > self.lim.TABLE_ADDRS:
                    self._banned.popitem(last=False)
                banned = True
            else:
                banned = False
        if banned and self.log:
            self.log.warning("banned address %s for %d seconds", addr, self.lim.BAN_SECONDS)
        return banned

    def points(self, addr):
        with self._lock:
            return self._points.get(addr, 0)

    def sizes(self):
        with self._lock:
            return len(self._read), len(self._post), len(self._points), len(self._banned)
