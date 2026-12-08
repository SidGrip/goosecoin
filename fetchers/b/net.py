"""HTTP helpers: one-way sends, GETs, the clock."""
import json
import threading

from .. import wire
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor


class Clock:
    """PROTOCOL.md section 2: now = v0 + (real - r0) * scale + skew."""

    def __init__(self, v0, r0, scale, skew=0.0):
        self.v0, self.r0, self.scale, self.skew = v0, r0, scale, skew

    @classmethod
    def from_conf(cls, c):
        return cls(c["v0"], c["r0"], c["scale"], c.get("skew", 0.0))

    def now(self):
        return self.v0 + (time.time() - self.r0) * self.scale + self.skew

    def real(self, vseconds):
        return vseconds / self.scale


def request(method, url, body=None, headers=None, timeout=8, limit=wire.MAX_ORACLE_BODY):
    """(status, headers dict with lowercase keys, bytes) or None when nothing came back, or when the
    answer is longer than limit bytes."""
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, wire.read_capped(r, limit)
    except urllib.error.HTTPError as e:
        try:
            data = wire.read_capped(e, 64 * 1024)
        except Exception:
            data = b""
        return e.code, {k.lower(): v for k, v in e.headers.items()}, data
    except Exception:
        return None


def get_json(url, timeout=8):
    r = request("GET", url, timeout=timeout, limit=wire.MAX_NODE_ANSWER)
    if r is None or r[0] != 200:
        return None
    try:
        return json.loads(r[2])
    except Exception:
        return None


class Sender:
    """One-way POSTs on worker threads: nothing waits for an answer."""

    def __init__(self, own_position, workers=8):
        self.pos = own_position
        self.pool = ThreadPoolExecutor(max_workers=workers)

    def post(self, url, obj, timeout=10, headers=None):
        data = json.dumps(obj).encode()
        hdr = {"Content-Type": "application/json", "X-Goose-From": str(self.pos)}
        hdr.update(headers or {})
        self.pool.submit(request, "POST", url, data, hdr, timeout)
