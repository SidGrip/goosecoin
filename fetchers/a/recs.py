"""Fetcher A: the wallet records (08 section 10) as the fetcher holds them: parsing, checking the
signatures once (cached), and the order that decides which record of a user ID is held (10.3)."""
import hashlib
import threading

from goose3 import records as R
from goose3.hashing import address_of  # noqa: F401  (used through goose3.records)

_cache = {}
_cache_lock = threading.Lock()


class Rec:
    """A request or a keep record: kind 'request' | 'keep', its exact bytes, the decoded object."""
    __slots__ = ("kind", "raw", "obj", "h")

    def __init__(self, kind, raw, obj):
        self.kind, self.raw, self.obj = kind, raw, obj
        self.h = hashlib.sha3_256(kind.encode() + b"|" + raw).digest()

    @property
    def uid(self):
        return self.obj.user_id

    @property
    def made(self):
        return self.obj.made

    def wire(self):
        return {"type": self.kind, "hex": self.raw.hex()}


def parse(kind, raw):
    """The layout of 10.1 / 10.2, or None."""
    try:
        raw = bytes(raw)
        if kind == "request":
            return Rec(kind, raw, R.decode_request(raw))
        if kind == "keep":
            return Rec(kind, raw, R.decode_keep(raw))
    except Exception:
        return None
    return None


def parse_wire(d):
    try:
        return parse(d["type"], bytes.fromhex(d["hex"]))
    except Exception:
        return None


def sigs_ok(params, rec):
    """A(pk) == addr and the signatures verify (and the old_sig if agreed is 1). Cached."""
    with _cache_lock:
        v = _cache.get(rec.h)
    if v is not None:
        return v
    try:
        if rec.kind == "request":
            ok, ag = R.verify_request(params, rec.obj)
            v = bool(ok and (not rec.obj.agreed or ag))
        else:
            v = bool(R.verify_keep(params, rec.obj))
    except Exception:
        v = False
    with _cache_lock:
        if len(_cache) > 200000:
            _cache.clear()
        _cache[rec.h] = v
    return v


def better(a, b):
    """True if record a is held in place of b (same kind, same user ID) by 10.3: the highest `made`; for
    requests among equal `made` one whose `agreed` is 1 before 0; then the lower bytes."""
    if a.kind == "request":
        ka, kb = (a.made, a.obj.agreed), (b.made, b.obj.agreed)
    else:
        ka, kb = (a.made,), (b.made,)
    if ka != kb:
        return ka > kb
    return a.raw < b.raw
