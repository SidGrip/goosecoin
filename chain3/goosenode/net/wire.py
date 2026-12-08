"""Reading what strangers send: strict JSON, hex and decimal strings (INTERFACE §1, 01 §10).

Everything here raises `Refused(error, detail)` and nothing else for input the caller may have
sent. A Refused carries the word of INTERFACE §7 and the HTTP status."""
import json
import re

_HEX = re.compile(r"[0-9a-f]*")
_DEC = re.compile(r"0|[1-9][0-9]*")
_SPECIAL = re.compile(rb'["\[\]{}]')                            # outside a string: what can matter
_STRING_REST = re.compile(rb'[^"\\]*(?:\\.[^"\\]*)*', re.DOTALL)  # after an opening quote; ends at the closing one
_NAME = re.compile(r"[a-z_]{1,16}")
MAX_TOKENS = 8192


class Refused(Exception):
    def __init__(self, error, detail="", status=400):
        super().__init__(error)
        self.error, self.detail, self.status = error, detail, status


def bad(detail, error="bad_request", status=400):
    return Refused(error, detail, status)


def check_depth(raw, limit):
    """Refuse nesting deeper than `limit` before json builds anything.

    One pass from the start to the end of `raw`, never back: outside a string the next quote or
    bracket is searched for; at a quote the rest of the string (escapes included) is consumed by
    one anchored match that has no alternative to try, so each byte is looked at once and no
    input makes the cost grow faster than its length. It stops at the first excess (a megabyte of
    `[[[[` costs a few steps) and at an unterminated string, which json then refuses. Brackets in
    strings do not count; at most MAX_TOKENS brackets are counted."""
    depth, n, pos, end = 0, 0, 0, len(raw)
    search, rest = _SPECIAL.search, _STRING_REST.match
    while pos < end:
        m = search(raw, pos)
        if m is None:
            return
        c = raw[m.start()]
        pos = m.end()
        if c == 0x22:                       # '"': skip the string; `pos` lands on its closing quote or the end
            pos = rest(raw, pos).end() + 1
            continue
        n += 1
        if n > MAX_TOKENS:
            raise bad("too many brackets")
        if c in b"[{":
            depth += 1
            if depth > limit:
                raise bad("nesting too deep")
        else:
            depth -= 1


def _no_float(s):
    raise bad("a number with a fraction or exponent is not allowed")


def _int(s):
    if len(s) > 9:
        raise bad("a number is too long")
    return int(s)


def _no_const(s):
    raise bad("not a JSON value")


def _pairs(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise bad("duplicate key")
        d[k] = v
    return d


def parse_object(raw, depth_limit):
    """The body as one JSON object. Empty body is the empty object (calls without keys)."""
    if not raw:
        return {}
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise bad("not UTF-8") from None
    if text.startswith("\ufeff"):
        raise bad("a byte order mark")
    check_depth(raw, depth_limit)
    try:
        obj = json.loads(text, object_pairs_hook=_pairs, parse_float=_no_float, parse_int=_int,
                         parse_constant=_no_const)
    except Refused:
        raise
    except (ValueError, RecursionError):
        raise bad("not JSON") from None
    if not isinstance(obj, dict):
        raise bad("the body is not an object")
    return obj


# ---------------------------------------------------------------- field readers

def hexbytes(v, name, exact=None, maxlen=None, minlen=1):
    """Lowercase hex of even length (01 §10) -> bytes. `exact` and `maxlen` count bytes."""
    if not isinstance(v, str):
        raise bad(f"{name}: hex text expected", "bad_hex")
    if len(v) % 2 or not _HEX.fullmatch(v):
        raise bad(f"{name}: lowercase hex of even length expected", "bad_hex")
    n = len(v) // 2
    if exact is not None and n != exact:
        raise bad(f"{name}: {exact} bytes expected", "bad_hex")
    if maxlen is not None and n > maxlen:
        raise Refused("too_large", f"{name}: at most {maxlen} bytes", 413)
    if n < minlen:
        raise bad(f"{name}: empty", "bad_hex")
    return bytes.fromhex(v)


def decimal(v, name, maxdigits=20, maxval=None):
    """A number of the rulebook: a decimal string, no sign, blanks or leading zeros."""
    if not isinstance(v, str) or len(v) > maxdigits or not _DEC.fullmatch(v):
        raise bad(f"{name}: a decimal string without sign or leading zeros expected")
    n = int(v)
    if maxval is not None and n > maxval:
        raise bad(f"{name}: too large")
    return n


def count(v, name, lo, hi):
    """A count that belongs to this interface only: a JSON number (a real int, not a bool)."""
    if isinstance(v, bool) or not isinstance(v, int) or v < lo or v > hi:
        raise bad(f"{name}: a whole number from {lo} to {hi} expected")
    return v


def boolean(v, name):
    if not isinstance(v, bool):
        raise bad(f"{name}: true or false expected")
    return v


def hexlist(v, name, exact=None, maxitems=None, maxlen=None, minitems=0):
    if not isinstance(v, list):
        raise bad(f"{name}: a list expected")
    if maxitems is not None and len(v) > maxitems:
        raise Refused("too_large", f"{name}: at most {maxitems} items", 413)
    if len(v) < minitems:
        raise bad(f"{name}: too few items")
    return [hexbytes(x, name, exact=exact, maxlen=maxlen) for x in v]


def exact_keys(obj, keys):
    """Exactly the keys of the call: none missing, none more (INTERFACE §1)."""
    if set(obj) != set(keys):
        extra = sorted(str(k)[:20] for k in set(obj) - set(keys))
        missing = sorted(set(keys) - set(obj))
        raise bad(f"keys: expected {sorted(keys)}; missing {missing}; unknown {extra[:4]}")


def query_args(query, spec):
    """`spec`: {name: reader}. Returns {name: value}; exactly one of the alternatives when
    `spec` is a list of such dicts. Duplicate or unknown names are refused."""
    alts = spec if isinstance(spec, list) else [spec]
    for alt in alts:
        if set(query) == set(alt):
            return {k: alt[k](query[k], k) for k in alt}
    raise bad("query: the names of the call are expected, each once")


def parse_query(qs, qmax):
    """The part after `?` as {name: text}; a name twice is refused; names are lowercase words."""
    if len(qs) > qmax:
        raise Refused("too_large", "query too long", 413)
    out = {}
    if not qs:
        return out
    from urllib.parse import unquote_to_bytes
    for part in qs.split("&"):
        k, eq, v = part.partition("=")
        if not eq or not _NAME.fullmatch(k) or k in out:
            raise bad("query: name=value pairs, each name once")
        try:
            val = unquote_to_bytes(v.replace("+", "%2B")).decode("ascii")
        except UnicodeDecodeError:
            raise bad("query: ASCII expected") from None
        if any(ord(c) < 0x21 or ord(c) > 0x7E for c in val):
            raise bad("query: plain characters expected")
        out[k] = val
    return out


# ---------------------------------------------------------------- peer addresses (INTERFACE §2)
_PEER = re.compile(r"(https?)://([a-z0-9]([a-z0-9.-]{0,120}[a-z0-9])?|\[[0-9a-f:]{2,45}\])(:[1-9][0-9]{0,4})?")


def peer_address(text):
    """`http(s)://host[:port]`: no path, no user, lowercase, at most 128 characters. Returns
    (scheme, host, port) or None."""
    if not isinstance(text, str) or len(text) > 128:
        return None
    m = _PEER.fullmatch(text)
    if not m:
        return None
    scheme, host = m.group(1), m.group(2)
    port = int(m.group(4)[1:]) if m.group(4) else (443 if scheme == "https" else 80)
    if port > 65535:
        return None
    if host.startswith("["):
        host = host[1:-1]
    return scheme, host, port
