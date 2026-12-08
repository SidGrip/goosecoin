"""The node's own controls (INTERFACE §5, 07 §8). All four conditions are checked on every
call, before the body is read: the same machine, the secret in `X-Goose-Token`, a `Host` of
`127.0.0.1:<port>` or `localhost:<port>`, and no `Origin` (or one the operator listed). Anything
else is 403. The node holds no key; no call here signs, spends or shows one.

Mining and pool calls are a later part. Their plug is `ctx.plugins`: a dict from "mining" and
"pool" to a function `fn(ctx, args) -> (status, object)`. Without one they answer 503 `not_ready`."""
import hmac
import ipaddress
import os
import secrets
import stat

from . import wire
from .calls import no_args, read_body
from .server import Route
from .wire import Refused

TOKEN_FILE = "local-token"


def load_or_create_token(data_dir):
    """32 random bytes as hex, in `<data>/local-token`, readable by its owner only (07 §8).
    An existing file is kept if it holds a token. On Windows `mode` has no effect: the file is
    created in the data folder and gets the access list of that folder (see the report)."""
    path = os.path.join(data_dir, TOKEN_FILE)
    try:
        with open(path, "rb") as f:
            tok = f.read(200).strip()
        if len(tok) == 64 and all(c in b"0123456789abcdef" for c in tok):
            if os.name != "nt" and stat.S_IMODE(os.stat(path).st_mode) & 0o077:
                os.chmod(path, 0o600)
            return tok.decode("ascii")
    except FileNotFoundError:
        pass
    tok = secrets.token_hex(32)
    tmp = path + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, tok.encode("ascii") + b"\n")
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    return tok


def make_check(ctx):
    token = ctx.local_token.encode("ascii")
    origins = frozenset(o.lower() for o in ctx.origins)

    def check(req):
        try:
            loop = (ipaddress.ip_address(req.sock_addr).is_loopback
                    and ipaddress.ip_address(req.addr).is_loopback)
        except ValueError:
            loop = False
        # a reverse proxy on this machine would show a loopback address for a stranger
        if not loop or req.header("x-forwarded-for") is not None or req.header("forwarded") is not None:
            raise Refused("not_allowed", "this call is for the machine the node runs on", 403)
        host = (req.header("host") or b"").decode("ascii", "replace").lower()
        if host not in (f"127.0.0.1:{req.port}", f"localhost:{req.port}"):
            raise Refused("not_allowed", "Host", 403)
        origin = req.header("origin")
        if origin is not None and origin.decode("ascii", "replace").lower() not in origins:
            raise Refused("not_allowed", "Origin", 403)
        given = req.header("x-goose-token")
        if given is None or not hmac.compare_digest(given, token):
            raise Refused("not_allowed", "token", 403)

    return check


def status(ctx, req):
    no_args(req)
    from .api import status_obj
    d = status_obj(ctx)
    d.update(ctx.local_extra())
    return 200, d


def _plugged(ctx, name, args):
    fn = ctx.plugins.get(name)
    if fn is None:
        raise Refused("not_ready", "this call is not available in this version", 503)
    return fn(ctx, args)


def mining(ctx, req):
    a = read_body(ctx, req, {"on": wire.boolean,
                             "threads": lambda v, k: wire.count(v, k, 0, 1024),
                             "miner": lambda v, k: wire.hexbytes(v, k, exact=32)})
    return _plugged(ctx, "mining", a)


def pool(ctx, req):
    def url(v, k):
        if v is None:
            return None
        if wire.peer_address(v) is None:
            raise wire.bad(f"{k}: an address like https://host:port or null")
        return v

    def hello(v, k):
        if v is None or isinstance(v, dict):
            return v
        raise wire.bad(f"{k}: an object or null")

    a = read_body(ctx, req, {"url": url, "hello": hello})
    return _plugged(ctx, "pool", a)


def quit_(ctx, req):
    read_body(ctx, req, {})
    ctx.request_stop("asked on /local/quit")
    return 200, {"ok": True}


def routes(ctx):
    check = make_check(ctx)
    L = ctx.lim
    return [
        Route("GET", "/local/status", status, check=check),
        Route("POST", "/local/mining", mining, L.BODY_SMALL, check=check),
        Route("POST", "/local/pool", pool, L.BODY_SMALL, check=check),
        Route("POST", "/local/quit", quit_, L.BODY_SMALL, check=check),
    ]
