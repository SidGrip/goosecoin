"""Helpers the call modules share: reading a request into checked values, and turning a core
result into an answer."""
from . import wire
from .wire import Refused


def read_body(ctx, req, spec):
    """The body as one object with exactly the keys of `spec` ({key: reader(value, key)})."""
    obj = wire.parse_object(req.body, ctx.lim.JSON_DEPTH_MAX)
    wire.exact_keys(obj, spec)
    return {k: spec[k](obj[k], k) for k in spec}


def read_query(ctx, req, spec):
    return wire.query_args(req.query, spec)


def no_args(req):
    if req.query:
        raise wire.bad("this call takes no query")


def run(ctx, cls, fn):
    """Run `fn(core)` on the core thread; busy and slow become the answers of INTERFACE §7."""
    from .jobs import Busy, JobTimeout
    try:
        return ctx.jobs.call(cls, fn, ctx.lim.HANDLER_SECONDS - 5)
    except Busy:
        raise Refused("busy", "the node is busy, try again", 503) from None
    except JobTimeout:
        raise Refused("busy", "the node took too long, try again", 503) from None


def hexs(b):
    return None if b is None else bytes(b).hex()


def result_obj(res, extra=None):
    """The answer of an offer: `status`, `code` if any, and what the call adds."""
    d = {"ok": True, "status": res.status}
    if res.code:
        d["code"] = res.code
    if extra:
        d.update(extra)
    return d
