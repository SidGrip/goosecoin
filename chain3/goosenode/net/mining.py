"""The mining part in the running node: mining alone, pool mode (`/pool/`, INTERFACE §4) and
mining for a pool (`/local/pool`, §5), over the classes of `goosenode.mine`.

Threads. Everything that reads or changes the core, the pool or the member runs on the core
thread: in the node's tick (`Node.parts`) or as a job. Sockets are never touched there. The
member's requests to its pool are made by a thread of their own that takes the member's actions
in one job, sends them, and hands the answers back in another job.

    Mining(node, threads=1)          the plug of /local/mining, /local/pool and /local/status
    .serve_pool(operator, data_dir, name)   pool mode: the /pool/ routes and the pool's tick
    .set_mining(on, threads, miner)  .set_pool(url, hello)   what the two /local/ calls do
    .close()                         after `node.stop()`

Nothing here signs: the sign-in of a member is the one the wallet signed (§4, §5)."""
import logging
import threading
import urllib.parse

from goose3 import crypto
from goose3.hashing import address_of
from goose3.params import is_reserved

from . import wire
from .calls import read_body, read_query, run
from .client import PeerError, fetch
from .jobs import CONTROL, ENTRIES, READS, Busy, JobTimeout
from .server import Route, esc
from .wire import Refused

log = logging.getLogger("goosenode.mining")

U64 = (1 << 64) - 1
# the words of the pool (INTERFACE §7) and the HTTP status each travels with (§1)
ERROR_STATUS = {"bad_request": 400, "old_job": 400, "duplicate": 400, "low_share": 400, "not_allowed": 403,
                "no_session": 404, "too_many": 429, "busy": 503, "not_ready": 503}
ANSWER_BYTES = 16_384             # the largest answer of a pool that a member reads
IO_IDLE = 0.25                    # the member's thread looks this often when it has nothing to send
IO_BUSY = 0.1


# ---------------------------------------------------------------- readers of the pool's calls
def _hex32(v, k):
    return wire.hexbytes(v, k, exact=32)


def _session_text(v, k, maxlen=64):
    if not isinstance(v, str) or not v or len(v) > maxlen or not all(c in "0123456789abcdef." for c in v):
        raise wire.bad(f"{k}: the text the pool gave")
    return v


HELLO = {"addr": _hex32,
         "pk": lambda v, k: wire.hexbytes(v, k, exact=crypto.PK_BYTES),
         "expiry": lambda v, k: wire.decimal(v, k, 20, U64),
         "sig": lambda v, k: wire.hexbytes(v, k, exact=crypto.SIG_BYTES)}


def read_hello(obj):
    """The fields of `/pool/hello` (as the wallet signed them) from a JSON object: a dict with
    bytes and an int. Raises Refused."""
    if not isinstance(obj, dict):
        raise wire.bad("hello: an object")
    wire.exact_keys(obj, HELLO)
    return {k: HELLO[k](obj[k], "hello." + k) for k in HELLO}


def hello_json(h):
    return {"addr": h["addr"].hex(), "pk": h["pk"].hex(), "expiry": str(h["expiry"]), "sig": h["sig"].hex()}


def signin_url_ok(url):
    """INTERFACE §4: a node sends a sign-in only over TLS, or to a pool on its own machine."""
    pa = wire.peer_address(url)
    if pa is None:
        return False
    scheme, host, _ = pa
    if scheme == "https":
        return True
    import ipaddress
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _plain(addr):
    return not is_reserved(addr)


def _refuse(r):
    """A pool's answer `{"ok": False, error, detail}` as the Refused of its word."""
    word = r.get("error", "busy")
    raise Refused(word, r.get("detail", ""), ERROR_STATUS.get(word, 503))


class Mining:
    def __init__(self, node, threads=1, miner_factory=None):
        self.node, self.params = node, node.params
        self._make_miner = miner_factory
        self.miner = None              # made when first needed; no thread mines before that
        self.on = False
        self.threads = max(1, int(threads))
        self.address = None            # where mining alone pays
        self.solo = None
        self.pool_url = None           # mining for this pool (a member)
        self.hello = None
        self.member = None
        self.pool = None               # pool mode
        self._io = None
        self._io_stop = threading.Event()
        node.parts.append(self._tick)
        node.plugins["mining"] = self._local_mining
        node.plugins["pool"] = self._local_pool
        node.plugins["mining_state"] = self._state

    # ------------------------------------------------------------ on the core thread
    def _do(self, fn, timeout=30):
        """`fn(core)` on the core thread; before the node starts, here (nothing else runs yet)."""
        jobs = self.node.jobs
        if not jobs.thread.is_alive():
            return fn(self.node.core)
        return jobs.call(CONTROL, fn, timeout)

    def _get_miner(self):
        if self.miner is None:
            if self._make_miner is not None:
                self.miner = self._make_miner(0)
            else:
                from ..mine import Miner
                self.miner = Miner(self.params, 0)
        return self.miner

    def _configure(self, core):
        """Core thread: puts the miner, SoloMining and the member in line with the settings."""
        m = self._get_miner()
        member = self.on and self.member is not None
        if member:
            if self.solo is not None:
                self.solo = None
                m.clear_job()
                m.poll()
                self.member.job, self.member.want_work = None, True
        elif self.on and self.address is not None:
            if self.solo is None or self.solo.address != self.address:
                m.clear_job()
                m.poll()
                if self.member is not None:
                    self.member.job = None
                from ..mine import SoloMining
                self.solo = SoloMining(core, m, self.address, ready=self.node.ready_to_build)
        else:
            self.solo = None
        if not self.on:
            m.clear_job()
            m.poll()
            if self.member is not None:
                self.member.job, self.member.want_work = None, True
        m.set_threads(self.threads if self.on else 0)

    def _tick(self, core, now):
        if self.pool is not None:
            ev = self.pool.tick(now)
            for e in ev if isinstance(ev, list) else ():
                k = e.get("kind")
                if k == "block":
                    log.info("the goose pool found the block at height %s", e.get("height"))
                elif k == "block_fault":
                    log.error("the core refused a block of the goose pool: %s %s", e.get("status"), e.get("code"))
        if self.on and self.solo is not None:
            for res in self.solo.tick(now):
                self.node.log_events(res.events, core)
                if res.relay and res.id is not None:
                    log.info("mined a block")
                    self.node.relay_block(core.block(res.id))

    # ------------------------------------------------------------ the settings
    def set_mining(self, on, threads, miner):
        """/local/mining: on or off, the threads, and the address mining alone pays (a member is
        paid at the address of its sign-in)."""
        if miner is not None and not _plain(miner):
            raise wire.bad("miner: a plain address, not a reserved one")
        if on and not threads:
            raise wire.bad("threads: at least 1 to mine")

        def job(core):
            self.on = bool(on)
            if threads:
                self.threads = threads
            if miner is not None:
                self.address = bytes(miner)
            if self.on and self.member is None and self.address is None:
                self.on = False
                raise wire.bad("miner: no address to mine to")
            self._configure(core)
        self._do(job)

    def set_pool(self, url, hello):
        """/local/pool: mine for the pool at `url` with the sign-in `hello` (read_hello), or
        alone when `url` is None."""
        if url is not None:
            if wire.peer_address(url) is None:
                raise wire.bad("url: an address like https://host:port")
            if not signin_url_ok(url):
                raise Refused("not_allowed", "a sign-in is sent only over https, or to a pool on this machine", 403)
            if hello is None:
                raise wire.bad("hello: the sign-in for this pool")
            if address_of(hello["pk"]) != hello["addr"]:
                raise wire.bad("hello: the key is not the key of this address")
            if not _plain(hello["addr"]):
                raise wire.bad("hello: this address cannot be paid")
            if hello["expiry"] <= self.node.clock.now():
                raise wire.bad("hello: the sign-in has run out")

        def job(core):
            self.pool_url, self.hello = url, hello
            if url is None:
                self.member = None
            else:
                from ..mine import PoolMember
                m = self._get_miner()
                m.clear_job()
                m.poll()
                self.member = PoolMember(self.params, m, core, ready=self.node.ready_to_build)
                h = hello
                self.member.set_signin(h["addr"], h["pk"], h["expiry"], h["sig"])
                self.solo = None
            self._configure(core)
        self._do(job)
        if url is not None:
            self._start_io()

    def serve_pool(self, operator, data_dir, name):
        """Pool mode: the goose pool over the node's core, and its routes. Call before the node
        starts."""
        self.pool = self.node.pool(operator, data_dir, name)
        self.node.server.add_routes(pool_routes(self.node, self))
        return self.pool

    # ------------------------------------------------------------ /local/
    def _local_mining(self, ctx, a):
        self._settle(lambda: self.set_mining(a["on"], a["threads"], a["miner"]))
        return 200, dict(self._state(ctx), ok=True)

    def _local_pool(self, ctx, a):
        h = None if a["hello"] is None else read_hello(a["hello"])
        self._settle(lambda: self.set_pool(a["url"], h))
        return 200, dict(self._state(ctx), ok=True)

    @staticmethod
    def _settle(fn):
        try:
            fn()
        except Busy:
            raise Refused("busy", "the node is busy, try again", 503) from None
        except JobTimeout:
            raise Refused("busy", "the node took too long, try again", 503) from None

    def _state(self, ctx):
        """For /local/status: what mines, and how the member and the pool are doing."""
        m = self.miner
        d = {"mining": bool(self.on and (self.solo is not None or self.member is not None)),
             "threads": m.threads() if m is not None else 0,
             "hashrate": str(int(m.hashrate())) if m is not None else "0",
             "miner": (self.hello["addr"].hex() if self.member is not None and self.hello
                       else (self.address.hex() if self.address is not None else None)),
             "pool": self.pool_url}
        if self.member is None and self.pool is None:
            return d
        now = self.node.clock.now()

        def read(core):
            out = {}
            if self.member is not None:
                s = self.member.status(now)
                out["member"] = {"mode": s["mode"], "signed_in": s["session"] is not None,
                                 "working": s["job"] is not None, "alarms": [a["kind"] for a in s["alarms"]],
                                 "signin_expiring": s["signin_expiring"], "shares": s["shares"],
                                 "accepted": s["accepted"], "blocks": s["blocks"]}
            if self.pool is not None:
                s = self.pool.status(now)
                if isinstance(s, dict) and "members" in s:
                    out["pool_mode"] = {"name": self.pool.name, "members": s["members"], "shares": s["shares"],
                                        "hashrate": str(int(s["hashrate"])), "blocks_found": s["blocks_found"],
                                        "sessions": s["sessions"], "faults": s["faults"],
                                        "window": [{"addr": a.hex(), "shares": n} for a, n in s["window"]]}
            return out
        try:
            d.update(ctx.jobs.call(READS, read, ctx.lim.HANDLER_SECONDS - 5))
        except (Busy, JobTimeout):
            pass
        return d

    # ------------------------------------------------------------ the member's thread
    def _start_io(self):
        if self._io is None or not self._io.is_alive():
            self._io_stop.clear()
            self._io = threading.Thread(target=self._io_loop, name="pool-member", daemon=True)
            self._io.start()

    def _io_loop(self):
        jobs, clock = self.node.jobs, self.node.clock
        while not self._io_stop.is_set():
            def take(core):
                if not self.on or self.member is None:
                    return None
                return self.member, self.pool_url, self.member.actions(clock.now())
            try:
                got = jobs.call(CONTROL, take, 10)
            except (Busy, JobTimeout):
                self._io_stop.wait(0.5)
                continue
            except Exception:                       # noqa: BLE001 a bug of the member: logged, the node goes on
                log.exception("the pool member failed")
                self._io_stop.wait(1)
                continue
            if got is None or not got[2]:
                self._io_stop.wait(IO_IDLE if got is None else IO_BUSY)
                continue
            member, url, actions = got
            replies = [(a, self._send(url, a)) for a in actions]

            def give(core):
                if member is self.member:
                    now = clock.now()
                    for a, r in replies:
                        member.answer(a, r, now)
            try:
                jobs.call(CONTROL, give, 10)
            except (Busy, JobTimeout):
                pass
            except Exception:                       # noqa: BLE001
                log.exception("the pool member failed")
                self._io_stop.wait(1)

    def _send(self, url, action):
        """One action of the member as a request to its pool. The answer in the form the member
        reads (bytes and ints), or None when there was none."""
        pa = wire.peer_address(url)
        if pa is None:
            return None
        scheme, host, port = pa
        kind = action[0]
        try:
            if kind == "hello":
                st, r, _ = fetch(scheme, host, port, "POST", "/pool/hello", hello_json(action[1]),
                                 max_bytes=ANSWER_BYTES, public_only=False, limits=self.node.lim)
            elif kind == "work":
                q = urllib.parse.quote(str(action[1]), safe="")
                st, r, _ = fetch(scheme, host, port, "GET", "/pool/work?session=" + q, None,
                                 max_bytes=ANSWER_BYTES, public_only=False, limits=self.node.lim)
            elif kind == "share":
                st, r, _ = fetch(scheme, host, port, "POST", "/pool/share",
                                 {"session": action[1], "job": action[2], "nonce": str(action[3])},
                                 max_bytes=ANSWER_BYTES, public_only=False, limits=self.node.lim)
            else:
                return None
        except PeerError as e:
            log.info("the pool did not answer %s: %s", kind, esc(e))
            return None
        if r.get("ok") is not True:
            if isinstance(r.get("error"), str):
                return {"ok": False, "error": r["error"], "detail": esc(r.get("detail", ""), 200)}
            return None
        try:
            if kind == "hello":
                return {"ok": True, "session": _session_text(r["session"], "session"),
                        "until": wire.decimal(r["until"], "until", 20, U64)}
            if kind == "work":
                return {"ok": True, "job": _session_text(r["job"], "job", 80),
                        "header": wire.hexbytes(r["header"], "header", exact=194),
                        "target": wire.hexbytes(r["target"], "target", exact=32),
                        "share_target": wire.hexbytes(r["share_target"], "share_target", exact=32),
                        "height": wire.decimal(r["height"], "height", 20, U64)}
            return {"ok": True, "block": r.get("block") is True}
        except (Refused, KeyError):
            log.warning("the pool's answer to %s is not in the form of INTERFACE §4", kind)
            return {"ok": True, "job": "", "header": None} if kind == "work" else None

    def close(self):
        """After `node.stop()`: the member's thread, the miner's threads and the pool's store."""
        self._io_stop.set()
        if self._io is not None:
            self._io.join(15)
        if self.miner is not None:
            self.miner.stop()
        if self.pool is not None:
            try:
                self.pool.close()
            except Exception:                       # noqa: BLE001
                log.exception("closing the pool failed")


# ---------------------------------------------------------------- pool mode: /pool/ (INTERFACE §4)
def pool_routes(ctx, mining):
    pool = mining.pool
    now = ctx.clock.now

    def hello(ctx, req):
        a = read_body(ctx, req, HELLO)
        r = run(ctx, ENTRIES, lambda core: pool.hello(a["addr"], a["pk"], a["expiry"], a["sig"], req.addr, now()))
        if not r.get("ok"):
            _refuse(r)
        return 200, {"ok": True, "session": r["session"], "extranonce": str(r["extranonce"]),
                     "until": str(r["until"])}

    def work(ctx, req):
        a = read_query(ctx, req, {"session": lambda v, k: _session_text(v, k)})
        r = run(ctx, ENTRIES, lambda core: pool.work(a["session"], now()))
        if not r.get("ok"):
            _refuse(r)
        return 200, {"ok": True, "job": r["job"], "header": bytes(r["header"]).hex(),
                     "target": bytes(r["target"]).hex(), "share_target": bytes(r["share_target"]).hex(),
                     "height": str(r["height"])}

    def share(ctx, req):
        a = read_body(ctx, req, {"session": lambda v, k: _session_text(v, k),
                                 "job": lambda v, k: _session_text(v, k, 80),
                                 "nonce": lambda v, k: wire.decimal(v, k, 20, U64)})

        def job(core):
            r = pool.share(a["session"], a["job"], a["nonce"], now())
            raw = core.block(pool._block_id) if r.get("ok") and r.get("block") else None
            return r, raw
        r, raw = run(ctx, ENTRIES, job)
        if not r.get("ok"):
            _refuse(r)
        if raw is not None:
            ctx.relay_block(raw)
        return 200, {"ok": True, "block": bool(r.get("block"))}

    L = ctx.lim
    return [Route("POST", "/pool/hello", hello, L.BODY_SMALL),
            Route("GET", "/pool/work", work),
            Route("POST", "/pool/share", share, L.BODY_SMALL)]
