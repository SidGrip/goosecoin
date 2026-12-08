"""Node: puts the core, its thread, the server and the sync together, and is the `ctx` that the
call modules (p2p, api, local) are written against."""
import collections
import logging
import threading

from . import api, entries, local, p2p
from .clock import Clock
from .client import is_public
from .guard import Guard
from .jobs import Jobs
from .limits import DEFAULT
from .peers import Peers
from .server import Server, esc

log = logging.getLogger("goosenode.net")

AGENT = "goosenode-py/0.1"


class View:
    """What the core thread publishes for answers that must not wait for it. Never changed after
    it is made; replaced as a whole."""
    __slots__ = ("core_ready", "alarms", "waiting", "ids", "raw", "listing", "snapshot", "snapshot_raw")

    def __init__(self, core_ready=False, alarms=(), waiting=0, ids=(), raw=None, listing=(), snapshot=None,
                 snapshot_raw=None):
        self.core_ready, self.alarms, self.waiting = core_ready, tuple(alarms), waiting
        self.ids, self.raw, self.listing = tuple(ids), raw or {}, tuple(listing)
        self.snapshot, self.snapshot_raw = snapshot, snapshot_raw


class NotReady(Exception):
    """The node is not in step: it builds no block (INTERFACE §2, `ready`)."""


class RingHandler(logging.Handler):
    """The last lines of the log, for /local/status."""

    def __init__(self, n=50):
        super().__init__()
        self.lines = collections.deque(maxlen=n)

    def emit(self, record):
        try:
            self.lines.append(esc(self.format(record), 300))
        except Exception:
            pass


class Node:
    def __init__(self, core, params, *, limits=None, clock=None, host="127.0.0.1", port=0, public=False,
                 peers=(), proxies=(), allow_private_peers=False, origins=(), data_dir=None, agent=AGENT,
                 start_sync=True, alone=False, discovery=True):
        self.core, self.params = core, params
        self.lim = limits or DEFAULT
        self.clock = clock or Clock()
        self.agent = agent[:self.lim.AGENT_MAX]
        self.public = public
        self.alone = alone
        self.discovery = discovery
        self.allow_private = allow_private_peers
        self.origins = tuple(origins)
        self.plugins = {}
        self.parts = []                 # functions (core, now) run on the core thread at each tick: the mining part
        self.view = View()
        self.versions = p2p.versions_hash(params)
        self.local_token = local.load_or_create_token(data_dir) if data_dir else "0" * 64
        self.stop_event = threading.Event()
        self.stop_reason = None
        self.fault = None
        self.ring = RingHandler()
        logging.getLogger("goosenode").addHandler(self.ring)
        self.guard = Guard(self.lim, self.clock, log)
        self.started_mono = self.clock.mono()
        self._heard = None
        self.jobs = Jobs(core, self.lim, self.clock, on_tick=self._on_tick, on_refresh=self._on_refresh,
                         on_fault=self._on_fault)
        self.peers = Peers(self.lim, self.clock, allow_private_peers)
        for u in peers:
            self.peers.add_named(u)
        self.sync = None
        if start_sync:
            from .sync import Sync
            self.sync = Sync(self)
        routes = p2p.routes(self) + api.routes(self) + local.routes(self)
        self.server = Server(routes, self, self.lim, self.clock, self.guard, host=host, port=port,
                             proxies=proxies, on_fault=self._on_fault)
        self.port = self.server.port
        self._refresh_now()

    # ------------------------------------------------------------ life
    def start(self):
        self.jobs.start()
        self.server.start()
        if self.sync is not None:
            self.sync.start()
        log.info("node started: %s on %s:%d%s", self.params.NET_ID, self.server.host, self.port,
                 " (public)" if self.public else "")

    def stop(self):
        """No new connections; running jobs finish; the store is closed."""
        log.info("node stopping")
        if self.sync is not None:
            self.sync.stop()
        self.server.stop()
        self.jobs.stop()
        try:
            self.core.close()
        except Exception:
            log.exception("closing the store failed")
        logging.getLogger("goosenode").removeHandler(self.ring)
        log.info("node stopped")

    def request_stop(self, reason):
        self.stop_reason = self.stop_reason or reason
        self.stop_event.set()

    def _on_fault(self, exc):
        """A NodeFault from the core (a full disk, a damaged store) stops the node cleanly. Any
        other exception is a bug of this code: logged, and the node goes on. Returns True if
        the node is stopping."""
        from goose3.errors import NodeFault
        if isinstance(exc, NodeFault):
            self.fault = exc
            log.critical("the node cannot go on: %s", esc(exc))
            self.request_stop("fault of the store")
            return True
        return False

    # ------------------------------------------------------------ what the call modules use
    def ready_now(self, view):
        return view.core_ready and self.heard_recently()

    def heard(self):
        """A peer of our chain has ANSWERED a request of ours (a request from outside does not
        count: anyone can send one)."""
        self._heard = self.clock.mono()

    def heard_recently(self):
        if self.alone:
            return True
        h = self._heard
        return h is not None and self.clock.mono() - h <= self.lim.SILENCE_SECONDS

    def silent(self):
        """No answer from a peer for SILENCE_SECONDS (also since the start). Not for --alone."""
        if self.alone:
            return False
        now = self.clock.mono()
        ref = self._heard if self._heard is not None else self.started_mono
        return now - ref > self.lim.SILENCE_SECONDS

    def alarm_words(self, view):
        words = [a.get("kind", "alarm") for a in view.alarms]
        if self.silent():
            words.append("no_peers")
        if self.sync is not None:
            words.extend(self.sync.alarm_words())
        out = []
        for w in words:
            if w not in out:
                out.append(w)
        return out

    def peer_count(self):
        return self.peers.count()

    def peer_id(self, addr):
        """The name the core knows a sender by: the URL of an asked peer at that address, else
        the address itself."""
        p = self.peers.by_ip(addr)
        return p.url if p is not None else "in:" + addr

    def p2p_gate(self, req):
        from .wire import Refused
        if not self.public:
            raise Refused("not_found", "this node does not answer peers", 404)

    def peers_for_answer(self):
        return self.peers.addresses_for_answer(is_public)

    def local_extra(self):
        mining = self.plugins.get("mining_state")
        va = next((a for a in self.view.alarms if a.get("kind") == "version"), None)
        d = {"mining": False, "threads": 0, "hashrate": "0", "miner": None, "pool": None,
             "peers": self.peers.snapshot_list(), "log": list(self.ring.lines),
             "version_alarm": None if va is None else ("blocking" if va.get("blocking") else "listed")}
        if mining:
            d.update(mining(self))
        return d

    def waiting_listing(self):
        v = self.view
        return v.ids, v.snapshot

    def waiting_tx(self, txid):
        from .jobs import READS
        return self.jobs.call(READS, lambda c: c.waiting_tx(txid), self.lim.HANDLER_SECONDS - 5)

    def waiting_snapshot_bytes(self):
        return self.view.snapshot_raw

    def waiting_detail(self, n):
        v = self.view
        snap = None
        if v.snapshot_raw is not None:
            f = entries.snapshot_facts(v.snapshot_raw)
            if f:
                snap = {"id": v.snapshot.hex(), "export_time": str(f[0]), "base_height": str(f[1])}
        return list(v.listing[:n]), snap

    def ready_to_build(self, now=None):
        """INTERFACE §2 `ready`, as the function that the three classes of the mining part take
        (`ready=`): true only when the core is ready (not catching up, no version alarm: 07 §2,
        §5) AND a peer of this chain has answered a request of ours within SILENCE_SECONDS, or the
        node was started to run alone. So a machine that has lost its peers builds no block and
        hands out no work. It reads the core: call it on the core thread (the mining parts run
        there)."""
        return self.heard_recently() and self.core.ready(self.clock.now() if now is None else now)

    def template(self, miner, split, extranonce=0):
        """A template for a block producer, from the core thread: none while the node is not
        ready (`NotReady`). The core refuses one itself with the code NOT_READY while it is
        catching up or under a version alarm (07 §3); that is the same answer here."""
        from .jobs import CONTROL

        def job(core):
            now = self.clock.now()
            if not self.ready_to_build(now):
                raise NotReady()
            t = core.template(miner, split, now, extranonce)
            if t.code == "NOT_READY":
                raise NotReady()
            return t
        return self.jobs.call(CONTROL, job, 30)

    # ------------------------------------------------------------ the mining part (goosenode.mine)
    def solo_mining(self, miner, address):
        """SoloMining for `address` with `miner` (a `goosenode.mine.Miner`), ticked on the core
        thread with the node's tick; a block it finds that the core takes is news for the peers."""
        from ..mine import SoloMining
        solo = SoloMining(self.core, miner, address, ready=self.ready_to_build)

        def tick(core, now):
            for res in solo.tick(now):
                self.log_events(res.events, core)
                if res.relay and res.id is not None:
                    self.relay_block(core.block(res.id))
        self.parts.append(tick)
        return solo

    def pool(self, operator, data_dir, name, **kw):
        """The goose pool (07 §6) over this node's core, with the node's `ready_to_build`. Its
        calls read the core: they run on the core thread."""
        from ..mine import Pool
        return Pool(self.params, self.core, operator, data_dir, name, ready=self.ready_to_build, **kw)

    def pool_member(self, miner, fallback_alone=False):
        """A PoolMember over this node's core, with the node's `ready_to_build` (core thread)."""
        from ..mine import PoolMember
        return PoolMember(self.params, miner, self.core, fallback_alone, ready=self.ready_to_build)

    def relay_block(self, raw):
        """A block that this node made (alone or as a pool) and its core took: news for the peers."""
        if raw is not None and self.sync is not None:
            self.peers.post_news("block", bytes(raw))
            self.sync.wake()

    # ------------------------------------------------------------ results of core calls
    def after(self, addr, res, kind, payload):
        """Penalty points to the address, events to the log, news to the peers."""
        if res.penalty:
            self.guard.add_points(addr, res.penalty)
        self.log_events(res.events)
        if res.relay and kind in ("block", "tx", "snapshot") and self.sync is not None:
            self.peers.post_news(kind, payload, exclude_ip=addr)
            self.sync.wake()

    def log_events(self, events, core=None):
        """Events of a core call to the log. `snapshot` (a snapshot that was kept aside as `early`,
        and so not relayed when it came, is now the waiting one, 07 §4) is news for the peers.
        `core` is given on the core thread only."""
        snapshot = False
        for e in events or ():
            k, d = e.kind, e.data
            if k == "tip":
                log.info("new tip at height %s", d.get("height"))
            elif k == "reorg":
                log.warning("reorganisation of %s blocks", d.get("depth"))
            elif k == "alarm":
                log.warning("alarm %s: %s", esc(d.get("alarm")), esc(d.get("text")))
            elif k == "alarm_cleared":
                log.warning("alarm %s is over: %s", esc(d.get("alarm")), esc(d.get("text")))
            elif k == "snapshot":
                log.info("a snapshot kept aside now waits")
                snapshot = True
            else:
                log.info("event %s", esc(k))
        if snapshot:
            self._post_waiting_snapshot(core)

    def _post_waiting_snapshot(self, core=None):
        if self.sync is None:
            return
        if core is not None:
            raw = core.waiting_snapshot()
        else:
            from .jobs import READS, Busy, JobTimeout
            try:
                raw = self.jobs.call(READS, lambda c: c.waiting_snapshot(), self.lim.HANDLER_SECONDS - 5)
            except (Busy, JobTimeout):
                return                       # the peers still see it in `waiting` and ask for it
        if raw is not None:
            self.peers.post_news("snapshot", bytes(raw))
            self.sync.wake()

    # ------------------------------------------------------------ the core thread's own work
    def _on_tick(self, core, now):
        self.log_events(core.tick(now), core)
        from goose3.errors import NodeFault
        for part in list(self.parts):
            try:
                part(core, now)
            except NodeFault:
                raise
            except Exception:
                log.exception("the mining part failed in its tick")

    def _on_refresh(self, core, now):
        self._refresh_now(core, now)

    def _refresh_now(self, core=None, now=None):
        """Called on the core thread (and once before it starts). Builds the View."""
        core = core or self.core
        now = self.clock.now() if now is None else now
        ids = core.waiting_ids(self.lim.WAITING_MAX)
        rows = [{"id": bytes(t).hex(), "type": entries.TYPE_NAMES.get(ty, "other"), "bytes": size,
                 "seen": str(seen)} for t, ty, size, fee, seen in core.waiting_info(self.lim.API_WAITING_MAX)]
        snap = core.waiting_snapshot()
        self.view = View(core.ready(now), core.alarms(), len(ids), ids, None,
                         rows, None if snap is None else entries.snapshot_id(snap), snap)
