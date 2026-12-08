"""A small stand-in for the node core with the same entry points as `goosenode.core.Core`, so
that the net part can be tested before (and apart from) the real core. Not a model of its
rules: it answers what a test tells it to."""
import threading
import time
from dataclasses import dataclass

from goose3.params import params_for_test


class FakeEvent:
    def __init__(self, kind, **data):
        self.kind, self.data = kind, data


class FakeResult:
    def __init__(self, status, code=None, id=None, penalty=0, relay=False, want=(), events=()):
        self.status, self.code, self.id, self.penalty, self.relay = status, code, id, penalty, relay
        self.want, self.events, self.items = list(want), list(events), []


@dataclass(frozen=True)
class FakeTip:
    id: bytes
    height: int
    time: int
    work: int
    header: bytes
    state: object


class FakeCore:
    def __init__(self, params=None):
        self.params = params or params_for_test()
        p = self.params
        self.tip = FakeTip(p.CHAIN_ID, p.GENESIS_HEIGHT, p.GENESIS_TIME, 1, p.genesis_header, p.genesis_state())
        self.calls = []                    # (name, thread name)
        self.delay = {}                    # method name -> seconds to sleep inside the call
        self.threads = set()
        self.txs = []
        self.snapshot = None
        self.blocks = {}                   # height -> block bytes
        self.penalty_for = lambda b: 0
        self.relay = False
        self.status_word = "added"
        self.alarm_list = []
        self.closed = False
        self.big = None

    def _enter(self, name):
        self.calls.append((name, threading.current_thread().name))
        self.threads.add(threading.current_thread().name)
        d = self.delay.get(name)
        if d:
            time.sleep(d)

    def close(self):
        self.closed = True

    # offers
    def offer_headers(self, peer, headers, now):
        self._enter("offer_headers")
        return FakeResult(self.status_word, want=[bytes(32)])

    def offer_block(self, peer, block, now):
        self._enter("offer_block")
        return FakeResult(self.status_word, penalty=self.penalty_for(block), relay=self.relay)

    def offer_body(self, peer, bid, body, now):
        self._enter("offer_body")
        return FakeResult("known")

    def offer_tx(self, peer, tx, now):
        self._enter("offer_tx")
        return FakeResult("waiting" if False else "accepted", id=bytes(range(32)), relay=self.relay)

    def offer_snapshot(self, peer, snap, now):
        self._enter("offer_snapshot")
        return FakeResult("accepted", id=bytes(32))

    def tick(self, now):
        self._enter("tick")
        return []

    # peers
    def peer_connected(self, peer, outgoing, now):
        self._enter("peer_connected")

    def peer_gone(self, peer):
        self._enter("peer_gone")

    def peer_clock(self, peer, t, now):
        self._enter("peer_clock")

    def clock_warning(self, now):
        return None

    def wanted(self, now):
        self._enter("wanted")
        return []

    def asked(self, peer, bid, now):
        self._enter("asked")

    def ask_failed(self, peer, bid, now):
        self._enter("ask_failed")

    # reading
    def ready(self, now=None):
        return True

    def status(self, bid):
        self._enter("status")
        return "best" if bid == self.params.CHAIN_ID else "unknown"

    def header(self, bid):
        self._enter("header")
        return self.params.genesis_header if bid == self.params.CHAIN_ID else None

    def block(self, bid):
        self._enter("block")
        if self.big is not None:
            return self.big
        return None

    def id_at(self, height):
        self._enter("id_at")
        return self.params.CHAIN_ID if height == self.params.GENESIS_HEIGHT else None

    def headers_from(self, height, count):
        self._enter("headers_from")
        return []

    def blocks_from(self, height, max_bytes):
        self._enter("blocks_from")
        if self.big is not None:
            return [self.big]
        return []

    def waiting_txs(self):
        return list(self.txs)

    def waiting_ids(self, limit=5000):
        return []

    def waiting_tx(self, txid):
        self._enter("waiting_tx")
        return None

    def waiting_info(self, limit=500):
        return []

    def locate(self, ids):
        self._enter("locate")
        if not isinstance(ids, (list, tuple)) or len(ids) > 64:
            return None
        return self.params.CHAIN_ID, self.params.GENESIS_HEIGHT

    def waiting_snapshot(self):
        return self.snapshot

    def alarms(self):
        return list(self.alarm_list)
