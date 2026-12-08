"""What the network part does with the core's words that came with its fix round: the status
`early` and the event `snapshot` (07 §4: a snapshot later than the tip's time is kept aside, not
relayed, and judged again at every tip; when it then becomes the waiting one, it is news)."""
from goosenode.net.app import Node
from goosenode.net.limits import NetLimits

from fakecore import FakeCore, FakeEvent, FakeResult
from harness import call, start

PEER = "http://127.0.0.1:9"


def news_of(node):
    p = node.peers.get(PEER)
    return [(k, bytes(pl)) for k, pl, _ in p.news]


def test_a_snapshot_kept_aside_is_not_relayed_and_is_news_when_it_becomes_the_waiting_one():
    core = FakeCore()
    core.snapshot = b"\x05" * 40
    n = Node(core, core.params, limits=NetLimits(), public=True, peers=[PEER])     # sync made, not started
    try:
        # offered: `early`, no relay (07 §4), the answer says so and nothing is queued
        n.after("127.0.0.5", FakeResult("early", id=bytes(32)), "snapshot", b"\x06" * 40)
        assert news_of(n) == []
        # at a new tip it is the waiting one: the core says `snapshot`; on the core thread ...
        core.tick = lambda now: [FakeEvent("tip", id=bytes(32), height=1), FakeEvent("snapshot", id=bytes(32))]
        n._on_tick(core, n.clock.now())
        assert news_of(n) == [("snapshot", b"\x05" * 40)]
    finally:
        n.server.listener.close()
        import logging
        logging.getLogger("goosenode").removeHandler(n.ring)


def test_the_snapshot_event_in_the_answer_to_a_block_from_a_peer_is_news_too():
    core = FakeCore()
    core.snapshot = b"\x07" * 40
    core.relay = False
    events = [FakeEvent("snapshot", id=bytes(32))]
    core.offer_block = lambda peer, block, now: FakeResult("accepted", events=events)
    n = start(core=core, peers=[PEER], start_sync=True)
    try:
        r = call(n.port, "POST", "/p2p/block", {"block": "00" * 300}, source="127.0.0.5")
        assert r[0] == 200 and r[2]["status"] == "accepted"
        assert news_of(n) == [("snapshot", b"\x07" * 40)]
        core.offer_snapshot = lambda peer, snap, now: FakeResult("early", id=bytes(32))
        r = call(n.port, "POST", "/p2p/snapshot", {"snapshot": "08" * 40}, source="127.0.0.5")
        assert r[0] == 200 and r[2]["status"] == "early" and r[2]["ok"] is True
        assert news_of(n) == [("snapshot", b"\x07" * 40)]                        # the early one is not news
    finally:
        n.stop()
