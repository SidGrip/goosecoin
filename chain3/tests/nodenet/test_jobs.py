"""The core thread: one thread, classes that do not starve each other, answers that do not wait."""
import threading
import time

import pytest

from goosenode.net import jobs as J
from goosenode.net.clock import Clock, FakeClock
from goosenode.net.limits import NetLimits

from fakecore import FakeCore
from harness import call, start


def test_every_core_call_runs_on_the_one_core_thread():
    core = FakeCore()
    n = start(core=core)
    try:
        for path in ("/p2p/headers?from=0&count=3", "/p2p/blocks?from=0&bytes=100", "/api/block?height=0"):
            call(n.port, "GET", path, source="127.0.0.%d" % (2 + hash(path) % 50))
        call(n.port, "POST", "/p2p/tx", {"tx": "00"})
        call(n.port, "POST", "/p2p/block", {"block": "00" * 300})
        call(n.port, "POST", "/p2p/locate", {"ids": ["00" * 32]})
        assert core.threads == {"core-thread"}, core.threads
    finally:
        n.stop()


def test_a_block_waits_for_one_job_however_many_reads_and_entries_are_queued():
    core = FakeCore()
    lim = NetLimits()
    ran = []
    jobs = J.Jobs(core, lim, Clock(), tick_every=3600)
    jobs.order_log = ran
    gate = threading.Event()
    jobs.start()
    jobs.submit(J.READS, lambda c: gate.wait(5))      # the job that is running
    time.sleep(0.1)
    busy = 0
    for i in range(10_000):                                   # 10,000 offered: the queues are full at their bounds
        cls = J.READS if i % 2 else J.ENTRIES
        try:
            jobs.submit(cls, lambda c: None)
        except J.Busy:
            busy += 1
    assert busy > 10_000 - lim.QUEUE_READS - lim.QUEUE_ENTRIES - 5
    blk = jobs.submit(J.BLOCKS, lambda c: None)
    ctl = jobs.submit(J.CONTROL, lambda c: None)
    gate.set()
    assert blk.done.wait(5) and ctl.done.wait(5)
    # the running job, then control, then the block: nothing of the 2,048 queued ones before it
    assert ran[:3] == [J.READS, J.CONTROL, J.BLOCKS], ran[:5]
    jobs.stop()


def test_a_full_queue_answers_busy_at_once():
    core = FakeCore()
    lim = NetLimits(QUEUE_ENTRIES=3)
    jobs = J.Jobs(core, lim, Clock(), tick_every=3600)       # not started: nothing is taken
    for _ in range(3):
        jobs.submit(J.ENTRIES, lambda c: None)
    t0 = time.monotonic()
    with pytest.raises(J.Busy):
        jobs.submit(J.ENTRIES, lambda c: None)
    assert time.monotonic() - t0 < 0.05
    jobs.submit(J.BLOCKS, lambda c: None)                    # another class is not affected


def test_full_queue_is_503_busy_over_http():
    core = FakeCore()
    core.delay["offer_tx"] = 0.4
    n = start(core=core, limits=NetLimits(QUEUE_ENTRIES=2, RATE_POST=1000.0, WORKERS=16))
    try:
        res = []

        def post(i):
            res.append(call(n.port, "POST", "/p2p/tx", {"tx": "00"}, source="127.0.0.%d" % (2 + i))[0])

        ts = [threading.Thread(target=post, args=(i,)) for i in range(10)]
        [t.start() for t in ts]
        [t.join(10) for t in ts]
        assert res.count(503) >= 5 and res.count(200) >= 2, res
    finally:
        n.stop()


def test_a_lower_class_that_has_waited_long_gets_a_turn():
    core = FakeCore()
    clk = FakeClock()
    lim = NetLimits(STARVE_SECONDS=2.0)
    ran = []
    jobs = J.Jobs(core, lim, clk, tick_every=3600)
    jobs.order_log = ran
    jobs.submit(J.READS, lambda c: None)
    clk.advance(3)
    for _ in range(3):
        jobs.submit(J.BLOCKS, lambda c: None)
    jobs.start()
    deadline = time.monotonic() + 3
    while len(ran) < 4 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert ran[0] == J.READS and ran[1:] == [J.BLOCKS] * 3
    jobs.stop()


def test_answers_that_need_only_the_tip_do_not_wait_for_a_slow_block_check():
    core = FakeCore()
    core.delay["offer_block"] = 1.5                 # a block check that takes (a scaled) 8 seconds
    n = start(core=core)
    try:
        t = threading.Thread(target=lambda: call(n.port, "POST", "/p2p/block", {"block": "00" * 300},
                                                 source="127.0.0.5"), daemon=True)
        t.start()
        time.sleep(0.3)
        assert ("offer_block", "core-thread") in core.calls
        t0 = time.monotonic()
        a = "00" * 32
        for path in ("/p2p/info", "/api/status", f"/api/account?addr={a}", f"/api/quote?from={a}&amount=5&fee=1"):
            st, hd, body = call(n.port, "GET", path, source="127.0.0.6")
            assert st == 200, (path, body)
        assert time.monotonic() - t0 < 0.5
        # a read of the store, in contrast, waits behind the running job
        t1 = time.monotonic()
        st, hd, body = call(n.port, "GET", "/p2p/headers?from=0&count=1", source="127.0.0.7")
        assert st == 200 and time.monotonic() - t1 > 0.5
        t.join(5)
    finally:
        n.stop()


def test_a_nodefault_in_a_job_stops_the_node_and_other_errors_do_not():
    from goose3.errors import NodeFault
    core = FakeCore()
    n = start(core=core)
    try:
        def bug(c):
            raise KeyError("a bug")
        with pytest.raises(KeyError):
            n.jobs.call(J.READS, bug, 5)
        assert not n.stop_event.is_set()
        assert call(n.port, "GET", "/p2p/info")[0] == 200
        def bad_disk(c):
            raise NodeFault("disk full")
        with pytest.raises(NodeFault):
            n.jobs.call(J.READS, bad_disk, 5)
        assert n.stop_event.is_set() and n.fault is not None
    finally:
        n.stop()
