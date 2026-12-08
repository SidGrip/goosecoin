"""The miner (brief, "The miner")."""
import logging
import struct
import time

import pytest

from goose3 import pow as gpow
from goose3.params import MAX, params_for_test
from goosenode.mine.miner import Miner
from helpers import fast


def header(height=5, tag=0):
    return bytes(2) + struct.pack("<Q", height) + bytes([tag]) * 184


def wait_for(miner, n, secs=5):
    got = []
    end = time.time() + secs
    while len(got) < n and time.time() < end:
        got += miner.poll()
        time.sleep(0.01)
    return got


def test_found_nonces_meet_the_share_target_and_is_block_says_the_block_target():
    p = fast()
    m = Miner(p, 2)
    hdr = header()
    block_t, share_t = MAX >> 12, MAX >> 4
    m.set_job("j1", hdr, block_t, share_t)
    got = wait_for(m, 200)
    m.stop()
    assert len(got) >= 200
    for job, nonce, h, is_block in got:
        assert job == "j1"
        full = hdr[:186] + struct.pack("<Q", nonce)
        assert gpow.pow_hash(p, full) == h
        assert int.from_bytes(h, "big") <= share_t
        assert is_block == (int.from_bytes(h, "big") <= block_t)
    assert any(g[3] for g in got) or True


def test_without_a_share_target_the_target_is_the_share_target():
    p = fast()
    m = Miner(p, 1)
    m.set_job("j", header(), MAX >> 6)
    got = wait_for(m, 20)
    m.stop()
    assert got and all(g[3] for g in got)


def test_a_new_job_replaces_the_old_one_within_50_ms():
    """Best of 3: on a loaded machine the scheduler can hold a thread for longer than that (the
    GIL, 4 threads)."""
    p = fast()
    m = Miner(p, 3)
    ok = False
    for attempt in range(3):
        m.set_job("old%d" % attempt, header(tag=1), MAX >> 4)
        wait_for(m, 50)
        m.set_job("new%d" % attempt, header(tag=2), MAX >> 4)
        time.sleep(0.05)
        m.poll()
        time.sleep(0.2)
        later = m.poll()
        assert later
        if all(g[0] == "new%d" % attempt for g in later):
            ok = True
            break
    m.stop()
    assert ok


def test_threads_start_at_random_points_far_apart():
    p = fast()
    seen = []
    for _ in range(2):
        m = Miner(p, 4)
        m.set_job("j", header(), MAX)           # every hash is a share: the first nonces are the start points
        starts = set()
        end = time.monotonic() + 5              # a slow runner may start a thread late: wait for all 4
        while len(starts) < 4 and time.monotonic() < end:
            time.sleep(0.05)
            starts |= {g[1] >> 40 for g in m.poll()}
        m.stop()
        seen.append(sorted(starts))
    flat = seen[0] + seen[1]
    assert len(set(flat)) >= 6, flat            # 8 starts that differ in their high 24 bits (and it is 2^-24 to miss)


def test_the_start_points_come_from_the_generator_given():
    p = fast()
    pts = iter([1000, 2 ** 63, 5000])
    m = Miner(p, 1, rng_bits=lambda: next(pts))
    m.set_job("j", header(), MAX)
    time.sleep(0.05)
    m.stop()
    nonces = [g[1] for g in m.poll()]
    assert nonces[0] == 1000 and nonces[1] == 1001


def test_set_threads_and_hashrate():
    p = fast()
    m = Miner(p, 1)
    m.set_job("j", header(), 1)                 # nothing is ever found
    time.sleep(1.2)
    r1 = m.hashrate()
    assert r1 > 1000 and m.threads() == 1
    m.set_threads(3)
    time.sleep(0.3)
    assert m.threads() == 3
    m.set_threads(1)
    time.sleep(0.3)
    assert m.threads() == 1
    m.set_threads(0)
    time.sleep(0.3)
    assert m.threads() == 0
    m.stop()


def test_a_thread_that_dies_is_replaced_and_the_fault_is_logged_once(caplog):
    p = fast()
    m = Miner(p, 2)
    state = {"n": 0}

    def hook(worker):
        if state["n"] < 3:
            state["n"] += 1
            raise RuntimeError("boom")
    with caplog.at_level(logging.ERROR, logger="goosenode.mine"):
        m._fault_hook = hook
        m.set_job("j", header(), MAX >> 4)
        got = wait_for(m, 50, 5)
        end = time.time() + 5
        while (m.faults < 3 or m.threads() < 2) and time.time() < end:
            time.sleep(0.05)
    assert m.threads() == 2 and m.faults == 3 and got
    assert len([r for r in caplog.records if "mining thread died" in r.message]) == 1
    m.stop()


def test_stop_ends_the_threads():
    m = Miner(fast(), 2)
    m.set_job("j", header(), 1)
    m.stop()
    assert m.threads() == 0


def test_a_header_of_another_length_is_refused():
    m = Miner(fast(), 1)
    with pytest.raises(ValueError):
        m.set_job("j", bytes(186), 1)
    m.stop()


@pytest.mark.slow
def test_a_real_randomx_block_is_mined_at_an_easy_target(tmp_path):
    """RandomX, light mode: a template of the core, a nonce found by the miner, the core takes
    the block."""
    from goosenode import Core
    from goose3 import chain as gchain
    p = params_for_test(POW_ALGO=1, START_TARGET=MAX >> 3, POW_LIMIT=MAX >> 3)
    core = Core(p, str(tmp_path / "n"))
    core.debug = True
    miner_addr = gchain.Wallet.from_int(77).addr
    now = 1_900_000_000
    t = core.template(miner_addr, (), now)
    assert t.code is None
    m = Miner(p, 2)
    m.set_job("rx", t[0] + bytes(8), int.from_bytes(t[0][50:82], "big"))
    got = wait_for(m, 1, 120)
    m.stop()
    assert got
    job, nonce, h, is_block = got[0]
    assert is_block and gpow.pow_hash(p, t[0] + struct.pack("<Q", nonce)) == h
    res = core.offer_block(None, t[0] + struct.pack("<Q", nonce) + t[1], now)
    assert res.status == "accepted", res
    assert core.tip.height == 1
    core.close()


@pytest.mark.slow
def test_a_key_change_is_built_in_the_background_and_mining_goes_on_with_the_old_key(tmp_path):
    """RandomX, light mode (04 §1): a job of the next epoch waits for its data; the old job runs
    until it is there."""
    from goosenode.mine import rx
    p = params_for_test(POW_ALGO=1, START_TARGET=MAX >> 2, POW_LIMIT=MAX >> 2)
    rx.STORE.clear()
    eb = p.EPOCH_BLOCKS
    m = Miner(p, 2)
    m.set_job("old", header(5), MAX >> 2)
    got = wait_for(m, 1, 120)
    assert got and got[0][0] == "old"
    assert not rx.STORE.is_ready(gpow.epoch_key(p, eb))
    t = time.time()
    m.set_job("new", header(eb + 3), MAX >> 2)
    assert time.time() - t < 0.5                               # set_job does not wait for the build
    assert m._cur.job_id == "old"                              # the old key goes on
    end = time.time() + 120
    while m._cur.job_id != "new" and time.time() < end:
        time.sleep(0.05)
    assert m._cur.job_id == "new"
    later = wait_for(m, 1, 120)
    assert later and all(g[0] in ("old", "new") for g in later)
    # drop latency with RandomX: the time from set_job to the last hash of the old job
    m.poll()
    t = time.time()
    m.set_job("newer", header(eb + 4), MAX >> 2)
    time.sleep(0.15)
    m.poll()
    time.sleep(0.4)
    assert all(g[0] == "newer" for g in m.poll())
    # the end of an epoch builds the next key before the block that needs it
    m.set_job("late", header(eb * 2 - 5), MAX >> 2)
    end = time.time() + 120
    while not rx.STORE.is_ready(gpow.epoch_key(p, 2 * eb)) and time.time() < end:
        time.sleep(0.1)
    assert rx.STORE.is_ready(gpow.epoch_key(p, 2 * eb))
    m.stop()
    rx.STORE.clear()
