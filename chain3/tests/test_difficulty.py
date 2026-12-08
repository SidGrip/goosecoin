import pytest

from goose3.difficulty import HeaderChain, next_target_at
from goose3.params import MAX, params_for_test

# The worked numbers below were written for 60-second blocks and a 30-block window; the formula of 04 §2 is
# the same for any values, so these tests keep them. test_the_launch_values_* checks 30 s and 60 blocks.
P = params_for_test(BLOCK_TIME=60, RETARGET_WINDOW=30, START_TARGET=params_for_test().START_TARGET >> 1)
S = P.START_TARGET


def tgt(table):
    return lambda i: table[i]


def test_heights_0_to_2_use_the_start_target_whatever_the_chain_says():
    for h in (0, 1, 2):
        assert next_target_at(P, h, lambda i: 12345, lambda i: i * 1000) == S


def test_height_3_uses_a_window_of_one_block():
    # n = min(1, 30) = 1: avg = T_2, span = t_2 - t_1, want = 60
    t = {1: S, 2: S}
    times = {1: 1000, 2: 1060}
    assert next_target_at(P, 3, tgt(t), tgt(times)) == S                  # on schedule: unchanged
    times = {1: 1000, 2: 1090}                                            # 30 s too slow, so easier
    assert next_target_at(P, 3, tgt(t), tgt(times)) == S * 90 // 60


def test_window_grows_until_retarget_window():
    # at height h the window is min(h - 2, 30) blocks: the span reaches back to t_(h-1-n)
    for h in (4, 10, 31, 32, 33, 100):
        n = min(h - 2, 30)
        times = {i: 1000 + i * 70 for i in range(0, h)}
        t = {i: S + i for i in range(0, h)}
        avg = sum(t[i] for i in range(h - n, h)) // n
        want = 60 * n
        span = times[h - 1] - times[h - 1 - n]
        assert span == 70 * n
        assert next_target_at(P, h, tgt(t), tgt(times)) == avg * span // want
    # the window never reaches the first block: h - 1 - n >= 1
    for h in range(3, 80):
        assert h - 1 - min(h - 2, 30) >= 1


def test_the_window_never_reads_height_0():
    seen = set()

    def tg(i):
        seen.add(i)
        return S
    for h in range(3, 70):
        next_target_at(P, h, tg, lambda i: (seen.add(i), 1000 + 60 * i)[1])
    assert 0 not in seen and 1 in seen


def test_both_clamps():
    h = 40
    t = {i: S for i in range(h)}
    # blocks far too fast: span is clamped to want // 2, the target halves (harder)
    fast = {i: 1000 + i for i in range(h)}
    assert next_target_at(P, h, tgt(t), tgt(fast)) == S * 30 // 60 == S // 2
    # blocks far too slow: span is clamped to want * 2, the target doubles (easier)
    slow = {i: 1000 + i * 10_000 for i in range(h)}
    assert next_target_at(P, h, tgt(t), tgt(slow)) == S * 2
    # exactly on the clamps
    edge = {i: 1000 + i * 30 for i in range(h)}
    assert next_target_at(P, h, tgt(t), tgt(edge)) == S // 2
    edge = {i: 1000 + i * 120 for i in range(h)}
    assert next_target_at(P, h, tgt(t), tgt(edge)) == S * 2
    # just inside
    inside = {i: 1000 + i * 31 for i in range(h)}
    assert next_target_at(P, h, tgt(t), tgt(inside)) == S * 31 // 60


def test_pow_limit_caps_the_target():
    h = 40
    t = {i: P.POW_LIMIT for i in range(h)}
    slow = {i: 1000 + i * 10_000 for i in range(h)}
    assert next_target_at(P, h, tgt(t), tgt(slow)) == P.POW_LIMIT
    t = {i: P.POW_LIMIT - 5 for i in range(h)}
    assert next_target_at(P, h, tgt(t), tgt(slow)) == P.POW_LIMIT


def test_target_never_falls_below_one():
    h = 40
    t = {i: 1 for i in range(h)}
    fast = {i: 1000 + i for i in range(h)}
    assert next_target_at(P, h, tgt(t), tgt(fast)) == 1
    t = {i: 2 for i in range(h)}
    assert next_target_at(P, h, tgt(t), tgt(fast)) == 1
    t = {i: 3 for i in range(h)}
    assert next_target_at(P, h, tgt(t), tgt(fast)) == 1          # 3 * 30 // 60 = 1


def test_product_needs_more_than_256_bits():
    pl = params_for_test(POW_LIMIT=MAX, START_TARGET=MAX >> 1)
    h = 40
    t = {i: MAX - 1 for i in range(h)}
    slow = {i: 1000 + i * 10_000 for i in range(h)}
    assert (MAX - 1) * 120 * 29 > MAX
    assert next_target_at(pl, h, tgt(t), tgt(slow)) == MAX


def test_header_chain_reads_its_own_tip():
    c = HeaderChain.synthetic(P, 50)
    assert c.tip_height == 50 and c.next_target() == S
    # a chain with every block twice as fast gets a harder target
    fast = HeaderChain.synthetic(P, 50, spacing=30)
    assert fast.next_target() == S // 2
    slow = HeaderChain.synthetic(P, 50, spacing=1000)
    assert slow.next_target() == S * 2


def test_chain_work_counts_heights_1_to_tip():
    c = HeaderChain(P)
    assert c.work == 0
    c = HeaderChain.synthetic(P, 10)
    assert c.work == 10 * (1 << 12)
    assert c.truncated(4).work == 4 * (1 << 12) and c.truncated(0).work == 0


def test_the_launch_values_30_second_blocks_and_a_60_block_window():
    """g, 2026-12-02: 30-second blocks; the window stays 30 minutes, so it is 60 blocks."""
    q = params_for_test()
    assert (q.BLOCK_TIME, q.RETARGET_WINDOW) == (30, 60) and q.START_TARGET == MAX >> 11
    s0 = q.START_TARGET
    assert HeaderChain.synthetic(q, 100, spacing=30).next_target() == s0            # on schedule: unchanged
    assert HeaderChain.synthetic(q, 100, spacing=15).next_target() == s0 // 2       # twice as fast: harder
    assert HeaderChain.synthetic(q, 100, spacing=60).next_target() == s0 * 2        # twice as slow: easier
    for h in (3, 30, 61, 62, 63, 200):
        n = min(h - 2, 60)
        times = {i: 1000 + i * 45 for i in range(h)}
        t = {i: s0 for i in range(h)}
        assert next_target_at(q, h, tgt(t), tgt(times)) == s0 * (45 * n) // (30 * n)
