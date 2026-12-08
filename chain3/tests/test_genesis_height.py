"""01 and 04: a chain whose first block is at GENESIS_HEIGHT above 0."""
from goose3 import difficulty, invariants
from goose3.params import MAX

from helpers import fast, short, wallet

G = 100
M = wallet(1)


def p_at(**kw):
    return short(GENESIS_HEIGHT=G, VERSION_SCHEDULE=((G, 1),), RETARGET_WINDOW=4, **kw)


def test_the_first_block_has_height_genesis_height_and_the_start_target():
    p = p_at()
    from goose3.chain import Chain
    c = Chain(p)
    assert c.height == G
    c.extend(M.addr)
    assert c.height == G + 1
    assert c.headers.target_at(G + 1) == p.START_TARGET


def test_retarget_counts_from_genesis_height():
    p = p_at(START_TARGET=MAX >> 8, POW_LIMIT=MAX >> 4)
    tt = lambda i: p.START_TARGET
    spacing = p.BLOCK_TIME
    time_at = lambda i: 1000 + (i - G) * spacing
    # r = h - G: up to r == 2 the start target; from r == 3 the average of the blocks so far
    for h in (G + 1, G + 2):
        assert difficulty.next_target_at(p, h, tt, time_at) == p.START_TARGET
    assert difficulty.next_target_at(p, G + 3, tt, time_at) == p.START_TARGET        # on time: unchanged
    slow = lambda i: 1000 + (i - G) * spacing * 2
    assert difficulty.next_target_at(p, G + 3, tt, slow) == p.START_TARGET * 2        # twice as slow: twice the target
    # the window never reaches below GENESIS_HEIGHT + 1
    seen = []
    def tgt(i):
        seen.append(i)
        return p.START_TARGET
    def tim(i):
        seen.append(i)
        return time_at(i)
    for h in range(G + 1, G + 12):
        seen.clear()
        difficulty.next_target_at(p, h, tgt, tim)
        assert all(i >= G + 1 for i in seen) or h - G <= 2
        assert all(i >= G for i in seen)


def test_a_chain_runs_and_keeps_the_invariants_from_a_nonzero_start():
    p = p_at()
    from goose3.chain import Chain
    c = Chain(p)
    for i in range(25):
        c.extend(M.addr)
    invariants.check_state(p, c.state, c.height)
    assert c.height == G + 25
    # a payout day boundary is relative to the height, not to the first block: DAY_BLOCKS divides 100
    assert c.height % p.DAY_BLOCKS == 5


def test_state_change_in_the_first_block_of_a_later_version():
    from test_review2 import retune
    p = short(GENESIS_HEIGHT=G, VERSION_SCHEDULE=((G, 1), (G + 5, 2)), STATE_CHANGES=((2, retune),))
    assert p.state_change_at(G) is None and p.state_change_at(G + 5) is retune
    from goose3.chain import Chain
    c = Chain(p)
    for _ in range(8):
        c.extend(M.addr)
    assert c.height == G + 8
