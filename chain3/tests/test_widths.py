"""Hard requirement 4: the limits the rulebook states, written down and checked at their bounds."""
import pytest

from goose3 import state as st, transition, widths
from goose3.errors import WidthError
from goose3.params import MAX, params_for_test

from helpers import acct, chain_at, sci_of, short, user, wallet

P = params_for_test()


def bits(x):
    return x.bit_length()


def test_helpers_refuse_what_does_not_fit():
    assert widths.u64(widths.U64) == widths.U64
    with pytest.raises(WidthError):
        widths.u64(widths.U64 + 1)
    with pytest.raises(WidthError):
        widths.u64(-1)
    assert widths.u128(widths.U128) == widths.U128
    with pytest.raises(WidthError):
        widths.u128(widths.U128 + 1)
    a = acct(balance=widths.U64)
    with pytest.raises(WidthError):
        a.add_balance(1)


def test_products_that_need_more_than_64_bits_at_the_stated_bounds():
    """01 §1, 03 §2.4, 08 §6.1: these need 128 bits and fit in them."""
    part = P.MAX_SUPPLY * (P.SPREAD_DAYS - 1)
    assert bits(part) <= 128 and bits(P.MAX_SUPPLY * 253) <= 64          # here 64 bits would do; 06 §1 allows 2^56
    share = P.MAX_SUPPLY * P.CAP_MILLI
    assert 64 < bits(share) <= 128
    # many accounts at the cap: with the 48-hour window (g, 2026-12-02) four billion of them pass 64 bits,
    # which is why 03 §2.3 adds the gains in 128 bits
    assert 64 < bits(P.CAP_MILLI * (1 << 32)) <= 128


def test_sums_and_products_that_fit_in_64_bits():
    W = P.MAX_SPLIT * P.MAX_WEIGHT
    assert 32 < bits(W) <= 64                                             # 03 §4.1: more than 32 bits
    r = P.MAX_SUPPLY // P.EMISSION_K
    assert bits((r // 5) * P.MAX_WEIGHT) <= 64
    # mainnet day length: orig * (D + 4n) and size * VAULT_DRIP stay below 2^64
    D = 2880
    assert bits(P.MAX_SUPPLY * (D + 4 * D)) <= 64
    assert bits(P.MAX_SUPPLY * P.VAULT_DRIP_BLOCKS) <= 64
    assert bits(P.MAX_SUPPLY) <= 50 and P.MAX_SUPPLY < (1 << 63)
    assert bits(P.MAX_SUPPLY * (1 << 8)) <= 64                            # amount + fee cannot wrap


def test_difficulty_product_needs_more_than_256_bits():
    avg = MAX
    span_max = P.BLOCK_TIME * P.RETARGET_WINDOW * 2
    assert 256 < bits(avg * span_max) <= 512


def test_chain_work_stays_below_320_bits_for_a_billion_billion_blocks():
    from goose3.pow import work_of_target
    assert bits(work_of_target(1) * 10**18) <= 320


def test_the_pile_part_at_the_bounds_equals_exact_integer_arithmetic():
    """08 §6.1: pile.pool * (pile.days - 1) is a 128-bit product; at the bounds of 06 §1 it needs more than 64 bits."""
    p = short(MAX_SUPPLY=1 << 56, SPREAD_DAYS=254)
    big = (1 << 64) - 1                                    # a u64 pile, larger than any real one
    (days, pool, vault), lp, lv = transition.spread(p, (255, 0, 0), big, big)
    assert (days, pool, vault) == (253, big, big)
    assert lp == lv == big * 253 // 254 and bits(big * 253) > 64
    assert lp <= big


def test_the_pool_share_at_the_bounds():
    p = short(CAP_MILLI_PER_SEC=40_000)
    # one account at the cap with the whole pool balance: share = budget * gain // total = budget
    cap = p.CAP_MILLI
    users = [user(1, wallet(1).addr, elig=cap * 5, booked=[(2, 0), (8, cap * 5)]),
             user(2, wallet(2).addr, elig=cap * 5, booked=[(2, 0), (8, cap * 5)])]
    base = {}
    from goose3.params import POOL, VAULT
    base[POOL] = acct(balance=p.MAX_SUPPLY // 2)
    base[VAULT] = acct(balance=p.MAX_SUPPLY // 2)
    plan = transition.step_a(p, st.State.from_accounts(base, sci=sci_of(p, users)), 10)
    budget = p.MAX_SUPPLY // 2                             # the whole balance: the spread is over (pile.days 0)
    assert plan.pool_budget == budget
    assert [s for _, s in plan.pool_list] == [budget * cap // (2 * cap)] * 2
    assert 64 < bits(budget * cap) <= 128                      # the product really needs more than 64 bits
    assert sum(s for _, s in plan.pool_list) <= budget
    assert sum(s for _, s in plan.vault_list) <= p.MAX_SUPPLY // 2


def test_a_total_at_2_to_the_63_minus_1_is_stored():
    from goose3.chain import make_snapshot
    p = short()
    w = wallet(3)
    c = chain_at(p, {}, 0)
    c.extend(w.addr, snapshots=[make_snapshot(p, 1000, 0, confirms=[(4, w.addr, 0)],
                                              entries=[(4, (1 << 63) - 1, p.SCI_TEAM)])])
    assert c.state.sci.users[4].milli == (1 << 63) - 1


def test_the_state_arrays_refuse_values_over_u64():
    from array import array
    with pytest.raises(OverflowError):
        array("Q", [1 << 64])


def test_the_128_bit_marks_of_03_hold_at_the_upper_bounds_of_06_1():
    """03 §2.3, §4.1, §4.3, §4.8, 08 §6.1: at the largest values 06 §1 allows, each marked product and sum
    needs more than 64 bits where the text says so and fits 128 bits."""
    supply, d, w32 = 1 << 56, 1 << 20, (1 << 32) - 1
    assert bits((supply // 5) * w32) <= 128                        # miners_total * weight
    assert bits(supply * (d + 4 * d)) <= 128                       # orig * (D + 4n), n <= D
    assert bits(supply * w32) <= 128                               # gross * min(VAULT_DRIP_BLOCKS, ...)
    assert bits(supply * 253) <= 64                                # pile.pool * (pile.days - 1), pile.pool <= mined
    assert bits(supply * w32) < 96
    cap = (1 << 63) - 1
    assert bits(cap * (1 << 62)) <= 128                            # the sum of gains over 2^62 addresses
    assert bits(supply * cap) <= 128                               # budget * gain (03 §2.4, §2.5)


def test_the_drip_and_reward_paths_use_the_128_bit_helper():
    import inspect
    src = inspect.getsource(transition)
    for needle in ("u128(miners_total * weight)", "u128(sum(gains.values()))", "u128(orig * rate)",
                   "u128(budget * gains[a])", "u128(vb * gains[a])", "u128(gross * min(drip",
                   "u128(pool * (days - 1))", "u128(vault * (days - 1))"):
        assert needle in src, needle
