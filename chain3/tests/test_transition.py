"""One focused scenario per step of 03 (and the worked examples of the rulebook)."""
import pytest

from goose3 import chain as gchain, invariants, state as st, transition
from goose3.errors import BlockError
from goose3.params import BURN, POOL, VAULT, params_for_test

from goose3.chain import make_snapshot

from helpers import acct, chain_at, dev_of, fast, fee_split, mtot, pool_of, reward_of, short, user, vault_solo, wallet

M = wallet(1)            # a miner
A, B, C = wallet(2), wallet(3), wallet(4)
T = gchain.admin_wallet()   # the admin key of goosecoin-3-test


def tr(acc, name):
    a = getattr(acc, name)
    k = 2 if name in ("held", "vesting") else 1
    return [tuple(a[i:i + k]) if k > 1 else a[i] for i in range(0, len(a), k)]


# ---------------------------------------------------------------- 03 §2.1, §4.1 reward

def test_first_reward_is_about_2_198_goose():
    p = fast()
    r = reward_of(p)
    assert r == 219_795_484 and abs(r * 1000 - 2198 * p.COIN) < p.COIN       # about 2.198 GOOSE (10,000,000 GOOSE, K 4,549,684)


def test_solo_block_reward_split():
    p = fast()
    c = chain_at(p, {}, 0)
    c.extend(M.addr)
    r = reward_of(p)
    s = c.state
    assert s.mined == r
    assert s.balance(M.addr) == mtot(r)
    assert s.balance(POOL) == pool_of(r)
    assert s.balance(VAULT) == vault_solo(r)
    assert tr(s.get(M.addr), "presence") == [1]
    assert dev_of(r) + mtot(r) + pool_of(r) + vault_solo(r) == r and s.balance(p.DEV_ADDR) == dev_of(r)
    invariants.check_state(p, s, 1)


def test_split_reward_weights_dust_to_vault_and_miner_outside_the_split_gets_nothing():
    p = fast()
    c = chain_at(p, {}, 0)
    c.extend(M.addr, split=[(A.addr, 1), (B.addr, 2), (C.addr, 4)])
    r = reward_of(p)
    mt = mtot(r)
    got = [mt * w // 7 for w in (1, 2, 4)]
    s = c.state
    order = sorted([(A.addr, 1), (B.addr, 2), (C.addr, 4)])
    for (a, w), g in zip([(A.addr, 1), (B.addr, 2), (C.addr, 4)], got):
        assert s.balance(a) == g
    assert M.addr not in s.accounts
    assert s.balance(VAULT) == r - dev_of(r) - pool_of(r) - sum(got)
    assert sum(got) <= mt and mt - sum(got) < 7           # the dust goes to the vault, not the miners
    assert all(tr(s.get(a), "presence") == [1] for a in (A.addr, B.addr, C.addr))


def test_member_with_a_zero_share_gets_nothing():
    p = fast(MAX_WEIGHT=10**9)
    c = chain_at(p, {}, 0)
    # weights 1 and 10^9: the small one's share is below one unit
    c.extend(M.addr, split=[(A.addr, 1), (B.addr, 10**9)])
    s = c.state
    r = reward_of(p)
    assert s.balance(A.addr) == mtot(r) * 1 // (10**9 + 1) == 0
    assert s.balance(B.addr) == mtot(r) * 10**9 // (10**9 + 1)


def test_the_reward_runs_out_with_the_supply():
    p = fast()
    c = chain_at(p, {}, 5, mined=p.MAX_SUPPLY - 3)
    c.extend(M.addr)
    assert c.state.mined == p.MAX_SUPPLY - 3 and c.state.balance(M.addr) == 0


# ---------------------------------------------------------------- 03 §2 and §4.2, §4.4, §4.9

def payout_state(p):
    return {
        POOL: acct(balance=1_000_000),
        VAULT: acct(balance=2_000_000),
    }


def payout_users():
    """Three science users: A (gain 4000), B (2000) and E (999, under the floor)."""
    return [user(1, A.addr, elig=5000, booked=[(2, 1000), (8, 5000)]),
            user(2, B.addr, elig=4000, booked=[(3, 2000), (9, 4000)]),
            user(4, wallet(5).addr, elig=5999, booked=[(2, 5000), (8, 5999)])]


def test_payout_day_pool_and_vault_lists():
    p = short()
    c = chain_at(p, payout_state(p), 9, users=payout_users())
    c.extend(M.addr)
    r = reward_of(p)
    s = c.state
    # gains: A 4000, B 2000 (E is under the floor): total 6000
    assert s.balance(POOL) == 1 + pool_of(r)                 # 1,000,000 + pool_of(r) - 999,999 shares (the 1 left is rounding)
    assert tr(s.get(A.addr), "vesting") == [(666_666, 666_666)]
    assert tr(s.get(B.addr), "vesting") == [(333_333, 333_333)]
    assert tr(s.get(A.addr), "held") == [(1_333_333, 10 + p.HOLD_BLOCKS)]
    assert tr(s.get(B.addr), "held") == [(666_666, 10 + p.HOLD_BLOCKS)]
    assert s.balance(VAULT) == 2_000_000 + (vault_solo(r)) - 1_333_333 - 666_666
    assert not s.get(wallet(5).addr).vesting
    # tranches created by this block do not drip in it
    assert s.balance(A.addr) == 0 and s.balance(B.addr) == 0


def test_step_a_reads_only_the_state_before_the_block():
    p = short()
    base = payout_state(p)
    c1 = chain_at(p, base, 9, users=payout_users())
    c1.extend(M.addr)
    # the same block, but its snapshot also raises A's total by a huge amount and A is a member (so it
    # also earns a reward and is booked): the payout lists do not change, and the reward and fees are not
    # in the budget. A is on the team in S, so the rise counts (capped at CAP_MILLI).
    users = payout_users()
    users[0].milli, users[0].team = 5000, p.SCI_TEAM
    c2 = chain_at(p, payout_state(p), 9, users=users)
    c2.extend(M.addr, split=[(A.addr, 1), (M.addr, 1)],
              snapshots=[make_snapshot(p, 1000, 8, entries=[(1, 5000 + 10**9, p.SCI_TEAM)])])
    for who in (A.addr, B.addr):
        assert tr(c1.state.get(who), "vesting") == tr(c2.state.get(who), "vesting")
        assert tr(c1.state.get(who), "held") == tr(c2.state.get(who), "held")
    u = c2.state.sci.users[1]
    assert u.elig == 5000 + p.CAP_MILLI and tuple(u.booked[-2:]) == (10, 5000 + p.CAP_MILLI)


def test_a_fee_in_this_block_is_not_in_the_budget():
    p = short()
    base = payout_state(p)
    s = wallet(9)
    base[s.addr] = acct(balance=50_000_000, nonce=0)
    c = chain_at(p, base, 9, users=payout_users())
    fee = p.MIN_FEE + 123_456
    tx = s.send(p, A.addr, 1_000_000, fee)
    c.extend(M.addr, txs=[tx])
    assert tr(c.state.get(A.addr), "vesting") == [(666_666, 666_666)]                # budget 1,000,000 as before
    assert c.state.balance(POOL) == 1 + pool_of(reward_of(p)) + fee_split(fee)[0]       # 1 left by rounding


def test_no_payout_below_min_accounts():
    p = short(MIN_ACCOUNTS=3)
    c = chain_at(p, payout_state(p), 9, users=payout_users())
    c.extend(M.addr)
    s = c.state
    assert s.balance(POOL) == 1_000_000 + pool_of(reward_of(p))
    assert not s.get(A.addr).vesting and not s.get(A.addr).held
    assert s.balance(VAULT) == 2_000_000 + vault_solo(reward_of(p))


def test_no_pool_payout_when_every_share_is_zero():
    p = short()
    base = payout_state(p)
    base[POOL] = acct(balance=1)
    c = chain_at(p, base, 9, users=payout_users())
    c.extend(M.addr)
    s = c.state
    assert s.balance(POOL) == 1 + pool_of(reward_of(p))
    assert not s.get(A.addr).vesting
    assert s.get(A.addr).held                                    # the vault list is independent


def test_cap_is_applied_before_the_floor_and_the_boundary_record_is_used():
    p = short(CAP_MILLI_PER_SEC=1, BLOCK_TIME=60)               # CAP_MILLI = 1 * 60 * 20 = 1200
    assert p.CAP_MILLI == 1200
    base = payout_state(p)
    c = chain_at(p, base, 9, users=payout_users())
    c.extend(M.addr)
    # A 4000 becomes 1200 and B 2000 becomes 1200: equal shares of 1,000,000
    assert tr(c.state.get(A.addr), "vesting") == [(500_000, 500_000)]
    assert tr(c.state.get(B.addr), "vesting") == [(500_000, 500_000)]
    # a cap equal to the floor (06 §1 allows nothing lower) pays the cap and counts everybody at it
    p2 = short(CAP_MILLI_PER_SEC=1, BLOCK_TIME=60, FLOOR_MILLI=1200)
    c = chain_at(p2, payout_state(p2), 9, users=payout_users())
    c.extend(M.addr)
    assert c.state.get(A.addr).vesting and c.state.get(B.addr).vesting


def test_then_is_the_latest_record_at_or_before_the_boundary():
    p = short()
    # h = 50, tip = 49, WINDOW_BLOCKS = 20: boundary = 29
    users = [user(1, A.addr, elig=7000, booked=[(2, 1000), (25, 3000), (35, 7000)]),
             user(2, B.addr, elig=2100, booked=[(30, 100), (40, 2100)])]   # no booking <= 29: the earliest counts
    base = {POOL: acct(balance=1_000_000), VAULT: acct(balance=0)}
    c = chain_at(p, base, 49, users=users)
    c.extend(M.addr)
    # A: 7000 - 3000 = 4000 (not 6000); B: 2100 - 100 = 2000
    a, b = tr(c.state.get(A.addr), "vesting")[0][0], tr(c.state.get(B.addr), "vesting")[0][0]
    assert (a, b) == (1_000_000 * 4000 // 6000, 1_000_000 * 2000 // 6000)


def test_the_admin_key_address_is_paid_like_any_other():
    """No address is special in the payout lists since the dev fund was removed (2026-12-01)."""
    p = short()
    base = payout_state(p)
    c = chain_at(p, base, 9, users=payout_users() + [user(5, T.addr, elig=4000, booked=[(2, 0), (8, 4000)])])
    c.extend(M.addr)
    # gains A 4000, B 2000, T 4000: total 10000
    t = c.state.get(T.addr)
    assert t.balance == 0 and tr(t, "vesting") == [(400_000, 400_000)]
    assert tr(t, "held")[0][0] == 2_000_000 * 4000 // 10_000


# ---------------------------------------------------------------- 03 §4.3 science drip

def test_science_drip_worked_example():
    p = short(DAY_BLOCKS=60)
    h = 130                                                    # not a payout day (130 % 60 = 10)
    pres = list(range(70, 106))                                # 36 blocks in [h - 60, h - 1]
    base = {
        A.addr: acct(vesting=[(1500, 1500)], presence=[69] + pres),     # 69 + 60 < 130: not counted
        B.addr: acct(vesting=[(10, 10)], presence=[]),                  # 10 * 60 // 18000 = 0, so 1
        C.addr: acct(vesting=[(1500, 5)], presence=[]),                 # take = min(left, 5)
        wallet(6).addr: acct(vesting=[(1500, 1500)], presence=list(range(70, 130))),    # n = 60
        wallet(7).addr: acct(vesting=[(1500, 1500)], presence=[]),                      # n = 0
        wallet(8).addr: acct(vesting=[(1500, 1500)], presence=[130 - 60 - 1, 130 - 60]),   # n = 1
    }
    c = chain_at(p, base, h - 1)
    c.extend(M.addr)
    s = c.state
    assert tr(s.get(A.addr), "vesting") == [(1500, 1483)] and s.balance(A.addr) == 17
    assert tr(s.get(B.addr), "vesting") == [(10, 9)] and s.balance(B.addr) == 1
    assert tr(s.get(C.addr), "vesting") == [] and s.balance(C.addr) == 5          # removed at left == 0
    assert tr(s.get(wallet(6).addr), "vesting") == [(1500, 1500 - 25)]            # 1500 * 300 // 18000
    assert tr(s.get(wallet(7).addr), "vesting") == [(1500, 1495)]                 # 1500 * 60 // 18000 = 5
    assert tr(s.get(wallet(8).addr), "vesting") == [(1500, 1500 - 1500 * 64 // 18000)]


def test_drip_goes_through_every_tranche_in_order():
    p = short()
    h = 5
    base = {A.addr: acct(vesting=[(100_000, 100_000), (7, 3), (50_000, 50_000)], presence=[])}
    c = chain_at(p, base, h - 1)
    c.extend(M.addr, split=[(A.addr, 1)])                                       # A also earns a reward at h
    a = c.state.get(A.addr)
    d1, d2, d3 = 100_000 * 10 // 500, 1, 50_000 * 10 // 500                     # D = 10: orig * 10 // (5 * 100)
    assert tr(a, "vesting") == [(100_000, 100_000 - d1), (7, 2), (50_000, 50_000 - d3)]
    r10 = mtot(reward_of(p))
    assert a.balance == r10 + d1 + d2 + d3


# ---------------------------------------------------------------- 03 §4.5, §4.6, §4.7

def test_presence_is_added_for_members_only():
    p = fast()
    c = chain_at(p, {}, 6)
    c.extend(M.addr, split=[(A.addr, 1), (B.addr, 1)])
    assert tr(c.state.get(A.addr), "presence") == [7] and tr(c.state.get(B.addr), "presence") == [7]
    assert M.addr not in c.state.accounts
    c.extend(M.addr, split=[(A.addr, 1)])
    assert tr(c.state.get(A.addr), "presence") == [7, 8] and tr(c.state.get(B.addr), "presence") == [7]


def test_a_snapshot_changes_nothing_outside_the_science_state_and_the_bookings():
    p = fast()
    c1, c2 = chain_at(p, {}, 6), chain_at(p, {}, 6)
    split = [(A.addr, 1), (B.addr, 3)]
    c1.extend(M.addr, split=split)
    c2.extend(M.addr, split=split, snapshots=[make_snapshot(p, 1000, 5, confirms=[(1, C.addr, 0)])])
    assert c1.state.accounts.keys() == c2.state.accounts.keys()
    for a in c1.state.accounts:
        assert c1.state.accounts[a].balance == c2.state.accounts[a].balance
    assert st.state_root(p, c1.state) != st.state_root(p, c2.state) and c1.blocks[0] != c2.blocks[0]
    assert c2.state.sci.users[1].addr == C.addr and not c1.state.sci.users


# ---------------------------------------------------------------- 03 §4.8 vault drip

def test_vault_drip_unlocks_evenly_from_the_block_the_hold_ends():
    p = short(VAULT_DRIP_BLOCKS=20, HOLD_BLOCKS=30)
    gross, release = 10_007, 50
    base = {A.addr: acct(held=[(gross, release), (4_000, 70)])}
    c = chain_at(p, base, 48)
    seen = []
    for h in range(49, 75):
        c.extend(M.addr)
        a = c.state.get(A.addr)
        if h < release:
            assert a.balance == 0
        else:
            due = gross * min(20, h - release + 1) // 20                # the whole gross: no dev share since 2026-12-01
            assert a.balance == due + (0 if h < 70 else 4_000 * min(20, h - 70 + 1) // 20), h
        seen.append(len(tr(a, "held")))
    assert seen[0] == 2 and seen[release - 49] == 2                  # still there while paying
    # the first tranche is gone once paid == gross (at h = release + 19); the second after h = 89
    assert seen[release + 19 - 49] == 1
    assert c.state.balance(A.addr) == gross + (4_000 * 5 // 20)


def test_vault_drip_in_the_release_block_pays_one_step():
    p = short(VAULT_DRIP_BLOCKS=20)
    base = {A.addr: acct(held=[(10_000, 5)])}
    c = chain_at(p, base, 4)
    c.extend(M.addr)
    assert c.state.balance(A.addr) == 10_000 * 1 // 20
    assert tr(c.state.get(A.addr), "held") == [(10_000, 5)]


def test_a_tranche_whose_drip_is_over_pays_nothing_more_and_is_removed():
    """03 §4.8: after block h the paid amount is always due(t, h), so a tranche whose last drip step
    was before h pays due(t, h) - due(t, h - 1) = 0 and goes."""
    p = short(VAULT_DRIP_BLOCKS=20)
    base = {A.addr: acct(held=[(10_000, 1)])}
    c = chain_at(p, base, 99, check=False)          # a state no block could produce (item 4)
    c.extend(M.addr)
    assert c.state.balance(A.addr) == 0 and not c.state.get(A.addr).held


def test_the_drip_is_the_difference_of_two_due_values():
    p = short(VAULT_DRIP_BLOCKS=7)
    gross, release = 1_003, 10
    c = chain_at(p, {A.addr: acct(held=[(gross, release)])}, 9)
    for h in range(10, 20):
        c.extend(M.addr)
        d = 0 if h < release else gross * min(7, h - release + 1) // 7
        assert c.state.balance(A.addr) == d
        assert bool(c.state.get(A.addr).held) == (d != gross)        # removed in the block where it is whole
    assert c.state.balance(A.addr) == gross


def test_a_tranche_paid_whole_in_one_step_goes_and_the_unreleased_tranche_is_kept():
    # 03 §4.8: with VAULT_DRIP_BLOCKS = 1 a tranche pays its whole gross in its release block and goes;
    # a tranche that has not started must not be removed
    p = short(VAULT_DRIP_BLOCKS=1)
    base = {A.addr: acct(held=[(500, 20), (700, 30)]), POOL: acct(balance=0)}
    c = chain_at(p, base, 19)
    c.extend(M.addr)
    assert c.state.balance(A.addr) == 500 and tr(c.state.get(A.addr), "held") == [(700, 30)]


# ---------------------------------------------------------------- 03 §4.10 step D: oracle sets only

def test_step_d_has_no_blacklist_an_admin_entry_moves_no_coins():
    """goosecoin-3 has no blacklist (g, 2026-12-02): the only admin entry is the oracle set, and it moves no coins."""
    p = short()
    held = [(2_000, 5), (3_000, 30)]
    base = {A.addr: acct(held=held), POOL: acct(balance=1_000_000), VAULT: acct(balance=10)}
    c1 = chain_at(p, base, 9, users=payout_users()[:2])
    c1.extend(M.addr)
    c2 = chain_at(p, {A.addr: acct(held=held), POOL: acct(balance=1_000_000), VAULT: acct(balance=10)}, 9, users=payout_users()[:2])
    c2.extend(M.addr, txs=[T.admin_entry(p, 0)])
    assert c2.state.admin_nonce == 1 and c2.state.sci.next_oracles is not None
    for a in (A.addr, B.addr, POOL, VAULT):
        x, y = c1.state.get(a), c2.state.get(a)
        assert (x.balance, tr(x, "held"), tr(x, "vesting")) == (y.balance, tr(y, "held"), tr(y, "vesting")), a
    assert not hasattr(gchain.Wallet, "blacklist")


# ---------------------------------------------------------------- 03 §3 sends (no maturity tax since 2026-12-01)

def run_send_block(p, base, h, txs, **kw):
    c = chain_at(p, base, h - 1)
    c.extend(M.addr, txs=txs, **kw)
    return c


def test_send_moves_coins_and_splits_the_fee():
    """03 §3.1: the fee goes 40% to the goose pool, 30% to the dev wallet and 30% to the burn address."""
    p = fast()
    h = 100
    F = p.MIN_FEE
    s_ = wallet(20)
    base = {s_.addr: acct(balance=10_000_000)}
    tx = s_.send(p, B.addr, 8_000_000, F)
    c = run_send_block(p, base, h, [tx])
    s = c.state
    assert s.balance(s_.addr) == 10_000_000 - 8_000_000 - F == 1_000_000
    assert s.balance(B.addr) == 8_000_000
    pool, dev, burn = fee_split(F)
    assert (pool, dev, burn) == (400_000, 300_000, 300_000)
    r = reward_of(p)
    assert s.balance(BURN) == burn and s.balance(POOL) == pool + pool_of(r)
    assert s.balance(p.DEV_ADDR) == dev + dev_of(r)
    a = s.get(s_.addr)
    assert a.nonce == 1 and a.pk == s_.pk
    invariants.check_state(p, s, h, conservation=False)


@pytest.mark.parametrize("fee", [1_000_000, 1_000_001, 1_000_009, 3_333_333, 10 ** 15])
def test_the_fee_parts_add_up_to_the_fee_and_the_pool_takes_the_rounding(fee):
    pool, dev, burn = transition.fee_parts(fee)
    assert pool + dev + burn == fee and dev == burn == fee * 3 // 10 and 0 <= pool - fee * 4 // 10 < 3
    assert (pool, dev, burn) == fee_split(fee)


def test_a_send_may_spend_the_whole_balance_and_not_one_unit_more():
    """03 §3.1: E_TX_FUNDS unless balance >= amount + fee. Coins earned seconds ago spend like any others."""
    p = fast()
    h = 100
    F = p.MIN_FEE
    s_ = wallet(27)
    c = run_send_block(p, {s_.addr: acct(balance=5_000_000)}, h, [s_.send(p, B.addr, 5_000_000 - F, F)])
    assert c.state.balance(s_.addr) == 0 and c.state.get(s_.addr).nonce == 1
    c = chain_at(p, {s_.addr: acct(balance=4_999_999)}, h - 1)
    with pytest.raises(BlockError) as e:
        c.build(M.addr, txs=[s_.send(p, B.addr, 5_000_000 - F, F, nonce=0)])
    assert e.value.code == "E_TX_FUNDS"


def test_changes_file_section_5_example_goosecoin_3_row():
    """10,000,000 held, 50,000 more arriving by vault drip in the same block, 9,000,000 sent with the
    0.01 GOOSE fee: no maturity tax and no early-send burn, so 50,000 is left; of the fee 300,000 is
    burned and 300,000 goes to the dev wallet."""
    p = fast(VAULT_DRIP_BLOCKS=1)
    h = 100
    F = p.MIN_FEE
    s_ = wallet(21)
    base = {s_.addr: acct(balance=10_000_000, held=[(50_000, h)])}
    tx = s_.send(p, B.addr, 9_000_000, F)
    c = run_send_block(p, base, h, [tx])
    a = c.state.get(s_.addr)
    assert c.state.balance(BURN) == 300_000
    assert a.balance == 50_000 and not a.held


def test_a_second_send_in_one_block_uses_the_view_and_the_key_learned_in_the_block():
    p = fast()
    h = 100
    F = p.MIN_FEE
    s_, r_ = wallet(22), wallet(23)
    base = {s_.addr: acct(balance=50_000_000)}
    t1 = s_.send(p, r_.addr, 30_000_000, F)              # nonce 0, with the key
    t2 = s_.send(p, B.addr, 10_000_000, F)               # nonce 1, key learned from t1
    t3 = r_.send(p, C.addr, 25_000_000, F)               # coins received earlier in the same block
    c = run_send_block(p, base, h, [t1, t2, t3])
    s = c.state
    assert s.balance(s_.addr) == 50_000_000 - 31_000_000 - 11_000_000 == 8_000_000
    assert s.balance(r_.addr) == 30_000_000 - 26_000_000 and s.balance(C.addr) == 25_000_000
    assert s.get(s_.addr).nonce == 2 and s.get(r_.addr).nonce == 1


def test_coins_of_this_block_cannot_be_spent_in_it():
    p = fast()
    w = wallet(25)
    base = {}
    c = chain_at(p, base, 9)
    tx = w.send(p, B.addr, 1_000, p.MIN_FEE)
    with pytest.raises(BlockError) as e:
        c.build(w.addr, txs=[tx])                            # w would earn a reward, but not before step B
    assert e.value.code == "E_TX_FUNDS"


def test_the_fee_and_burn_addresses_can_receive_sends():
    p = fast()
    F = p.MIN_FEE
    s_ = wallet(26)
    base = {s_.addr: acct(balance=10_000_000)}
    t1 = s_.send(p, POOL, 1_000_000, F)
    t2 = s_.send(p, BURN, 2_000_000, F)
    t3 = s_.send(p, p.DEV_ADDR, 3_000_000, F)
    c = run_send_block(p, base, 50, [t1, t2, t3])
    pool, dev, burn = fee_split(F)
    r = reward_of(p)
    assert c.state.balance(BURN) == 2_000_000 + 3 * burn
    assert c.state.balance(POOL) == 1_000_000 + 3 * pool + pool_of(r)
    assert c.state.balance(p.DEV_ADDR) == 3_000_000 + 3 * dev + dev_of(r)


# ---------------------------------------------------------------- 03 §4.11 and 05 §2: tidy-up, no credit expiry

def test_bookings_are_trimmed_by_the_window_only():
    p = short(DAY_BLOCKS=10, WINDOW_DAYS=2)
    base = {POOL: acct(balance=1_000_000), VAULT: acct(balance=0)}
    users = [user(1, A.addr, elig=4000, booked=[(2, 1000), (5, 4000)]),
             user(2, B.addr, elig=6000, booked=[(2, 1000), (30, 6000)])]
    c = chain_at(p, base, 39, users=users)
    c.extend(M.addr)       # block 40 is a payout day: the window trim keeps the latest booking at or before 20
    assert list(c.state.sci.users[1].booked) == [5, 4000]
    assert list(c.state.sci.users[2].booked) == [2, 1000, 30, 6000]       # only one at or before 20: unchanged
    for _ in range(60):
        c.extend(M.addr)                                      # long after: nothing drops the booking
    assert list(c.state.sci.users[1].booked) == [5, 4000]


def test_a_long_gap_is_paid_against_the_old_booking():
    """With no expiry a rise after a long silence is measured against the booking the chain holds."""
    p = short(DAY_BLOCKS=10, WINDOW_DAYS=2)
    base = {POOL: acct(balance=1_000_000), VAULT: acct(balance=0)}
    c = chain_at(p, base, 45, users=[user(1, A.addr, elig=1000, booked=[(1, 1000)], milli=1000, team=p.SCI_TEAM)])
    for h in range(46, 61):
        if h == 59:
            c.extend(M.addr, split=[(A.addr, 1)],
                     snapshots=[make_snapshot(p, 1000, 55, entries=[(1, 1_000_000, p.SCI_TEAM)])])
        else:
            c.extend(M.addr)
    assert c.state.get(A.addr).vesting          # the rise 1000 to 1,000,000 is paid on day 60


# ---------------------------------------------------------------- many blocks: invariants hold

def test_a_short_chain_with_everything_going_on_keeps_the_invariants():
    p = short()
    c = chain_at(p, {}, 0)
    ws = [wallet(40 + i) for i in range(6)]
    for i in range(1, 120):
        sn = []
        if i % 3 == 0:
            confirms = [(k + 1, w.addr, 0) for k, w in enumerate(ws[:4])] if i == 3 else []
            sn = [make_snapshot(p, 1000 + i, c.height - 1, confirms=confirms,
                                entries=[(k + 1, 1500 * i + 100 * k, p.SCI_TEAM) for k in range(4)])]
        c.extend(ws[i % 6].addr, split=[(w.addr, 1 + k) for k, w in enumerate(ws)], snapshots=sn)
        invariants.check_state(p, c.state, i)
        assert st.state_root(p, c.state) == st.state_root_naive(p, c.state)
    assert len(c.state.sci.users) == 4


# ---------------------------------------------------------------- 08 §6.1 the first payout, spread

def spread_chain(p, pile=(255, 0, 0), users=None, pool=1_000_000, vault=2_000_000, h=9):
    base = {POOL: acct(balance=pool), VAULT: acct(balance=vault)}
    return chain_at(p, base, h, users=payout_users() if users is None else users, pile=pile)


def test_the_first_payout_day_with_gains_takes_the_pile_and_pays_one_part():
    p = short(SPREAD_DAYS=3)
    c = spread_chain(p)
    c.extend(M.addr)                                        # block 10: the first payout day with gains
    s = c.state
    r = reward_of(p)
    assert s.sci.pile == (2, 1_000_000, 2_000_000)
    locked_pool, locked_vault = 1_000_000 * 2 // 3, 2_000_000 * 2 // 3          # 666,666 and 1,333,333
    budget, vb = 1_000_000 - locked_pool, 2_000_000 - locked_vault               # 333,334 and 666,667
    assert tr(s.get(A.addr), "vesting") == [(budget * 4000 // 6000,) * 2]
    assert tr(s.get(B.addr), "vesting") == [(budget * 2000 // 6000,) * 2]
    assert tr(s.get(A.addr), "held") == [(vb * 4000 // 6000, 10 + p.HOLD_BLOCKS)]
    paid = budget * 4000 // 6000 + budget * 2000 // 6000
    assert s.balance(POOL) == 1_000_000 - paid + pool_of(r)
    assert s.balance(POOL) >= locked_pool and s.balance(VAULT) >= locked_vault
    invariants.check_state(p, s, 10, conservation=False)


def test_a_payout_day_without_gains_leaves_the_pile_alone():
    p = short(SPREAD_DAYS=3)
    for pile in ((255, 0, 0), (2, 1_000_000, 2_000_000)):
        c = spread_chain(p, pile=pile, users=[])
        c.extend(M.addr)
        assert c.state.sci.pile == pile and not c.state.get(A.addr).vesting
    # below MIN_ACCOUNTS there are no gains either
    p2 = short(SPREAD_DAYS=3, MIN_ACCOUNTS=3)
    c = spread_chain(p2)
    c.extend(M.addr)
    assert c.state.sci.pile == (255, 0, 0)


def test_the_pile_is_paid_over_spread_days_and_the_last_part_pays_the_rounding():
    """Each payout day with gains, from each pile a chain can hold: what is locked and the pile after."""
    p = short(SPREAD_DAYS=3)
    pool0, vault0 = 1_000_001, 2_000_002
    steps = [((255, 0, 0), pool0, vault0, (2, pool0, vault0), pool0 * 2 // 3, vault0 * 2 // 3),
             ((2, pool0, vault0), 700_000, 1_400_000, (1, pool0, vault0), pool0 // 3, vault0 // 3),
             ((1, pool0, vault0), 400_000, 800_000, (0, pool0, vault0), 0, 0),       # the last part: all that is left
             ((0, pool0, vault0), 50_000, 60_000, (0, pool0, vault0), 0, 0)]
    for pile, pool, vault, after, lp, lv in steps:
        c = spread_chain(p, pile=pile, pool=pool, vault=vault)
        plan = transition.step_a(p, c.state, 10)
        assert plan.pile == after and plan.pool_budget == pool - lp and plan.vault_budget == vault - lv, pile
        c.extend(M.addr)
        assert c.state.sci.pile == after
        invariants.check_state(p, c.state, 10, conservation=False)


def test_spread_days_of_1_pays_the_whole_pile_on_the_first_day():
    p = short(SPREAD_DAYS=1)
    c = spread_chain(p)
    c.extend(M.addr)
    assert c.state.sci.pile == (0, 1_000_000, 2_000_000)
    assert tr(c.state.get(A.addr), "vesting") == [(666_666, 666_666)]           # as with no spread at all


def test_the_spread_function_of_08_6_1():
    p = short(SPREAD_DAYS=4)
    f = transition.spread
    assert f(p, (255, 0, 0), 100, 200) == ((3, 100, 200), 75, 150)
    assert f(p, (3, 100, 200), 999, 999) == ((2, 100, 200), 50, 100)             # the pile, not the balance now
    assert f(p, (1, 100, 200), 5, 5) == ((0, 100, 200), 0, 0)
    assert f(p, (0, 100, 200), 5, 5) == ((0, 100, 200), 0, 0)
    big = 2**64 - 1
    assert f(p, (255, 0, 0), big, big) == ((3, big, big), big * 3 // 4, big * 3 // 4)       # 128-bit product
