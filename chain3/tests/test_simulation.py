import pytest

from goose3 import state as st

from helpers import fast, short
from sim import Sim


def run_sim(p, blocks, seed, **kw):
    sim = Sim(p, seed, **kw)
    stats = sim.run(blocks)
    return sim, stats


def test_quick_random_simulation_with_shortened_parameters():
    p = short(MIN_ACCOUNTS=2)
    sim, stats = run_sim(p, 400, seed=1)
    s = sim.chain.state
    assert stats["sends"] > 50 and stats["payouts"] >= 5 and stats["admin"] >= 5 and stats["faults"] >= 5
    assert stats["snapshots"] >= 50 and stats["confirms"] >= 20 and stats["keeps"] >= 1
    assert stats["moves"] >= 5 and stats["oracle_sets"] >= 3 and len(s.sci.users) >= 10
    assert s.mined > 0 and len(s.accounts) > 20
    assert stats["admin"] == stats["oracle_sets"]


@pytest.mark.parametrize("seed", [2, 3])
def test_quick_random_simulation_other_seeds_and_shapes(seed):
    p = short(HOLD_BLOCKS=12, VAULT_DRIP_BLOCKS=7, DAY_BLOCKS=5, WINDOW_DAYS=3, SPREAD_DAYS=1 + 3 * seed)
    run_sim(p, 250, seed=seed)


@pytest.mark.slow
def test_long_simulation_with_shortened_parameters():
    p = short(MIN_ACCOUNTS=2)
    sim, stats = run_sim(p, 20_000, seed=11, check_every=20, naive_every=20, fault_every=500,
                         newcomers=(0,) * 24 + (1,))
    assert stats["blocks"] == 20_000


@pytest.mark.slow
def test_long_simulation_at_the_real_parameter_values():
    """The real goosecoin-3-test values (a payout day of 60 blocks, a hold and a drip of 10,080
    blocks, a first payout spread over 24 payout days): long enough for the first vault tranches to finish."""
    p = fast()
    sim, stats = run_sim(p, 22_000, seed=12, n_wallets=6, check_every=100, naive_every=100, fault_every=2000,
                         newcomers=(0,) * 59 + (1,), max_members=5)
    assert stats["blocks"] == 22_000
    s = sim.chain.state
    assert any(len(a.held) for a in s.accounts.values())
