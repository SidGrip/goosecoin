"""A run of the pool on goosecoin-3-test with many members (brief, "What I check when you
report")."""
import pytest

import poolsim


def check(tmp_path, blocks, speeds, tolerance, show=False):
    env, members, shares = poolsim.run(tmp_path, blocks, speeds,
                                       progress=(lambda h, n, s: print(f"  {h} blocks, {n} shares, {s:.0f} s", flush=True))
                                       if show else None)
    try:
        assert env.core.tip.height == blocks and env.pool.faults == 0 and env.pool.template_faults == 0
        assert env.pool.status(env.now)["blocks_found"] == blocks
        paid, reward_total, parts_total, chain = poolsim.audit(env)        # every block of the pool passes the library
        rows, worst = poolsim.table(env, members, speeds, shares, paid)
        print("\n".join(rows))
        op = paid.get(env.operator, 0)
        members_paid = sum(paid.get(m.addr, 0) for m in members)
        print(f"operator paid {op:,}, members paid {members_paid:,}, rewards {reward_total:,}; worst member off {100 * worst:.2f}%")
        assert worst <= tolerance, worst
        # the sum is exact: three parts of every reward add up to it, and the accounts hold what
        # the blocks paid
        assert parts_total == reward_total
        assert op + members_paid == sum(paid.values())
        for m in members:
            assert env.core.tip.state.get(m.addr).balance == paid.get(m.addr, 0)
        assert env.core.tip.state.get(env.operator).balance == op
        assert chain.state.mined == reward_total
        return worst
    finally:
        env.close()


def test_a_run_of_150_blocks_with_8_members_of_different_speed_pays_by_work(tmp_path):
    speeds = [1, 2, 3, 4, 6, 8, 10, 12]
    check(tmp_path, 150, speeds, 0.05)


@pytest.mark.slow
def test_a_run_of_2000_blocks_with_30_members_of_very_different_speed_pays_each_within_2_percent(tmp_path):
    speeds = [round(1.1 ** i, 2) for i in range(30)]                 # from 1 to 15.9: the fastest has 16 times the work
    check(tmp_path, 2000, speeds, 0.02, show=True)
