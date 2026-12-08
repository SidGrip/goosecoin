"""Targeted money blocks (03): sends of the whole balance, tranche drips from the first block to the last, the first
payout spread over SPREAD_DAYS payout days (08 §6.1), the reward from 100 below MAX_SUPPLY down to 0, a time of
2^64 - 1 and its child."""
from . import nets as N
from . import cases_eco
from .eco import eco_params
from .scn import Scn
from goose3.params import POOL, VAULT


def money_net():
    p, o = eco_params(200, VAULT_DRIP_BLOCKS=6, HOLD_BLOCKS=10, MIN_ACCOUNTS=1, FLOOR_MILLI=10, CAP_MILLI_PER_SEC=1, MIN_FEE=100)
    h0 = 200
    W = [N.wallet(i) for i in range(6)]
    a = {}
    a[W[0].addr] = N.acc(balance=1_000_000)
    a[W[1].addr] = N.acc(balance=600_000)
    a[W[2].addr] = N.acc(balance=900_001)
    for i, g in enumerate((1, 99, 100, 101, 12_345, 10**9)):
        a.setdefault(W[3].addr, N.acc(balance=5))
    a[W[3].addr] = N.acc(balance=5, held=[(1, h0 + 1), (99, h0 + 2), (100, h0 + 3), (101, h0 + 4), (12_345, h0 + 5), (10**9, h0 + 6)])
    a[W[4].addr] = N.acc(balance=0, vesting=[(1, 1), (2, 2), (7, 7), (1000, 1000)], presence=[h0])
    a[W[5].addr] = N.acc(balance=50)
    a[POOL] = N.acc(balance=1)
    a[VAULT] = N.acc(balance=0)
    users = [N.mkuser(1, W[4].addr, since=h0 - 50, elig=0, booked=[(h0 - 30, 0)], milli=0, team=p.SCI_TEAM, at=h0 - 30)]
    first = N.first_state(p, o, a, users, h0)
    return N.Net("money", p, first, o, "small accounts to send from, vault tranches of 1, 99, 100, 101, locked payouts of 1, 2, 7 and 1,000", W)


def spread_net():
    """08 §6.1 with SPREAD_DAYS 3: two users whose gains last for the first five payout days (their bookings end at the first
    height, and the window is 60 blocks), a pool and a vault that goosecoin-2 left full, and the pile not taken yet."""
    p, o = eco_params(100, SPREAD_DAYS=3, WINDOW_DAYS=6, MIN_ACCOUNTS=1, FLOOR_MILLI=10, CAP_MILLI_PER_SEC=1, MIN_FEE=100)
    h0 = 100
    W = [N.wallet(i) for i in range(4)]
    a = {W[i].addr: N.acc(balance=10_000) for i in range(4)}
    a[POOL] = N.acc(balance=1_000_000_007)
    a[VAULT] = N.acc(balance=2_000_000_011)
    users = [N.mkuser(i + 1, W[i].addr, since=h0 - 50, elig=5_000 + i, booked=[(h0 - 1, 0), (h0, 5_000 + i)], milli=5_000 + i,
                      team=p.SCI_TEAM, at=h0) for i in range(2)]
    first = N.first_state(p, o, a, users, h0)
    return N.Net("spread", p, first, o, "SPREAD_DAYS 3, two users with gains on the first five payout days, the pool and the vault "
                 "left full by goosecoin-2, pile (255, 0, 0)", W)


def gen(w, ctx, nets):
    import json
    net = money_net()
    w.text("nets/money.json", json.dumps(net.obj, sort_keys=True, indent=1) + "\n")
    nets["money"] = net
    p = net.p
    MF = p.MIN_FEE
    A = "money"
    h0 = p.GENESIS_HEIGHT
    # ---- a send of the whole balance: amount + fee is all the balance, or one more (02 §6.4 b, 03 §3.1)
    for age in (1, 2):
        S = Scn(w, net, f"whole-balance-{age}")
        S.note = f"sends of the whole balance at height {h0 + age}, with the miner's coins of the blocks before"
        S.run_to(h0 + age - 1)
        h = S.height + 1
        for i in (0, 1, 2):
            wl = S.W[i]
            ac = S.state.get(wl.addr)
            lo = ac.balance - MF
            for d, want in ((0, "accept"), (1, "E_TX_FUNDS")):
                blk = S.build(txs=[wl.send(p, S.W[5].addr, lo + d, MF, nonce=0)])
                S.case(A, f"whole-balance/h{h}/w{i}{'-plus-1' if d else ''}", blk,
                       f"02 §6.4 b: balance {ac.balance} at height {h}; the largest send is {lo}, the balance less the fee", expect=want)
            half = S.build(txs=[wl.send(p, S.W[5].addr, max(1, ac.balance // 3), MF, nonce=0)])
            S.case(A, f"whole-balance/h{h}/w{i}-third", half, "03 §3.1: a third of the balance", expect="accept")
        S.finish()
    # ---- tranches: every height from the first block to past the last drip
    S = Scn(w, net, "tranche-walk")
    S.note = "empty blocks through the set-aside, the release and the drips of the first state's tranches"
    for i in range(30):
        h = S.height + 1
        S.case(A, f"walk/h{h}-empty", S.build(), f"03 §4.3, §4.8: the block at height {h}, {h - h0} after the first state: locked payouts of 1, 2, 7 and 1,000 and vault tranches of 1, 99, 100, 101, 12,345 and 10^9 (VAULT_DRIP_BLOCKS 6)", expect="accept")
        if i % 5 == 2:
            S.case(A, f"walk/h{h}-two-members", S.build(split=[(S.W[3].addr, 1), (S.W[4].addr, 2)]), f"03 §4.1, §4.5: the same height with the holder of the tranches and the locked payouts in the split", expect="accept")
        S.extend()
    S.finish()
    # ---- the first payout, spread over SPREAD_DAYS payout days with gains (08 §6.1)
    sp = spread_net()
    w.text("nets/spread.json", json.dumps(sp.obj, sort_keys=True, indent=1) + "\n")
    nets["spread"] = sp
    q = sp.p
    S = Scn(w, sp, "spread-walk")
    S.note = ("08 §6.1, SPREAD_DAYS 3: the pile is taken on the first payout day with gains (h 110) and paid in three parts, "
              "one on each payout day with gains; the payout days after that pay from the whole balance")
    g0 = q.GENESIS_HEIGHT
    while S.height < g0 + 52:
        h = S.height + 1
        txs = []
        if h % q.DAY_BLOCKS == 0 or h % q.DAY_BLOCKS == 1:
            d = S.state.sci.pile[0]
            S.case(A, f"spread/h{h}", S.build(txs=txs), f"08 §6.1: the block at height {h}; pile.days is {d} before it", expect="accept")
        S.extend(txs=txs)
    S.finish()
    # ---- time 2^64 - 1
    S = Scn(w, nets["short"], "time-max")
    S.note = "a block of time 2^64 - 1 and children of it"
    S.run_to(S.height + 3)
    S.case(A, "time/parent-minus-1-ok", S.build(time=2**64 - 2), "02 §2.6: the time one below the largest u64", expect="accept")
    S.case(A, "time/max-ok", S.build(time=2**64 - 1), "02 §2.6: 2^64 - 1 is above the parent's time", expect="accept")
    S.extend(time=2**64 - 1)
    for label, t in (("max", 2**64 - 1), ("max-minus-1", 2**64 - 2), ("zero", 0), ("one", 1), ("old", 1_800_000_000)):
        S.case(A, "time/child-of-max-" + label, S.build(time=t), "02 §2.6: no time is above 2^64 - 1, so no child of it is valid", expect="E_TIME")
    S.finish()
    # ---- the reward from 100 below MAX_SUPPLY down to 0
    cf = dict(name="edge-reward", blocks=28, seed=301, h0=150, p=dict(EMISSION_K=3, DAY_BLOCKS=10, MIN_ACCOUNTS=1, FLOOR_MILLI=10, CAP_MILLI_PER_SEC=1,
                                                                     MIN_FEE=100),
              cfg=dict(mined_gap=100, fund=10**6), light=True, send_p=0.0,
              note="EMISSION_K 3 and mined 100 below MAX_SUPPLY: rewards 33, 22, 14, 9, 6, 4, 2, 1 and then 0")
    E = cases_eco.build(w, nets, cf)
    E.S.covers = {k: str(v) for k, v in sorted(E.cov.items())}
    assert E.cov["reward_zero"] >= 3 and E.cov["reward_miners_and_pool_get_0"] >= 2 and E.cov["reward_miners_get_0"] >= 1
    E.S.finish()
