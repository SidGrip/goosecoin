"""The economy chains: long scripted chains of small blocks (03 steps A to E, 08 §5 and §6)."""
import json

from . import nets as N
from .eco import Eco, eco_params, first_state, U64
from goose3.chain import make_snapshot
from goose3.params import BURN, POOL, VAULT

SECRETS = {pk: sk for s in range(2, 12) for pk, sk in [N.secret_key(s)]}


def keys_of(*secrets):
    """The public keys of three wallet secrets: an oracle set is always 2 of 3 keys (01 §7.4)."""
    return [N.secret_key(x)[0] for x in secrets]

CHAINS = [
    # name, blocks, seed, params, first state config, wanted counts
    dict(name="eco-days", blocks=400, seed=101, h0=200, p=dict(SPREAD_DAYS=3, MIN_ACCOUNTS=3, FLOOR_MILLI=100, CAP_MILLI_PER_SEC=1),
         cfg={}, note="payout days of 10 blocks, a credit window of 20, MIN_ACCOUNTS 3, the first payout spread over 3 days"),
    dict(name="eco-drip7", blocks=400, seed=102, h0=150, p=dict(SPREAD_DAYS=1, DAY_BLOCKS=6, WINDOW_DAYS=3, VAULT_DRIP_BLOCKS=7, HOLD_BLOCKS=13,
                                                                 MIN_ACCOUNTS=2, FLOOR_MILLI=50, CAP_MILLI_PER_SEC=2),
         cfg={}, note="SPREAD_DAYS 1 (the whole pile on the first payout day with gains), a vault drip of 7 blocks that does not "
                      "divide the sizes, days of 6 blocks"),
    dict(name="eco-spread254", blocks=400, seed=103, h0=150, p=dict(SPREAD_DAYS=254, DAY_BLOCKS=8, WINDOW_DAYS=2, MIN_ACCOUNTS=2,
                                                                     FLOOR_MILLI=80, CAP_MILLI_PER_SEC=1),
         cfg={}, note="SPREAD_DAYS 254, the most 06 §1 allows: the pile is still being paid when the chain ends"),
    dict(name="eco-saturated", blocks=400, seed=104, h0=150, p=dict(DAY_BLOCKS=5, WINDOW_DAYS=4, VAULT_DRIP_BLOCKS=11, HOLD_BLOCKS=17,
                                                                     MIN_ACCOUNTS=1, FLOOR_MILLI=60, CAP_MILLI_PER_SEC=1),
         cfg=dict(elig_saturated=True), note="SPREAD_DAYS 24, days of 5 blocks, a window of 20, one user whose elig is 2^64 - 501"),
    dict(name="eco-admin", blocks=400, seed=105, h0=150, p=dict(SPREAD_DAYS=5, DAY_BLOCKS=10, WINDOW_DAYS=2, MIN_ACCOUNTS=2, FLOOR_MILLI=100,
                                                                 CAP_MILLI_PER_SEC=1, ORACLE_DELAY_BLOCKS=15),
         cfg={}, admin=True, note="oracle set entries sharing the admin nonce, waiting sets"),
    dict(name="eco-supply", blocks=400, seed=106, h0=150, p=dict(SPREAD_DAYS=4, EMISSION_K=40, DAY_BLOCKS=10, WINDOW_DAYS=2, MIN_ACCOUNTS=2,
                                                                  FLOOR_MILLI=100, CAP_MILLI_PER_SEC=1, MIN_FEE=1_000),
         cfg=dict(mined_gap=4_000, fund=10**8), quiet_after=250,
         note="mined is 4,000 below MAX_SUPPLY and EMISSION_K is 40: the reward runs down to 0 and stays there"),
    dict(name="eco-long", blocks=420, seed=107, h0=100, p=dict(SPREAD_DAYS=7, DAY_BLOCKS=4, WINDOW_DAYS=5, MIN_ACCOUNTS=3, FLOOR_MILLI=40,
                                                                CAP_MILLI_PER_SEC=1, VAULT_DRIP_BLOCKS=9, HOLD_BLOCKS=10),
         cfg=dict(pile=(4, 2_000_001, 3_000_002)),
         note="days of 4 blocks and a window of 20 days, 420 blocks; the first state is in the middle of the spread, "
              "pile (4, 2000001, 3000002) with SPREAD_DAYS 7"),
]

WANT = dict(payout_days=5, pool_payouts=3, vault_set_asides=3, drip_n0=1, drip_n1=1, drip_nfew=1, drip_nD=1, split_1=1, split_2=1, split_3=1,
            split_7=1, split_many=1, split_empty_miner_only=1, miner_share_rounds_to_zero=1, dust_to_vault=1, miner_in_split=1,
            miner_not_in_split=1, weight_1_with_max=1, snapshot_raise=1, snapshot_lower=1, snapshot_unchanged=1, team_off=1, team_back=1,
            snapshot_first_listing=1, sends=20, send_to_pool=1,
            send_to_burn=1, second_send_same_block=1, gain_user_booking_dropped_by_tidy=1, held_release_block=3, gain_floor=1, gain_floor_minus_1=1,
            gain_floor_plus_1=1, rise_cut_at_cap=1, drip_orig_1=1, drip_min_1_forced=1, drip_orig_below_threshold=1, drip_orig_at_threshold=1,
            drip_orig_above_threshold=1,
            pile_last_part=1, pile_paid_out_payout_day=1)


def gen(w, ctx, nets):
    for cf in CHAINS:
        one(w, nets, cf)


def build(w, nets, cf):
    p, o = eco_params(cf["h0"], **cf["p"])
    first, W = first_state(p, o, cf["cfg"])
    net = N.Net(cf["name"], p, first, o, cf["note"], W)
    w.text(f"nets/{cf['name']}.json", json.dumps(net.obj, sort_keys=True, indent=1) + "\n")
    nets[cf["name"]] = net
    E = Eco(w, net, cf["name"], cf["seed"], cf["note"])
    drive(E, cf)
    return E


def one(w, nets, cf):
    E = build(w, nets, cf)
    p = E.p
    want = dict(WANT)
    if cf["cfg"].get("pile", (255,))[0] == 255:
        want["pile_taken"] = 1
    if p.SPREAD_DAYS > 1:
        want["pile_part_paid"] = 1
    if cf["name"] == "eco-spread254":
        want.update(pile_part_paid=40, pile_waits_on_a_day_without_gains=1)
        want.pop("pile_last_part"); want.pop("pile_paid_out_payout_day")
    if cf["name"] == "eco-saturated":
        want.update(pile_part_paid=23, pile_waits_on_a_day_without_gains=1)
    if cf.get("admin"):
        want.update(oracle_set_falls_due=1, second_oracle_set_while_one_waits=1, admin_nonce_shared_two_entries=1)
    if p.MIN_ACCOUNTS >= 2:
        want.update(accounts_one_below_min=1)
    want.update(no_account_has_gain=1, accounts_exactly_min=1, booking_exactly_at_tidy_cutoff=1)
    if cf["name"] == "eco-supply":
        want.update(reward_zero=50, reward_miners_and_pool_get_0=1, reward_miners_get_0=1)
        for k in ("sends", "send_to_pool", "send_to_burn", "second_send_same_block", "split_many"):
            want[k] = 1 if k != "sends" else 5
    E.need(**want)
    E.finish()


# ---------------------------------------------------------------- the script

def drive(E, cf):
    p = E.p
    rng = E.rng
    W = E.W
    D = p.DAY_BLOCKS
    h0 = p.GENESIS_HEIGHT
    team = p.SCI_TEAM
    MF = p.MIN_FEE
    cap, floor = p.CAP_MILLI, p.FLOOR_MILLI
    fresh_i = [0]

    def fresh():
        fresh_i[0] += 1
        return bytes([0xE0, fresh_i[0] % 256, fresh_i[0] // 256]) + bytes(29)

    often = [W[0].addr, W[1].addr]
    third = [W[2].addr, W[3].addr]
    rare = [W[4].addr, W[5].addr]
    X = [W[12], W[13]]                         # senders with small balances
    state = {"rise_day": 0, "oracle_idx": 0}
    admin_nonce_used = {}
    pairs_now = {}

    def keys_at(h):
        k, keys = E.state.sci.oracles_at(h)
        return k, [(pk, SECRETS[pk]) for pk in keys]

    def members_extra(h, split):
        d = dict(split)
        for a in often:
            d[a] = d.get(a, 0) or 1
        if h % 3 == 0:
            for a in third:
                d[a] = d.get(a, 0) or 2
        if h % 13 == 0:
            for a in rare:
                d[a] = d.get(a, 0) or 1
        return d

    def pattern(h):
        r = rng.random()
        miner = W[rng.randrange(12)].addr
        if r < 0.22:
            return miner, {}, "empty"
        if r < 0.36:
            return miner, {W[rng.randrange(16)].addr: 1}, "one"
        if r < 0.5:
            a, b = rng.sample(range(16), 2)
            return miner, {W[a].addr: 1, W[b].addr: 2}, "two"
        if r < 0.6:
            a, b, c_ = rng.sample(range(16), 3)
            return miner, {W[a].addr: 1, W[b].addr: 1, W[c_].addr: 1}, "three"
        if r < 0.68:
            return miner, {W[i].addr: rng.randint(1, 9) for i in rng.sample(range(16), 7)}, "seven"
        if r < 0.72:
            d = {W[i].addr: rng.randint(1, 5) for i in range(16)}
            for _ in range(rng.randint(0, 6)):
                d[fresh()] = rng.randint(1, 5)
            d[W[3].addr] = p.MAX_WEIGHT
            return miner, d, "many"
        if r < 0.82:
            return miner, {W[rng.randrange(12)].addr: 1, W[rng.randrange(12, 16)].addr: p.MAX_WEIGHT}, "weights"
        if r < 0.88:
            return miner, {W[15].addr: 1, W[rng.randrange(12)].addr: 3}, "w15"
        if r < 0.94:
            return miner, {miner: 1, W[rng.randrange(12)].addr: 1}, "miner_in"
        return miner, {W[12].addr: 1, W[13].addr: 2}, "x"

    def feasible_amount(addr, want, h):
        ac = E.state.get(addr)
        amount = want
        while amount > 0:
            if ac.balance >= amount + MF:                # 02 §6.4 b
                return amount
            amount //= 2
        return 0

    def whole_balance_amount(addr, h):
        ac = E.state.get(addr)
        return ac.balance - MF if ac.balance > MF + 1 else 0

    def sends_for(h, extra_blocked):
        txs = []
        if cf.get("quiet_after") and h - h0 > cf["quiet_after"]:
            return txs
        r = rng.random()
        sp = cf.get("send_p", 0.05)
        n_sends = 0 if r < 1 - sp else (1 if r < 1 - sp / 6 else 2)
        if h % 19 == 0 or h % 29 == 0:
            n_sends = max(n_sends, 1)
        used = set()
        for _ in range(n_sends):
            wl = rng.choice(X + [W[rng.randrange(12)]] + X)
            if wl.addr in used or wl.addr in extra_blocked:
                continue
            used.add(wl.addr)
            ac = E.state.get(wl.addr)
            kind = rng.random()
            if kind < 0.18:
                amt = whole_balance_amount(wl.addr, h)
            elif kind < 0.5:
                amt = feasible_amount(wl.addr, ac.balance, h)
            else:
                amt = feasible_amount(wl.addr, rng.choice((1, 2, 10**3, 10**5, 10**6, 5 * 10**6)), h)
            if amt <= 0:
                continue
            to = rng.choice((W[rng.randrange(16)].addr, POOL, BURN, fresh(), W[12].addr, W[13].addr)) if True else None
            if to == wl.addr:
                to = BURN
            tx = wl.send(p, to, amt, MF, nonce=ac.nonce)
            txs.append(tx)
            if rng.random() < 0.15 or h % 29 == 0:
                # a second send of the same address in the block: the balance after the first
                ac2_bal = ac.balance - amt - MF
                if ac2_bal > 3 * MF:
                    tx2 = wl.send(p, POOL if rng.random() < 0.5 else BURN, max(1, (ac2_bal - 2 * MF) // 3), MF, nonce=ac.nonce + 1)
                    txs.append(tx2)
        return txs

    def rise_snapshot(h, members):
        """At the block before a payout day: raise the totals of the users whose turn it is, to chosen gains."""
        st = E.state
        day = (h + 1 - h0) // D
        entries = []
        WD = p.WINDOW_DAYS
        gaps = cf.get("gap_days", (6 * 1, 40 * 1))
        phase = None
        for g0 in gaps:
            if g0 <= day < g0 + WD:
                return []
            if day == g0 + WD:
                phase = "few"
            if day == g0 + WD + 1:
                phase = "min"
        goals = [floor - 1, floor, floor + 1, cap - 1, cap, cap + 1, 3 * floor, floor + 7]
        users = [st.sci.users[u] for u in st.sci.sorted_ids]
        W_ = p.WINDOW_BLOCKS
        for u in users:
            if u.uid > 12:
                continue
            period = 3 if u.uid <= 9 else 4
            if (u.uid + day) % period != 0 and not (u.uid > 9 and (u.uid + day) % period == 1):
                continue
            boundary = (h) - W_              # tip = h at the block of the snapshot's payout day is h + 1: boundary = h - W_
            b = u.booked
            k_ = __import__("bisect").bisect_right(b[0::2], boundary if boundary >= 0 else 0)
            then = b[2 * (k_ - 1) + 1] if k_ > 0 else b[1]
            cur = u.elig - then
            second = u.uid > 9 and (u.uid + day) % period == 1
            g = (cap if second else rng.choice(goals))
            if u.team != team:
                continue
            d = g - cur
            if d <= 0:
                continue
            entries.append((u.uid, u.milli + d, team))
            members[u.addr] = members.get(u.addr, 0) or 1
        if phase:
            keep = max(1, p.MIN_ACCOUNTS - 1) if phase == "few" else p.MIN_ACCOUNTS
            sel = []
            for u in users:
                if u.uid > 12 or u.team != team:
                    continue
                b = u.booked
                k_ = __import__("bisect").bisect_right(b[0::2], max(0, h - p.WINDOW_BLOCKS))
                then = b[2 * (k_ - 1) + 1] if k_ > 0 else b[1]
                if phase == "min" and u.elig - then >= floor:
                    continue
                sel.append((u, then))
            entries = []
            for u, then in sel[:keep if phase == "few" else 1]:
                d = floor + 1 - (u.elig - then)
                if d > 0:
                    entries.append((u.uid, u.milli + d, team))
                    members[u.addr] = members.get(u.addr, 0) or 1
        return entries

    def other_snapshot(h, members):
        st = E.state
        entries, confirms = [], []
        state["snap_n"] = state.get("snap_n", 0) + 1
        kind = state["snap_n"] % 5
        us = [st.sci.users[u] for u in st.sci.sorted_ids if u <= 12]
        if kind == 0:
            u = next((x for x in us if x.team == team and x.milli > 5), us[0])
            entries.append((u.uid, u.milli - rng.randint(1, min(5, u.milli)), u.team))
        elif kind == 1:
            u = rng.choice(us)
            entries.append((u.uid, u.milli, u.team))
        elif kind == 2:
            u = next((x for x in us if x.team == team), us[0])
            entries.append((u.uid, u.milli, 0))
        elif kind == 3:
            u = next((x for x in us if x.team != team), us[0])
            entries.append((u.uid, u.milli + 1, team))
        else:
            nxt = max(st.sci.users) + 1
            if nxt < 40:
                confirms.append((nxt, fresh(), 0))
                entries.append((nxt, rng.randint(1, 10**4), team if rng.random() < 0.5 else 0))
        return confirms, entries

    def snapshot(h, confirms, entries):
        k, keys = keys_at(h)
        t = E.chain.headers.tip_time + p.BLOCK_TIME
        return make_snapshot(p, t, h - 1, confirms, entries, list(range(k)), keys=keys)

    def admin(h, st):
        # oracle set entries only: there is no blacklist (g, 2026-12-02)
        txs = []
        n = st.admin_nonce
        i = h - h0
        T = E.T
        if i == 60:
            # two entries in one block share the admin nonce; the later one decides the waiting set
            txs.append(T.oracle_set(p, n, 2, keys_of(5, 6, 10)))
            txs.append(T.oracle_set(p, n + 1, 2, keys_of(6, 10, 11)))
        elif i == 70:
            txs.append(T.oracle_set(p, n, 2, keys_of(5, 6, 7)))
        elif i == 76:
            txs.append(T.oracle_set(p, n, 2, keys_of(8, 9, 10)))
        elif i == 140:
            txs.append(T.oracle_set(p, n, 2, keys_of(2, 10, 11)))
        return txs

    day_idx = lambda hh: (hh + 1 - h0) // D            # noqa: E731
    for _ in range(cf["blocks"]):
        h = E.h + 1
        st = E.state
        miner, base, kind = pattern(h)
        members = {} if kind == "empty" else members_extra(h, base)
        txs = []
        blocked = set()
        if cf.get("admin"):
            txs = txs + admin(h, st)
        txs = txs + sends_for(h, blocked)
        snaps = []
        if h % D == D - 1:
            entries = rise_snapshot(h, members)
            if entries and not (cf.get("light") and day_idx(h) % 3):
                snaps = [snapshot(h, [], entries)]
        elif h % D == 0 and ((h - h0) // D) % 5 == 1:
            u9 = st.sci.users[9]
            if u9.team == team:
                snaps = [snapshot(h, [], [(9, u9.milli + 7, team)])]
                members[u9.addr] = members.get(u9.addr, 0) or 1
        elif h % 25 == 2 and not cf.get("light"):
            confirms, entries = other_snapshot(h, members)
            snaps = [snapshot(h, confirms, entries)]
        # presence of new snapshot confirms: users appear in the state after the block
        if kind == "empty" and snaps:
            members = {W[0].addr: 1} if not members else members
        split = sorted(members.items()) if members else []
        if split:
            new = sum(1 for a, _ in split if a not in st.accounts)
            if new > p.MAX_NEW_MEMBERS:
                split = [(a, x) for a, x in split if a in st.accounts]
        if len(txs) > p.MAX_TXS:
            txs = txs[:p.MAX_TXS]
        from goose3.errors import BlockError
        while True:
            try:
                E.step(miner=miner, split=split, snapshots=snaps, txs=txs)
                break
            except BlockError as e:
                if e.code not in ("E_TX_FUNDS", "E_TX_NONCE") or not any(t.type == 1 and t.nonce != 0 or t.type == 1 for t in txs):
                    raise
                idx = max(i for i, t in enumerate(txs) if t.type == 1)
                del txs[idx]
