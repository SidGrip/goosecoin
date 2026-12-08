"""03 §5: what must always hold. Both implementations test these after every block."""
from .params import BURN, ORACLE_COUNT, ORACLE_SET_K, POOL, VAULT, is_reserved


class InvariantError(AssertionError):
    pass


def _need(cond, msg):
    if not cond:
        raise InvariantError(msg)


def check_state(params, state, h, conservation=True):
    """Invariants 1, 2, 4, 9 to 14, 16 and 17 of 03 §5 for the state after the block at height h (6 is
    about one block and is in check_block; 3, 5, 7, 8 and 15 are not used), plus the
    bookkeeping of this library: no default account is in the state, a key is kept exactly when
    nonce > 0, the sorted key list and the indexes are current.

    Any state that was not produced by apply_block (State.from_accounts, a loaded file, the first state
    of a test network) must pass this before it is used, as 05 §1 asks. With conservation=False items 1 and 2
    are left out, and so is the last sentence of item 4 (no `orig` and no `gross` above `mined`), which is
    a bound against `mined` in the same way: it is for a state built by hand in a test whose `mined` is not
    meant to match what it holds."""
    total = 0
    for addr, acc in state.accounts.items():
        total += acc.balance
        # 1 and 4: every vesting tranche has 0 < left <= orig
        v = acc.vesting
        for i in range(0, len(v), 2):
            _need(0 < v[i + 1] <= v[i], f"invariant 4: vesting tranche {v[i]},{v[i+1]}")
            _need(not conservation or v[i] <= state.mined, "invariant 4: an orig above mined")
            total += v[i + 1]
        # 1, 4 and 9: held tranches
        hd = acc.held
        last_release = -1
        for i in range(0, len(hd), 2):
            gross, release = hd[i], hd[i + 1]
            # 9: release heights that do not decrease, gross above 0
            _need(release >= last_release, "invariant 9: held tranches not in ascending order of release")
            _need(gross > 0, "invariant 9: held tranche with gross 0")
            _need(not conservation or gross <= state.mined, "invariant 4: a gross above mined")
            _need(release <= h + params.HOLD_BLOCKS, "invariant 12: held release above h + HOLD_BLOCKS")
            last_release = release
            if release > h:
                total += gross
            else:
                paid = gross * min(params.VAULT_DRIP_BLOCKS, h - release + 1) // params.VAULT_DRIP_BLOCKS   # due(t, h)
                _need(paid < gross, f"invariant 4: started tranche has paid {paid} of {gross}")
                total += gross - paid
        # 16: the reserved addresses
        if is_reserved(addr):
            _need(addr in (BURN, POOL, VAULT), "invariant 16: a reserved address other than BURN, POOL and VAULT")
            _need(acc.nonce == 0 and not acc.vesting and not acc.held
                  and not acc.presence, "invariant 16: a reserved address holds more than a balance")
        # 11 and 12: presence heights strictly rise, none above h
        pr = acc.presence
        for i in range(len(pr)):
            if i:
                _need(pr[i] > pr[i - 1], "invariant 11: presence not strictly rising")
            _need(pr[i] <= h, "invariant 12: presence height above h")
        _need(not acc.is_default(), "a default account is in the state")
        _need((acc.nonce > 0) == (acc.pk is not None), "key present exactly when nonce > 0")
    if conservation:
        _need(total == state.mined, f"invariant 1: sum {total} != mined {state.mined}")      # 1
        _need(state.mined <= params.MAX_SUPPLY, "invariant 2: mined over MAX_SUPPLY")        # 2
    _need(state.sorted_keys == sorted(state.accounts), "sorted_keys out of date")
    _need(state.vest_idx == {a for a, c in state.accounts.items() if c.vesting}, "vest_idx out of date")
    _need(state.held_idx == {a for a, c in state.accounts.items() if c.held}, "held_idx out of date")
    check_sci(params, state, h, conservation)


def check_sci(params, state, h, conservation=True):
    """Invariants 10, 12, 13, 14 and 17 of 03 §5, and the indexes of the science state. With
    conservation=False the bound of item 17 against `mined` is left out (see check_state)."""
    sci = state.sci
    R = params.REBIND_BLOCKS
    by_addr, moves = {}, {}
    for uid, u in sci.users.items():
        _need(u.uid == uid, "user id")
        _need(uid >= 1, "invariant 13: a science user has ID 0")
        # 13: one address per user, none reserved
        _need(u.addr not in by_addr, "invariant 13: two science users pay the same address")
        by_addr[u.addr] = uid
        _need(not is_reserved(u.addr), "invariant 13: a user pays a reserved address")
        if u.move_to != bytes(32):
            _need(not is_reserved(u.move_to) and u.move_to != u.addr,
                  "invariant 13: a waiting move names a reserved or own address")
            _need(u.move_at >= u.since + R, "invariant 13: move_at below since + REBIND_BLOCKS")
            moves[u.move_to] = moves.get(u.move_to, 0) + 1
        # 10: bookings strictly rise in height and in elig, at least one; the latest <= elig
        b = u.booked
        _need(len(b) >= 2 and len(b) % 2 == 0, "invariant 10: a science user without a booking")
        for i in range(0, len(b), 2):
            if i:
                _need(b[i] > b[i - 2] and b[i + 1] > b[i - 1], "invariant 10: bookings not strictly rising")
            _need(b[i] <= h, "invariant 12: booking height above h")
        _need(b[-1] <= u.elig, "invariant 10: latest booking above elig")
        # 12
        _need(u.since <= h and u.at <= h, "invariant 12: since or at above h")
        _need(u.move_at <= h + R, "invariant 12: move_at above h + REBIND_BLOCKS")
        _need(u.elig < 1 << 64 and u.milli < 1 << 63, "elig or milli out of range")
    _need(sci.sorted_ids == sorted(sci.users), "sorted_ids out of date")
    _need(sci.by_addr == by_addr, "by_addr out of date")
    _need(sci.moves == moves, "moves out of date")
    # 14: the oracle set in force, and a waiting one
    k, keys = sci.oracles
    _need(len(keys) == ORACLE_COUNT and k == ORACLE_SET_K
          and all(a < b for a, b in zip(keys, keys[1:])), "invariant 14: oracle set")
    n = sci.next_oracles
    if n is not None:
        nk, nkeys, start = n
        _need(len(nkeys) == ORACLE_COUNT and nk == ORACLE_SET_K
              and all(a < b for a, b in zip(nkeys, nkeys[1:])), "invariant 14: waiting oracle set")
        _need(start > h, "invariant 14: a waiting set whose start has come")
        _need(start <= h + params.ORACLE_DELAY_BLOCKS, "invariant 14: a waiting set that starts after h + ORACLE_DELAY_BLOCKS")
    # 17: the pile of 08 §6.1
    days, pool, vault = sci.pile
    if days == 255:
        _need(pool == 0 and vault == 0, "invariant 17: a pile with amounts before the first payout day with gains")
    else:
        _need(days < params.SPREAD_DAYS, "invariant 17: pile days not below SPREAD_DAYS")
        _need(not conservation or (pool <= state.mined and vault <= state.mined), "invariant 17: a pile amount above mined")
        _need(state.balance(POOL) >= pool * days // params.SPREAD_DAYS
              and state.balance(VAULT) >= vault * days // params.SPREAD_DAYS,
              "invariant 17: the goose pool or the science vault holds less than the pile still locks")


def check_block(params, old_state, trace):
    """Invariant 6 of 03 §5 for one block, from the numbers that apply_block_ex puts in `trace`."""
    _need(trace["pool_paid"] <= trace["pool_budget"] <= trace["pool_balance"], "pool overpaid")       # 6
    _need(trace["set_aside"] <= trace["vault_budget"] <= trace["vault_balance"], "vault overpaid")   # 6
