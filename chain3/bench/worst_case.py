#!/usr/bin/env python3
"""The worst-case block of ISSUES L1, measured (ISSUES L1, R1, R2, V1).

Run from anywhere:  python3 chain3/bench/worst_case.py [--science N] [--roots 10000,100000,1000000]

Rules: goosecoin-3-test with the real parameter values (a payout day of 60 blocks, a hold and a drip
of 10,080 blocks, the first payout spread over 24 payout days, 1,024 split members, 80 sends, a snapshot with
2,048 entries and 2,048 confirms, 16 new addresses in the split).

The hostile state is built DIRECTLY, not block by block (that would take days of Python time). It is
made so that every invariant of 03 section 5 holds, which the script checks with invariants.check_state
before it measures anything:

  * N science accounts (default 53,760). Each is the address of one science user with two bookings
    that give a gain above the floor, 5 locked pool-payout tranches (one for each of the last five
    payout days, still unlocking), and 335 held vault tranches (one for each of the last 335 payout
    days: 168 still waiting, 167 already unlocking). That is the fullest set a paid account can hold.
  * The first 1,024 of them are the split members of the measured block (1,008 existing, 16 new), each
    with 60 blocks of presence.
  * 80 senders with a key on record, who each spend about 90% of their balance.
  * One signed snapshot in each measured block: 2,048 entries (rising values, team SCI_TEAM) and 2,048
    confirms (new users, so that every confirm check and every new user is exercised).

Two blocks are measured on the same state: the block at a payout day (height 60 * 1000: gains, pool
and vault lists, new tranches for every paid account, the daily tidy-up of every account) and the
block after it (the vault and science drips over every account that holds tranches)."""
import argparse
import os
import resource
import sys
import time
from array import array

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..")))

from goose3 import chain as gchain, codec, crypto, invariants, state as st, transition, validity  # noqa: E402
from goose3.block import apply_block_ex  # noqa: E402
from goose3.difficulty import HeaderChain  # noqa: E402
from goose3.params import MAX, POOL, VAULT, params_for_test  # noqa: E402
from goose3.state import Account, SciState, State, User, View  # noqa: E402


def mem_mb():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024


def say(*a):
    print(*a, flush=True)


def sci_addr(i):
    return b"\x53" + i.to_bytes(31, "big")


def new_addr(i):
    return b"\x4e" + i.to_bytes(31, "big")


def build_state(p, h, n_sci, n_members, n_new, senders):
    """The hostile state after block h - 1 (see the module text)."""
    D, W = p.DAY_BLOCKS, p.WINDOW_BLOCKS
    assert h % D == 0
    accounts = {}
    members = []
    users = []
    for i in range(n_sci):
        a = Account()
        a.balance = 1_000_000 + i
        # a user: two bookings, the older before the boundary of the window, the newer inside it
        c1 = h - 1 - (i % 400)
        c0 = h - 2000 - (i % 50)
        e0 = 10_000_000 + i
        users.append(User(i + 1, sci_addr(i), 0, bytes(32), 0, 100_000 + i, p.SCI_TEAM, c1, e0 + 5_000 + (i % 7) * 1_000,
                          array("Q", [c0, e0, c1, e0 + 5_000 + (i % 7) * 1_000])))
        # five locked pool-payout tranches, one for each of the last five payout days
        v = []
        for j in range(4, -1, -1):
            d = h - D * (j + 1)
            orig = 1_000_000 + (i * 7 + j) % 5_000
            left = max(1, orig - orig * (h - 1 - d) // (5 * D))
            v += [orig, left]
        a.vesting = array("Q", v)
        # 335 held tranches: one for each of the last 335 payout days, oldest (earliest release) first
        hl = []
        for k in range(335, 0, -1):
            d = h - D * k
            gross = 500_000 + (i * 31 + k * 17) % 100_000
            release = d + p.HOLD_BLOCKS
            hl += [gross, release]
        a.held = array("Q", hl)
        accounts[sci_addr(i)] = a
    # the split members: 1,024 science accounts with 60 blocks of presence
    for i in range(n_members - n_new):
        a = accounts[sci_addr(i)]
        a.balance += 5_000_000
        a.presence = array("Q", range(h - D, h))
        members.append(sci_addr(i))
    for i in range(n_new):
        members.append(new_addr(i))
    # senders with a key on record
    for w in senders:
        a = Account()
        a.balance = 60_000_000
        a.nonce, a.pk = 1, w.pk
        accounts[w.addr] = a
    # conservation: the supply that exists is what the state holds
    accounts[POOL] = Account()
    accounts[POOL].balance = 5_000_000_000_000
    accounts[VAULT] = Account()
    accounts[VAULT].balance = 20_000_000_000_000
    total = 0
    for a in accounts.values():
        total += a.balance
        total += sum(a.vesting[1::2])
        for i in range(0, len(a.held), 2):
            g, rel = a.held[i], a.held[i + 1]
            total += g if rel > h - 1 else g - g * min(p.VAULT_DRIP_BLOCKS, h - rel) // p.VAULT_DRIP_BLOCKS
    assert total <= p.MAX_SUPPLY
    sci = SciState((p.ORACLE_K, p.ORACLE_KEYS), None, 0, users)
    return State.from_accounts(accounts, mined=total, sci=sci), members


def make_block(p, chain, members, senders, h):
    nu = len(chain.state.sci.users)
    entries = []
    for u in range(1, min(p.MAX_SNAP_ENTRIES, nu) + 1):
        U = chain.state.sci.users[u]
        entries.append((u, U.milli + 1_000, p.SCI_TEAM))
    confirms = [(nu + 1 + i, new_addr(5000 + i + 3000 * h), 0) for i in range(p.MAX_SNAP_CONFIRMS)]
    snap = gchain.make_snapshot(p, chain.headers.tip_time + 1, chain.height - 1, confirms=confirms, entries=entries)
    txs = []
    for i, w in enumerate(senders):
        bal = chain.state.get(w.addr).balance
        amount = bal * 90 // 100 - p.MIN_FEE
        txs.append(w.send(p, new_addr(1000 + i + 1000 * bal % 7), amount, p.MIN_FEE, nonce=chain.state.get(w.addr).nonce))
    split = [(a, 1 + (i % 5)) for i, a in enumerate(sorted(members))]
    return chain.build(members[0], split=split, snapshots=[snap], txs=txs)


def timed(f, *a, **k):
    t = time.perf_counter()
    r = f(*a, **k)
    return r, time.perf_counter() - t


def phases(p, state, headers, blk):
    """The same steps as apply_block_ex, timed one by one."""
    out = {}
    t0 = time.perf_counter()
    (hdr, bid, hb), dt = timed(validity.check_header, p, blk, headers)
    out["02 s2-3  header, next_target, work"] = dt
    body, dt = timed(validity.check_body, p, hdr, blk[194:])
    out["02 s4    body decode, body root"] = dt
    _, dt = timed(validity.check_stateless, p, hdr, body)
    out["02 s5    checks without state"] = dt
    view = View(state)
    _, dt = timed(validity.check_against_state, p, hdr, body, state, view, True)
    out["02 s6    state checks + 03 step B (sends, 80 signatures, snapshot)"] = dt
    plan, dt = timed(transition.step_a, p, state, hdr.height)
    out["03 step A  gains, pool and vault lists"] = dt
    _, dt = timed(transition.apply_after_transactions, p, view, hdr, body, plan, None)
    out["03 steps C-E  reward, drips, tranches, tidy-up"] = dt
    ns, dt = timed(view.build)
    out["state: make the next State"] = dt
    root, dt = timed(st.state_root, p, ns)
    out["02 s7    state root (cached)"] = dt
    assert root == hdr.state_root
    out["TOTAL of the phases"] = time.perf_counter() - t0
    return out, ns, hdr, bid


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--science", type=int, default=53_760)
    ap.add_argument("--members", type=int, default=1024)
    ap.add_argument("--sends", type=int, default=80)
    ap.add_argument("--roots", default="10000,100000,1000000")
    ap.add_argument("--no-blocks", action="store_true")
    ap.add_argument("--repeat", type=int, default=3, help="runs of each full apply_block timing")
    ap.add_argument("--gc", choices=["default", "off"], default="default",
                    help="off: gc.disable() for the whole run (to show what the cycle collector costs)")
    a = ap.parse_args()
    if a.gc == "off":
        import gc
        gc.disable()

    p = params_for_test()
    h = 60 * 1000
    say(f"goosecoin-3-test, real parameter values: DAY_BLOCKS={p.DAY_BLOCKS} HOLD_BLOCKS={p.HOLD_BLOCKS} "
        f"VAULT_DRIP_BLOCKS={p.VAULT_DRIP_BLOCKS} SPREAD_DAYS={p.SPREAD_DAYS} MAX_SPLIT={p.MAX_SPLIT}")
    if not a.no_blocks:
        senders = [gchain.Wallet.from_int(50_000 + i) for i in range(a.sends)]
        t = time.perf_counter()
        state, members = build_state(p, h, a.science, a.members, min(16, a.members), senders)
        say(f"built the hostile state directly: {len(state.accounts)} addresses, {a.science} science accounts, "
            f"{a.members} members, {a.sends} senders, in {time.perf_counter() - t:.1f} s, peak memory {mem_mb()} MB")
        t = time.perf_counter()
        invariants.check_state(p, state, h - 1)
        say(f"invariants 1, 2, 4 and 8-17 of 03 section 5 hold on it (checked in {time.perf_counter() - t:.1f} s); "
            f"mined = {state.mined}")
        headers = HeaderChain.synthetic(p, h - 1)
        chain = gchain.Chain(p, state, headers)
        t = time.perf_counter()
        st.state_root(p, state)
        say(f"first state root of the hostile state (cold caches): {time.perf_counter() - t:.2f} s")

        for label in ("PAYOUT-DAY BLOCK (height %d)" % h, "BLOCK AFTER THE PAYOUT DAY (height %d)" % (h + 1)):
            say("")
            say("=" * 78)
            say(label)
            blk = make_block(p, chain, members, senders, chain.height + 1)
            say(f"block size {len(blk)} bytes ({len(blk) - 194} body bytes of {p.MAX_BODY_BYTES} allowed)")
            ph, ns, hdr, bid = phases(p, chain.state, chain.headers, blk)
            for k, v in ph.items():
                say(f"  {k:<66} {v:8.3f} s")
            _, t_naive = timed(st.state_root_naive, p, ns)
            del ns
            # the whole public call, as a node would run it, with and without the signature checks
            t_nosig_all, t_full_all = [], []
            for _ in range(a.repeat):
                r2, t = timed(apply_block_ex, p, chain.state, chain.headers, blk, verify_sigs=False)
                t_nosig_all.append(t)
                del r2
            for _ in range(a.repeat):
                r1, t = timed(apply_block_ex, p, chain.state, chain.headers, blk)
                t_full_all.append(t)
            t_full, t_nosig = min(t_full_all), min(t_nosig_all)
            txs = codec.decode_body(p, 1, blk[194:]).txs

            def sigs():
                for tx in txs:
                    pk = tx.pk if tx.nonce == 0 else chain.state.get(tx.sender).pk
                    assert crypto.verify(pk, p.CHAIN_ID + tx.core, p.CTX_TX, tx.sig)
            _, t_sig = timed(sigs)
            say(f"  apply_block, everything checked, 80 signatures included : best {t_full:7.3f} s of {a.repeat} runs "
                f"({', '.join('%.3f' % x for x in t_full_all)})")
            say(f"  apply_block, without the 80 signature checks            : best {t_nosig:7.3f} s of {a.repeat} runs "
                f"({', '.join('%.3f' % x for x in t_nosig_all)})")
            say(f"  the 80 signature checks alone                           : {t_sig:8.3f} s")
            say(f"  state root of the new state, NAIVE (every leaf from nothing): {t_naive:8.3f} s")
            say(f"  peak memory so far: {mem_mb()} MB")
            chain.state = r1[0]
            chain.headers.append_header(hdr, bid)
    if a.roots:
        say("")
        say("=" * 78)
        say("STATE ROOT BY NUMBER OF ADDRESSES (balances only, 1 in 20 with 60 blocks of presence)")
        import random
        for n in [int(x) for x in a.roots.split(",") if x]:
            p2 = p
            accounts = {}
            t = time.perf_counter()
            for i in range(n):
                acc = Account()
                acc.balance = 1_000 + i
                if i % 20 == 0:
                    acc.presence = array("Q", range(10_000, 10_060))
                accounts[b"\x61" + i.to_bytes(31, "big")] = acc
            s = State.from_accounts(accounts, mined=n * 2_000)
            say(f"{n:>9} addresses built in {time.perf_counter() - t:.1f} s, peak memory {mem_mb()} MB")
            _, t_naive = timed(st.state_root_naive, p2, s)
            _, t_cold = timed(st.state_root, p2, s)
            # a block touches the miner, 1,024 members and 160 others
            v = View(s)
            keys = s.sorted_keys
            step = max(1, len(keys) // 1_200)
            for k in keys[::step][:1_200]:
                v.mut(k).balance += 1
            s2, t_build = timed(v.build)
            _, t_warm = timed(st.state_root, p2, s2)
            r_cached = st.state_root(p2, s2)
            assert r_cached == st.state_root_naive(p2, s2)
            say(f"{n:>9} addresses: naive root {t_naive:7.3f} s | cached, first time {t_cold:7.3f} s | "
                f"cached, after a block that touched 1,200 addresses {t_warm:7.3f} s (making the next State: {t_build:.3f} s)")
            del s, s2, v, accounts
    say("")
    say(f"peak memory of this process: {mem_mb()} MB")


if __name__ == "__main__":
    main()
