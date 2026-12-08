"""A hand check of the two-project vectors of spec 08a §11, from the spec text alone.

    python3 node/tools/check_two_projects.py spec/vectors-2proj <report.json>

The report is written by `gen-two-projects --report`. This script imports nothing from the Python
reference or the Rust library: it works out again, with hashlib only,

- PARAMS_HASH of the two-project network (06 §3, plus the 08a §2 rows at the end),
- the root of its first state (05 §5, 08 §7, 08a §8: the extra part for project 2),
- the 194 bytes of its first block and CHAIN_ID (06 §2),
- the layout of its first state file (05 §6, 08a §8), and
- on every payout day of both chains: the gains of each project (08 §6), which project is paid
  (08a §7: the first in SCI_PROJECTS with at least MIN_ACCOUNTS gains), the budgets after the
  spread of 08 §6.1, and the pool and vault lists (03 §2.4, §2.5), against what the Rust rules
  planned.

It prints what it checked and exits 1 on the first difference.
"""

import hashlib
import json
import sys

HASHED = """COIN MAX_SUPPLY EMISSION_K BLOCK_TIME RETARGET_WINDOW DAY_BLOCKS WINDOW_DAYS
MIN_ACCOUNTS CAP_MILLI_PER_SEC FLOOR_MILLI HOLD_BLOCKS VAULT_DRIP_BLOCKS MIN_FEE MAX_TXS MAX_SPLIT
MAX_NEW_MEMBERS MAX_BODY_BYTES MAX_WEIGHT EPOCH_BLOCKS SCI_TEAM MAX_SNAP_ENTRIES MAX_SNAP_CONFIRMS
MAX_ORACLES ORACLE_DELAY_BLOCKS REBIND_BLOCKS SNAP_AGE_BLOCKS SPREAD_DAYS""".split()


def u8(x):
    return x.to_bytes(1, "little")


def u32(x):
    return x.to_bytes(4, "little")


def u64(x):
    return x.to_bytes(8, "little")


def H(net, kind, data):
    tag = (net + "/" + kind).encode()
    return hashlib.sha3_256(u8(len(tag)) + tag + data).digest()


def need(cond, what):
    if not cond:
        print("DIFFERS:", what)
        sys.exit(1)
    print("ok:", what)


def main():
    folder, report_path = sys.argv[1], sys.argv[2]
    net = json.load(open(folder + "/nets/two-projects.json"))
    rep = json.load(open(report_path))
    nid = net["net_id"]
    q = net["params"]

    # 06 §3 and 08a §2
    data = b"".join(u64(int(q[k])) for k in HASHED)
    data += u8(int(q["POW_ALGO"]))
    data += bytes.fromhex(q["START_TARGET"]) + bytes.fromhex(q["POW_LIMIT"])
    data += H(nid, "admin-key", bytes.fromhex(q["ADMIN_PK"]))
    data += bytes.fromhex(q["DEV_ADDR"])
    rows = [(int(r["id"]), int(r["team"])) for r in q["SCI_PROJECTS"]]
    need(rows == [(1, 79), (2, 5248)], "SCI_PROJECTS is (1, 79), (2, 5248)")
    data += u8(len(rows)) + b"".join(u8(i) + u32(t) for i, t in rows)
    params_hash = H(nid, "params", data)
    need(params_hash.hex() == net["out"]["params_hash"], "PARAMS_HASH " + params_hash.hex())

    # the oracle set, read from the first state file (05 §6): magic 8, format 4, net, height, mined, admin_nonce
    fs = bytes.fromhex(net["first_state"])
    pos = 12 + 1 + fs[12] + 24
    k, cnt = fs[pos], fs[pos + 1]
    keys = [fs[pos + 2 + 1312 * i: pos + 2 + 1312 * (i + 1)] for i in range(cnt)]
    set_bytes = u8(k) + u8(cnt) + b"".join(keys)
    pos += 2 + 1312 * cnt
    need(fs[pos] == 0, "state file: no waiting oracle set")
    pos += 1
    # 08a §8: last_export[1], pile, users of 1, then u8(2) || u64(last_export[2]) || u32(0), then accounts
    tail = fs[pos:]
    want_tail = u64(0) + u8(255) + u64(0) + u64(0) + u32(0) + u8(2) + u64(0) + u32(0) + u64(0)
    need(tail == want_tail, "state file: project 2 follows project 1's users, before the accounts")

    # 05 §5, 08 §7, 08a §8
    oracle_hash = H(nid, "oracles", set_bytes + u8(0))
    empty_users = H(nid, "sci-users", u32(0))
    pile = u8(255) + u64(0) + u64(0)
    ext = H(nid, "ext", oracle_hash + u64(0) + pile + empty_users + u8(2) + u64(0) + empty_users)
    root = H(nid, "state", u64(0) + u64(0) + ext + u64(0))
    need(root.hex() == net["out"]["first_state_root"], "first state root " + root.hex())

    # 06 §2
    hb = (
        (1).to_bytes(2, "little") + u64(int(net["genesis_height"])) + bytes(32) + u64(int(net["genesis_time"]))
        + bytes.fromhex(q["START_TARGET"]) + bytes(32) + params_hash + root + u64(0) + u64(0)
    )
    need(len(hb) == 194 and hb.hex() == net["out"]["first_block"], "first block, 194 bytes")
    chain_id = H(nid, "block", hb)
    need(chain_id.hex() == net["out"]["chain_id"], "CHAIN_ID " + chain_id.hex())

    # 08 §6, 08a §7, 03 §2.4 and §2.5, on every payout day of each chain
    A = rep["addrs"]
    name = {v: k for k, v in A.items()}
    expect = {
        "two-main": {4: (1, {"A": 500000, "B": 300000}), 8: (1, {"A": 500000, "B": 300000}),
                     12: (2, {"D": 400000, "C": 200000}), 16: (None, {}), 20: (1, {"A": 300000})},
        "two-spread": {4: (None, {}), 8: (2, {"C": 400000, "D": 200000}),
                       12: (1, {"A": 300000, "B": 300000}), 16: (1, {"A": 300000, "B": 300000}), 20: (None, {})},
    }
    for cname, ch in rep["chains"].items():
        q = json.load(open(folder + "/nets/%s.json" % ch["net"]))["params"]
        print("chain %s on %s (MIN_ACCOUNTS %s, SPREAD_DAYS %s)" % (cname, ch["net"], q["MIN_ACCOUNTS"], q["SPREAD_DAYS"]))
        check_payouts(q, ch["payouts"], expect[cname], name)
    print("all checks passed")


def check_payouts(q, days, expect, name):
    rows = [(int(r["id"]), int(r["team"])) for r in q["SCI_PROJECTS"]]
    window = int(q["DAY_BLOCKS"]) * int(q["WINDOW_DAYS"])
    cap = int(q["CAP_MILLI_PER_SEC"]) * int(q["BLOCK_TIME"]) * window
    floor, min_acc, spread = int(q["FLOOR_MILLI"]), int(q["MIN_ACCOUNTS"]), int(q["SPREAD_DAYS"])
    for day in days:
        h = int(day["h"])
        tip = h - 1
        boundary = tip - window if tip >= window else 0
        paid, gain, per = None, {}, {}
        for pid, _team in rows:  # the priority order
            g = per[pid] = {}
            proj = next(p for p in day["projects"] if int(p["project"]) == pid)
            for u in proj["users"]:
                b = [(int(x), int(y)) for x, y in u["booked"]]
                now = b[-1][1]
                older = [e for (bh, e) in b if bh <= boundary]
                then = older[-1] if older else b[0][1]
                x = min(now - then, cap)
                if x >= floor:
                    g[u["addr"]] = x
            if len(g) >= min_acc and paid is None:
                paid, gain = pid, g
        with_gains = [pid for pid in per if len(per[pid]) >= min_acc]
        some = {pid: len(per[pid]) for pid in per}
        print("    h%d: gains per project %s, projects with at least MIN_ACCOUNTS %s" % (h, some, with_gains))
        if h == 8 and min_acc == 1:
            need(with_gains == [1, 2], "h8: both projects have gains (A has both a Kessler and an Asteroids gain)")
        want_pid, want_gain = expect[h]
        need(paid == want_pid, "h%d: project paid is %s (%s)" % (h, paid, day["what"]))
        need({name[a]: x for a, x in gain.items()} == want_gain, "h%d: gains %s" % (h, {name[a]: x for a, x in gain.items()}))
        pool, vault = int(day["pool"]), int(day["vault"])
        plan = day["plan"]
        got_pool = [[a, int(x)] for a, x in plan["pool_list"]]
        got_vault = [[a, int(x)] for a, x in plan["vault_list"]]
        if not gain:
            need(got_pool == [] and got_vault == [], "h%d: nothing is paid, the pile waits" % h)
            continue
        # 08 §6.1: the pile in S, then what stays locked
        days_left, pile_pool, pile_vault = (int(x) for x in day["pile"])
        if days_left == 255:
            days_left, pile_pool, pile_vault = spread, pool, vault
        if 1 <= days_left <= spread:
            lp, lv = pile_pool * (days_left - 1) // spread, pile_vault * (days_left - 1) // spread
        else:
            lp = lv = 0
        budget_p, budget_v = pool - lp, vault - lv
        need(int(plan["pool_budget"]) == budget_p and int(plan["vault_budget"]) == budget_v,
             "h%d: budgets %d of the goose pool's %d and %d of the science vault's %d (pile %s, %d locked)"
             % (h, budget_p, pool, budget_v, vault, day["pile"], lp))
        total = sum(gain.values())
        pool_list = sorted([a, budget_p * x // total] for a, x in gain.items() if budget_p * x // total > 0)
        vault_list = sorted([a, budget_v * x // total] for a, x in gain.items() if budget_v * x // total > 0)
        need(got_pool == pool_list, "h%d: pool list %s" % (h, [(name[a], x) for a, x in pool_list]))
        need(got_vault == vault_list, "h%d: vault list %s" % (h, [(name[a], x) for a, x in vault_list]))
        need(sum(x for _, x in pool_list) <= budget_p <= pool and sum(x for _, x in vault_list) <= budget_v <= vault,
             "h%d: paid <= budget <= balance" % h)


main()
