"""For the person who debugs a failing chain vector: the state after a block of a chain file, and what a block did.

    run.py FOLDER --state CHAIN HEIGHT [--json]     the state file (hex), or the same state as readable JSON
    run.py FOLDER --trace CHAIN HEIGHT              what block HEIGHT did, in the order of 03 (JSON)

HEIGHT is the height of the block (the first block of a chain is at its GENESIS_HEIGHT + 1); the state is the one
after that block. HEIGHT = GENESIS_HEIGHT is the first state."""
import glob
import json
import os

from . import fmt, ops
from .fmt import hx, n


def load(folder, chain):
    objs = {}
    for path in sorted(glob.glob(os.path.join(folder, "nets", "*.json"))):
        with open(path) as f:
            o = json.load(f)
        objs[o["name"]] = o
    rows = [json.loads(x) for x in open(os.path.join(folder, "chains", chain + ".jsonl")) if x.strip()]
    head = rows[0]
    blocks = [bytes.fromhex(r["block"]) for r in rows[1:-1]]
    ctx = ops.Ctx(objs)
    store = ops.ChainStore(ctx, {chain: (head, blocks, rows[-1]["end"])})
    return ctx, store, head, blocks


def state_json(p, st, h):
    def pairs(a):
        return [[n(a[i]), n(a[i + 1])] for i in range(0, len(a), 2)]
    accts = {}
    for addr in st.sorted_keys:
        a = st.accounts[addr]
        accts[hx(addr)] = {"balance": n(a.balance), "nonce": n(a.nonce), "pk": hx(a.pk) if a.pk else "",
                           "vesting": pairs(a.vesting), "held": pairs(a.held),
                           "presence": [n(x) for x in a.presence]}
    sci = st.sci
    users = []
    for uid in sci.sorted_ids:
        u = sci.users[uid]
        users.append({"user_id": n(u.uid), "addr": hx(u.addr), "since": n(u.since), "move_to": hx(u.move_to), "move_at": n(u.move_at),
                      "milli": n(u.milli), "team": n(u.team), "at": n(u.at), "elig": n(u.elig), "booked": pairs(u.booked)})
    nx = sci.next_oracles
    return {"height": n(h), "mined": n(st.mined), "admin_nonce": n(st.admin_nonce),
            "oracles": {"k": n(sci.oracles[0]), "keys": [hx(k) for k in sci.oracles[1]]},
            "next_oracles": None if nx is None else {"k": n(nx[0]), "keys": [hx(k) for k in nx[1]], "start": n(nx[2])},
            "last_export": n(sci.last_export), "pile": {"days": n(sci.pile[0]), "pool": n(sci.pile[1]), "vault": n(sci.pile[2])},
            "accounts": accts, "users": users}


def show_state(folder, chain, height, as_json):
    from goose3 import statefile
    ctx, store, head, blocks = load(folder, chain)
    p = ctx.params(head["net"])
    st, hd = store.at(head["net"], chain, height)
    if as_json:
        s = json.dumps(state_json(p, st, height), sort_keys=True, indent=1)
    else:
        s = statefile.write_state(p, st, height).hex()
    print(s)


def show_trace(folder, chain, height):
    from goose3.block import apply_block_ex
    from goose3 import codec
    ctx, store, head, blocks = load(folder, chain)
    p = ctx.params(head["net"])
    st, hd = store.at(head["net"], chain, height - 1)
    blk = blocks[height - p.GENESIS_HEIGHT - 1]
    tr = {}
    ns, hdr, bid = apply_block_ex(p, st, hd, blk, trace=tr)
    body = codec.frame_body(p, hdr.version, blk[194:])
    nums = lambda pairs: [{"addr": hx(a), "amount": n(x)} for a, x in pairs]          # noqa: E731
    out = {
        "block": {"height": n(height), "id": hx(bid), "time": n(hdr.time), "miner": hx(hdr.miner), "state_root": hx(hdr.state_root)},
        "a_plan": {"reward": n(tr["reward"]), "payout_day": bool(tr["payout_day"]), "pool_balance": n(tr["pool_balance"]),
                   "vault_balance": n(tr["vault_balance"]), "pile_after": [n(x) for x in tr["pile"]],
                   "pool_budget": n(tr["pool_budget"]), "vault_budget": n(tr["vault_budget"]), "pool_list": nums(tr["pool_list"]),
                   "vault_list": nums(tr["vault_list"])},
        "b_transactions": {"types": [n(t.type) for t in body.txs]},
        "c1_reward": {"miners_total": n(tr["miners_total"]), "pool_part": n(tr["pool_part"]),
                      "shares": [{"addr": hx(a), "weight": n(wt), "amount": n(x)} for a, wt, x in tr["shares"]],
                      "vault_gets": n(tr["reward"] - tr["pool_part"] - sum(x for _, _, x in tr["shares"]))},
        "c2_pool_paid": n(tr["pool_paid"]),
        "c3_science_drips": [{"addr": hx(a), "presence_n": n(k), "released": n(g)} for a, k, g in tr.get("science_drips", [])],
        "c8_vault_drips": [{"addr": hx(a), "released": n(x)} for a, x in tr.get("vault_drips", [])],
        "c9_set_aside": n(tr["set_aside"]),
        "snapshot": None if not body.snapshots else {"confirms": len(body.snapshots[0].confirms), "entries": len(body.snapshots[0].entries)},
        "state_after": {"mined": n(ns.mined), "admin_nonce": n(ns.admin_nonce), "accounts": n(len(ns.accounts)), "users": n(len(ns.sci.users))},
    }
    print(json.dumps(out, sort_keys=True, indent=1))
