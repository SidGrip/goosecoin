"""A random simulation: random splits, sends, snapshots (links, moves, keeps, credit totals and
teams), oracle set entries (the only admin entry) and newcomers, with the
invariants of 03 §5 and 'cached root == naive root' checked after every block."""
import random

from goose3 import chain as gchain, crypto, invariants, science, state as st, validity
from goose3.block import apply_block_ex
from goose3.errors import BlockError
from goose3.params import BURN, POOL, VAULT, public_oracle_keys
from goose3.state import Account, State, View

from helpers import addr as rand_addr


class Sim:
    def __init__(self, params, seed, n_wallets=14, check_every=1, naive_every=1, fault_every=40,
                 newcomers=(0, 0, 1, 2), max_members=10, funded=4, kessler_users=30):
        self.rng = random.Random(seed)
        self.wallets = [gchain.Wallet(self.rng.randbytes(32)) for _ in range(n_wallets)]
        self.admin = gchain.admin_wallet()
        self.funded = []                           # addresses of the first state that hold locked and held coins
        # a first state (06 §1: a test network may start from a state file) with a few funded addresses that no
        # wallet sends from, so that drips and releases run from the first block
        first = self._first_state(params, funded)
        self.p = params.replace(FIRST_STATE=first)         # the sim's own chain: use sim.p
        self.chain = gchain.Chain(self.p)
        self.oracle_pairs = {pk: sk for pk, sk in public_oracle_keys()}
        # two more keys, so that a new set can name other keys than the launch set
        for b in (5, 6):
            pk, sk = crypto.wallet_keys(bytes(31) + bytes([b]))
            self.oracle_pairs[pk] = sk
        self.known = [w.addr for w in self.wallets]
        self.check_every, self.naive_every, self.fault_every = check_every, naive_every, fault_every
        self.newcomers = newcomers
        self.max_members = max_members
        self.kessler_users = kessler_users
        self.kmilli, self.kteam = {}, {}
        self.stats = dict(blocks=0, sends=0, payouts=0, admin=0, newcomers=0, faults=0, held_max=0, vest_max=0,
                          snapshots=0, confirms=0, moves=0, keeps=0, oracle_sets=0)

    def _first_state(self, params, n):
        rng = self.rng
        accounts, mined = {}, 0
        for i in range(n):
            a = rand_addr(rng)
            acc = Account()
            acc.balance = rng.randint(1_000, 50_000)
            acc.vesting = st.array("Q", [500, rng.randint(1, 500)])
            top = params.GENESIS_HEIGHT + params.HOLD_BLOCKS          # 03 §5 item 12: no release above H + HOLD_BLOCKS
            acc.held = st.array("Q", [1_000, rng.randint(max(1, top // 5), top)] + ([2_000, top] if i % 3 == 0 else []))
            accounts[a] = acc
            self.funded.append(a)
            mined += acc.balance + acc.vesting[1] + sum(acc.held[0::2])
        state = State.from_accounts(accounts, mined=mined, sci=params.genesis_state().sci)
        invariants.check_state(params, state, params.GENESIS_HEIGHT)
        return state

    def make_block(self):
        p, rng, S = self.p, self.rng, self.chain.state
        h = self.chain.height + 1
        # members
        if rng.random() < 0.25:
            members = []
        else:
            k = rng.randint(1, min(self.max_members, len(self.known)))
            members = rng.sample(self.known, k)
            for _ in range(rng.choice(self.newcomers)):
                a = rand_addr(rng) if rng.random() < 0.5 else gchain.Wallet(rng.randbytes(32)).addr
                members.append(a)
                self.known.append(a)
                self.stats["newcomers"] += 1
        split = [(a, rng.choice([1, 1, 2, 5, 1000])) for a in sorted(set(members))]
        miner = rng.choice(self.wallets).addr if (not split or rng.random() < 0.3) else rng.choice(split)[0]
        subjects = {a for a, _ in split} | {miner}
        # transactions, checked against a running view as the block producer would
        txs = []
        view = View(S)
        for _ in range(rng.choice([0, 0, 1, 2, 4, 8])):
            w = rng.choice(self.wallets)
            acc = view.get(w.addr)
            if acc.balance < 4 * p.MIN_FEE:
                continue
            to = rng.choice([rng.choice(self.known), POOL, BURN, rng.choice(self.known)])
            if to == w.addr:
                continue
            amount = rng.randint(1, max(1, acc.balance // rng.choice([2, 3, 10, 1000])))
            tx = w.send(p, to, amount, p.MIN_FEE + rng.randint(0, 5), nonce=acc.nonce)
            try:
                validity._check_send_stateless(p, tx)
                validity._check_and_apply_send(p, tx, view, False)
            except BlockError:
                continue
            txs.append(tx)
            self.stats["sends"] += 1
        if rng.random() < 0.06:
            # a new oracle set: three of the five known keys, k = 2 (every set is 2 of 3, 01 §7.4)
            keys = sorted(rng.sample(sorted(self.oracle_pairs), 3))
            txs.append(self.admin.oracle_set(p, view.admin_nonce, 2, keys))
            view.admin_nonce += 1
            self.stats["oracle_sets"] += 1
            self.stats["admin"] += 1
        snapshots = []
        if rng.random() < 0.45:
            sn = self.make_snapshot(S, h)
            if sn is not None:
                snapshots.append(sn)
        return miner, split, snapshots, txs

    def make_snapshot(self, S, h):
        """A snapshot that passes 08 §4 against S: confirms filtered by the same test the chain makes."""
        p, rng = self.p, self.rng
        sci = S.sci
        now = self.chain.headers.tip_time + p.BLOCK_TIME
        if sci.last_export + 1 > now:
            return None
        export = rng.randint(sci.last_export + 1, min(now, sci.last_export + 10_000))
        confirms, used = [], set()
        for uid in rng.sample(range(1, self.kessler_users + 1), rng.randint(0, 6)):
            U = sci.users.get(uid)
            cands = []
            if U is None:
                cands.append((rng.choice(self.known), 0))
            else:
                if U.move_to != bytes(32):
                    cands.append((U.addr, 2))
                    cands.append((U.move_to, 0))
                cands.append((rng.choice(self.known), rng.choice([0, 1])))
            a, how = rng.choice(cands)
            if a in used or not science._confirm_ok(p, S, uid, a, how, h):
                continue
            used.add(a)
            confirms.append((uid, a, how))
            self.stats["confirms"] += 1
            self.stats["keeps"] += how == 2
            self.stats["moves"] += U is not None and how != 2
        listed = set(sci.users) | {u for u, _, _ in confirms}
        entries = []
        for uid in sorted(listed):
            if rng.random() < 0.6:
                m = self.kmilli.get(uid, rng.randint(0, 500))
                r = rng.random()
                if r < 0.08:
                    m = max(0, m - rng.randint(0, 3000))                  # a total may go down
                elif r < 0.12:
                    m += p.CAP_MILLI * rng.randint(1, 3)                  # a rise over the cap
                else:
                    m += rng.choice([0, 200, 900, 3000, 20000]) + rng.choice([0, 1])
                self.kmilli[uid] = m
                team = self.kteam.get(uid, p.SCI_TEAM)
                if rng.random() < 0.1:
                    team = rng.choice([0, 12, p.SCI_TEAM])
                self.kteam[uid] = team
                entries.append((uid, m, team))
        k, keys = sci.oracles_at(h)
        pairs = [(pk, self.oracle_pairs[pk]) for pk in keys]
        signers = sorted(rng.sample(range(len(keys)), rng.randint(k, len(keys))))
        self.stats["snapshots"] += 1
        return gchain.make_snapshot(p, export, max(0, h - 1 - rng.randint(0, p.SNAP_AGE_BLOCKS - 1)), confirms, entries,
                                    signers, pairs)

    def step(self):
        p, c = self.p, self.chain
        miner, split, snapshots, txs = self.make_block()
        blk = c.build(miner, split=split, snapshots=snapshots, txs=txs)
        old_root = st.state_root(p, c.state)
        trace = {}
        old = c.state
        ns, hdr, bid = apply_block_ex(p, old, c.headers, blk, trace=trace)
        c.state = ns
        c.headers.append_header(hdr, bid)
        c.blocks.append(blk)
        h = hdr.height
        self.stats["blocks"] += 1
        self.stats["payouts"] += 1 if trace["pool_paid"] else 0
        self.stats["held_max"] = max(self.stats["held_max"], max((len(a.held) // 2 for a in ns.accounts.values()), default=0)) if h % 50 == 0 else self.stats["held_max"]
        invariants.check_block(p, old, trace)
        if h % self.check_every == 0:
            invariants.check_state(p, ns, h)
        assert st.state_root(p, ns) == hdr.state_root
        if h % self.naive_every == 0:
            assert st.state_root_naive(p, ns) == hdr.state_root, f"cached != naive at {h}"
        if h % 1000 == 0:
            st.drop_caches(ns)
            assert st.state_root(p, ns) == st.state_root_naive(p, ns)
        # the state given is untouched by a block that fails
        if self.fault_every and h % self.fault_every == 0 and len(blk) > 200:
            self.fault(blk, old_root)

    def fault(self, blk, ignored):
        p, c = self.p, self.chain
        # c.state is already past this block: test on the parent state by rebuilding the next block bad
        miner, split, snapshots, txs = self.make_block()
        blk2 = c.build(miner, split=split, snapshots=snapshots, txs=txs)
        body = bytearray(blk2[194:])
        if not body:
            return
        before = st.state_root(p, c.state)
        accounts_before = dict(c.state.accounts)
        bad = blk2[:194] + bytes(body[:-1]) + bytes([body[-1] ^ 0x55])
        try:
            apply_block_ex(p, c.state, c.headers, bad)
        except BlockError:
            pass
        else:
            raise AssertionError("a corrupted body was accepted")
        self.stats["faults"] += 1
        assert st.state_root(p, c.state) == before and c.state.accounts == accounts_before
        assert all(accounts_before[k] is c.state.accounts[k] for k in accounts_before)

    def run(self, blocks):
        for _ in range(blocks):
            self.step()
        return self.stats
