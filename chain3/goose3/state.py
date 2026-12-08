"""05: the state, the daily tidy-up, the leaf hashes and the state root.

Representation. A State maps every address that is not all-default to an Account. Accounts that
are in a State are never changed again: a block works on a View (a private overlay that copies an
account when it first touches it), and View.build() makes the next State, sharing every untouched
Account with the old one. Lists inside an Account are `array('Q')` values that are replaced, not
changed in place; each is a flat run of u64 values (pairs or triples):

    vesting  orig, left, ...            held     gross, release, ...
    presence height, ...
    booked   (a science user's bookings) height, elig, ...

All lists are kept in the order their entries were added (05 §1)."""
import bisect
import hashlib
import struct
import sys
from array import array

from .widths import U64, WidthError

EMPTY = array("Q")
ZERO32 = bytes(32)
_sha3 = hashlib.sha3_256
_BIG = sys.byteorder == "big"


def le_bytes(a):
    """The bytes of an array of u64, little-endian whatever the platform."""
    if _BIG:
        a = array("Q", a)
        a.byteswap()
    return a.tobytes()


def appended(a, *vals):
    return a + array("Q", vals)


class Account:
    """One address's fields (05 §1). `pk` is the public key learned from the first send (kept for
    every address with nonce > 0; not hashed, the address commits to it)."""
    __slots__ = ("balance", "nonce", "vesting", "held", "presence",
                 "pk", "_leaf", "_leaf_for", "_held")

    def __init__(self):
        self.balance = 0
        self.nonce = 0
        self.vesting = self.held = self.presence = EMPTY
        self.pk = None
        self._leaf = None
        self._leaf_for = None
        self._held = None

    def copy(self):
        c = Account.__new__(Account)
        c.balance, c.nonce = self.balance, self.nonce
        c.vesting, c.held, c.presence = self.vesting, self.held, self.presence
        c.pk = self.pk
        c._leaf = None
        c._leaf_for = None
        c._held = self._held                # a cache validated by content, see held_hash_cached
        return c

    def is_default(self):
        """An address whose fields are all default is not in the state (05 §1)."""
        return (self.balance == 0 and self.nonce == 0 and not self.vesting
                and not self.held and not self.presence)

    def add_balance(self, n):
        b = self.balance + n
        if b > U64:
            raise WidthError("balance over u64")
        self.balance = b


DEFAULT = Account()          # never changed: View.mut copies it


# ---------------------------------------------------------------- 08 §2 the science state

ZERO_MOVE = ZERO32


class User:
    """One science user (08 §2). A User that is in a SciState is never changed again: a block works on
    a copy (SciView.mut). `booked` is a flat array('Q') of (height, elig) pairs in ascending height."""
    __slots__ = ("uid", "addr", "since", "move_to", "move_at", "milli", "team", "at", "elig", "booked",
                 "_hash", "_hash_for")

    def __init__(self, uid, addr, since, move_to=ZERO32, move_at=0, milli=0, team=0, at=0, elig=0,
                 booked=EMPTY):
        self.uid, self.addr, self.since, self.move_to, self.move_at = uid, addr, since, move_to, move_at
        self.milli, self.team, self.at, self.elig, self.booked = milli, team, at, elig, booked
        self._hash = self._hash_for = None

    def copy(self):
        return User(self.uid, self.addr, self.since, self.move_to, self.move_at, self.milli, self.team,
                    self.at, self.elig, self.booked)

    def fields(self):
        return (self.uid, self.addr, self.since, self.move_to, self.move_at, self.milli, self.team,
                self.at, self.elig, tuple(self.booked))

    def __eq__(self, o):
        return isinstance(o, User) and self.fields() == o.fields()

    __hash__ = None

    def __repr__(self):
        return f"User({self.uid}, addr={self.addr.hex()[:8]}.., elig={self.elig}, booked={len(self.booked) // 2})"


def user_bytes(u):
    """08 §7: u32(user_id) || addr || u64(since) || move_to || u64(move_at) || u64(milli) || u32(team)
    || u64(at) || u64(elig) || u32(count) || count x { height u64, elig u64 }"""
    return b"".join((struct.pack("<I", u.uid), u.addr, struct.pack("<Q", u.since), u.move_to,
                     struct.pack("<QQIQQ", u.move_at, u.milli, u.team, u.at, u.elig),
                     struct.pack("<I", len(u.booked) // 2), le_bytes(u.booked)))


def user_hash_naive(params, u):
    return params.H("sci-user", user_bytes(u))


def user_hash(params, u):
    if u._hash is not None and u._hash_for is params:
        return u._hash
    h = _sha3(params.prefix("sci-user") + user_bytes(u)).digest()
    u._hash, u._hash_for = h, params
    return h


def set_bytes(k, keys):
    """08 §7: u8(k) || u8(number of keys) || each key, in list order"""
    return bytes([k, len(keys)]) + b"".join(keys)


PILE_START = (255, 0, 0)          # 08 §2: `pile` at the start, (days, pool, vault)


class SciState:
    """The science state of 05 §1 and 08 §2: not per address. `pile` is (days, pool, vault) of 08 §6.1;
    `users` maps a user ID to a User; `sorted_ids` is the ascending list of the IDs; `by_addr` (address to
    user ID) and `moves` (address of a waiting move to the number of users waiting for it) are indexes,
    not state."""
    __slots__ = ("oracles", "next_oracles", "last_export", "pile", "users", "sorted_ids", "by_addr", "moves",
                 "_users_hash", "_users_hash_for")

    def __init__(self, oracles=(0, ()), next_oracles=None, last_export=0, users=None, pile=PILE_START):
        self.oracles = (oracles[0], tuple(oracles[1]))
        self.next_oracles = next_oracles
        self.last_export = last_export
        self.pile = tuple(pile)
        self.users = {}
        self.sorted_ids = []
        self.by_addr = {}
        self.moves = {}
        self._users_hash = self._users_hash_for = None
        for u in (users or ()):
            self.users[u.uid] = u
            self.by_addr[u.addr] = u.uid
            if u.move_to != ZERO32:
                self.moves[u.move_to] = self.moves.get(u.move_to, 0) + 1
        self.sorted_ids = sorted(self.users)

    @classmethod
    def initial(cls, k, keys):
        """05 §5: the science state of a first state: the launch oracle set, no waiting set, last_export
        0, pile (255, 0, 0), no users."""
        return cls((k, tuple(keys)))

    @classmethod
    def blank(cls):
        """An empty oracle set (k 0, no keys). Not a state a chain can run on (03 §5 item 14); for tests
        that build a State without caring about the science state."""
        return cls((0, ()))

    def user(self, uid):
        return self.users.get(uid)

    def oracles_at(self, h):
        """08 §2: next_oracles if there is one and its start <= h, otherwise oracles. Returns (k, keys)."""
        n = self.next_oracles
        if n is not None and n[2] <= h:
            return n[0], n[1]
        return self.oracles


class SciView:
    """The running science state of one block: starts as S's and is changed by the block's steps C6,
    C7, D and E. Users are copied on first change; the two indexes are copied on first change too."""
    __slots__ = ("base", "oracles", "next_oracles", "last_export", "pile", "touched", "new_ids", "by_addr",
                 "moves", "_own_by_addr", "_own_moves", "users_changed")

    def __init__(self, base):
        self.base = base
        self.oracles, self.next_oracles, self.last_export = base.oracles, base.next_oracles, base.last_export
        self.pile = base.pile
        self.touched = {}
        self.new_ids = []
        self.by_addr, self.moves = base.by_addr, base.moves
        self._own_by_addr = self._own_moves = False
        self.users_changed = False

    def user(self, uid):
        u = self.touched.get(uid)
        return u if u is not None else self.base.users.get(uid)

    def mut(self, uid):
        """A private working copy of an existing user."""
        u = self.touched.get(uid)
        if u is None:
            u = self.base.users[uid].copy()
            self.touched[uid] = u
        return u

    def add_user(self, u):
        self.touched[u.uid] = u
        self.new_ids.append(u.uid)
        self._set_addr(u.addr, u.uid)

    def _set_addr(self, addr, uid):
        if not self._own_by_addr:
            self.by_addr, self._own_by_addr = dict(self.by_addr), True
        self.by_addr[addr] = uid

    def _drop_addr(self, addr):
        if not self._own_by_addr:
            self.by_addr, self._own_by_addr = dict(self.by_addr), True
        del self.by_addr[addr]

    def _move_count(self, addr, delta):
        if not self._own_moves:
            self.moves, self._own_moves = dict(self.moves), True
        n = self.moves.get(addr, 0) + delta
        if n:
            self.moves[addr] = n
        else:
            self.moves.pop(addr, None)

    def uid_of(self, addr):
        return self.by_addr.get(addr)

    def is_move_target(self, addr):
        return addr in self.moves

    def set_addr(self, u, addr, h):
        """The user pays `addr` from now on, since h (a completed move)."""
        self._drop_addr(u.addr)
        self._set_addr(addr, u.uid)
        u.addr, u.since = addr, h

    def set_move(self, u, move_to):
        if u.move_to != ZERO32:
            self._move_count(u.move_to, -1)
        u.move_to = move_to
        if move_to != ZERO32:
            self._move_count(move_to, 1)

    def build(self):
        base = self.base
        s = SciState.__new__(SciState)
        s.oracles, s.next_oracles, s.last_export = self.oracles, self.next_oracles, self.last_export
        s.pile = self.pile
        s.by_addr, s.moves = self.by_addr, self.moves
        if not self.touched:
            s.users, s.sorted_ids = base.users, base.sorted_ids
            s._users_hash, s._users_hash_for = base._users_hash, base._users_hash_for
            return s
        users = dict(base.users)
        users.update(self.touched)
        s.users = users
        if self.new_ids:
            ids = list(base.sorted_ids)
            for uid in sorted(self.new_ids):
                bisect.insort(ids, uid)
            s.sorted_ids = ids
        else:
            s.sorted_ids = base.sorted_ids
        s._users_hash = s._users_hash_for = None
        return s


def oracle_hash_naive(params, sci):
    k, keys = sci.oracles
    data = set_bytes(k, keys)
    n = sci.next_oracles
    if n is None:
        data += b"\x00"
    else:
        data += b"\x01" + set_bytes(n[0], n[1]) + struct.pack("<Q", n[2])
    return params.H("oracles", data)


def users_hash(params, sci, naive=False):
    if not naive and sci._users_hash is not None and sci._users_hash_for is params:
        return sci._users_hash
    f = user_hash_naive if naive else user_hash
    ids = sorted(sci.users) if naive else sci.sorted_ids
    hs = params.H("sci-users", struct.pack("<I", len(ids)) + b"".join(f(params, sci.users[i]) for i in ids))
    if not naive:
        sci._users_hash, sci._users_hash_for = hs, params
    return hs


def pile_bytes(pile):
    """08 §7: u8(pile.days) || u64(pile.pool) || u64(pile.vault)"""
    return struct.pack("<BQQ", *pile)


def ext_root(params, sci, naive=False):
    """08 §7: H("ext", oracle_hash || u64(last_export) || pile_bytes || users_hash)"""
    return params.H("ext", oracle_hash_naive(params, sci) + struct.pack("<Q", sci.last_export)
                    + pile_bytes(sci.pile) + users_hash(params, sci, naive))


def tidy_user(params, u, h):
    """The daily tidy-up of one science user (05 §2): if h >= WINDOW_BLOCKS, with c = h - WINDOW_BLOCKS,
    among the bookings with height <= c keep only the latest and keep all later ones. Returns the
    changed copy, or None when nothing changes."""
    if h < params.WINDOW_BLOCKS:
        return None
    b = u.booked
    k = bisect.bisect_right(b[0::2], h - params.WINDOW_BLOCKS)       # bookings [0, k) have height <= c
    if k < 2:
        return None
    w = u.copy()
    w.booked = b[2 * (k - 1):]
    return w


class State:
    __slots__ = ("accounts", "sorted_keys", "mined", "admin_nonce", "vest_idx", "held_idx", "sci")

    def __init__(self, sci=None):
        self.sci = sci if sci is not None else SciState.blank()
        self.accounts = {}
        self.sorted_keys = []           # the addresses in ascending byte order
        self.mined = 0
        self.admin_nonce = 0
        self.vest_idx = set()           # addresses with vesting tranches (an index, not state)
        self.held_idx = set()           # addresses with held tranches

    def get(self, addr):
        return self.accounts.get(addr, DEFAULT)

    def balance(self, addr):
        return self.get(addr).balance

    def __len__(self):
        return len(self.accounts)

    @classmethod
    def from_accounts(cls, accounts, mined=0, admin_nonce=0, sci=None):
        """Build a state directly (tests, benchmark). `accounts` maps an address to an Account; default
        accounts are left out. `sci` is the science state (SciState.blank() if not given)."""
        s = cls(sci)
        s.accounts = {a: acc for a, acc in accounts.items() if not acc.is_default()}
        s.sorted_keys = sorted(s.accounts)
        s.mined, s.admin_nonce = mined, admin_nonce
        for a, acc in s.accounts.items():
            if acc.vesting:
                s.vest_idx.add(a)
            if acc.held:
                s.held_idx.add(a)
        return s


class View:
    """The running view of 02 §6 and the private copy of 03: starts as S, changes as the block is
    applied, becomes the next State only when everything has passed."""
    __slots__ = ("base", "touched", "mined", "admin_nonce", "sci")

    def __init__(self, base):
        self.base = base
        self.sci = SciView(base.sci)
        self.touched = {}
        self.mined = base.mined
        self.admin_nonce = base.admin_nonce

    def get(self, addr):
        a = self.touched.get(addr)
        if a is None:
            a = self.base.accounts.get(addr, DEFAULT)
        return a

    def mut(self, addr):
        """The account as a private working copy that may be changed through its fields."""
        a = self.touched.get(addr)
        if a is None:
            a = self.base.accounts.get(addr, DEFAULT).copy()
            self.touched[addr] = a
        return a

    def build(self):
        """The next State."""
        base = self.base
        s = State.__new__(State)
        s.mined, s.admin_nonce = self.mined, self.admin_nonce
        s.sci = self.sci.build()
        accounts = dict(base.accounts)
        added, removed = [], []
        vest_idx, held_idx = base.vest_idx, base.held_idx
        vest_copied = held_copied = False
        for addr, acc in self.touched.items():
            present = addr in accounts
            if acc.is_default():
                if present:
                    del accounts[addr]
                    removed.append(addr)
            else:
                if not present:
                    added.append(addr)
                accounts[addr] = acc
            if bool(acc.vesting) != (addr in vest_idx):
                if not vest_copied:
                    vest_idx, vest_copied = set(vest_idx), True
                (vest_idx.add if acc.vesting else vest_idx.discard)(addr)
            if bool(acc.held) != (addr in held_idx):
                if not held_copied:
                    held_idx, held_copied = set(held_idx), True
                (held_idx.add if acc.held else held_idx.discard)(addr)
        s.accounts = accounts
        s.vest_idx, s.held_idx = vest_idx, held_idx
        if not added and not removed:
            s.sorted_keys = base.sorted_keys
        elif len(added) + len(removed) > 64:
            keep = base.sorted_keys
            if removed:
                gone = set(removed)
                keep = [k for k in keep if k not in gone]
            else:
                keep = list(keep)
            keep.extend(added)
            keep.sort()
            s.sorted_keys = keep
        else:
            keys = list(base.sorted_keys)
            for a in removed:
                del keys[bisect.bisect_left(keys, a)]
            for a in sorted(added):
                bisect.insort(keys, a)
            s.sorted_keys = keys
        return s


def map_accounts(state, f):
    """A new State in which every account is replaced by f(address, working copy), which changes
    the copy in place. For a version's one-time change to the state (01 §9). The old State is not
    touched."""
    view = View(state)
    for a in state.accounts:
        f(a, view.mut(a))
    return view.build()


# ---------------------------------------------------------------- 05 §2 daily tidy-up

def tidy_account(params, acc, h):
    """The daily tidy-up of one account at a payout-day height h (05 §2). Returns the changed
    working copy, or None when nothing changes (the account is then left alone)."""
    pres = acc.presence
    # presence: remove every height p with p + DAY_BLOCKS <= h (heights ascend, so a prefix goes)
    if not pres or pres[0] + params.DAY_BLOCKS > h:
        return None
    w = acc.copy()
    w.presence = pres[bisect.bisect_right(pres, h - params.DAY_BLOCKS):]
    return w


# ---------------------------------------------------------------- 05 §3 leaf

def held_hash_naive(params, held):
    """05 §3: H("held", u32(count) || count x (gross u64, release u64)), or 32 zero bytes."""
    n = len(held) // 2
    if n == 0:
        return ZERO32
    return params.H("held", struct.pack("<I", n) + b"".join(
        struct.pack("<QQ", held[2 * i], held[2 * i + 1]) for i in range(n)))


def held_hash_cached(params, acc):
    """Same value, kept on the account. The tranche list changes only when a tranche is added or
    removed, so the hash is reused while the list's bytes are the same (compared, not assumed)."""
    held = acc.held
    if not held:
        return ZERO32
    payload = struct.pack("<I", len(held) // 2) + le_bytes(held)
    prefix = params.prefix("held")
    c = acc._held
    if c is not None and c[0] == payload and c[2] == prefix:
        return c[1]
    hs = _sha3(prefix + payload).digest()
    acc._held = (payload, hs, prefix)
    return hs


def leaf_bytes(addr, acc, held_hash):
    return b"".join((
        addr, struct.pack("<QQ", acc.balance, acc.nonce),
        struct.pack("<I", len(acc.vesting) // 2), le_bytes(acc.vesting),
        held_hash,
        struct.pack("<I", len(acc.presence)), le_bytes(acc.presence)))


def leaf_hash_naive(params, addr, acc):
    return params.H("leaf", leaf_bytes(addr, acc, held_hash_naive(params, acc.held)))


def leaf_hash_cached(params, addr, acc):
    """The leaf hash, remembered on the account (accounts in a State do not change)."""
    if acc._leaf is not None and acc._leaf_for is params:
        return acc._leaf
    h = _sha3(params.prefix("leaf") + leaf_bytes(addr, acc, held_hash_cached(params, acc))).digest()
    acc._leaf, acc._leaf_for = h, params
    return h


# ---------------------------------------------------------------- 05 §4 root

def _root_from_leaves(params, mined, admin_nonce, ext, n, leaves):
    head = struct.pack("<QQ", mined, admin_nonce) + ext + struct.pack("<Q", n)
    return _sha3(params.prefix("state") + head + b"".join(leaves)).digest()


def state_root_naive(params, state):
    """The reference: hash every leaf from nothing, addresses sorted afresh, no caches."""
    addrs = sorted(state.accounts)
    leaves = [leaf_hash_naive(params, a, state.accounts[a]) for a in addrs]
    return _root_from_leaves(params, state.mined, state.admin_nonce, ext_root(params, state.sci, True),
                             len(addrs), leaves)


def state_root(params, state):
    """The same root, re-hashing only the leaves that no cache holds (the touched addresses); the
    held hash inside a leaf is re-hashed only when the tranche list changed."""
    acc = state.accounts
    leaves = [leaf_hash_cached(params, a, acc[a]) for a in state.sorted_keys]
    return _root_from_leaves(params, state.mined, state.admin_nonce, ext_root(params, state.sci),
                             len(leaves), leaves)


def drop_caches(state):
    """Forget every cached hash (05 §4: recompute from nothing every 1,000 blocks and after a reorg)."""
    for a in state.accounts.values():
        a._leaf = a._leaf_for = a._held = None
    for u in state.sci.users.values():
        u._hash = u._hash_for = None
    state.sci._users_hash = state.sci._users_hash_for = None
