"""05 §6: the state file. One state at one height has exactly one file, byte for byte."""
import struct
from array import array

from . import invariants
from .errors import StateFileError
from .hashing import address_of
from .state import PILE_START, Account, SciState, State, User, le_bytes, pile_bytes, set_bytes, user_bytes

MAGIC = b"GOOSE3ST"
FORMAT = 2                     # 2 since 2026-12-02: no flags byte in an account (no blacklist)
PK_LEN = 1312
USER_MIN, ACCOUNT_MIN, ENTRY, PRESENCE = 116, 60, 16, 8       # the smallest sizes of 05 §6 item 2
U32, U64 = struct.Struct("<I"), struct.Struct("<Q")


def write_state(params, state, height):
    """The state file of `state`, the state after the block at `height`."""
    net = params.NET_ID.encode("ascii")
    out = [MAGIC, U32.pack(FORMAT), bytes([len(net)]), net, U64.pack(height),
           U64.pack(state.mined), U64.pack(state.admin_nonce)]
    sci = state.sci
    out.append(set_bytes(*sci.oracles))
    if sci.next_oracles is None:
        out.append(b"\x00")
    else:
        k, keys, start = sci.next_oracles
        out += [b"\x01", set_bytes(k, keys), U64.pack(start)]
    out += [U64.pack(sci.last_export), pile_bytes(sci.pile), U32.pack(len(sci.sorted_ids))]
    for uid in sci.sorted_ids:
        out.append(user_bytes(sci.users[uid]))
    out.append(U64.pack(len(state.sorted_keys)))
    keys = []
    for addr in state.sorted_keys:
        a = state.accounts[addr]
        out += [addr, struct.pack("<QQ", a.balance, a.nonce)]
        for lst in (a.vesting, a.held):
            out += [U32.pack(len(lst) // 2), le_bytes(lst)]
        out += [U32.pack(len(a.presence)), le_bytes(a.presence)]
        if a.nonce > 0:
            if a.pk is None:
                raise ValueError("an address with nonce > 0 has no public key")
            keys.append(a.pk)
    out += keys
    return b"".join(out)


class _Reader:
    def __init__(self, data):
        self.d, self.p = data, 0

    def left(self):
        return len(self.d) - self.p

    def take(self, n, what):
        if n > self.left():
            raise StateFileError(2, f"the file ends inside {what}")
        b = self.d[self.p:self.p + n]
        self.p += n
        return b

    def u8(self, what):
        return self.take(1, what)[0]

    def u32(self, what):
        return U32.unpack(self.take(4, what))[0]

    def u64(self, what):
        return U64.unpack(self.take(8, what))[0]

    def count(self, size, what, width):
        """A count whose entries (at least `size` bytes each) must fit in what remains: refused before
        anything is reserved for them."""
        n = self.u32(what) if width == 4 else self.u64(what)
        if n > self.left() // size:                 # 05 §6 item 2: written as n > r // m, so that nothing can wrap
            raise StateFileError(2, f"the count of {what} does not fit in the bytes that remain")
        return n

    def pairs(self, what):
        n = self.count(ENTRY, what, 4)
        return array("Q", struct.unpack(f"<{2 * n}Q", self.take(16 * n, what)))


def _set(r, what):
    k = r.u8(what)
    n = r.u8(what)
    if n > r.left() // PK_LEN:
        raise StateFileError(2, "the count of oracle keys does not fit in the bytes that remain")
    return k, tuple(r.take(PK_LEN, what) for _ in range(n))


def read_state(params, data, expect_root=None):
    """The (state, height) of a state file, or StateFileError that names the failed item of 05 §6. Items 1
    to 5 are checked always, item 6 when `expect_root` is given."""
    data = bytes(data)
    r = _Reader(data)
    # item 1 (as far as it can be read; a file too short for it fails item 2 below)
    if len(data) >= 8 and data[:8] != MAGIC:
        raise StateFileError(1, "magic")
    if len(data) >= 12 and U32.unpack_from(data, 8)[0] != FORMAT:
        raise StateFileError(1, f"format is not {FORMAT}")
    r.take(8, "the magic")
    r.take(4, "the format")
    net = r.take(r.u8("net_len"), "net")
    if net != params.NET_ID.encode("ascii"):
        raise StateFileError(1, "the file is for another network")
    height = r.u64("height")
    mined, admin_nonce = r.u64("mined"), r.u64("admin_nonce")
    oracles = _set(r, "oracles")
    marker = r.u8("next")
    nxt = None
    if marker == 1:
        k, keys = _set(r, "next")
        nxt = (k, keys, r.u64("next start"))
    elif marker != 0:
        pass                                                # item 3, below, after item 2 is satisfied
    last_export = r.u64("last_export")
    pile = (r.u8("pile"), r.u64("pile"), r.u64("pile"))
    users = []
    for _ in range(r.count(USER_MIN, "users", 4)):
        uid = r.u32("user")
        addr = r.take(32, "user")
        since = r.u64("user")
        move_to = r.take(32, "user")
        move_at, milli, team, at, elig = struct.unpack("<QQIQQ", r.take(36, "user"))
        nb = r.count(ENTRY, "bookings", 4)
        booked = array("Q", struct.unpack(f"<{2 * nb}Q", r.take(16 * nb, "bookings")))
        users.append(User(uid, addr, since, move_to, move_at, milli, team, at, elig, booked))
    accounts = []
    for _ in range(r.count(ACCOUNT_MIN, "accounts", 8)):
        addr = r.take(32, "account")
        balance, nonce = struct.unpack("<QQ", r.take(16, "account"))
        a = Account()
        a.balance, a.nonce = balance, nonce
        a.vesting, a.held = r.pairs("vesting"), r.pairs("held")
        npres = r.count(PRESENCE, "presence", 4)
        a.presence = array("Q", struct.unpack(f"<{npres}Q", r.take(8 * npres, "presence")))
        accounts.append((addr, a))
    nkeys = sum(1 for _, a in accounts if a.nonce > 0)
    if nkeys > r.left() // PK_LEN:
        raise StateFileError(2, "the file ends inside the keys")
    keys = [r.take(PK_LEN, "key") for _ in range(nkeys)]
    if r.left():
        raise StateFileError(2, "bytes follow the last key")
    # item 3: the one encoding
    if marker not in (0, 1):
        raise StateFileError(3, "the first byte of next is not 0 or 1")
    for u, v in zip(users, users[1:]):
        if not u.uid < v.uid:
            raise StateFileError(3, "user IDs do not strictly ascend")
    for (a, _), (b, _) in zip(accounts, accounts[1:]):
        if not a < b:
            raise StateFileError(3, "addresses do not strictly ascend")
    for addr, a in accounts:
        if a.is_default():
            raise StateFileError(3, "an account has every field at its default")
    # build the state, then item 4 and item 5
    ki = iter(keys)
    for addr, a in accounts:
        if a.nonce > 0:
            a.pk = next(ki)
    state = State.from_accounts({addr: a for addr, a in accounts}, mined, admin_nonce,
                                SciState(oracles, nxt, last_export, users, pile))
    # item 4: height, admin_nonce and every nonce fit in 32 bits
    if height >= 1 << 32 or admin_nonce >= 1 << 32 or any(a.nonce >= 1 << 32 for _, a in accounts):
        raise StateFileError(4, "height, admin_nonce or a nonce does not fit in 32 bits")
    try:
        invariants.check_state(params, state, height)
    except invariants.InvariantError as e:
        raise StateFileError(4, str(e)) from None
    for addr, a in accounts:
        if a.pk is not None and address_of(a.pk) != addr:
            raise StateFileError(5, "a key is not the key of its address")
    if expect_root is not None:
        from .state import state_root_naive
        if state_root_naive(params, state) != expect_root:
            raise StateFileError(6, "the root is not the expected one")
    return state, height


def check_first_state(params, state):
    """05 §6 item 6, second part: on a rehearsal network the file of the first state holds the
    starting science state of 05 §5 (the oracle set of the parameters, nothing waiting, last_export 0, pile (255, 0, 0),
    no users) and an admin_nonce of 0. A test variant (NET_ID goosecoin-3-test) starts with whatever its file holds."""
    if params.NET_ID == "goosecoin-3-test":
        return
    sci = state.sci
    if (sci.oracles != (params.ORACLE_K, tuple(params.ORACLE_KEYS)) or sci.next_oracles is not None
            or sci.last_export != 0 or sci.pile != PILE_START or sci.users or state.admin_nonce != 0):
        raise StateFileError(6, "the first state does not hold the starting science state and an admin_nonce of 0")
