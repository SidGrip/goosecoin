"""08: the science records. The checks of a snapshot (08 §4, 02 §5.7 and §6.8), what it does to the
science state (08 §5, 03 steps C6, C7 and D), and the gains of a payout day (08 §6).

Nothing here is the oracles' behaviour (08 §9) or the wallet's records (08 §10, records.py)."""
import bisect

from . import crypto
from .errors import BlockError
from .params import is_reserved
from .state import User, ZERO32
from .widths import U64

HOW_ASKED, HOW_AGREED, HOW_KEEP = 0, 1, 2


# ---------------------------------------------------------------- 08 §4.1 (02 §5.7)

def check_snapshot_addrs(snap):
    """08 §4.1 a: the addr of every confirm is not reserved (E_SNAP_ADDR)."""
    for _, addr, _ in snap.confirms:
        if is_reserved(addr):
            raise BlockError("E_SNAP_ADDR")


# ---------------------------------------------------------------- 08 §4.2 (02 §6.8)

def check_snapshot(params, S, snap, h, time, verify_sigs=True):
    """08 §4.2 c to h, in that order, against S (not against the running view of 02 §6). `h` is the
    block's height and `time` its header time; for a snapshot offered on its own they are the tip's
    height plus one and the tip's time (02 §9). Raises BlockError with the code of the first failing
    check."""
    sci = S.sci
    # c
    if not (snap.export_time > sci.last_export and snap.export_time <= time
            and snap.base_height < h and h - snap.base_height <= params.SNAP_AGE_BLOCKS):
        raise BlockError("E_SNAP_TIME")
    # d
    k, keys = sci.oracles_at(h)
    if snap.signers >> len(keys) or bin(snap.signers).count("1") < k:
        raise BlockError("E_SNAP_SIGNERS")
    # e
    seen = set()
    for u, a, how in snap.confirms:
        if not _confirm_ok(params, S, u, a, how, h):
            raise BlockError("E_SNAP_CONFIRM", f"user {u}, how {how}")
        if a in seen:
            raise BlockError("E_SNAP_CONFIRM", "two confirms name the same address")
        seen.add(a)
    # f
    confirmed = {u for u, _, _ in snap.confirms}
    # 08 §4.1: an entry's user_id has no content rule; an entry for user 0 fails this check, because no user
    # has ID 0 (a confirm's user_id is at least 1, so none creates it).
    for u, _, _ in snap.entries:
        if u not in sci.users and u not in confirmed:
            raise BlockError("E_SNAP_USER", f"user {u}")
    # h
    if verify_sigs:
        msg = params.CHAIN_ID + snap.core
        for pos, sig in zip(snap.signer_positions(), snap.sigs):
            if not crypto.verify(keys[pos], msg, params.CTX_SNAP, sig):
                raise BlockError("E_SNAP_SIG", f"position {pos}")


def _confirm_ok(params, S, u, a, how, h):
    """08 §4.2, check e, for one confirm (u, a, how)."""
    sci = S.sci
    if how == HOW_ASKED or how == HOW_AGREED:
        if sci.by_addr.get(a) is not None:             # the address of any user in S, the user's own too
            return False
    U = sci.users.get(u)
    if U is None:
        return how == HOW_ASKED
    if how == HOW_ASKED or how == HOW_AGREED:
        if how == HOW_AGREED and not h - U.since >= params.REBIND_BLOCKS:
            return False
        if how == HOW_ASKED and not h >= U.move_at:
            return False
        return True
    # how is 2 (keep)
    return a == U.addr and U.move_to != ZERO32


# ---------------------------------------------------------------- 08 §5 (03 steps C6, C7, D)

def oracles_fall_due(view, h):
    """C6: if next_oracles exists and its start <= h, it becomes the set in force."""
    sv = view.sci
    n = sv.next_oracles
    if n is not None and n[2] <= h:
        sv.oracles = (n[0], n[1])
        sv.next_oracles = None


def apply_snapshot(params, view, snap, h):
    """C7, first part: the confirms, then the entries, then last_export."""
    sv = view.sci
    for uid, a, how in snap.confirms:
        u = sv.user(uid)
        if u is None:
            sv.add_user(User(uid, a, h, ZERO32, 0, 0, 0, 0, 0, _booking(h, 0)))
        elif how == HOW_AGREED or (how == HOW_ASKED and u.move_to == a):         # the move happens
            u = sv.mut(uid)
            sv.set_addr(u, a, h)
            sv.set_move(u, ZERO32)                                              # move_at stays
        elif how == HOW_ASKED:                                                    # a wait starts
            u = sv.mut(uid)
            sv.set_move(u, a)
            u.move_at = h + params.REBIND_BLOCKS
        else:                                                                     # keep
            u = sv.mut(uid)
            sv.set_move(u, ZERO32)
    team, cap = params.SCI_TEAM, params.CAP_MILLI
    for uid, milli, tm in snap.entries:
        u = sv.mut(uid)
        if u.team == team and tm == team and milli > u.milli:
            rise = min(milli - u.milli, cap)
            u.elig = min(u.elig + rise, U64)            # worked out in Python integers: more than 64 bits
        u.milli, u.team, u.at = milli, tm, h
    sv.last_export = snap.export_time


def _booking(h, elig):
    from array import array
    return array("Q", (h, elig))


def book(params, view, members, h):
    """C7, second part: for each member of the block that is the address of a user (after the confirms
    above), if the user's elig is above the elig of its latest booking, append (h, elig)."""
    sv = view.sci
    for a in members:
        uid = sv.uid_of(a)
        if uid is None:
            continue
        u = sv.user(uid)
        b = u.booked
        if u.elig > b[-1]:
            u = sv.mut(uid)
            u.booked = b + _booking(h, u.elig)


def apply_oracle_sets(params, view, body, h):
    """Step D: each oracle set entry of the block, in body order, writes
    next_oracles; a later entry replaces an earlier one."""
    for tx in body.txs:
        if tx.type == 4:
            view.sci.next_oracles = (tx.k, tuple(tx.keys), h + params.ORACLE_DELAY_BLOCKS)


# ---------------------------------------------------------------- 08 §6 gains (03 §2.3)

def gains(params, S, h):
    """The gain[a] of a payout day, from the bookings in S. Returns a dict address -> gain, or an empty
    dict if fewer than MIN_ACCOUNTS addresses have a gain."""
    window = params.WINDOW_BLOCKS
    tip = h - 1
    boundary = tip - window if tip >= window else 0
    cap, floor = params.CAP_MILLI, params.FLOOR_MILLI
    out = {}
    users = S.sci.users
    for uid in S.sci.sorted_ids:
        u = users[uid]
        a = u.addr
        b = u.booked
        now = b[-1]
        k = bisect.bisect_right(b[0::2], boundary)
        then = b[2 * (k - 1) + 1] if k > 0 else b[1]
        g = min(now - then, cap)                     # the cap first, then the floor
        if g >= floor:
            out[a] = g
    if len(out) < params.MIN_ACCOUNTS:
        return {}
    return out
