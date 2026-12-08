"""State file vectors (05 §6): good files, and one file for each condition and clause that refuses."""
import struct
from array import array

from . import ops, nets as N
from .fmt import hx
from goose3 import statefile
from goose3.state import SciState, State, state_root_naive

PATH = "prim/statefile.jsonl"


def offsets(P, data):
    """Start offsets of the sections of a good state file, by reading it."""
    r = {}
    pos = 12
    pos += 1 + data[pos]
    r["height"] = pos
    r["mined"] = pos + 8
    r["admin"] = pos + 16
    pos += 24
    r["oracles"] = pos
    pos += 2 + 1312 * data[pos + 1]
    r["next"] = pos
    pos += 1
    if data[r["next"]] == 1:
        pos += 2 + 1312 * data[pos + 1] + 8
    r["last_export"] = pos
    pos += 8
    r["pile"] = pos
    pos += 17
    r["users"] = pos
    nu = struct.unpack_from("<I", data, pos)[0]
    pos += 4
    r["user0"] = pos
    for _ in range(nu):
        nb = struct.unpack_from("<I", data, pos + 112)[0]
        pos += 116 + 16 * nb
    r["accounts"] = pos
    na = struct.unpack_from("<Q", data, pos)[0]
    pos += 8
    r["account0"] = pos
    nk = 0
    starts = []
    for _ in range(na):
        starts.append(pos)
        nonce = struct.unpack_from("<Q", data, pos + 40)[0]
        nk += nonce > 0
        pos += 48
        for _ in range(2):
            c = struct.unpack_from("<I", data, pos)[0]
            pos += 4 + 16 * c
        c = struct.unpack_from("<I", data, pos)[0]
        pos += 4 + 8 * c
    r["keys"] = pos
    r["starts"] = starts
    r["end"] = pos + 1312 * nk
    assert r["end"] == len(data)
    return r


def patch(d, off, new):
    return d[:off] + new + d[off + len(new):]


def generate(o, rng, nets):
    net = "deep-three-oracles"
    P = nets[net].p
    good = nets[net].obj and bytes.fromhex(nets[net].obj["first_state"])
    h0 = P.GENESIS_HEIGHT
    off = offsets(P, good)
    root = state_root_naive(P, nets[net].first)

    def sf(vid, data, note, expect_root=None, nt=net):
        inp = {"net": nt, "bytes": hx(data)}
        if expect_root is not None:
            inp["expect_root"] = hx(expect_root)
        return o.vec(PATH, "state_file/" + vid, "state_file", inp, note)

    sf("good", good, "05 §6: a state with users, a waiting oracle set, tranches, presence and keys")
    sf("good-expected-root", good, "05 §6 item 6: the expected root matches", root)
    sf("wrong-root", good, "05 §6 item 6: the expected root differs in the first byte", bytes([root[0] ^ 1]) + root[1:])
    sf("wrong-root-last-byte", good, "05 §6 item 6: the expected root differs in the last byte", root[:-1] + bytes([root[-1] ^ 1]))
    # the empty state at three heights and the first states of the other networks
    for nm in ("goosecoin-3-test", "short", "late-start", "deep", "small-limits", "odd-economy", "short-unsorted-oracles"):
        sf("first-state-of-" + nm, bytes.fromhex(nets[nm].obj["first_state"]), "05 §6: the first state file of " + nm,
           state_root_naive(nets[nm].p, nets[nm].first), nt=nm)
    # item 1
    sf("item1-magic", b"GOOSE3SX" + good[8:], "05 §6 item 1: magic")
    sf("item1-magic-lowercase", b"goose3st" + good[8:], "05 §6 item 1: magic is upper case")
    sf("item1-format-0", patch(good, 8, struct.pack("<I", 0)), "05 §6 item 1: format 0")
    sf("item1-format-1", patch(good, 8, struct.pack("<I", 1)), "05 §6 item 1: format 1 (before 2026-12-02)")
    sf("item1-format-3", patch(good, 8, struct.pack("<I", 3)), "05 §6 item 1: format 3")
    sf("item1-format-big-endian-2", patch(good, 8, struct.pack(">I", 2)), "05 §6 item 1: format 2 written big-endian")
    nl = good[12]
    sf("item1-other-net-id", patch(good, 13, b"goosecoin-3-tesu"), "05 §6 item 1: NET_ID of another network, same length")
    sf("item1-net-len-shorter", good[:12] + bytes([nl - 1]) + good[13:13 + nl - 1] + good[13 + nl:], "05 §6 item 1: net_len 15 with the last byte removed")
    sf("item1-net-len-0", good[:12] + b"\x00" + good[13 + nl:], "05 §6 item 1: an empty NET_ID")
    sf("item1-net-len-255", good[:12] + b"\xff" + good[13:], "05 §6 items 1 and 2: net_len 255 runs past the end")
    # item 2: truncation at every section
    cut_points = sorted(set([0, 1, 7, 8, 11, 12, 13, 13 + nl - 1, 13 + nl] + [off[k] + d for k in
                            ("height", "mined", "admin", "oracles", "next", "last_export", "pile", "users", "user0", "accounts",
                             "account0", "keys") for d in (0, 1, 4, 7)] + [off["keys"] + 1311, len(good) - 1]))
    for c in cut_points:
        if c < len(good):
            sf(f"item2-cut-at-{c}", good[:c], "05 §6 item 2: the file ends early (at the byte " + str(c) + ")")
    sf("item2-one-byte-too-many", good + b"\x00", "05 §6 item 2: a byte after the last key")
    sf("item2-key-missing", good[:-1312], "05 §6 item 2: the last key is missing")
    sf("item2-key-short", good[:-1], "05 §6 item 2: the last key is one byte short")
    sf("item2-key-extra-key", good + good[-1312:], "05 §6 item 2: a key too many")
    sf("item2-users-count-too-large", patch(good, off["users"], struct.pack("<I", 100)), "05 §6 item 2: the user count cannot fit in the bytes that remain")
    sf("item2-users-count-max", patch(good, off["users"], struct.pack("<I", 2**32 - 1)), "05 §6 item 2: user count 2^32 - 1, refused before memory is reserved")
    sf("item2-accounts-count-too-large", patch(good, off["accounts"], struct.pack("<Q", 100)), "05 §6 item 2: the account count cannot fit")
    sf("item2-accounts-count-max", patch(good, off["accounts"], struct.pack("<Q", 2**64 - 1)), "05 §6 item 2: account count 2^64 - 1")
    sf("item2-accounts-count-one-too-many", patch(good, off["accounts"], struct.pack("<Q", struct.unpack_from("<Q", good, off["accounts"])[0] + 1)),
       "05 §6 item 2: one account more than the bytes hold")
    # find an account with each list non-empty: use the offsets of the first account's list counts
    for k, st in enumerate(off["starts"][:6]):
        pos = st + 48
        names = ("vesting", "held", "presence")
        for nm in names:
            cnt = struct.unpack_from("<I", good, pos)[0]
            if cnt:
                sf(f"item2-{nm}-count-too-large-account-{k}", patch(good, pos, struct.pack("<I", 2**32 - 1)),
                   f"05 §6 item 2: the {nm} count of an account cannot fit (16 or 8 bytes per entry)")
                sf(f"item2-{nm}-count-plus-one-account-{k}", patch(good, pos, struct.pack("<I", cnt + 1)),
                   f"05 §6 item 2: the {nm} count of an account is one too large")
            pos += 4 + (8 if nm == "presence" else 16) * cnt
    # bookings
    u0 = off["user0"]
    nb = struct.unpack_from("<I", good, u0 + 112)[0]
    sf("item2-bookings-count-too-large", patch(good, u0 + 112, struct.pack("<I", 2**32 - 1)), "05 §6 item 2: the bookings count of a user cannot fit")
    sf("item2-bookings-count-plus-one", patch(good, u0 + 112, struct.pack("<I", nb + 1)), "05 §6 item 2: one booking more than the bytes hold")
    # the oracle set bytes
    sf("item2-oracle-count-too-large", patch(good, off["oracles"] + 1, b"\xff"), "05 §6 item 2: an oracle set of 255 keys runs past the end")
    # item 3
    e = bytes.fromhex(nets["short"].obj["first_state"])
    eo = offsets(nets["short"].p, e)
    sf("item3-next-2", patch(e, eo["next"], b"\x02"), "05 §6 item 3: the first byte of next is 2", nt="short")
    sf("item3-next-255", patch(e, eo["next"], b"\xff"), "05 §6 item 3: the first byte of next is 255", nt="short")
    sf("item3-next-1-without-set", patch(e, eo["next"], b"\x01"), "05 §6 items 2 and 3: next is 1 but no set follows", nt="short")
    assert good[off["next"]] == 1
    # users out of order, twice, user 0
    uid0 = struct.unpack_from("<I", good, off["user0"])[0]
    sizes = []
    pos = off["user0"]
    nu = struct.unpack_from("<I", good, off["users"])[0]
    for _ in range(nu):
        nbk = struct.unpack_from("<I", good, pos + 112)[0]
        sizes.append(116 + 16 * nbk)
        pos += sizes[-1]
    chunks, pos = [], off["user0"]
    for sz in sizes:
        chunks.append(good[pos:pos + sz])
        pos += sz
    head, tail = good[:off["user0"]], good[off["accounts"]:]
    sf("item3-users-swapped", head + chunks[1] + chunks[0] + b"".join(chunks[2:]) + tail, "05 §6 item 3: user IDs do not ascend")
    sf("item3-users-twice", head + chunks[0] + chunks[0] + b"".join(chunks[2:]) + tail, "05 §6 item 3: the same user twice")
    sf("item3-users-reversed", head + b"".join(reversed(chunks)) + tail, "05 §6 item 3: user IDs descend")
    # addresses
    na = len(off["starts"])
    achunks = [good[off["starts"][i]:(off["starts"][i + 1] if i + 1 < na else off["keys"])] for i in range(na)]
    ahead, keys = good[:off["account0"]], good[off["keys"]:]
    sf("item3-accounts-swapped", ahead + achunks[1] + achunks[0] + b"".join(achunks[2:]) + keys, "05 §6 item 3: addresses do not ascend (the keys are left as they are)")
    sf("item3-accounts-twice", ahead + achunks[0] + achunks[0] + b"".join(achunks[2:]) + keys, "05 §6 item 3: the same address twice")
    # an all-default account
    defacc = b"\xee" * 32 + bytes(8 + 8) + bytes(4 * 3)
    cnt = struct.unpack_from("<Q", good, off["accounts"])[0]
    new_accounts = struct.pack("<Q", cnt + 1) + good[off["account0"]:off["keys"]] + defacc
    sf("item3-default-account-last", good[:off["accounts"]] + new_accounts + keys, "05 §6 item 3: an account with every field at its default")
    # item 4 through files made by the writer
    from goose3 import invariants

    def broken(vid, mutate, note, item="4", keep_mined=False, expect_ok=False):
        # start from the good state's content, copied through the file; `mined` is then set to what the state
        # holds, so that the file breaks the one thing the vector names and not also the sum (03 §5 item 1)
        s0, _ = statefile.read_state(P, good)
        mutate(s0)
        if not keep_mined:
            s0.mined = sum(a.balance + sum(a.vesting[1::2]) + N.held_total(P, a, h0) for a in s0.accounts.values())
        s0.sci.sorted_ids = sorted(s0.sci.users)
        data = statefile.write_state(P, s0, h0)
        out = sf(vid, data, note)
        assert out["ok"] is expect_ok, vid
    A = lambda i: sorted(statefile.read_state(P, good)[0].accounts)[i]    # noqa: E731

    def acc_(s, i):
        return s.accounts[sorted(s.accounts)[i]]

    def only(fn):
        def m(s):
            fn(s)
        return m
    broken("item4-conservation-mined-plus-1", lambda s: setattr(s, "mined", s.mined + 1), "05 §6 item 4, 03 §5 item 1: mined is not what the state holds", keep_mined=True)
    broken("item4-conservation-mined-minus-1", lambda s: setattr(s, "mined", s.mined - 1), "03 §5 item 1", keep_mined=True)

    def over_max(s, extra=1):
        a = list(s.accounts.values())[0]
        a.balance += P.MAX_SUPPLY + extra - sum(x.balance + sum(x.vesting[1::2]) + N.held_total(P, x, h0) for x in s.accounts.values())
    broken("item4-mined-over-max-supply", over_max, "03 §5 item 2: the state holds MAX_SUPPLY + 1 and mined says so (the sum is right)")
    broken("item4-mined-equal-max-supply-ok", lambda s: over_max(s, 0), "03 §5 item 2: the state holds exactly MAX_SUPPLY", expect_ok=True)

    def vest_over(s):
        a = [x for x in s.accounts.values() if x.vesting][0]
        a.vesting = array("Q", [a.vesting[0], a.vesting[0] + 1]) + a.vesting[2:]
    broken("item4-vesting-left-above-orig", vest_over, "03 §5 item 4: a vesting tranche with left above orig")

    def vest_zero(s):
        a = [x for x in s.accounts.values() if x.vesting][0]
        a.vesting = array("Q", [a.vesting[0], 0]) + a.vesting[2:]
    broken("item4-vesting-left-0", vest_zero, "03 §5 item 4: a vesting tranche with nothing left")

    def held_late(s):
        a = [x for x in s.accounts.values() if x.held][0]
        a.held = a.held + array("Q", [5, h0 + P.HOLD_BLOCKS + 1])
    broken("item4-held-release-above-h-plus-hold", held_late, "03 §5 item 12: a held tranche released later than h + HOLD_BLOCKS")

    def held_order(s):
        a = [x for x in s.accounts.values() if len(x.held) >= 4][0]
        a.held = array("Q", list(a.held[2:4]) + list(a.held[0:2]) + list(a.held[4:]))
    broken("item4-held-not-ascending", held_order, "03 §5 item 9: held tranches out of order of release")

    def held_zero(s):
        a = [x for x in s.accounts.values() if x.held][0]
        a.held = a.held + array("Q", [0, h0 + P.HOLD_BLOCKS])
    broken("item4-held-gross-0", held_zero, "03 §5 item 9: a held tranche with gross 0, not yet released (so the sum stays right)")

    # 03 §5 item 17: the pile of 08 §6.1 (the pool holds 2,000,000,000 here and SPREAD_DAYS is 24)
    from goose3.params import POOL
    sd = P.SPREAD_DAYS

    def pile(v):
        def m(s):
            s.sci.pile = v
        return m
    pool = statefile.read_state(P, good)[0].balance(POOL)
    edge_pool = ((pool + 1) * sd - 1) // (sd - 1)          # the largest pile.pool whose sd - 1 days the pool still covers
    assert edge_pool * (sd - 1) // sd <= pool < (edge_pool + 1) * (sd - 1) // sd
    broken("item4-pile-255-with-an-amount", pile((255, 1, 0)), "03 §5 item 17: before the first payout day with gains the pile holds nothing")
    broken("item4-pile-days-equal-to-spread-days", pile((sd, 0, 0)), "03 §5 item 17: pile.days is below SPREAD_DAYS once the pile is taken")
    broken("item4-pile-days-254", pile((254, 0, 0)), "03 §5 item 17: pile.days 254 is neither 255 nor below SPREAD_DAYS")
    broken("item4-pile-days-0-ok", pile((0, 5, 7)), "03 §5 item 17: a pile that is paid out locks nothing", expect_ok=True)
    broken("item4-pile-locks-the-whole-pool-ok", pile((sd - 1, edge_pool, 0)),
           f"03 §5 item 17: pile.pool {edge_pool} with {sd - 1} days left locks {edge_pool * (sd - 1) // sd}; the pool holds {pool}", expect_ok=True)
    broken("item4-pile-locks-more-than-the-pool", pile((sd - 1, edge_pool + 1, 0)),
           f"03 §5 item 17: pile.pool {edge_pool + 1} with {sd - 1} days left locks one coin more than the pool holds")
    broken("item4-pile-locks-more-than-the-vault", pile((1, 0, 10 ** 15)),
           "03 §5 item 17: a pile.vault that locks more than the vault holds")

    def pres_order(s):
        a = [x for x in s.accounts.values() if len(x.presence) >= 2][0]
        a.presence = array("Q", list(reversed(a.presence)))
    broken("item4-presence-not-rising", pres_order, "03 §5 item 11: presence heights do not rise")

    def pres_future(s):
        a = [x for x in s.accounts.values() if x.presence][0]
        a.presence = a.presence + array("Q", [h0 + 1])
    broken("item4-presence-above-h", pres_future, "03 §5 item 12: a presence height above h")

    def user_dup_addr(s):
        us = list(s.sci.users.values())
        s.sci.users[us[1].uid] = us[1].copy()
        s.sci.users[us[1].uid].addr = us[0].addr
    broken("item4-two-users-one-address", user_dup_addr, "03 §5 item 13: two users pay the same address")

    def user_reserved(s):
        u = list(s.sci.users.values())[0]
        u.addr = bytes(31) + b"\x01"
    broken("item4-user-pays-reserved", user_reserved, "03 §5 item 13: a user pays a reserved address")


    def user_0(s):
        u = list(s.sci.users.values())[0]
        del s.sci.users[u.uid]
        u.uid = 0
        s.sci.users[0] = u
    broken("item4-user-id-0", user_0, "03 §5 item 13: no science user has ID 0")

    def move_own(s):
        u = [x for x in s.sci.users.values() if x.move_to != bytes(32)][0]
        u.move_to = u.addr
    broken("item4-move-to-own-address", move_own, "03 §5 item 13: a waiting move names the user's own address")

    def move_at_low(s):
        u = [x for x in s.sci.users.values() if x.move_to != bytes(32)][0]
        u.move_at = u.since
    broken("item4-move-at-below-since-plus-rebind", move_at_low, "03 §5 item 13: move_at of a waiting move is at least since + REBIND_BLOCKS")

    def book_empty(s):
        u = list(s.sci.users.values())[0]
        u.booked = array("Q")
    broken("item4-no-booking", book_empty, "03 §5 item 10: at least one booking")

    def book_order(s):
        u = [x for x in s.sci.users.values() if len(x.booked) >= 4][0]
        u.booked = array("Q", list(u.booked[2:4]) + list(u.booked[0:2]))
    broken("item4-bookings-not-rising", book_order, "03 §5 item 10: bookings rise in height and elig")

    def book_above_elig(s):
        u = list(s.sci.users.values())[0]
        u.elig = 0
    broken("item4-booking-above-elig", book_above_elig, "03 §5 item 10: the latest booking is at most elig")

    def book_future(s):
        u = list(s.sci.users.values())[0]
        u.booked = u.booked + array("Q", [h0 + 1, u.elig + 1])
        u.elig += 1
    broken("item4-booking-height-above-h", book_future, "03 §5 item 12: a booking above h")

    def since_future(s):
        list(s.sci.users.values())[0].since = h0 + 1
    broken("item4-since-above-h", since_future, "03 §5 item 12: since above h")

    def at_future(s):
        list(s.sci.users.values())[0].at = h0 + 1
    broken("item4-at-above-h", at_future, "03 §5 item 12: at above h")

    def move_at_high(s):
        list(s.sci.users.values())[0].move_at = h0 + P.REBIND_BLOCKS + 1
    broken("item4-move-at-above-h-plus-rebind", move_at_high, "03 §5 item 12: move_at above h + REBIND_BLOCKS")

    def oracle_bad(s):
        s.sci.oracles = (4, s.sci.oracles[1])
    broken("item4-oracle-k-above-count", oracle_bad, "03 §5 item 14: k at most the number of keys")

    def oracle_k0(s):
        s.sci.oracles = (0, s.sci.oracles[1])
    broken("item4-oracle-k-0", oracle_k0, "03 §5 item 14: k at least 1")

    def oracle_unsorted(s):
        k, ks = s.sci.oracles
        s.sci.oracles = (k, tuple(reversed(ks)))
    broken("item4-oracle-keys-descending", oracle_unsorted, "03 §5 item 14: keys strictly ascending as byte strings")

    def oracle_none(s):
        s.sci.oracles = (0, ())
    broken("item4-oracle-set-empty", oracle_none, "03 §5 item 14: three keys")

    extra = N.secret_key(10)[0]
    for label, mut in (("k-1", lambda k, ks: (1, ks)), ("k-3", lambda k, ks: (3, ks)), ("count-2", lambda k, ks: (2, ks[:2])),
                       ("count-1", lambda k, ks: (1, ks[:1])), ("count-4", lambda k, ks: (2, tuple(sorted(ks + (extra,)))))):
        def in_force(s, mut=mut):
            s.sci.oracles = mut(*s.sci.oracles)

        def waiting(s, mut=mut):
            k, ks, st = s.sci.next_oracles
            s.sci.next_oracles = mut(k, ks) + (st,)
        broken("item4-oracle-set-" + label, in_force, "03 §5 item 14: the oracle set in force is k = 2 of 3 keys")
        broken("item4-waiting-set-" + label, waiting, "03 §5 item 14: a waiting oracle set is k = 2 of 3 keys")

    def next_started(s):
        k, ks, st = s.sci.next_oracles
        s.sci.next_oracles = (k, ks, h0)
    broken("item4-waiting-set-start-not-above-h", next_started, "03 §5 item 14: a waiting set starts after h")

    def next_bad(s):
        k, ks, st = s.sci.next_oracles
        s.sci.next_oracles = (4, ks, st)
    broken("item4-waiting-set-k-above-count", next_bad, "03 §5 item 14: a waiting set with k above its count")

    # height in the file
    # a presence height of 95 in a file of height 94 (and nothing else is wrong): on the short network
    ps = nets["short"].p
    es = ps.genesis_state()
    one = N.acc(balance=1, presence=[95])
    o.vec(PATH, "state_file/item4-height-lower", "state_file",
          {"net": "short", "bytes": hx(statefile.write_state(ps, State.from_accounts({bytes([1]) * 32: one}, mined=1, sci=es.sci), 94))},
          "03 §5 item 12: a presence height of 95 and the file's height is 94 (the sum is right)")
    o.vec(PATH, "state_file/item4-height-equal-ok", "state_file",
          {"net": "short", "bytes": hx(statefile.write_state(ps, State.from_accounts({bytes([1]) * 32: one}, mined=1, sci=es.sci), 95))},
          "03 §5 item 12: the same presence in a file of height 95")
    sf("item4-height-max", patch(good, off["height"], struct.pack("<Q", 2**64 - 1)), "05 §6 item 4: height 2^64 - 1 (the tranches and the oracle wait are then inconsistent with it)")
    # item 5: keys
    kp = off["keys"]
    sf("item5-key-bit-flipped", patch(good, kp + 100, bytes([good[kp + 100] ^ 1])), "05 §6 item 5: A(pk) is not the address")
    sf("item5-keys-swapped", good[:kp] + good[kp + 1312:kp + 2624] + good[kp:kp + 1312] + good[kp + 2624:], "05 §6 item 5: the keys are in the wrong order")
    sf("item5-key-zeros", good[:kp] + bytes(1312) + good[kp + 1312:], "05 §6 item 5: an all-zero key")
    sf("item5-last-key-flipped", good[:-1] + bytes([good[-1] ^ 0x80]), "05 §6 item 5: the last key is wrong")
    new_clauses(o, rng, nets)
    # ordering traps in state files
    ordering(o, rng, nets)


def ordering(o, rng, nets):
    net = "short"
    P = nets[net].p
    W = [N.wallet(i) for i in range(4)]
    oracle = N.oracle_set("public3")

    def mk(accounts, users=(), sci_next=None):
        return N.first_state(P, oracle, accounts, users, 0)

    def sf(vid, data, note):
        o.vec(PATH, "state_file/" + vid, "state_file", {"net": net, "bytes": hx(data)}, note)
    addrs = [b"\x7f" + bytes(31), b"\x80" + bytes(31), b"\xff" * 32, bytes(31) + b"\x01"[:1], b"\x00" * 30 + b"\x01\x00",
             b"\x00" * 30 + b"\x02\x00", b"\x01" + bytes(30) + b"\xfe", b"\x01" + bytes(30) + b"\xff"]
    addrs = [a for a in addrs if a[:31] != bytes(31)]
    st = mk({a: N.acc(balance=i + 1) for i, a in enumerate(addrs)})
    good = statefile.write_state(P, st, 0)
    sf("order-addresses-unsigned-ascending", good, "05 §6 item 3: addresses ascend as unsigned bytes: 0x7f, 0x80 and 0xff in the first byte, and late-byte differences")
    ordered = sorted(addrs)
    signed = sorted(addrs, key=lambda a: [b - 256 if b > 127 else b for b in a])
    assert signed != ordered
    chunk = {a: statefile.write_state(P, mk({a: N.acc(balance=addrs.index(a) + 1)}), 0) for a in addrs}
    # build files by hand with the accounts in the signed order
    base = statefile.write_state(P, mk({}), 0)
    head = base[:-8]

    def acc_bytes(a):
        s1 = statefile.write_state(P, mk({a: N.acc(balance=addrs.index(a) + 1)}), 0)
        return s1[len(base):]
    body = b"".join(acc_bytes(a) for a in signed)
    sf("order-addresses-signed-byte-order", head + struct.pack("<Q", len(addrs)) + body,
       "05 §6 item 3: a file whose addresses are in the order of a signed byte compare is refused")
    # user IDs
    ids = [1, 255, 256, 65535, 65536, 2**32 - 1]
    users = [N.mkuser(i, W[0].addr[:-1] + bytes([n]), booked=[(0, 0)]) for n, i in enumerate(ids)]
    st = mk({}, users)
    good_u = statefile.write_state(P, st, 0)
    sf("order-user-ids-ascending-by-number", good_u, "05 §6 item 3: user IDs 1, 255, 256, 65535, 65536 and 2^32 - 1 ascend by number (the bytes of 256 sort before those of 255)")
    by_bytes = sorted(ids, key=lambda i: struct.pack("<I", i))
    assert by_bytes != ids
    parts = {}
    base_u = statefile.write_state(P, mk({}, []), 0)
    pos = len(base_u) - 12
    for u in users:
        one = statefile.write_state(P, mk({}, [u]), 0)
        parts[u.uid] = one[pos + 4:-8]
    hdr = base_u[:pos]
    sf("order-user-ids-ascending-by-bytes-not-number", hdr + struct.pack("<I", 6) + b"".join(parts[i] for i in by_bytes) + struct.pack("<Q", 0),
       "05 §6 item 3: the same users in the order of their four little-endian bytes are refused")


def new_clauses(o, rng, nets):
    holes(o, rng, nets)
    net = "short"
    P = nets[net].p
    e = P.genesis_state()
    base = statefile.write_state(P, e, 0)

    def sf(vid, data, note):
        return o.vec(PATH, "state_file/" + vid, "state_file", {"net": net, "bytes": hx(data)}, note)
    nl = len(P.NET_ID)
    accounts_at = len(base) - 8
    users_at = len(base) - 12
    for m, nm in ((60, "accounts"), (116, "users")):
        n_ = (1 << 64) // m + 1
        if nm == "accounts":
            sf("item2-accounts-count-wraps-64-bits", patch(base, accounts_at, struct.pack("<Q", n_)),
               "05 §6 item 2: n * 60 wraps to a small number in 64 bits; the test n > r // m refuses it")
            sf("item2-accounts-count-2-pow-63", patch(base, accounts_at, struct.pack("<Q", 1 << 63)), "05 §6 item 2: n > r // m")
            sf("item2-accounts-count-r-over-m-plus-1", patch(base, accounts_at, struct.pack("<Q", 1)),
               "05 §6 item 2: one account is announced and none follows (r = 0)")
        else:
            sf("item2-users-count-wraps-32-bits", patch(base, users_at, struct.pack("<I", (1 << 32) // 116 + 1)),
               "05 §6 item 2: n * 116 wraps in 32 bits; the test n > r // m refuses it")
    sf("item2-oracle-key-count-255", patch(base, 12 + 1 + nl + 24 + 1, bytes([255])), "05 §6 item 2: 255 oracle keys of 1,312 bytes do not fit")
    top = 2**32 - 1
    from goose3.state import State
    sf("item4-height-2-pow-32-minus-1-ok", statefile.write_state(P, e, top), "05 §6 item 4: height 2^32 - 1 fits in 32 bits")
    sf("item4-height-2-pow-32", statefile.write_state(P, e, top + 1), "05 §6 item 4: height 2^32 does not")
    sf("item4-admin-nonce-2-pow-32-minus-1-ok", statefile.write_state(P, State.from_accounts({}, admin_nonce=top, sci=e.sci), 0),
       "05 §6 item 4: admin_nonce 2^32 - 1 fits")
    sf("item4-admin-nonce-2-pow-32", statefile.write_state(P, State.from_accounts({}, admin_nonce=top + 1, sci=e.sci), 0),
       "05 §6 item 4: admin_nonce 2^32 does not")
    w = N.wallet(1)
    for nonce in (top, top + 1):
        st = State.from_accounts({w.addr: N.acc(balance=1, nonce=nonce, pk=w.pk)}, mined=1, sci=e.sci)
        sf(f"item4-nonce-{nonce}", statefile.write_state(P, st, 0), "05 §6 item 4: every nonce fits in 32 bits (2^32 - 1 and 2^32)")
    a1 = bytes([1]) * 32
    hb = N.acc(held=[(10 ** 6, 82)])
    sf("item4-gross-above-mined", statefile.write_state(P, State.from_accounts({a1: hb}, mined=N.held_total(P, hb, 100), sci=e.sci), 100),
       "03 §5 item 4, 05 §6 item 4: a tranche of gross 1,000,000 released at 82 has paid out most of itself by height 100, so the state holds less than its gross and mined says so (the sum is right)")
    sf("item4-orig-above-mined", statefile.write_state(P, State.from_accounts({a1: N.acc(balance=5, vesting=[(100, 1)])}, mined=6, sci=e.sci), 0),
       "03 §5 item 4: an orig above mined")
    sf("item4-gross-equal-to-mined-ok", statefile.write_state(P, State.from_accounts({a1: N.acc(held=[(100, 10)])}, mined=100, sci=e.sci), 0),
       "03 §5 item 4: a gross equal to mined is allowed")
    a2 = bytes([2]) * 32
    sf("item4-sum-wraps-64-bits", statefile.write_state(P, State.from_accounts({a1: N.acc(balance=1 << 63), a2: N.acc(balance=(1 << 63) + 1000)}, mined=1000, sci=e.sci), 0),
       "05 §6 item 4: the balances add up to 2^64 + 1000, which is 1000 modulo 2^64; in 128 bits it is not mined (03 §5 item 1)")
    k = P.ORACLE_K
    keys = P.ORACLE_KEYS
    waiting3 = tuple(pk for pk, _ in N.oracle_pairs([7, 8, 9]))       # a 2-of-3 waiting set (01 §7.4)
    for start, nm, ok in ((10 + P.ORACLE_DELAY_BLOCKS, "at-h-plus-delay-ok", True), (11 + P.ORACLE_DELAY_BLOCKS, "above-h-plus-delay", False),
                          (2**64 - 1, "max-u64", False), (11, "h-plus-1-ok", True), (10, "equals-h", False)):
        st = State.from_accounts({}, sci=N.SciState((k, keys), (2, waiting3, start), 0, []))
        out = sf("item14-waiting-start-" + nm, statefile.write_state(P, st, 10), "03 §5 item 14: a waiting set starts after h and at most ORACLE_DELAY_BLOCKS later")
        assert out["ok"] is ok, nm
    from goose3.params import BURN, POOL, VAULT
    for nm, a in (("burn", BURN), ("pool", POOL), ("vault", VAULT)):
        sf("item16-reserved-ok-" + nm, statefile.write_state(P, State.from_accounts({a: N.acc(balance=5)}, mined=5, sci=e.sci), 0),
           "03 §5 item 16: BURN, POOL and VAULT hold a balance")
    sf("item16-other-reserved", statefile.write_state(P, State.from_accounts({bytes(31) + b"\x03": N.acc(balance=5)}, mined=5, sci=e.sci), 0),
       "03 §5 item 16: a reserved address other than BURN, POOL and VAULT")
    sf("item16-reserved-last", statefile.write_state(P, State.from_accounts({bytes(31) + b"\xff": N.acc(balance=5)}, mined=5, sci=e.sci), 0),
       "03 §5 item 16: the last reserved address")
    for nm, kw in (("presence", dict(presence=[0])), ("vesting", dict(vesting=[(5, 5)])),
                   ("held", dict(held=[(5, 3)]))):
        st = State.from_accounts({POOL: N.acc(balance=5, **kw)}, mined=5 + (5 if nm in ("vesting", "held") else 0), sci=e.sci)
        sf("item16-pool-with-" + nm, statefile.write_state(P, st, 0), "03 §5 item 16: a reserved address holds nothing but a balance")


def holes(o, rng, nets):
    """Files that break one thing each, on the short network at height 100, with `mined` equal to what the state holds
    so that the sum (03 §5 item 1) is never the reason; each refused file has an accepted twin at the edge."""
    net = "short"
    P = nets[net].p
    e = P.genesis_state()
    H = 100

    def mk(accounts, users=()):
        st = State.from_accounts(accounts, sci=SciState(e.sci.oracles, None, 0, list(users)))
        st.mined = sum(a.balance + sum(a.vesting[1::2]) + N.held_total(P, a, H) for a in accounts.values())
        return statefile.write_state(P, st, H)

    def sf(vid, data, note):
        return o.vec(PATH, "state_file/" + vid, "state_file", {"net": net, "bytes": hx(data)}, note)
    a1 = bytes([1]) * 32
    HB = P.HOLD_BLOCKS
    for rel, nm in ((H + HB + 1, "item4-held-release-h-plus-hold-plus-1"), (H + HB, "item4-held-release-h-plus-hold-ok")):
        sf(nm, mk({a1: N.acc(held=[(1000, rel)])}), f"03 §5 item 12: a held tranche released at {rel}; h + HOLD_BLOCKS = {H + HB} (the sum is right)")
    sf("item4-held-release-h-plus-1-ok", mk({a1: N.acc(held=[(1000, H + 1)])}), f"03 §5 item 4: a held tranche released at {H + 1}, h = {H}")
    for a, kw, nm, note in (
            (0, dict(held=[(0, H + 20)]), "item4-held-gross-0-at-h-plus-20", "03 §5 item 9: a held tranche of gross 0"),
            (1, dict(held=[(1, H + 20)]), "item4-held-gross-1-ok", "03 §5 item 9: a held tranche of gross 1")):
        sf(nm, mk({a1: N.acc(**kw)}), note + " (the sum is right)")
    for orig, left, nm in ((100, 0, "item4-vesting-100-0"), (100, 101, "item4-vesting-100-101"),
                           (100, 100, "item4-vesting-100-100-ok"), (100, 1, "item4-vesting-100-1-ok")):
        sf(nm, mk({a1: N.acc(balance=100, vesting=[(orig, left)])}),
           f"03 §5 item 4: a vesting tranche (orig {orig}, left {left}) with a balance of 100; the sum is right")
    hb = N.acc(held=[(10 ** 6, 82)])
    sf("item4-gross-above-mined-twin-ok", mk({a1: N.acc(held=[(10 ** 6, 100 - 1)], balance=0), bytes([2]) * 32: N.acc(balance=10 ** 6)}),
       "03 §5 item 4: a tranche of gross 1,000,000 released at 99 and a balance of 1,000,000 elsewhere: mined is above the gross")
    for pres, nm in (([95, 95], "item4-presence-equal-heights-95"), ([94, 95], "item4-presence-heights-94-95-ok")):
        sf(nm, mk({a1: N.acc(balance=2, presence=pres)}), "03 §5 item 11: presence 95 twice is refused, 94 and 95 are not; the sum is right")
    sf("item4-held-tranche-ok", mk({a1: N.acc(held=[(1000, 120)])}), "03 §5 item 4: an address holds a tranche; the sum is right")
    for extra, nm in ((1, "item4-balance-max-supply-plus-1"), (0, "item4-balance-max-supply-ok")):
        sf(nm, mk({a1: N.acc(balance=P.MAX_SUPPLY + extra)}), f"03 §5 item 2: one balance of MAX_SUPPLY + {extra} and mined the same")
    # the same address twice, adjacent, with mined right for the one account that the two collapse to
    one = bytes(statefile.write_state(P, State.from_accounts({a1: N.acc(balance=5)}, mined=5, sci=SciState(e.sci.oracles, None, 0, [])), H))
    rec = one[len(one) - 60:]                       # addr, balance, nonce, three counts: 32 + 8 + 8 + 12
    assert rec[:32] == a1 and len(rec) == 60
    head = one[:len(one) - 60 - 8]
    sf("item3-same-address-twice-mined-for-one", head + struct.pack("<Q", 2) + rec + rec,
       "05 §6 item 3: the same address twice in a row; mined is what one such account holds, so that a reader who merges the two has a state that is right")
    sf("item3-one-address-ok", one, "05 §6 item 3: the same file with the address once")
    # milli
    for m, nm in (((1 << 63) - 1, "item4-milli-2-pow-63-minus-1-ok"), (1 << 63, "item4-milli-2-pow-63")):
        sf(nm, mk({}, [N.mkuser(1, bytes([3]) * 32, milli=m)]), "03 §5 item 10: no user's milli is above 2^63 - 1")

