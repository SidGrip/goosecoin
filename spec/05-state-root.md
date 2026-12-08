# 05. The state and its fingerprint

Every header carries `state_root`, a fingerprint of the whole state after that block. Two nodes
that disagree about any balance, lock, record or counter disagree about the next block
immediately, not weeks later.

## 1. The state

**Globals**

| field | type | meaning |
|---|---|---|
| `mined` | u64 | all coins ever created by rewards on this chain |
| `admin_nonce` | u64 | number of admin entries accepted so far |

**Science state** (not per address; defined in 08 §2)

| field | meaning |
|---|---|
| `oracles` | the keys that sign snapshots, and how many of them must sign |
| `next_oracles` | a set that has been announced and is waiting for its start height, or nothing |
| `last_export` | export time of the last snapshot accepted |
| `pile` | the first payout's pile, paid over `SPREAD_DAYS` payout days: days left (255 before the first payout day with gains), and the pool and vault amounts (08 §6.1) |
| `users` | for each science user ID whose link has been confirmed: the address it pays, since when, a waiting move if there is one, the height from which another wait can start, its latest verified total and team, the credit that counts, and its bookings |

**Per address** (an address is 32 bytes, 01 §3)

| field | type | default | meaning |
|---|---|---|---|
| `balance` | u64 | 0 | coins that can be sent |
| `nonce` | u64 | 0 | number of sends made |
| `vesting` | list of `(orig u64, left u64)` | empty | goose pool payouts still locked (03 §4.3) |
| `held` | list of `(gross u64, release u64)` | empty | vault coins held or dripping (03 §4.8) |
| `presence` | list of `height u64` | empty | blocks this address helped mine (03 §4.5) |

`presence` is kept in the order its entries were added, which is ascending by height. `held` is
kept in ascending order of `release` (03 §4.8). `vesting` is kept in the order its entries were
added. A node that loads a state from a file (§6) checks items 1, 2, 4 and 9 to 17 of 03 §5, at
the height the file names, and refuses a file that breaks one.

`POOL`, `VAULT` and `BURN` are addresses like any other here; only their balance is ever
non-default. An address whose fields are all default is **not in the state**. That holds at every
moment: an address whose last non-default field goes back to its default, in the tidy-up (§2) or
in any other step, leaves the state with that step. It has no leaf, and it counts as new again
for 02 §6.1.

A science user is not an address. The address a user pays need not be in the state; it enters
the state when it is first paid, like any other address. A user stays in the science state for
good once its link has been confirmed.

**Public keys.** A node keeps the public key of every address with `nonce > 0` (learned from its
first send). The key is not hashed into the state, because the address already commits to it
(`A(pk) == address`, 01 §3). A node that loads a state file MUST find a key for every address
with `nonce > 0` and MUST check each key against its address; a file without them is unusable.
A missing key is a fault of that node, never a reason to reject a block (02 §8). No key
travels in the science section: the keys behind a link are checked by the oracles (08 §10).

## 2. Daily tidy-up

Applied as the last step of a block at a height `h` with `h % DAY_BLOCKS == 0` (03 §4.11), and
at no other time.

```
for every address:
    presence:  remove every height p with p + DAY_BLOCKS <= h

for every science user:
    booked:    if h >= WINDOW_BLOCKS:
                   let c = h - WINDOW_BLOCKS
                   among the bookings with height <= c, keep only the latest; keep all later ones
```

Between tidy-ups the lists may hold entries that are no longer needed. Every rule that reads a
list states its own range (the presence range in 03 §4.3, the boundary in 08 §6), so the stale
entries never change a result. They are still part of the state and of its fingerprint until the
next tidy-up.

Outside the tidy-up, no entry leaves these lists.

**Bookings do not expire.** A user keeps its latest booking for good, so a rise is always
measured against a value the chain has seen. A draft of this file removed credit records after
about 8 days without a rise. Review 2 measured that rule: it took science pay from people who were away
for more than 8 days, and it protected little. It was taken out again (ISSUES S3).

## 3. Leaf

For every address in the state:

```
held_hash      = H("held", u32(count) || count x { gross u64, release u64 })
                 or 32 zero bytes if the address has no held tranches

leaf bytes =
    addr        bytes[32]
    balance     u64
    nonce       u64
    vesting     u32 count, count x { orig u64, left u64 }
    held_hash   bytes[32]
    presence    u32 count, count x { height u64 }

leaf_hash = H("leaf", leaf bytes)
```

The held tranches are hashed on their own. On the test chain a payout day is
one hour, so an address that is paid from the vault every day holds up to 36 tranches (12 hours of
hold and 24 hours of drip, about 0.6 KB), and its balance changes in every block. The tranche list
itself changes only when a tranche is added or removed, so its hash can be kept between blocks.

## 4. Root

```
state_root = H("state",
                 u64(mined) || u64(admin_nonce)
              || ext_root                                   (the science state, 08 §7)
              || u64(number of leaves)
              || leaf_hash_1 || leaf_hash_2 || ... )        (ascending by the 32 address bytes)
```

This is a flat list, not a tree. It is the form least likely to be implemented differently by two
programs, and it costs one pass over 32 bytes per address in each block. It cannot give a short
proof of one balance, and its cost grows with the number of addresses. Both points, and the
limits that keep the number of addresses in check, are in ISSUES R1 and are to be measured before
gate G0.

An implementation may cache leaf hashes and the hashes of science users, and recompute only what
a block touched. For the gates it MUST also recompute the whole root from nothing at least every
1,000 blocks and after every reorg, and compare.

## 5. The first state

`GENESIS_STATE` is the state after the first block. It is defined here and nowhere else.
goosecoin-3 starts with fresh balances (g, 2026-12-02): nothing is carried over from goosecoin-2.

- **The science state** starts the same on every network: `oracles` is the launch set of 06 §1,
  `next_oracles` is nothing, `last_export` is 0, `pile` is (255, 0, 0), and there are no
  users. The one exception is a test variant whose first state is given as a state file (06 §1): it starts with
  whatever that file holds. Such a variant does not state `ORACLE_K` and `ORACLE_KEYS`:
  its oracle set is the one in the file, and 03 §5 item 14 is the check on it (2 of 3 keys).
- **goosecoin-3** and **goosecoin-3-test**: `mined = 0`, `admin_nonce = 0`, and no addresses,
  at height 0. The root is

  ```
  H("state", u64(0) || u64(0) || ext_root || u64(0))
  ```

  with `ext_root` worked out from the starting science state by 08 §7.
  (the same formula on both; the roots differ only through the oracle keys in `ext_root`).
- A rehearsal network starts from the empty state too, unless it states its own first state
  as a state file with its `GENESIS_TIME` (06 §1).

## 6. State file

A full state can be written as one file. Both nodes MUST be able to write such a file, and to
load one and reproduce the root. It is how a node can be started from a copy of the state, and
how tests start from a deep state without replaying a long
chain: a test network puts its first block at height `h` over the state of such a file
(06 §1).

```
state file =
    magic         bytes[8]      ASCII("GOOSE3ST")
    format        u32           2
    net_len       u8            the number of bytes of NET_ID
    net           bytes         ASCII(NET_ID)
    height        u64           the height h of the block this is the state after
    mined         u64
    admin_nonce   u64
    oracles       set_bytes(k, keys)                                    (08 §7)
    next          u8(0)                                          if next_oracles is nothing
                  u8(1) || set_bytes(k, keys) || u64(start)      otherwise
    last_export   u64
    pile          u8 days, u64 pool, u64 vault                          (08 §6.1)
    users         u32 count, then each user, ascending by user ID:
                      the bytes that user_hash hashes (08 §7), its bookings included
    accounts      u64 count, then each address in the state, ascending by its 32 bytes:
                      addr        bytes[32]
                      balance     u64
                      nonce       u64
                      vesting     u32 count, count x { orig u64, left u64 }
                      held        u32 count, count x { gross u64, release u64 }
                      presence    u32 count, count x { height u64 }
    keys          for each address with nonce > 0, ascending by address:
                      its public key, 1312 bytes
```

An account is written in the leaf layout of §3, with the full held list in place of
`held_hash`. Every list is in its stored order (§1). The number of keys is not written: it is the number of accounts with `nonce > 0`.

A state at a height has exactly one file, byte for byte. A node MUST refuse a file unless all
of this holds:

1. `magic` and `format` are as written, and `net` is the node's own `NET_ID`.
2. The file can be read to the end of its last key, and no byte follows. A count whose entries
   cannot fit in the bytes that remain is refused before any memory is reserved for them, as
   in rule 1 of 01 §8: with `n` the count, `r` the number of bytes after it and `m` the
   smallest size of an entry, the file is refused if `n > r // m`. (The test is written this
   way because `n * m` does not fit in 64 bits for every `n`.) The smallest sizes are 116
   bytes for a user (one with no bookings can be framed, though condition 4 then refuses
   it, by 03 §5 item 10), 60 bytes for an account, 16 bytes for an entry of `vesting`,
   `held` or a user's bookings, 8 bytes for a presence height, and 1,312 bytes for a
   key, in an oracle set and in `keys` alike.
3. It is the one encoding of its state: the first byte of `next` is 0 or 1, user IDs strictly ascend, addresses strictly ascend, and no account has
   every field at its default (§1).
4. `height`, `admin_nonce` and every `nonce` fit in 32 bits, and items 1, 2, 4 and 9 to 17 of
   03 §5 hold at height `h` (§1). Every sum and every product of this check is worked out
   in 128 bits: a file can hold values that blocks never produce, and a sum in 64 bits
   could wrap around to the expected result. A first height must fit in 32 bits anyway
   (06 §1). With these bounds no sum of item 12 leaves 64 bits, and a counter would need
   more than `2^63` further entries to reach the end of its 64 bits.
5. Every key is the key of its address: `A(pk) == addr` (01 §3).
6. The root of the state (§4) is the `state_root` of the block at height `h` on the node's
   chain. For a first state `h` is `GENESIS_HEIGHT` and that block is the first block, which
   the built-in `CHAIN_ID` pins (06 §2). goosecoin-3 takes no first state file (§5). On a
   rehearsal network the file of the first state must also hold the starting science state of §5 (`oracles` equal to
   `ORACLE_K` and `ORACLE_KEYS`, nothing waiting, `last_export` 0, `pile` (255, 0, 0), no
   users) and an
   `admin_nonce` of 0. A test variant builds its first block from its file, so for it the
   root holds by construction; what is checked there is the `CHAIN_ID` that comes out.

A file that fails any of these is refused as a whole. Nothing is repaired, and no part of it
is used.

(This file is called a state file, not a snapshot, so that "snapshot" always means the signed
credit totals of 08.)
