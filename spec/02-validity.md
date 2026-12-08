# 02. Block validity

A block is valid if and only if it passes every check below. The checks run in the order written.
A node reports the reason code of the **first** check that fails, so that two implementations can
be compared on rejected blocks as well as on accepted ones.

A block is checked completely before any of it is applied (§8). A block that fails leaves the
state exactly as it was.

The first block (height `GENESIS_HEIGHT`) is not checked by these rules. It is fixed by the
parameters (06 §2).

## 1. Inputs and outcomes

- `B`: the bytes received, `header || body`. The header is the first `HL` bytes and the body is
  every byte after them, where `HL` is 194 on a network with `HEADER_FORMAT` 1 and 190 with
  `HEADER_FORMAT` 2 (01 §5). (A block of exactly `HL` bytes has an empty body, which cannot be framed.)
- `P`: the parent, the block whose id equals `header.prev`.
- `S`: the state after `P` (05).

The node's clock is **not** an input. A block whose `time` is ahead of the node's clock is held
back by policy (07 §1), not rejected.

Four outcomes are possible for a block:

| outcome | meaning | may the node remember the block id as bad? |
|---|---|---|
| valid | every check passed | |
| invalid header (2.2 to 3.1) | no body can ever make this header valid | yes |
| wrong body (§4) | these body bytes do not belong to this header | **no** |
| invalid block (§5 to §7) | the header and the body it commits to break a rule | yes |

Input shorter than a header (check 2.1, `E_SIZE`) is none of the four. It is not a block and has
no id, so there is nothing to remember or to ask for again.

The "wrong body" case matters: anyone can take a real header and attach rubbish to it. A node
that then marked the block id as bad would refuse the real block, and everything built on it, and
drop off the chain. So after a §4 failure the node forgets the body, may penalise whoever sent it,
and MUST still accept the same header with another body.

§4 holds only the checks needed to tell whether the bytes are the committed body: size, framing
and the root. Once the root matches, the body is the one the miner committed to, no other body
can ever match this header, and every later failure is final. That includes a body that can be
framed but is not canonical (5.0): if that were a §4 failure, a miner could commit to such a body
and leave every node asking for "the real body" for ever.

## 2. Header

| # | check | code |
|---|---|---|
| 2.1 | `len(B) >= HL` | `E_SIZE` |
| 2.2 | `1 <= be(header.target) <= POW_LIMIT` | `E_TARGET` |
| 2.3 | `header.miner` is not a reserved address (01 §3) | `E_MINER` |

Input that fails 2.1 is not a block and has no id, so there is nothing to remember.

Then the parent is looked up.

- If `P` is not known, the block is neither valid nor invalid yet; the node asks its peers for
  the parent (status `UNKNOWN_PARENT`, not a reason code).
- If `P` is known to be invalid, the code is `E_PARENT`.
- If `P`'s header has passed §2 and §3 but `P` is not fully checked yet (its body is missing, or
  its own parent is waiting), there is no `S` yet. Checks 2.4 to 5.7 can run; §6 and §7 wait
  (status `PENDING_PARENT`, not a reason code). Check 2.7 reads the headers of earlier blocks
  (04 §2). They are all there: `P`'s header could only pass 2.4 to 3.1 with its own parent's
  header known and passed, and so on back to a fully checked block.

| # | check | code |
|---|---|---|
| 2.4 | `header.height == P.height + 1` | `E_HEIGHT` |
| 2.5 | `header.version == version_at(header.height)` (01 §9) | `E_VERSION` |
| 2.6 | `header.time > P.time` | `E_TIME` |
| 2.7 | `header.target == next_target(P)` (04 §2) | `E_TARGET` |

## 3. Proof of work

| # | check | code |
|---|---|---|
| 3.1 | the work check of 04 §1 for the network's `HEADER_FORMAT`: `be(pow_hash(header)) <= be(header.target)` in format 1, `le(pow_hash(header)) <= be(header.target)` in format 2 | `E_POW` |

Checks 2.x cost almost nothing and come first. Nothing in the body is looked at before the work
is proven.

## 4. The body belongs to the header

| # | check | code |
|---|---|---|
| 4.1 | `len(body) <= MAX_BODY_BYTES` | `E_BODY_SIZE` |
| 4.2 | the body can be framed (01 §6, §7, and the framing rules of §8) | `E_BODY` |
| 4.3 | `body_root(body) == header.body_root` (01 §6.4) | `E_BODY_ROOT` |

From here on the body is the one the miner committed to, and any failure is final for this block.

## 5. Body content that needs no state

Let `members` be the split addresses, or the single address `header.miner` if the split is empty.

| # | check | code |
|---|---|---|
| 5.0 | the framed body is canonical (the content rules of 01 §8) | `E_CANON` |
| 5.1 | no split address is reserved (01 §3) | `E_SPLIT` |
| 5.2 | not used (it checked the self-reported credit of earlier drafts) | |
| 5.3 | for each transaction, in body order, the checks of §5.4 for a send. An oracle set entry (type `0x04`) has no check here | see there |
| 5.7 | for the snapshot, if there is one, the check of 08 §4.1 | `E_SNAP_ADDR` |

### 5.4 Send

| # | check | code |
|---|---|---|
| a | `1 <= amount <= MAX_SUPPLY` and `fee <= MAX_SUPPLY` | `E_TX_AMOUNT` |
| b | `fee >= MIN_FEE` | `E_TX_FEE` |
| c | `from` is not reserved; `to` is not reserved, or is `POOL` or `BURN`; `from != to` | `E_TX_ADDR` |
| d | if `nonce == 0`: `A(pk) == from` (01 §3) | `E_TX_KEY` |

### 5.5 Not used

It checked the admin blacklist of earlier drafts (type `0x02`), removed on 2026-12-02 (01 §7.2).

### 5.6 Not used

It checked the claim of earlier drafts. goosecoin-3 starts with fresh balances and has no claim.

### 5.7 Science records

The check of 08 §4.1: no confirm of the snapshot names a reserved address (`E_SNAP_ADDR`).

## 6. Body content against the state

These checks read `S`, the state after the parent. They do not see anything this block adds
through its reward, drips or payouts (03 §2). In the first block of a version that defines a
one-time change to the state, read `S'` for `S` (01 §9).

| # | check | code |
|---|---|---|
| 6.1 | at most `MAX_NEW_MEMBERS` of the addresses in `members` are absent from `S` (05 §1) | `E_NEW_MEMBERS` |
| 6.2 | not used (it checked the self-reported credit of earlier drafts) | |
| 6.3 | for each transaction, in body order, the checks of §6.4 or §6.7 for its type, against the running view | see there |
| 6.8 | the science records, by the checks of 08 §4.2, against `S` | see there |

The **running view** starts as `S` and is changed by each transaction that passes, exactly as in
03 §3, before the next transaction is checked. So a second send from the same address in one block
must carry the next nonce, and coins received from an earlier transaction in the same block can be
sent on.

### 6.4 Send

| # | check | code |
|---|---|---|
| a | `nonce ==` the sender's nonce in the view | `E_TX_NONCE` |
| b | the sender's balance in the view `>= amount + fee` | `E_TX_FUNDS` |
| c | the signature verifies (01 §7.1) | `E_TX_SIG` |

### 6.5 Not used

It checked the admin blacklist of earlier drafts (no blacklist on goosecoin-3, 01 §7.2).

### 6.6 Not used

It checked the claim of earlier drafts (no claim on goosecoin-3).

### 6.7 Oracle set

| # | check | code |
|---|---|---|
| a | `n ==` the admin nonce in the view | `E_ADMIN_NONCE` |
| b | the signature verifies (01 §7.4) | `E_ADMIN_SIG` |

Oracle set entries count the admin nonce, in body order.

### 6.8 Science records

The checks of 08 §4.2 for the snapshot, if there is one: `E_SNAP_TIME`, `E_SNAP_SIGNERS`,
`E_SNAP_CONFIRM`, `E_SNAP_USER` and `E_SNAP_SIG`.
They read `S`, not the running view: nothing a transaction of this block does changes what they
read, and the confirms and entries of the snapshot do not see each other.

## 7. State root

| # | check | code |
|---|---|---|
| 7.1 | apply the block to a private copy of `S` (03); the root of the result (05 §4) `== header.state_root` | `E_STATE_ROOT` |

## 8. All or nothing

Only after 7.1 passes does the node make the new state and the block visible to anything else
(the API, the pool, peers, the disk). An implementation MUST NOT expose or store a partly applied
block.

A fault inside the node (a missing public key for an address with `nonce > 0`, a disk error, out
of memory) is never a reason code. The node stops or repairs itself; it does not call the block
invalid.

## 9. Reason codes

`E_SIZE`, `E_TARGET`, `E_MINER`, `E_PARENT`, `E_HEIGHT`, `E_VERSION`, `E_TIME`, `E_POW`,
`E_BODY_SIZE`, `E_BODY`, `E_BODY_ROOT`, `E_CANON`, `E_SPLIT`, `E_TX_AMOUNT`, `E_TX_FEE`,
`E_TX_ADDR`, `E_TX_KEY`, `E_SNAP_ADDR`, `E_NEW_MEMBERS`, `E_TX_NONCE`,
`E_TX_FUNDS`, `E_TX_SIG`, `E_ADMIN_NONCE`, `E_ADMIN_SIG`, `E_SNAP_TIME`, `E_SNAP_SIGNERS`, `E_SNAP_CONFIRM`, `E_SNAP_USER`, `E_SNAP_SIG`,
`E_STATE_ROOT`.

`E_TARGET` is given by two checks (2.2 and 2.7). Every other code has exactly one check.

A transaction offered to a node on its own (for the waiting list, 07 §4) is judged by checks
5.4 and 6.4 for a send, or 6.7 for an oracle set entry, against the node's current state, with the
same codes.
A snapshot offered on its own is judged by 08 §4 in the same way: with `h = tip height + 1`
wherever a check reads the height (`oracles(h)`, `SNAP_AGE_BLOCKS`, `REBIND_BLOCKS`, a user's
`move_at`), and with the tip's time in the place of `header.time`. In both cases the state is the one the next block
would read: `S'` of 01 §9 if that block is the first of a version that changes the state.

Bytes offered in this way are an entry only if the body that holds nothing else (no split entry,
and those bytes as its one transaction or its one snapshot) could be the body of the next block
as far as checks 4.1, 4.2 and 5.0 go: it is not longer than `MAX_BODY_BYTES`, it frames under the
version of height `tip height + 1` (01 §8), what it frames into is that one entry and nothing
more, with the same bytes, and it keeps the content rules of 01 §8. Anything else is not an
entry: the node drops it and gives no reason code. `E_BODY_SIZE`, `E_BODY` and `E_CANON` are
verdicts on a block's body, and an offer has no block.

## 10. Things that are deliberately not rules

- No rule compares `time` with a clock (07 §1).
- No rule limits how far `time` may run ahead of the parent (ISSUES T1).
- No rule requires the header's miner to be in the split. A pool block names the pool operator
  as miner and the paying members in the split. A miner that is not in the split is paid
  nothing by the block and is not brought into the state by it, so it does not count towards
  `MAX_NEW_MEMBERS` (6.1).
- No rule requires the address a science user pays to be in the state, to have mined, or to hold
  coins. Being paid for science does need mining: credit is booked only in blocks the address is a
  member of (08 §5). No rule says how much mining; the chain cannot see hardware, and the split of
  a block is written by whoever finds it (ISSUES O5).
- No node fetches anything from the science project. Whether a snapshot tells the truth is not
  a chain rule (ISSUES O1).
