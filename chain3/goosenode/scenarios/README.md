# Scenarios: the node policy of 07 as data

Each file here is one scenario: a sequence of calls to a node core, with the answer
the core must give to each. They exist so that the Python node and the Rust node can
be tested as a pair (07, introduction): both run the same files. A runner needs a
node core and the files. It needs nothing from the Python code.

`python3 -m goosenode.scenario` (from `chain3/`) runs every file. `python3 -m
goosenode.scenarios.build` writes them again; with `--check` it writes nothing and
fails if a file would differ.

## The file

JSON lines, UTF-8, keys in sorted order. The first line is the header, every later line
is a step.

### Header

| key | meaning |
|---|---|
| `scenario` | the name, also the file name without `.jsonl`. It begins with the number of the point of the brief it tests (`F-1`, `V-6`, `B-3`, `W-5`, `P-3`, ...) |
| `about` | one sentence: the bullet of 07 it tests |
| `net` | a network file of `spec/vectors/nets/` (the name without `.json`) |
| `params` | numbers of 06 §1 that differ from that file: name to decimal text; `START_TARGET` and `POW_LIMIT` as hex |
| `first_state` | optional: the state file (05 §6) to start from, as hex, instead of the one of the network. It is given as `first_state` to the core |
| `limits` | optional: node limits that differ from the defaults, name to number (the names are in "Limits" below). A scenario that fills a list sets a small bound so that it stays short |
| `checkpoints` | optional: list of `[height, id hex]` |
| `min_work` | optional: the minimum chain work (a number, the sum of `2^256 // (target + 1)` over the blocks, 04 §4) |

The node starts empty (no data directory) with these, once for each file.

### Step

```
{"call": "offer_block", "args": {...}, "result": {...}, "tip": {"height": n, "id": hex}, "note": text}
```

`note` is optional and is for people. A runner makes the call, compares the result with
`result` (the whole object, every key, and no key more), and compares the tip of the node after the call
with `tip`. All bytes are lowercase hex (01 §10); times are seconds as whole numbers.

**`now`.** Every call that has a `now` gives the node's own clock at the moment of the call, seconds since
1970 as the node counts them. The node has no clock of its own: the `now` of a step is the only time it
knows, and it may go backwards from one step to the next (a scenario can do that to test it). `ready(now)`
and `template(..., now, ...)` take it as well. `ready` does not read it (the answer does not depend on it);
`template` does (07 §3: the time of the block is the later of `now` and the parent's time plus one).
Calls without a `now` read no clock.

**What is compared, and how.**

- Points are compared as yes or no: a result has `penalised` (true when the call cost the peer points) and no
  number. How many points a fault costs is each node's own (07 §5, "Penalties").
- Alarms are compared by `kind` and `key`, never by their English text (the text is not in the files).
- Ids are lowercase hex of 32 bytes. A list that a call returns has the order stated below.

| call | args | result |
|---|---|---|
| `offer_headers` | `peer`, `headers` (list of hex), `now` | a Result (07 §5) |
| `offer_block` | `peer`, `bytes`, `now` | a Result (a header and its body in one) |
| `offer_body` | `peer`, `id`, `body`, `now` | a Result |
| `offer_tx` | `peer`, `bytes`, `now` | a Result (07 §4: a send or an admin entry) |
| `offer_snapshot` | `peer`, `bytes`, `now` | a Result (07 §4) |
| `tick` | `now` | `events`: the events of this moment, in the order they happened (a held block connected, an entry dropped for its age, a header forgotten, a clock warning) |
| `peer_connected` | `peer`, `outgoing` (bool), `now` | empty. The connection of a peer; `wanted` asks a peer only once per connection (07 §5) |
| `peer_gone` | `peer` | empty. The connection ended; the asks that were out to it are free again |
| `peer_clock` | `peer`, `clock`, `now` | empty. The peer said its clock was `clock` when the node's was `now`; the node keeps `clock - now` (07 §1) |
| `clock_warning` | `now` | `value`: null, or the node's clock minus the peers' (the middle of the kept `their_clock - now` numbers, with its sign changed), when that middle is more than 60 away from 0 (07 §1). `now` is not read |
| `wanted` | `now` | `wanted`: list of `[id, [peer, ...]]` (07 §5 "Missing bodies") |
| `asked` | `peer`, `id`, `now` | empty. The network part says it did ask that peer for that body at `now` |
| `template` | `miner` (hex), `split` (list of `[address hex, weight]`), `now`, `extranonce` (optional) | `code` (null, or the reason that there is none: `NOT_READY`, or the code of 02 that refuses the split), `header` (hex, 186 bytes: a header without its nonce), `body` (hex); header and body are null when there is a code |
| `ready` | `now` | `value`: false while the node is catching up (07 §2) or a `version` alarm stands (07 §5) |
| `status` | `id` | `value`: `unknown`, `header` (stored, no body), `held`, `valid` (fully valid, not on the best chain), `best` (on the best chain), `invalid` |
| `waiting_txs` | | `value`: list of hex, the waiting entries: sends in the order the node took them, then admin entries in the order of their nonce |
| `waiting_ids` | `limit` (optional, 5,000) | `value`: the ids (`txid`, 01 §10) of the same entries in the same order, at most `limit` |
| `waiting_snapshot` | | `value`: hex or null: the waiting snapshot only (not the one kept aside) |
| `next_target` | `id` | `value`: the target (64 hex digits, 32 bytes big-endian) that the node's header chain demands of a block built on the block `id` (02 §2.7), or null when the node does not hold that header as passed (never seen, or remembered as invalid). It stores nothing and hashes nothing |
| `knows` | `addr` (hex) | `value`: true when the state that the next block reads (S' of 01 §9 when that block is the first of a version with a one-time change, else the tip's state) holds the address, as 02 §6.1 counts it for `MAX_NEW_MEMBERS` |
| `alarms` | | `value`: list of `{"kind", "key"}` |
| `clear_alarm` | `kind` (optional) | empty. Takes away every alarm of that kind, or all of them without a kind |

The node's other read calls (`header`, `block`, `id_at`, `headers_from`, `blocks_from`, `locate`, `waiting_tx`,
`waiting_info`) answer from the store and are tested by the unit tests, not by these files.

A block made from a template is written out in full in the next `offer_block` step: the
scenario gives the template a nonce (the cheap proof of work of the test network) and
the bytes are in the file. A runner never has to mine.

### The Result

```
{"status": word, "code": text or null, "id": hex or null, "penalised": bool, "relay": bool, "events": [...],
 "want": [id, ...] (only when not empty), "items": [Result, ...] (only for offer_headers, when not empty)}
```

- `status` is one of the words below. `code` says why: a reason code of 02 (`E_...`, the same as the library's) or one of the
  words below that says which limit held; null when there is nothing to say.
- `id` is what the call was about: the block id for the block calls (`offer_headers`: the id of the header the answer is
  about, see `items`), and for entries the id given below.
- `penalised` is true when the bytes the peer sent show a fault that 07 §5 ("Penalties") lets a node charge for.
- `relay` is true when the network part may pass the thing on: only an `accepted` entry, an `accepted` header or snapshot.
  A thing that is kept back (`early`, `held`, a block that is not yet valid) is never relayed.
- `events` are the events that this call caused, in the order they happened (see Events).
- `want`: ids of blocks the node needs to go on: the parent of a header whose parent is unknown (`unknown_parent`).
- `items` (`offer_headers` only): one Result for each header or run of headers the node looked at, in the order of the offer. The node
  stops at the first that fails; `status`, `code`, `id` and `want` of the whole answer are those of the first failing item
  (else `accepted` when any item was taken, else `known`; `id` is then the id of the last item), `penalised` is true when any item
  is, and `relay` is true when any item was accepted. A run of headers that is judged together (a side branch, 07 §2) gives one item
  whose `id` is the header that decided it.

### Status words

Each with the sentence of 07 (or 02) that it stands for. A call that is refused for a rule is still a Result, never an error.

| status | meaning | sentence |
|---|---|---|
| `accepted` | the thing is new and was taken: a header stored, a block made fully valid, a body stored, an entry or snapshot put on its waiting place | 07 §5; 02 §1 "valid"; 07 §4 |
| `known` | already known (the same bytes, or a header or body the node holds): nothing was done, nobody is charged | 07 §5 |
| `unknown_parent` | the parent of the header is not known; the header waits in a bounded list and `want` names the parent | 02 §2; 07 §5 |
| `pending_parent` | a body whose header passed 02 §2 and §3 but whose parent is not fully checked: checks 2.1 to 5.7 ran, §6 and §7 wait | 02 §2 |
| `waiting_epoch` | reserved; the Python core cannot return it: after 07 §2 ("Side branches") a header on a stored block that is not the tip is a sequence of one and is checked at once. A runner never sees it | 07 §5 "RandomX keys" |
| `held` | a block more than 120 seconds ahead of `now` is kept aside and connected when the clock has caught up; never invalid, never charged | 07 §1 |
| `hold_full` | the hold list (64) is full and this block is the one furthest ahead: dropped | 07 §1 |
| `too_far` | a block more than 2 hours ahead of `now` is not kept at all | 07 §1 |
| `dropped` | a header sequence, a block or a snapshot that does not come out ahead: not stored, no proof of work computed, nobody charged. `code` is `NOT_BEST` for a snapshot that does not rank first | 07 §2 "Side branches"; 07 §4 |
| `refused_deep` | the reorg limit refuses the branch (`code` `REORG_LIMIT`); an alarm `reorg` is raised, the node keeps its chain, no proof of work was computed. Judged at the headers and again when the branch would become the best chain | 07 §2 "The reorg limit" |
| `checkpoint` | a header at a checkpoint height with another id, or built on one (`code` `CHECKPOINT`); no proof of work, nobody charged | 07 §2 |
| `invalid_header` | the header fails a check of 02 §2 or §3 (`code`); not stored (a failed proof of work is remembered by id) | 02 §1 |
| `wrong_body` | the bytes are not the body of that header (02 §4); the body is dropped, nothing is remembered about the block | 02 §1, §4 |
| `invalid_block` | the header and the body it commits to break a rule of 02 §5 to §7; remembered for good | 02 §1 |
| `invalid_known` | a block already remembered as invalid: its `code`, or `E_PARENT` for one built on it | 02 §1 |
| `not_a_block` | shorter than a header (`E_SIZE`): no id, nothing to remember | 02 §2.1 |
| `malformed` | not the kind of thing a peer may send (`code`: `TYPE`, `TOO_MANY`, `HEADER_SIZE`, `SEQUENCE`, `TOO_BIG`, `NOT_AN_ENTRY`) | 07 §5 |
| `unknown_header` | a body was offered for a header the node does not know | 07 §5 |
| `rejected` | a transaction, admin entry or snapshot that fails 02 §9 (`code`) | 02 §9 |
| `replaced` | reserved, never returned: a replacement is answered `accepted` | 07 §4 |
| `too_cheap` | the waiting list is full or the replacement does not pay more (`code` `FULL`, `REPLACE_FEE`) | 07 §4 |
| `limited` | a bound was met (`code`: `SENDER_FULL`, `ADMIN_FULL`) | 07 §4 |
| `early` | a snapshot later than the tip's time but not later than `now`: kept aside, no points, `relay` false | 07 §4 "kept aside" |
| `busy` | reserved, never returned | |
| `error` | a bug of the node caught at the border of a call (`code` `INTERNAL`); an alarm `internal` is raised. A runner never sees it | |

### Codes that are not codes of 02 §9

| code | with | sentence |
|---|---|---|
| `FULL` | `too_cheap` | 07 §4 "a full list": the newcomer's fee does not beat the lowest fee waiting (or, of equal fees, the one taken last leaves), or it would not fit before meeting a fee not below its own: nothing leaves |
| `REPLACE_FEE` | `too_cheap` | 07 §4: same sender and nonce, a fee that is not higher |
| `SENDER_FULL` | `limited` | 07 §4: 16 waiting for that sender |
| `ADMIN_FULL` | `limited` | 07 §4: 8 admin entries wait; a ninth is refused |
| `NOT_BEST` | `dropped` | 07 §4: a snapshot that does not rank before the waiting (or kept aside) one |
| `REORG_LIMIT` | `refused_deep` | 07 §2 |
| `CHECKPOINT` | `checkpoint`, `invalid` blocks at start | 07 §2 |
| `NOT_READY` | `template` | 07 §3: the node is not ready (catching up, or an alarm of version stands) |
| `TYPE` | `malformed` | the argument is not bytes (or not a list of bytes) |
| `TOO_MANY` | `malformed` | more than 3,000 headers in one offer (07 §5) |
| `HEADER_SIZE` | `malformed` | a header longer than 194 bytes (a shorter one is `not_a_block`, `E_SIZE`) |
| `SEQUENCE` | `malformed` | reserved: a run of a side branch that could not be formed; a runner does not see it |
| `TOO_BIG` | `malformed` | an entry longer than `MAX_BODY_BYTES` |
| `NOT_AN_ENTRY` | `malformed` | the bytes are no send, admin entry or snapshot |
| `INTERNAL` | `error` | |

`TYPE` and `NOT_AN_ENTRY` cannot be made from a file (every argument is hex); `TYPE` is in the unit tests.

### What `relay` and `items` mean

See the Result. A node passes on only what has `relay` true, and an `offer_headers` answer is read item by item.

### The id of an entry

`offer_tx` answers with the txid (`H("txid", core)`, 01 §10, stable when the entry is signed again) for a send and an
admin entry alike, in these answers: `accepted`, `known` (the same bytes again: the same id as when it was accepted),
`too_cheap` and `limited` with `SENDER_FULL` or `ADMIN_FULL`. In every other answer (`rejected`, `malformed`) `id` is null. A snapshot answers with `id` null everywhere.

### Events

An event is `{"kind": ..., fields}`, fields in sorted order. In a Result they are in `events`; `tick` returns them as `events`.

| kind | fields | when |
|---|---|---|
| `tip` | `id`, `height` | the tip changed (a block connected); always the last of a switch |
| `reorg` | `depth` (blocks given up), `fork` (the last block in common), `old_tip` | the best chain changed to a branch; before the `tip` event |
| `alarm` | `alarm` (the kind), `key` | an alarm was raised (never twice for the same kind and key) |
| `clock_warning` | `seconds` | a `tick` found the warning of 07 §1 for the first time (not again until it has gone and come back) |
| `side_trimmed` | `id` | the bound on side branches (07 §2) took that leaf off |
| `snapshot` | `id` (sha-256 of the snapshot bytes) | the snapshot that was kept aside passes now and took the waiting place: the network part may pass it on |

### Alarms

An alarm has a `kind` and a `key`; the same kind with the same key is raised once.

| kind | key | when |
|---|---|---|
| `reorg` | the id of the fork block (hex) | a branch with more work is refused by the reorg limit (07 §2) |
| `version` | `"version"` | headers that fail only the version check have more work than the tip (07 §5 "versions"); the node is not `ready` until the alarm is cleared |
| `checkpoint` | the height (a number) | at start, the stored best chain had another id at a checkpoint height (07 §2); only at start, so not in these files |
| `internal` | the name of the fault | a bug of the node; only in the unit tests |

### Limits

The names that a header's `limits` may carry, each with its default and the sentence of 07 that it comes from. A scenario sets
one only to keep a list short.

| name | default | sentence |
|---|---|---|
| `FUTURE_LIMIT` | 120 | 07 §1: a block more than 2 minutes ahead is kept aside |
| `FUTURE_KEEP` | 7200 | 07 §1: more than 2 hours ahead is not kept |
| `HOLD_MAX` | 64 | 07 §1: the hold list |
| `CLOCK_MIN_PEERS` | 8 | 07 §1: outgoing peers before the clock check runs |
| `CLOCK_OFF` | 60 | 07 §1: seconds from zero that warn |
| `REORG_LIMIT` | the library's | 07 §2: the node's work above the fork against the fork block's own work |
| `MAX_HEADERS_PER_OFFER` | 3000 | 07 §5: the largest header sequence |
| `SIDE_BLOCKS`, `SIDE_BYTES` | 4096, 256 MiB | 07 §2 "What is kept of side branches": the node's own bound |
| `WAIT_TXS`, `WAIT_BYTES` | 5000, 16 MiB | 07 §4: bounds for sends (admin entries do not count) |
| `WAIT_PER_SENDER` | 16 | 07 §4 |
| `WAIT_ADMIN` | 8 | 07 §4 |
| `WAIT_SECONDS` | 86400 | 07 §4: 24 hours after the node took an entry |
| `WANT_PEERS` | 3 | 07 §5 "Missing bodies" |
| `MISSING_SECONDS` | 86400 | 07 §5: a header without a body is forgotten after this |
| `MAX_PEERS`, `ORPHANS_PER_PEER`, `ORPHANS_TOTAL`, `BAD_HEADERS`, `MAX_MISSING`, `WANTED_BATCH`, `WANTED_SCAN`, `ASK_TIMEOUT`, `FAR_SEEN`, `ALARMS`, `KEEP_STATES`, `STATE_EVERY` | the node's own | not in 07; bounds of the Python node. A scenario that sets one is not a test of 07 |

`ASK_TIMEOUT` (120): a peer that was asked and has not answered by then is no longer counted as out, but is still never asked
again on that connection.

### Orders

A second node must give these lists in this order.

- `wanted`: the missing bodies in the order their headers were first stored (a header learned again goes to the end), at most 128
  of them, looking at no more than 1,000. For each, the peers in the order in which they offered the header (at most 16 are
  remembered), then the connected peers in the order they connected, taking the first that was not asked on this connection and is
  not out now, until `3` are out for that body; a body for which there is no such peer is left out of the answer.
- `waiting_txs`, `waiting_ids`: sends by the order in which the node took them; an entry that stays after a block keeps
  its place; an entry that comes back after a switch (07 §4 "After a switch") is placed after every entry that was waiting, in
  the order of the blocks given up (the lowest first) and of the entries in each block; a replacement is a new entry (it goes to the
  end). Then the admin entries by nonce.
- `alarms`: the order they were raised; the same kind and key once; at most 64 are kept (the oldest go).
- `events`: the order they happened in the call.

### What a switch does to the waiting list (07 §4)

The entries of the blocks given up come back as if taken at `now` of the call that switched, judged against the new state, the
signatures not checked again; the bounds hold (the lowest fee leaves first, with the same sender's later nonces); what the new
blocks hold is gone.

## What is where

One file for each bullet of 07 §1 to §5 that the core decides, and for each point of
the brief about policy: F (blocks from the future), V (verdicts), B (best chain), W
(waiting list), P (building a block). The name carries the point. Three bullets are
about the connection between two nodes and so are not here: the exchange of `CHAIN_ID`
and of the hash of `VERSION_SCHEDULE` on first contact, and the sizes, rate limits and
timeouts of requests (07 §5, first and last bullet of the list).

## Known limits of the format and of the node

- A header can name a network file and numbers, but not a one-time change of the state (`STATE_CHANGES`, 01 §9): that is
  a function, not a number. What a view that starts from the state after the change must do (a waiting entry that is right
  only after the change, a template for the first block of such a version, an entry that stops passing at the boundary) is
  therefore not a scenario but a test: `tests/node/test_node_next_state.py` and `tests/node/test_node_rules2.py`.
- A scenario cannot stop and start the node, so what the node does at start (a stored chain that contradicts a checkpoint, 07 §2;
  the crash tests) is in `tests/node/` too.
- `waiting_epoch` is reserved and never returned (see above); the RandomX keys rule of 07 §5 is met by checking a lone header on a
  stored block at once.

The larger files (`V-7`) hold 2,882 headers, because the rule they test needs a chain
that is two RandomX epochs long.

The files are made by `build.py` in this folder. Everything in them is deterministic:
the proof of work of the test network is a search from nonce 0, the signatures are
deterministic, and the node sorts everything that it lists. A test (`tests/node/test_node_scenarios.py`)
writes them again and compares the bytes.
