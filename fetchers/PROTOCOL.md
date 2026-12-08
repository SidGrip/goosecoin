# Test fetchers: what every fetcher program must do on the test network

Three fetcher ("oracle") programs, `fetchers/a`, `fetchers/b` and `fetchers/c`, are written
independently from `spec/08-science-credit.md` §9 and §10 (with §2 to §5 for what the chain does).
They are run against each other on a private test network to show whether the rulebook is exact
enough that three programs written apart sign the same bytes. Nothing here is a chain rule. The
rulebook leaves "how the oracles know each other on the wire" to the operators; this file fixes it
for the test network only.

Where this file and `spec/08` differ, `spec/08` wins for anything the snapshot contains; this file
wins only for the wire, the configuration, the clock and the test knobs.

## 1. What a fetcher may reuse

A fetcher MAY import the reviewed rules library in `chain3/goose3` for:

- the chain: `goose3.apply_block_ex`, `goose3.difficulty.HeaderChain`, the state classes, the
  science state (`state.sci`, `sci.user(uid)`, `sci.oracles_at(h)`, `sci.last_export`),
  `goose3.science.check_snapshot` (to ask "would this snapshot pass
  §4 in a block on my tip");
- bytes: `goose3.codec.Snapshot` (with `.core`, `.encode()`), the snapshot decoder used in
  `fetchers/testnet/node.py` (`_Reader` + `_frame_snapshot`);
- the records of 08 §10.1 and §10.2: `goose3.records` (decode, verify, `agreement_counts`);
- crypto: `goose3.crypto` (ML-DSA-44 `sign`/`verify`), `goose3.params` (`get_params`, `CTX_SNAP`,
  `CHAIN_ID`, the public test oracle secrets in `params.ORACLE_SECRETS`), `goose3.hashing`;
- the network side in `fetchers/wire.py` (section 3a): signing and checking peer messages, the size
  caps, the bounded server and the address of a wallet record's sender. It builds no snapshot bytes.

A fetcher MUST write its own code for everything else in 08 §9 and §10.3: fetching and checking the
files, reading the XML, `code(addr)`, who is in the file, readiness, `base_height`, candidates and
confirms, the order when too many ask, entries and their order, turns, the fixed set of records,
proposals, checking and signing, answers, finishing, rebuilding, intake of records, setting aside,
limits per sender, holding and deleting records.

A builder MUST NOT read the other fetchers' folders, `fetchers/testnet/scenarios*`, or the harness's
own reference code. It MAY read everything else in the repository, including `chain3/` and its
tests, `spec/` and `fetchers/testnet/node.py`, `kessler.py`, `common.py`.

## 2. Running

```
python3 -m fetchers.a CONF.json        # from the repository root; likewise b and c
```

`CONF.json`:

```json
{
  "position": 0,                         // this fetcher's position in the oracle list in force
  "secret_hex": "00..02",                // 32-byte wallet secret of its oracle key (crypto.wallet_keys)
  "listen": "127.0.0.1:7101",
  "peers": {"1": "http://127.0.0.1:7000/from/0/to/1", "2": "http://127.0.0.1:7000/from/0/to/2"},
  "node": "http://127.0.0.1:7200",
  "view": "a",                           // pass as ?view= on every node GET
  "kessler": "http://127.0.0.1:7300",    // files at /stats/tables.xml and /stats/user.gz
  "data_dir": "/tmp/run1/a",             // events.jsonl and the records on disk go here
  "net": "goosecoin-3-test",
  "genesis_time": 1800000000,
  "params_overrides": {"REBIND_BLOCKS": 240},     // pass to goose3.get_params(net, genesis_time=..., **overrides)
  "clock": {"v0": 1800000300, "r0": 1764000000.0, "scale": 60.0, "skew": 0.0},
  "trust_sender_header": false,          // true only in the harness: X-Goose-Sender names the sender (section 6)
  "client_ip_header": "X-Real-IP",       // optional: the header the hosting platform's proxy sets (section 6)
  "knobs": {
    "ready_delay": 1200,                 // 08 §9 Wait for requests: 20 minutes
    "turn_length": 300,                  // 08 §9 Propose: 5 minutes
    "copy_life": 300,                    // 08 §9 The records of a build: a signer's copy lives 5 minutes
    "export_period": 14400,              // 08 §9 Propose: the 14400 in (export_time / 14400 + t) mod n
    "fetch_every": 120,                  // 08 §9 Fetch: at least every 2 minutes
    "future_limit": 600,                 // 08 §9 Fetch: update_time at most 600 s ahead
    "base_step": 120,                    // 08 §9 State used: multiple of 120
    "base_depth": 12,                    // 08 §9 State used: at least 12 blocks below the tip
    "request_life_blocks": 40320,        // 08 §10.3 REQUEST_LIFE_BLOCKS
    "made_ahead": 12,                    // 08 §10.3: made at most 12 blocks above the tip
    "per_sender_queue": 4,               // 08 §10.3: a few waiting records per sender
    "fixed_set": true                    // false only in control runs: no fixed set of records, every
                                         // build uses all records held at that moment (before P3b-1)
  }
}
```

Every knob is in seconds of virtual time or in blocks. A fetcher MUST read them from the file and
MUST NOT hard-code the values; the defaults above are the rulebook's. The harness changes them
only for control runs (for example `copy_life` very long, to show that the attack of Q3b-1 works
without the 5-minute life).

**Time.** Every time a fetcher uses, its own clock included, is virtual:
`now = v0 + (time.time() - r0) * scale + skew`. With `scale` 60 a 5-minute turn takes 5 real
seconds. Timers, the 2-minute fetch, readiness, turns and the copy life all run on this clock.
HTTP dates from the Kessler stand-in are virtual times too.

Fetchers MUST NOT read the other fetchers' disk, memory or events; they learn only through the
wire below, the node and the Kessler stand-in.

## 3. The wire between fetchers

All messages are `POST` with a JSON body to `peers[j] + PATH`. The relay in front of the peers
answers `200 {"queued": true}` at once and delivers later, possibly after a delay, possibly never.
So every message is one-way: a fetcher never waits for or reads a reply, and keeps working if a
peer is down. Bytes travel as lowercase hex. A record is `{"type": "request" | "keep", "hex": ...}`
with the exact bytes of 08 §10.1 or §10.2.

Every message carries `X-Goose-From: <position>` and a wire signature (section 3a). A fetcher uses the
position, once the signature checks, to find the sender of an answer, a signature, or a record passed
on; a proposal's proposer is still the key whose signature over the core verifies (08 §9 item 1).

| path | body | meaning |
|---|---|---|
| `/oracle/proposal` | `{"export_time", "t", "core", "sig", "b_hash", "records": [record...]}` | 08 §9 Propose: turn number, `core` of the snapshot, the proposer's signature over `CHAIN_ID ‖ core` with `CTX_SNAP`, the hash (block id) of block `B`, and the record behind every confirm, plus, in a proposal sent back after an answer, every record of its turn for the user IDs the answer named |
| `/oracle/answer` | `{"export_time", "t", "core", "user_ids": [...], "records": [record...]}` | 08 §9 Check and sign, item 5 failed: sent to the proposer only. `core` is the proposal's core it answers |
| `/oracle/signature` | `{"core", "position", "sig"}` | a signer's signature over `CHAIN_ID ‖ core`, sent to all the other oracles |
| `/oracle/snapshot` | `{"hex"}` | a finished snapshot (08 §3.2, `k` signatures), sent to the other oracles |
| `/oracle/records` | `{"records": [record...]}` | 08 §10.3: a record taken or set aside, passed on once |

### 3a. Signed messages and limits

The `/oracle/*` routes share a port with `/submit`, so they are open to anyone who can reach it. A
message is taken only if it carries `X-Goose-Wire`: the hex of an ML-DSA-44 signature, made with the
sender's oracle key under the context `NET_ID + "/fetcher-wire"`, over

```
CHAIN_ID ‖ "fetcher-wire" ‖ byte(from) ‖ byte(to) ‖ path ‖ "\n" ‖ SHA3-256(canonical JSON of the body)
```

where `from` is `X-Goose-From`, `to` the receiver's position, `path` the route (for example
`/oracle/answer`) and the canonical JSON has sorted keys and no spaces, so a relay that parses and
re-encodes the body leaves the signature valid. The receiver checks it with the key at position
`from` of the oracle list in force at its tip. A message without a signature that checks is answered
`403` and changes nothing. The relay passes the sender's signature on; a message it changes or makes
(an attack hook) is signed again with the test key of the oracle it is sent as. These signatures are
not a chain rule: the node never sees them. On the test network the oracle keys are public, so they
keep out only those who do not use them.

Beyond that, every fetcher also:

- takes an answer only for a core it proposed in that turn;
- keeps a proposal only after item 1 (the proposer's signature) has checked, and a finished snapshot
  only when its `k` signatures check;
- caps bodies (64 kB on `/submit`, 8 MB on `/oracle/*`), downloads (4 MB for `tables.xml`, 64 MB for
  `user.gz` and 256 MB unpacked), and the threads or connections of its server, with a timeout on
  every read.

A finished snapshot is also sent to the node: `POST {node}/snapshot` with `{"hex": ...}`. A fetcher
hands it in again if it is still not in the chain after a few blocks and still passes §4.

## 4. The node

One node mines the test chain at one block per `BLOCK_TIME` (30 s virtual). Fetchers read it:

| call | answer |
|---|---|
| `GET /tip?view=V` | `{"height", "id", "time"}` of the tip as this fetcher sees it |
| `GET /block/H?view=V` | `{"height", "id", "prev", "hex"}` of the block at height `H` on the best chain |
| `GET /blocks?from=H&max=N&view=V` | `{"blocks": [ ...the same, ascending... ]}` |
| `POST /snapshot` | `{"hex"}`: a finished snapshot to include |

A fetcher keeps its own copy of the chain by applying every block with `goose3.apply_block_ex` from
`params.genesis_state()` and `HeaderChain(params)`, and keeps the states it needs (at least those
of the last `SNAP_AGE_BLOCKS` + 60 heights). The chain can reorganise: a block it holds can be
replaced. A fetcher finds this by comparing `prev` and `id` with what it holds, goes back to the
last common block, and applies the new ones. Lag between fetchers' views is made by the harness.

## 5. The Kessler stand-in

`GET {kessler}/stats/tables.xml` and `GET {kessler}/stats/user.gz` behave as 08 §9 Fetch
describes, with `Last-Modified` headers. Either can answer 503 for a while. The user file is the
real Kessler layout (see `fetchers/testnet/data/users-2026-11-30.xml`, an anonymised copy).

## 6. Wallets

| call | body | answer |
|---|---|---|
| `POST /submit` | `{"type": "request" \| "keep", "hex": ...}` | `{"result": "taken" \| "set_aside" \| "refused" \| "known", "reason": "..."}` |

The sender of a wallet record (08 §10.3 Limits) is the socket's peer address. Behind a hosting
platform's proxy, `client_ip_header` names the header that proxy sets (Railway: `X-Real-IP`; for
`X-Forwarded-For` the right-most entry is used). Only with `trust_sender_header` on, which the
harness sets to play many senders from one machine, does the header `X-Goose-Sender` name it. Either
value is used only if it is an IPv4 or IPv6 address, so a caller can never pick a label such as
`oracle:1` (the label the programs give records passed on by a checked peer). Intake MAY answer before the signature check is
done (`"queued"`), as long as the result is then logged.

## 7. What a fetcher reports

`GET /status` answers at least:

```json
{"position": 0, "tip": 123, "newest_export": 1800014400, "ready": true,
 "held": {"requests": 10, "keeps": 1}, "set_aside": 0,
 "finished": [{"export_time": 1800014400, "core_sha3": "...", "signers": 3}]}
```

Every fetcher appends one JSON object per line to `{data_dir}/events.jsonl`, with at least `"ev"`
and `"vt"` (its virtual time). The harness reads these. Required events:

| `ev` | fields |
|---|---|
| `files` | `export_time`, `file_hash`, `users_in_file` (number) |
| `ready` | `export_time` |
| `copy` | `role` (`proposer`/`signer`), `export_time`, `t`, `proposer`, `records` (number) |
| `copy_dropped` | `export_time`, `t`, `proposer`, `why` |
| `propose` | `export_time`, `t`, `base_height`, `core_sha3`, `confirms`, `entries`, `to` (positions) |
| `check` | `export_time`, `t`, `proposer`, `core_sha3`, `result` (`signed`/`answer`/`wait`/`drop`), `item` (the failing item 1 to 5, if any), `user_ids` (for an answer) |
| `signed` | `export_time`, `t`, `proposer`, `core_sha3` |
| `finished` | `export_time`, `core_sha3`, `signers` (bitmask), `confirms`, `entries` |
| `handed_in` | `export_time`, `core_sha3` (to the node) |
| `record` | `type`, `user_id`, `result`, `reason`, `sender` |
| `abuse` | see §8 |

`core_sha3` is the hex of plain SHA3-256 of `core`.

## 8. Abuse report (g, 2026-11-30: no limit on Kessler accounts, fetchers check for abuse)

Report only: nothing in this section changes what a fetcher builds or signs. Once per export, when
it first proposes or checks for it, a fetcher logs `{"ev": "abuse", "export_time", ...}` with:

- `first_links`: candidates for first links in this export's build;
- `first_links_low_credit`: of those, how many have a total below 1,000 credit (1,000,000 milli);
- `moves_waiting`: users with a waiting move in the state after `B`;
- `top_senders`: the 5 senders that handed in records for the most distinct user IDs since the last
  export, as `[[sender, user_ids], ...]`.

## 9. Tests

Each fetcher has its own tests in `fetchers/<x>/tests/`, run with
`python3 -m pytest fetchers/<x>/tests -q`, and keeps them fast (under a minute). They cover at least:
the XML rules of 08 §9 "Who is in the file" (CDATA, comments, entities, two `id` children, `007`,
duplicates, a doctype), `code(addr)`, the decimal reading of `total_credit`, the order of confirms
when more than `MAX_SNAP_CONFIRMS` ask, the order of entries when more than `MAX_SNAP_ENTRIES`
qualify, and `base_height`.
