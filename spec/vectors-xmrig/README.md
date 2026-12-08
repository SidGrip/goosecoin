# Test vectors for header format 2 (the XMRig layout)

These vectors check `HEADER_FORMAT` 2 (01 §5, 04 §1, 06 §1): the 190-byte header that stock XMRig
mines, with a 4-byte nonce at byte 39, and the Monero-style work check `le(pow_hash) <= be(target)`.
Format 2 is used only on the private test network `goosecoin-3-xmrig` and on test variants
(g, 2026-12-07). They live here so that `spec/vectors` stays exactly what `chain3/vecgen/gen.py`
writes: no format-1 vector changes.

    python3 chain3/vecgen/gen_xmrig.py --out spec/vectors-xmrig      writes everything from nothing (README.md excepted)
    python3 chain3/vecgen/run.py spec/vectors-xmrig                  runs them against the Python reference

`chain3/tests/test_header_format2.py` does both on every run of the reference tests.

The layout of the folder, the manifest and every op are those of `spec/vectors/README.md`, with
three additions:

- A network's `params` holds `HEADER_FORMAT` (a decimal string) when it is not 1. A network
  without it has `HEADER_FORMAT` 1.
- The op `header` may name a network (`net`) instead of `net_id`. The bytes are then read in
  that network's format and the block id is taken under its `NET_ID`. With `net_id` they are read
  in format 1, as before.
- The ops `pow` and `block` apply the work check of the network's format, and a block's header is
  the first 190 bytes on a format-2 network.

What is here:

| item | where |
|---|---|
| the networks: `xmrig` (goosecoin-3-xmrig, RandomX), `xmrig-short` and `xmrig-deep` (variants of goosecoin-3-test), `short` and `rehearsal` (format 1, for comparison) | `nets/`, `prim/nets.jsonl` |
| `HEADER_FORMAT` is hashed only when it is 2 | `prim/nets.jsonl`: `net_same_id/short/xmrig-short` |
| 1 or 2 only; goosecoin-3-xmrig must be 2 and goosecoin-3-rehearsal 1 | `prim/net-bad.jsonl` |
| the 190-byte layout: nonce at 39, `prev` in two parts, wrong lengths refused | `prim/header.jsonl` |
| the little-endian work check, including hashes that pass one byte order and fail the other | `prim/pow.jsonl` |
| RandomX over the 190 bytes at epoch edges on goosecoin-3-xmrig | `prim/pow-randomx.jsonl` |
| blocks offered on a format-2 chain: valid ones, `le` passes and `be` fails (accepted), `be` passes and `le` fails (`E_POW`), sizes, a format-1 header, bits of either part of `prev` | `cases/header.jsonl`, `chains/xmrig-deep-header.jsonl` |
| the retarget of 04 §2 over 80 format-2 blocks | `chains/xmrig-short-retarget.jsonl` |
