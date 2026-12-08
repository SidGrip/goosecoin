# 09. Fresh balances: nothing carries over from goosecoin-2

**Status: decided by g on 2026-12-02 ("with goose3 we can just start new balances"). This
replaces the carry-over of revision 3 (decided 2026-11-30), which is withdrawn.**

## 1. In plain words

goosecoin-3 is a new chain that starts empty. No balance, locked pool payout or held vault coin
of goosecoin-2 is carried over, and there is nothing to claim.

- The first block of goosecoin-3 is at height 0 and its state is the empty first state of
  05 §5: `mined = 0`, no addresses, only the starting science state (06 §1, §2).
- `mined` counts only coins mined on goosecoin-3.
- goosecoin-3 has no old addresses, no claim transaction and no Ed25519 check. Every signature
  is ML-DSA-44 (01 §4).
- What happens to goosecoin-2 after goosecoin-3 starts is not a chain rule and is not decided
  here.

## 2. What was taken out

Revision 3 carried goosecoin-2 over. These parts of it are gone from the rules and from the
library in `chain3/`:

| was | now |
|---|---|
| carried addresses (`goosecoin-2/` prefix, 01 §3) | none; such an address is a plain address |
| the claim, type `0x03` (01 §7.3) | type `0x03` is not used and cannot be framed |
| the Ed25519 check of 09 §4.1 | none |
| checks 02 §5.6 and §6.6, codes `E_CLAIM_NONE`, `E_CLAIM_KEY`, `E_CLAIM_SIG` | not used; 30 reason codes remain |
| step 03 §3.4 and invariant 03 §5 item 15 | not used |
| `claim_key` in an account (05 §1, §3, §6) | removed: a leaf is 88 bytes with no vesting or presence, an account in a state file at least 60 bytes (with the flags byte also gone since 2026-12-02, 05 §3) |
| goosecoin-3 starting at the last goosecoin-2 height from a converted first state | goosecoin-3 starts at height 0 from the empty state; `GENESIS_HEIGHT` is 0 and no state file is taken |
| waiting claims and their places in a block (07 §3, §4) | none |
| the smallest transaction for framing, a claim of 147 bytes (01 §8) | an oracle set with no keys, 2,431 bytes |

The state file of 05 §6 stays, for test networks and rehearsals that start from a deep state,
and for loading a copy of the state. Its `format` is 2: since 2026-12-02 an account in it has
no flags byte (05 §3), so a file in the older layout is refused (05 §6 item 1).

The section numbers of the removed parts are kept as "not used" so that references in reviews
and tests still point at the right place.
