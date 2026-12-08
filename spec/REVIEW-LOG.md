# Review log

Every finding from a review of this rulebook, and what was done about it. A finding is closed only
when a test vector or a measurement covers it; test ids are assigned in work package 1.3.

## Review 1, 2026-11-30: three independent advisor reviews of the first draft

Scope: SEC = attack the rules; EX = can two implementations disagree; EC = are payouts the same as
goosecoin-2. Ranks are the reviewers' own.

What the reviews established by running code:

- EC: today's node and a model of this rulebook, side by side for 253,000 blocks and 327,405
  sends, at the real parameter values and at shortened ones. Every difference traced to a listed
  change. Eight deliberate faults planted in the model were all caught.
- EX: an encoder and decoder written from 01 alone round-trips 3,000 random bodies; every worked
  example reproduces; today's code with only the step order changed equals the rulebook at every
  block.
- SEC: timestamp strategies simulated for miners with 51% to 100% of the hash power; cost and
  growth of hostile states measured in Python.

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| SEC-B1 | blocker | A block finder adds about 1,025 permanent addresses per block for free, through links and credit records | Links no longer touch the state; credit records expire; at most 16 new split members and 128 credit entries per block. The reviewer's "every member must be paid above 0" was not adopted: junk can be paid 1 base unit, which would make it permanent | 01 §6.2, 02 §6.1, 03 §4.6, 05 §2, ISSUES S3 N1 N2 |
| SEC-B2 | blocker | Per-block work grows with the number of fake science accounts; Python falls behind | Credit entries per block capped near today's level; lots hashed in buckets. A payee cap or minimum payout was not adopted because it changes who is paid | 01 §6.2, 05 §3, ISSUES P1 L1 |
| SEC-B3 | blocker | A real header with a rubbish body makes a node mark the block as bad and drop off the chain | "Wrong body" is its own outcome and never condemns the block id | 02 §1, §4, 07 §5 |
| SEC-M1 | major | Unbounded work before proof of work: orphan headers, old-epoch RandomX data, cheap deep forks | Target range checked without state; bounded orphan list; deep forks refused before proof of work; RandomX data for two epochs only; checkpoints and minimum chain work | 02 §2.2, 07 §2, §5 |
| SEC-M2 | major | The admin key is in effect a key to the vault, and the admin cannot keep up with bulk fake accounts | Stated plainly; one admin entry names up to 256 addresses; rehearsals on their own network; the public test key refused on goosecoin-3 | 01 §7.2, 06 §1, 07 §7, ISSUES A1 |
| SEC-M3 | major | A burst of hash power leaves the difficulty stuck high for hours | Stated with numbers. Changing the difficulty rule is an economic decision | 04 §5, ISSUES T2 |
| SEC-M4 | major | 04 §5 claimed more than the rules give | Rewritten | 04 §5 |
| SEC-M5 | major | A snapshot without public keys loads, then fails on that node only | Snapshot must carry the keys; a missing key is a node fault, never a reason code | 05 §1, §6, 02 §8 |
| SEC-M6 | major | Adding a version would change `CHAIN_ID` | Version schedule taken out of the parameter hash; a version may clean up state once | 01 §9, 06 §3 |
| SEC-M7 | major | A server can lie to a Mini wallet; the bridge wording understated the risk | Stated; guardian rules tightened | 01 §6.4, 07 §2, §9, ISSUES R1 B1 |
| SEC-T1 | verdict | Dropping "at most parent + 7,200 s" is safe: 51% to 90% miners gain nothing, a 100% miner about 20% | Kept dropped; hold-list rules added | 04 §3, 07 §1, ISSUES T1 |
| SEC-m1 | minor | "That attack gives nothing" was too strong | Numbers given | 04 §3 |
| SEC-m2 | minor | A launch long after the first block's time made blocks 1 to 31 too easy | The difficulty window starts at block 1 | 04 §2 |
| SEC-m3 | minor | Waiting list could be filled without paying fees | Funds checked across a sender's waiting transactions; eviction and byte bound | 07 §4 |
| SEC-m4 | minor | "Exactly the quoted tax" overstated | Reworded | CHANGES §2, §5 |
| SEC-m5 | minor | Pool sign-in not bound to a chain or a time | Added | 07 §6 |
| SEC-m6 | minor | Admin entries have no expiry; never sign two with one nonce | Added | 07 §7 |
| SEC-m7 | minor | A builder with a wrong clock splits honest hash power briefly | Builders stop when their clock is off | 07 §1 |
| SEC-m8 | minor | Inclusion proof is 2.8 KB, not 2.6 KB | Fixed | 01 §6.4 |
| EX-M1 | major | The fixed test keys and the key generation function were underspecified | One secret for both; `KeyGen_internal` named | 01 §4, 06 §1 |
| EX-M2 | major | Width of the weight sum unstated; overflows 32 bits on valid blocks | Widths rule; note at the sum | 01 §1, 03 §4.1 |
| EX-m1 | minor | Presence range could underflow below height `DAY_BLOCKS` | Rewritten without subtraction | 03 §4.3, 05 §2 |
| EX-m2 | minor | Parameter constraints unwritten (a hold of 0 loses the dev fund share) | Constraints listed; node refuses to start | 06 §1 |
| EX-m3 | minor | A wrong parameter was only found when a peer refused the node | `CHAIN_ID` built in as a constant and checked at start | 06 §2 |
| EX-m4 | minor | Order of size check and parent lookup; child of a bad block had no outcome | Reordered; `E_PARENT` added | 02 §2 |
| EX-m5 | minor | Tax height for a waiting transaction not given | `tip height + 1` | 02 §9 |
| EX-m6 | minor | `fee` used for two different things | Dev fund share renamed `dev_fee` | 03 §2.4, §4.2, §4.4 |
| EX-m7 | minor | `version_at` undefined | Defined | 01 §9 |
| EX-m8 | minor | Two width statements wrong | Fixed | 04 §2, §4 |
| EX-m9 | minor | Lots must be replaced on every send, even with zero tax, or the fingerprint differs | Stated in both places | 03 §3.1, 05 §2 |
| EX-m10 | minor | The tax change also changes the lots left | Reworded with the numbers | CHANGES §2, §5 |
| EX-m11 | minor | "A blacklisted address has no held tranches" should be an invariant | Added | 03 §5 |
| EX-m12 | minor | Small inaccuracies (proof size, `prev` in the first block, derived values) | Fixed | 01 §5, §6.4, 06 §1 |
| EX-m13 | minor | Reorg limit and hold list needed exact wording; vectors' signing mode unstated | Fixed | 07 §1, §2, 01 §4 |
| EC-M1 | major | "Bar, then restore" in one block took the address's held coins, unlike today, and was filed as no economic effect | Today's behaviour restored: the last entry naming an address decides | 03 §4.10 |
| EC-M2 | major | The tax change was described incompletely | Reworded with the numbers | CHANGES §2, §5 |
| EC-m3 | minor | "At most 1 base unit" holds per amount, not per balance | Reworded | CHANGES §4 |
| EC-n1 | note | "Miner must be a real address" was missing from the list of changes | Added | CHANGES §2 row 7 |

## Lead check, 2026-11-30: after the fixes of review 1

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| LEAD-1 | major | The credit expiry added for SEC-B1 was counted in payout days. On the test chain a payout day is one hour, so records expired after 8 hours, and an address whose credit rises less often than that would never have been paid for science. The economics review ran before this rule existed and did not cover it | Expiry is counted in blocks: `CREDIT_EXPIRY_BLOCKS = 11,520`, about 8 days of real time on every network, and at least `DAY_BLOCKS * (WINDOW_DAYS + 1)` | 05 §2, 06 §1, §3, ISSUES S3 |

## Review 2, 2026-11-30: two advisors on the revised text

Part 1, security and exactness: every row above audited against the text, the mechanisms added
after review 1 attacked, the time simulation extended with forks, censoring and selfish mining,
the arithmetic of every worked number re-checked. No way was found to create coins or to move
coins without a signature. Ranks are the reviewer's own.

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| R2S-1 | major | A committed body that breaks a content rule was classed "wrong body", so its header could never be marked bad and nodes would ask for "the real body" for ever | Decoding split into framing (before the root check) and content (after it, final, new code `E_CANON`) | 01 §8, 02 §1, §4, §5 |
| R2S-2 | major | Side-branch headers were not bounded; by choosing times a side branch gets about 470 times cheaper per header after 24 blocks' worth of work | A side branch is taken as one sequence, and nothing is stored or proof-checked unless the sequence would have more work than the tip | 07 §2 |
| R2S-3 | major | "RandomX data for two epochs" did not say which two, and left no room for the next epoch or for catching up | Epochs `e - 1`, `e`, `e + 1` of the tip; `REORG_LIMIT < EPOCH_BLOCKS` | 07 §5, 06 §1 |
| R2S-4 | major | Checkpoints and minimum work, read literally, made a fresh node reject the chain it was downloading | Both apply to headers | 07 §2 |
| R2S-5 | major | A version's one-time state change did not say whether the checks of its first block read the state before or after the change | `S'` defined; that block uses `S'` everywhere | 01 §9, 02 §6 |
| R2S-6 | major | The text said expiry frees an address whose credit was pushed too high. It does not, if the attacker refreshes the value every 8 days; and a newcomer can be locked out from its first report | Claim removed; the attack is stated in full under S1 with two possible cures, neither in the draft | 05 §2, ISSUES S1, S3, CHANGES §3 |
| R2S-7 | major | S3's stated security reason (it bounds a block finder's junk) does not hold; N1 does that | S3's reasons rewritten to what it does; S3 goes back to g with the true reasons | 05 §2, ISSUES S3 |
| R2S-8 | major | "Stop building when the clock differs from the peers'" let fake peers halt a pool | Warn only; outgoing peers only, at least 8; the median defined | 07 §1 |
| R2S-9 | major | Size of the hostile state worked out: 53,760 fake earners with 336 vault tranches each; every such leaf of 8 KB re-hashed per block; drip step about 12 s per block in Python | Numbers written into L1. The paid amount of a tranche is no longer stored and the tranche list is hashed on its own. The arithmetic itself remains to be measured (L1) | 03 §4.8, 05 §1, §3, ISSUES L1 |
| R2S-10 | minor | "A 51% to 90% miner gains nothing" holds only if it builds on others' blocks | Numbers for a majority miner that shuts others out | 04 §3, ISSUES T1, CHANGES §2 |
| R2S-11 | minor | The stall numbers were those of a burst that also stamps blocks one second apart | Both cases given | 04 §5, ISSUES T2 |
| R2S-12 | minor | The block's miner could enter the state uncounted by `MAX_NEW_MEMBERS` | The limit counts the miner too | 02 §6.1, 06 §1, 07 §3 |
| R2S-13 | minor | A node left behind by a version change follows any old-version chain, with replay between the two; `E_VERSION` marks survived an upgrade; a wrong schedule was not noticed | Stated; marks cleared on upgrade; schedule hash exchanged; alarm | 01 §9, 07 §5 |
| R2S-14 | minor | Hold list before proof of work; orphan eviction order; no cache of the proof-of-work verdict | All three fixed | 07 §1, §5 |
| R2S-15 | minor | No outcome for a block whose parent is known but not yet fully checked | Status `PENDING_PARENT` | 02 §2 |
| R2S-16 | minor | Constraints missing for the new limits and field widths; policy numbers only in 07 | Constraints added; policy constants listed in 06 | 06 §1 |
| R2S-17 | note | Two codes are produced by two checks each; input under 194 bytes has no id | Stated | 02 §2, §9 |
| R2S-18 | note | `GENESIS_STATE` defined in a circle; wrong pointers for N1 and N2 | Fixed | 05 §5, 06 §1 |
| R2S-19 | note | The EC rows seem to skip numbers | They do not: review 1 numbered its economics findings in one run across ranks (M1, M2, m3, n1) | this file |
| R2S-20 | note | RandomX keys of future epochs are known in advance | Intended; revisit for mainnet | 04 §1 |

Part 2, economics: the model of review 1 brought up to the current text, each new rule
switchable; scenarios at the real test-chain values and at the mainnet plan; review 1's
side-by-side run repeated with every new rule on (253,000 blocks, 333,740 sends: no difference
outside the listed changes, science gains identical on every payout day, the eight planted faults
still caught).

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| R2E-1 | major | S3 (credit expiry) takes all science pay for credit that arrives while an address goes unrecorded for more than about 8 days: 3% to 43% of 40 to 45 days' pay in the tests, small solo miners up to 89% | S3 taken out of the draft; g confirmed on 2026-11-30 | 05 §2, 06 §1, §3, ISSUES S3, CHANGES §3 |
| R2E-2 | major | S3 does not protect what it was written for: junk can be made permanent for one base unit per address, and a victim of a pushed credit value stays frozen if the attacker refreshes it | As R2E-1; the claims are removed | 05 §2, ISSUES S1, S3 |
| R2E-3 | major | "Report credit only when the value rose" did not say compared with what; a pool comparing with its own last report loses its members up to 62% after an expiry | Compared with the chain's record, and always when the chain has none | 07 §3 |
| R2E-4 | minor | N1 does touch payouts, very slightly: a newcomer who waits misses its share of those blocks (under about 1% of its first week) | Description corrected; limit kept | ISSUES N1, CHANGES §3 |
| R2E-5 | minor | N2: in a pool of 1,024 that finds few blocks the biggest science earners lose up to 2.5%; with turns by block number up to 12% | Description corrected; "longest waited for first" required | ISSUES N2, CHANGES §3, 07 §3 |
| R2E-6 | note | N2 with a pool that finds every block: totals unchanged, at most 0.42% per member over three weeks, no bias | None needed | |
| R2E-7 | note | "Gains need no link" changes nothing for pools and gives a block finder no new power | Sentence added | CHANGES §6 row g |
| R2E-8 | note | "The last blacklist entry decides" now equals today's node; the EC-M1 difference is gone | None needed | |
| R2E-9 | note | Expiry was only checked at the tidy-up, so on mainnet it would have been 8 to 9 days | Moot, S3 is out | |
| R2E-10 | note | LEAD-1 confirmed: with the corrected period, steady miners lost nothing at any credit interval from 1 hour to 20 days | Moot, S3 is out | |
| R2E-11 | proposal | A narrow expiry that only removes records from addresses holding nothing else: no payout change in any scenario | Listed for g as option (b) | ISSUES S3 |

## Builder questions, 2026-11-30: work package 1.2a

The Python rules library was written from this text alone, without reading today's node. The
builder reported every place where the text was unclear. Items that review 2 also found are not
repeated.

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| B1-1 | minor | Constraints the byte layouts need were missing (weight and counts in 32 bits, `POW_ALGO`, tag length, `MAX_LABEL >= 1`) | Added | 06 §1 |
| B1-2 | minor | The rehearsal network had no `GENESIS_TIME` | Chosen per rehearsal | 06 §1 |
| B1-5 | minor | "Remove the tranches with paid == size" could hit a tranche that has not started | Only released tranches are removed | 03 §4.8 |
| B1-6 | minor | `take()` did not say what happens when it cannot take everything | Stated | 03 §3.2 |
| B1-7 | minor | The blacklist refund did not say which `paid` value it meant | The paid amount is no longer stored; the refund uses `due(t, h)` | 03 §4.10 |
| B1-8 | minor | Where the header ends and the body begins was not stated | Stated | 02 §1 |
| B1-10 | minor | Barring an unknown address puts it into the state; not stated | Stated | 03 §4.10, ISSUES A1 |
| B1-11 | minor | An address whose fields all return to default leaves the state; not stated | Stated | 05 §1 |
| B1-12 | minor | The stall numbers of 04 §5 did not reproduce (same as R2S-11) | Both cases given | 04 §5 |
| B1-R1 | note | The flat fingerprint costs about 0.5 s per block per million addresses, not 0.2 s | Number corrected | ISSUES R1 |
| B1-13 | minor | Framing rule 1 did not name the smallest entry of each list. Two readings of the smallest transaction (2,433 or 2,465 bytes) gave `E_CANON` in one program and `E_BODY` in the other for a blacklist entry with `count = 0` | Smallest framed sizes listed (36, 33, 40, 2,433); rule 1 is only an early exit and must never reject a body that can be read to its last byte | 01 §8 |
| B1-14 | minor | `sci_version` was fixed only "while header version is 1", and known transaction types were not tied to a header version, so a later version with nothing stated accepted any value | Each version states what it knows; where it says nothing, the version before it stands | 01 §6.2, §7, §8, §9 |
| B1-15 | minor | Input shorter than a header was called "not a block" in 02 §2 but was missing from the outcomes of 02 §1 | Stated | 02 §1 |
| B1-16 | minor | The vault drip may stop at the first waiting tranche only if tranches are in order of `release`; the text did not say they are | Stated, with a new item 9 in "what must always hold"; a state file that breaks it is refused | 03 §4.8, §5; 05 §1 |

Measured by the builder and repeated by the lead: 217 tests pass; a worst-case block on the
hostile state of ISSUES L1 takes 7 to 8 seconds in Python; 80 signature checks take 8 ms.

## Code review of the Python rules library, 2026-11-30

Two advisors reviewed `chain3/goose3/` at commit 07f3f60 against this text, as the build plan
requires for every change to the rules engine: one read it check by check, one started from the
text alone and tried to break it. Rows here are the findings that touch the text. Findings that
touch only the code are fixed in the code and listed in `chain3/README.md`.

Advisor A (reading): no difference found that could make two correct nodes disagree on a block
or on the state. Every check of 02 and every step of 03 was matched, and an independent model
written from the text gave the same state as the library after each of 2,000 random blocks on 6
parameter sets, and the same verdict on 6,000 damaged bodies.

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| A-3 | note | The library refused to start on rules the text did not list (`COIN` and `MAX_SUPPLY` at least 1, `TREASURY` not reserved, `NET_ID` plain text) | Added to the constraints, which are now a list | 06 §1 |
| A-5 | note | The outcome table put check 2.1 under "invalid header" by its section number, against the sentence below it | Row now reads "2.2 to 3.1" | 02 §1 |
| A-6 | minor | Three products were not marked as needing more than 64 bits, and no upper bounds on the parameters made the stated widths true for every allowed parameter set. No difference at any listed value | Products marked; upper bounds added; the sum of gains is 128 bits | 01 §1; 03 §2.3, §4.1, §4.3, §4.8; 06 §1 |
| A-7 | note | The waiting-parent case did not say that the earlier headers the difficulty check reads are all there | Stated | 02 §2 |
| B-2 | minor | The checks on a state loaded from a file left out the order of credit records and of presence, and heights above the tip. Two readings of "the latest record" then gave different fingerprints on such a file | Three more items in "what must always hold"; a loaded state is checked against all of them | 03 §5; 05 §1 |
| B-3 | note | Same as A-6 (unmarked products, no upper bound on the drip length) | See A-6 | |
| B-4 | note | A block with time `2^64 - 1` is valid and can have no child; the builder rule "computed without overflow" had no result there | Stated that node policy covers it; no chain rule added | 04 §3; 07 §3 |
| B-5 | note | Same as A-3 (`COIN` and `MAX_SUPPLY` at least 1) | See A-3 | |

Advisor B (testing): wrote its own reference from the text before reading the library, then ran
both side by side: about 21,800 blocks on three parameter sets (9,700 with short periods, 6,000
with extreme ones, 3,000 at the real goosecoin-3-test values), 116 targeted bad blocks, 43,000
damaged inputs and 11 hand-built edge states. No difference in any balance, list or
fingerprint; no coins created or lost; no crash, hang or change to the state on a refused block.
Its one serious finding is in the library's RandomX wrapper, not in the rules: it leaked 256 MB
at every change of the RandomX key and kept two keys where 07 §5 says three. That was fixed
before the library was merged: it keeps the three most recently used keys and frees the data of
a fourth. Measured by the lead after the fix: memory stays at 792 to 794 MB over 12 key changes
and over rotations of three and of four keys, and goes back to 18 MB when everything is
released (before: 277 MB growing to 1,818 MB over 7 key changes). Not reached by either advisor:
the end of a vault hold and of a vault drip at the real periods (covered at shortened periods
only), RandomX known answers, and everything in 07.

The other code findings are fixed too: the size check has its own outcome class, the hash caches
are kept per network, the start-up checks follow the list of 06 §1 item by item, and tests were
added for each numbered item of 03 §5 and for the cases the advisors found untested. The library
was merged into the working branch at 340 tests (run by the lead: 340 passed), with the
worst-case block at 4.8 to 6.0 seconds (builder's measurement, unchanged from before the fixes).
Three small notes from that work went into the text: which numbers "the table" covers and the
real lower bound on `EPOCH_BLOCKS` (06 §1). One is left for the node: 07 §5 names the epochs
around the tip, and the library, which does not know the tip, keeps the three most recently used.

After review 2 the builder brought the library up to this text (rows B1-13 to B1-16 came out of
that work): 252 tests pass, repeated by the lead, and the worst-case block takes 4.7 to 5.9
seconds (builder's measurement, ISSUES L1).

Status of every row in this file: fixed in the text. A row is closed only when a test covers it;
test ids are assigned in work package 1.3.

Not checked by review 1, and still owed before gate G0: speed of signature checks and of RandomX
in the Python node; worst-case blocks at full size (1,024 members, 80 sends); the pool and bridge
code; forks and selfish mining in the time simulations; reason codes by running code; the first
draft of this log's own fixes (review 2); the payout effect of the rules added after the economics
review (S3, N1, N2), by running code.

Still owed before gate G0 after review 2: the Python rules library brought up to this text and
reviewed by two advisors against it; the speed test repeated on the final text and on the pool's
machine; the test vectors (work package 1.3); the Python node around the library (network,
storage, pool mode); the pool and bridge code; a last review of the fixes above.

## Revision 3, 2026-11-30: review 3

Revision 3 writes g's decisions of 2026-11-30 into the text (ISSUES K1, S1, G1, O5): files 08
and 09 are new, and files 01 to 07 were changed to fit them. All three advisors of review 3
have reported (below). g then decided five points the review had raised, at 06:56 and 07:07
UTC, and the text was changed again (L3-9 to L3-14, at the end of this section). That last
change was read by two advisors in review 3b (next section). No code implements revision 3,
and its payouts have been measured only in the third advisor's model.
The reviews above are of revisions 1 and 2. Their findings about self-reported credit, links
and labels (among them SEC-B1, SEC-B2 and the rows that name `MAX_CREDIT`, `MAX_LINKS` or
`E_SUBJECT`) refer to text that revision 3 removed.

Problems the lead found in its own draft of files 08 and 09 while fitting the other files to
them, fixed before any review:

| id | finding | resolution | where |
|---|---|---|---|
| L3-1 | A claim that bars its target would have sent held coins back to the vault with the amount left after this block, although a claim runs before this block's vault drip. One block's drip of each tranche would have been lost | `unpaid(t, x)` is defined once; a claim uses `unpaid(t, h - 1)`, the blacklist step uses `unpaid(t, h)` | 03 §4.10, 09 §4.3 |
| L3-2 | A claim from an address that is not barred to one that is would have left a barred address with held tranches | The flag of the target is the flag of either side, and a barred target's held coins go back to the vault | 09 §4.3 |
| L3-3 | Two confirms of one snapshot could name the same address for two science users | Refused (`E_SNAP_CONFIRM`) | 08 §4.2 |
| L3-4 | A bind or snapshot with an unknown `ver` was a framing failure, the only place where framing depended on a byte inside a record | It is a content failure; under `sci_version` 1 the layouts are fixed | 01 §8, 08 §4.1 |
| L3-5 | An old address that held nothing but had a key on record would have been carried as an empty leaf | Only addresses that hold something are carried | 09 §3, §6 |

Changes made while review 3 was running, on g's decision and on the other threads' checks. The
advisors were told of each:

| id | change | why | where |
|---|---|---|---|
| L3-6 | A snapshot names the height it was built on and can be included for `SNAP_AGE_BLOCKS` blocks; the code in the Kessler name is 16 characters; totals are read as decimal text; files are fetched only when complete | The science work's check of file 08 against its fetcher design. Eight characters could be forged by search | 08 §3.2, §4.2, §9; 06 §1 |
| L3-7 | Credit is booked for pay only in blocks the user's address is a member of. The first draft paid every linked account, mining or not | g's decision of 2026-11-30 (ISSUES O5): science pay keeps needing mining, as today | 08 §2, §5, §6, §7; 03 §4.7, §5; 05 §1, §2 |
| L3-8 | "Only while on the team" is a running count of the rises seen between two on-team snapshots, in place of leaving a user out for a whole window when one record showed another team | Same meaning as g approved, exact instead of harsh, and it fits the booking of L3-7 | 08 §2, §5 |

### Review 3, advisor 1: attack the new parts (text of 7728409 and 67cdaef)

Verdict in its words: "Revision 3 cannot be built as written. The new parts are cheap to
attack, and two of the attacks need nothing but a free key." It found no way to forge a
signature, a code or a claim, and no coin error in the claim. Scripts and output:
`rulebook-review-3/sec/` in the project files (`cost.py`, `ed.py`, `statework.py`, `model.py`,
`launch.py`). The lead ran `model.py` again and got the same output.

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| S3-1 | major, blocker for launch | Free binds can fill all 20 places of every block for 13.8 ms of signing per block, and a node's waiting list in 1.55 s. Sign-ups from outside a pool stop | Fixed on g's decision of 06:56 UTC: sign-ups go to the oracles and not on the chain. The bind record, its waiting list and the limit per block are gone (L3-9) | 08 §3, §10; ISSUES O6 |
| S3-2 | major | A claim from a barred old address barred its target and sent the target's held coins to the vault, with no signature from the target's owner. This came from the lead's own fix L3-2 | Fixed: the flag does not move with a claim. Held coins that arrive at a barred target still go to the vault | 09 §4.3, ISSUES C6 |
| S3-3 | major | The bytes of an old bind can be handed in again and pull a user back to an address it has left | Fixed: the oracles confirm nothing while a name holds two codes, and a request names the height it was signed at and is good for about 14 days (L3-9) | 08 §9, §10; ISSUES O6 |
| S3-4 | major | One snapshot with a total that is too high freezes that user for good, because a total may never go down | Fixed on g's decision of 06:56 UTC: a snapshot may lower a total, which adds nothing to the credit that counts (L3-10) | 08 §4.2, §5; ISSUES O3 |
| S3-5 | major | One oracle with a different file hash stalled all snapshots ("each waits and downloads again"); the order of confirms above 256 was not fixed | Fixed: each oracle signs what it built and a snapshot exists once `k` agree; the hash is of the decompressed file; the order is fixed | 08 §3.2, §9 |
| S3-6 | minor | An older snapshot that is still valid, included late, makes the newer one fail, and the oracles waited 2 hours before building again. A one-block reorganisation had the same effect | Fixed on the oracles' side: they build again at once, and they build on a block at least 6 below their tip. The sentence that claimed only a snapshot could do this is corrected. Not taken: a rule that lets a repeated confirm do nothing | 08 §4.2, §9 |
| S3-7 | major | A stolen Kessler password moves an account's pay at the next export, takes the credit not yet booked, and locks the owner out for 7 days | Fixed on g's decision of 06:56 UTC: a move takes 7 days unless the current wallet signs too, and the current wallet can cancel it (L3-11) | 08 §4.2 e, §5, §10; ISSUES O8 |
| S3-8 | minor | A barred user moved its Kessler account to a fresh address after 7 days and was paid again | Fixed: a user whose address is barred cannot be moved | 08 §4.2 e, §9; 03 §4.10 |
| S3-9 | note | A block finder can list 1,023 addresses at no cost, and each is booked. "Needs mining" cannot be enforced | Written down for g. No rule can fix it; it is the same today | ISSUES O5 |
| S3-10 | minor | The team is seen only at exports: leave after one, return before the next, and all credit counts | Accepted; the text now says so | 08 §2, ISSUES S1 |
| S3-11 | major | A stolen admin key could add 12,544 addresses to the state per block by barring addresses nobody uses, and can reset the waiting oracle set for ever | Partly fixed: barring an address that is not in the state does nothing unless a science user pays it. The rest is the open question of the admin key | 03 §4.10, ISSUES A1 |
| S3-12 | minor | The fingerprint of 202,800 waiting binds costs 177 ms per block in Python | Gone with S3-1: there are no waiting binds | 08 §7 |
| S3-13 | minor | The first account with a gain after launch takes everything the pool and the vault piled up: about 95 GOOSE after 480 blocks, against 11.87 for a normal hour | **Open, for g** with the payout numbers | ISSUES O7 |
| S3-14 | minor | One export time from Kessler that lies in the future would keep later snapshots out until real time caught up | Fixed: an oracle refuses a time more than 600 seconds ahead of its clock | 08 §9 |
| S3-15 | note | A goosecoin-2 key on record that is a point of small order can never pass the pinned check | The first-state tool lists such keys | 09 §6 |
| S3-16 | note | Anyone can make a node check claim signatures that fail, about 254 per second per core | A limit on signature checks for offered claims | 07 §4 |

Leads it followed that came to nothing: forging a 16-character code (80 bits; 8 characters would
have been reachable); using a goosecoin-2 signature as a claim (every goosecoin-2 message differs
from the claim message at byte 10); replay across networks; Ed25519 malleability under 09 §4.1;
coin errors in the claim merge and in `unpaid(t, h - 1)`; a user with two addresses or a rise
counted twice.

### Review 3, advisor 2: can two programs disagree (text of 67cdaef)

Verdict in its words: "I found no place where the new byte layouts, the Ed25519 check, the
claim, the oracle-set steps or the tidy-up leave two programs disagreeing. Every byte count in
the text matches my encoder." It wrote its own reference from the text (`ref3.py`), computed one
`CHAIN_ID` for goosecoin-3-test with nothing left to guess, and ran 16 simulations (42,000
blocks, 4,000 payout days: gains with and without the tidy-up differed on 0 days, invariants
failed 0 times). Scripts and output: `rulebook-review-3/ex/` in the project files. The lead ran
`demo_now.py` again and got the same output.

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| X3-1 | blocker | "A member that is now the address of a user" could be read as the address before or after this block's confirms. The two readings give different state roots when a snapshot moves a user in the block (1 to 20 such blocks per simulated run) | Fixed: after the confirms of this block's snapshot have been applied | 08 §5, 03 §4.7 |
| X3-2 | major | The conversion from goosecoin-2 did not cover names that are not addresses but hold locked or held coins, the burn address matched two rows, and capital letters were not ruled out. Two tools could have built different first states | Fixed: a well-formed old address is defined; everything under any other name is folded into its balance first | 09 §6 |
| X3-3 | minor | The state file named no height, though several of the checks on a loaded state need one | Fixed: the file starts with its height; what is checked of item 15 is stated | 05 §1, §6 |
| X3-4 | minor | Oracle rules with no tie-break: two binds of one user in one block, the order of "same user" and "same address", more than 256 confirms, a base height before the first block | Fixed. Its suggestion to use `DAY_BLOCKS` for the grid of base heights was not taken: on the mainnet plan that is 1,440 blocks, more than a snapshot may wait. The 60 is now named as an oracle constant | 08 §9 |
| X3-5 | minor | "At least `k` bits" did not say which set's `k` | Fixed: the `k` of `oracles(h)` | 08 §4.2 d |
| X3-6 | minor | A pointer to 08 §6 for the team rule, which is now in §2 and §5 | Fixed | 06 §1 |
| X3-7 | minor | For a bind or snapshot offered on its own, the height to judge it at was not stated | Fixed: tip height + 1, and the tip's time | 02 §9 |
| X3-8 | note | Carried locked payouts unlock at the base rate, about five times slower than for an owner who was mining all the time, until claimed | Said in the text and listed for g | 09 §1, ISSUES C5, CHANGES 15 |
| X3-9 | note | The amount set aside cannot be worked back from a tranche's size (1,010 sizes below 100,000 come from two amounts) | The conversion says where the amount is read from | 09 §6 |
| X3-10 | note | The conversion depends on goosecoin-2's commit and rule-change heights; before one of them, two lots could share a height | The tool prints the commit and heights; lots of one height are summed | 09 §6 |
| X3-11 | note | The Ed25519 check needed RFC 8032 open beside it for `d`, `B` and the neutral point; goosecoin-2 accepts 6 forged cases that the pinned check refuses | The constants are written out; the tool lists keys that cannot pass | 09 §4.1, §6 |
| X3-12 | note | The sizes named in 06 add up to 479,360, five short of the total given | The five bytes are named | 06 §1 |
| X3-13 | note | "Loses nothing" in 08 §1 against the cap in 08 §6 | 08 §1 and §5 now say "up to the cap of one window" | 08 §1, §5, §6 |
| X3-14 | note | The three test oracle keys are already in ascending order, so a node that forgets to sort still gets the right `CHAIN_ID` | The test vectors carry a set that is not in order | 06 §1 |

### Review 3, advisor 3: who gets paid (text of 7728409 and 67cdaef)

Verdict in its words: "Option 2 as written pays almost what goosecoin-2 pays today when it is
fed the same credit and the same mining", and "the real costs come from timing and the cap."
It built a model of the draft beside today's node code and ran 108 jobs: Kessler's 4-hour
files against windows of 7, 12 and 24 hours, the four mining options in pools of 50 and 500,
saving credit up, team changes, sign-ups, a launch crowd, more than 2,048 users, snapshots
held back, and the carry-over on a 25,000-block goosecoin-2 state. Scripts and output:
`rulebook-review-3/ec/` in the project files. The lead checked its two statements about
today's code in `chain/goosechain.py` and the numbers quoted in this folder against its saved
tables.

It also corrected what g had been told about today's pool: credit is written only in blocks
whose height is a multiple of 10, and the pool's own address is written down as the block's
miner outside the split. A third point, that `Pool.split()` does not cap the split at today's
limit of 100, is true of the copy in this branch only; `main` caps it (623de61).

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| E3-1 | major | With 4-hour files and the 7-hour window, earners at 38, 40 and 45 credit per second lose 3.6%, 7.1% and 4.1% to the cap. One file every 12 hours would cost up to 27% and leave 210 of 504 payout days empty. A 12-hour window loses nothing to the cap up to 40 | Fixed on g's decision of 07:07 UTC: `WINDOW_DAYS` is 12 on the test chain (L3-12) | 06 §1, ISSUES O2 |
| E3-2 | major | In the frozen text every user was listed in every snapshot, oldest record first, so idle users held the places: with 10,000 users high earners got 42% to 45% of their pay | Already fixed in 67cdaef: only users whose total or team changed are listed. Kept | 08 §9 |
| E3-3 | major | More than 2,048 changed users per export: no loss at 3,000 or 5,000 users; at 10,000, earners at 30 to 40 credit per second get 79% to 92% | Written down with the numbers; to decide before about 5,000 users | ISSUES O4 |
| E3-4 | major | Today's code writes the pool's own credit as the block's miner, outside the split: 173.9 GOOSE in 42 days in a pool of 50, with no mining. The draft pays that address nothing | Put to g, who kept the draft (07:07 UTC). An operator mines into its own split | ISSUES O5, 07 §6, CHANGES 16 |
| E3-5 | major | Today's code writes credit only in every 10th block, so small solo miners mostly get no science pay. The draft pays them, and pool members got 8.5% to 35% less in a test with as many solo miners as members. The lead had told g that the rule was "as today" | The lead corrected that to g. g chose booking in every block (07:07 UTC) | ISSUES O5, CHANGES 16 |
| E3-6 | major | The cap and rare booking: once a month at 0.5 credit per second loses about 40%; once a week at 30 to 38 keeps about 5% | Written down for g; goosecoin-2 does the same. No rule change | ISSUES O5, 08 §6 |
| E3-7 | major | A block writer lists a friend at weight 1 in every block: full science pay, 162.5 GOOSE in 42 days, for 2.57 GOOSE. Every option that needs mining has this | Written down for g with the number. No rule can fix it (S3-9) | ISSUES O5 |
| E3-8 | minor | A team change costs 8.3 hours of credit (joining) to 13.9 hours (8 hours away). The strict form of the frozen text cost more | Accepted. The counted form of 67cdaef stays | 08 §2, §5 |
| E3-9 | minor | Sign-up: with the code pasted at once, about 1 hour of pay is lost; each day without the code costs a day | Wallet work: show the code and say so while it is not seen. The oracles' 20-minute wait keeps a sign-up from slipping by one file (L3-14) | 08 §9, §10.4; ISSUES O6 |
| E3-10 | major | 600 sign-ups at launch were confirmed 256 per export, and the first group got 41% to 53% more over 3 days. The order above 256 was not written | The order was written in 2060c41. The limit is 2,048 now (L3-13). The first payout still holds everything saved up: open, for g | 08 §9, ISSUES O7 |
| E3-11 | minor | A bar and a claim of the same old address in one block: the claim runs first and the bar does nothing (253.1 GOOSE in the test) | Written down. Not taken: letting the bar reach the claim's target, which would bring back S3-2. The admin bars the target | 09 §4.3, ISSUES C6 |
| E3-12 | note | Fresh coins claimed into the treasury lose their lots and are never taxed | Written down; only the treasury key can do it | 09 §4.3 |
| E3-13 | note | Locked payouts on an old address unlock in 102 blocks, against 21 for a steady miner | Already in ISSUES C5 (X3-8) | ISSUES C5 |
| E3-14 | note, passes | Conversion and carry-over on a 25,000-block goosecoin-2 state: the carried total equals what was mined (547,981,831,509), and 1,499 blocks show 0 differences | Nothing to do | 09 §6 |
| E3-15 | major | A majority producer that holds snapshots back for 12 of every 14 hours costs high earners 23% to 28% on the 7-hour window and 1.4% to 7% on the 12-hour one | The 12-hour window is in; the numbers are in the text | 04 §5 |
| E3-16 | note | "No mining needed" would pay someone whose CPU is off for 20 days 24% to 92% more than today, and cost miners 8% to 11% | For the record; g chose "needs mining" | ISSUES O5 |
| E3-17 | note, not measured | A bar is on an address, not on a Kessler account | Written down | ISSUES C6 |

Not measured by review 3: the four options, the team rule and the sign-up on the mainnet
plan; a lowered Kessler total; what the oracles do when they disagree; moves of an account;
the real time gap of the cut-over.

### Changes made on g's decisions after review 3 (read by review 3b, next section)

| id | change | why | where |
|---|---|---|---|
| L3-9 | Sign-ups are no longer block records. The science section holds only the snapshot. Gone: the bind, the waiting binds and their fingerprint (`sci-pending`), `MAX_BINDS`, `BIND_PENDING_BLOCKS` and four reason codes. New: one check without the state (`E_SNAP_ADDR`), and the text on the wallet's request, which has an end date, and on what the oracles do with it | g, 06:56 UTC, on S3-1 and S3-3 (ISSUES O6) | 08 §3, §4, §7, §9, §10; 01 §2, §4, §6.2, §8; 02 §5.7, §6.8, §9; 05 §1, §2, §6; 06 §1, §3; 07 §3, §4, §6 |
| L3-10 | A snapshot may lower a total. `E_SNAP_DOWN` is gone. A rise is added to the credit that counts, a fall takes nothing away, and the sum stops at the largest 64-bit number | g, 06:56 UTC, on S3-4 (ISSUES O3) | 08 §2, §4.2, §5, §9; 03 §5 item 10 |
| L3-11 | A move of a linked user waits `REBIND_BLOCKS` blocks unless the address it pays now signed too. Two new fields per user (`move_to`, `move_at`), one new byte per confirm (`how`), and a keep that drops a waiting move | g, 06:56 UTC, on S3-7 (ISSUES O8) | 08 §2 to §5, §7, §9, §10; 03 §5 items 12 and 13 |
| L3-12 | `WINDOW_DAYS` is 12 on the test chain and 7 on the mainnet plan. Booking in every block stays as drafted | g, 07:07 UTC, on E3-1, E3-4 and E3-5 (ISSUES O2, O5) | 06 §1; 08 §6 |
| L3-13 | `MAX_SNAP_CONFIRMS` from 256 to 2,048 | The lead's choice, for g to confirm. With sign-ups off the chain nothing else spreads a launch crowd, and E3-10 measured what groups of 256 do | 06 §1, 08 §8, ISSUES O7 |
| L3-14 | The oracles wait 20 minutes for requests before they build, and a request is good for 20,160 blocks | The lead's choice, oracle behaviour. A request can only be taken once a file shows its code; one request must last through a 7-day wait | 08 §9, §10 |

## Review 3b, 2026-11-30: two advisors on the text changed after review 3 (f063291)

Two advisors read the text of f063291 without seeing each other's work: one to attack the
new rules, one to find places where two programs, or two oracles, could disagree. The
science work, which builds the fetchers, checked 08 §9 and §10 against its design at the
same time. **State: both advisors and the science work have reported: 20 findings and 6
points, all worked in below. The fixes changed three chain rules and most of 08 §9 and §10.
The two advisors then checked the fixes at 17d2490 (last part of this section): 17 of the 20
findings closed and 3 partly, the three chain rules hold, 12 new points, all in 08 §9 and
§10 and all worked in. Both advisors then checked the fixes for those 12 at d49376e. They
hold. The second check brought 7 points from the exactness advisor (D3b-1 to D3b-7) and 6
from the attack advisor (P3b-1 to P3b-6), one of them major; all worked in. The fix for the
major one (P3b-1) worked in the advisor's model. The exactness advisor then read the
wording of the last fixes (P3b-1 to P3b-3) at ac54815: nothing critical or major, 5 points
of wording (F3b-1 to F3b-5), worked in. The lead found a gap in that wording while doing so
(L3d-1: a signer's fixed set had no end) and closed it. The attack advisor attacked the
result at 08e9ae6: the gap was real, critical under one reading, and the 5-minute limit
closes it; 3 smaller points (Q3b-2 to Q3b-4) are worked in with the advisor's own words.
Those last few sentences have been read by nobody but the lead. The three chain rules have
not changed since 17d2490.**

### Review 3b, advisor 1: attack the new rules

Verdict in its words: "The chain-side state machine holds. Across 400 random runs (600
blocks each) no two users ever paid one address and items 10, 12 and 13 of 03 §5 never
broke. The oracle and wallet side (08 §9, §10) is not ready."

It built a model of the chain rules, three oracles and wallets, and ran each attack beside a
control run. The lead read its saved output for every row with evidence. Scripts and output:
`rulebook-review-3b/sec/` in the project files.

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| A3b-1 | blocker | Above 2,048 confirms the places went to the requests with the lowest `made`, and the signer picks `made`. A linked account could also ask for a new address at every export, because a new `how` 0 replaced a waiting move with no limit. About 2,048 attacker accounts took every place at every export: 0 of 600 launch-day sign-ups and 0 of 1,100 later ones were confirmed, and with `MIN_ACCOUNTS` 1 the attacker's was the only paid account. Even with honest `made`, older attacker accounts won on user ID (0 of 500 newcomers) | Fixed two ways. Chain rule: a `how` 0 confirm for a user needs `h >= move_at`, and `move_at` is no longer set back, so one user starts a wait once in `REBIND_BLOCKS` blocks and causes at most three confirms in that time. Oracle rule: places go to keeps, then first links, then moves, then new waits, and within a group to the highest total in the file; `made` plays no part. Run again in the check of the fixes: closed. "Three confirms" was wrong and is four (C3b-3) | 08 §2, §4.2 e, §5, §9 Confirms; 03 §5 item 13; ISSUES O6 |
| A3b-2 | major | A keep could be lost with the wallet online all the time. It was sent once, signed at the wallet's tip, and oracles one block behind refused it, also the copy passed on (the same as X3b-1). And when the move landed one block higher after a tip race, the keep was older than the move, did not count, and a fresh request of the thief completed the same waiting move | Fixed: the wallet signs a new keep at its tip every 5 minutes while the chain shows the move; an oracle sets a record aside that is up to 6 blocks ahead; proposals carry records | 08 §10.3, §10.4, §9 |
| A3b-3 | major | Two Kessler accounts were enough to stop the oracles from ever agreeing: one request sent to each of two oracles just after each had accepted the new file, the copies passed on refused as "code not seen", three different record sets, no snapshot for as long as the requests lived | Fixed by the proposals of L3b-1: a signer adds its own records and sends them back, and the proposer builds again. "Code not seen" records are still not stored (storing them would let anyone fill an oracle's memory); the wallet sends again | 08 §9 Propose, Check and sign |
| A3b-4 | major | Junk that names a real user and its own address passes the cheap filter and costs a signature check. Keeps had no limit at all, and the limit for requests, 20 a second for everyone, could be used up by about 600 kbit/s of junk, so that honest records starved | Fixed: a keep is looked at only for a user with a waiting move; keeps are checked first, in a queue of their own; limits are per sender, never per user ID and never one small budget for all | 08 §10.3 |
| A3b-5 | minor | An oracle set that falls due between `base_height` and the including block makes an honest snapshot fail `E_SNAP_SIG` or `E_SNAP_SIGNERS` (89 cases in the random runs). The text did not name this cause | Fixed: named in both places (the same as L3b-3) | 08 §4.2, §9 Rebuild |
| A3b-6 | minor | Barring the address a waiting move names did nothing if that address was not in the state, and the move completed. If it was in the state the bar took, the move still completed, and the user was then stuck on a barred address | Fixed: such an address can be barred, and nobody is linked or moved to a barred address | 03 §4.10, 08 §4.2 e, §9 Confirms; ISSUES O8, A1 |
| A3b-7 | minor | Three rises near `2^63` with falls between them bring `elig` to `2^64 - 1`, and the account is never booked again | Fixed: one rise counts for at most `CAP_MILLI`. No payout changes (the argument is in 08 §5) | 08 §2, §5; ISSUES O3 |
| A3b-8 | minor | "Nothing that costs nothing can be put on the chain by a stranger" was wrong: Kessler accounts become users for good, up to 2,048 per snapshot | Wording corrected. The growth itself is open, for g | 08 §8, ISSUES O6 |
| A3b-9 | note | A wallet cancels every move it did not ask for, also its own owner's move from a second wallet | Written down. The old wallet can be told the new address beforehand, and the new wallet warns before it sends | 08 §10.4, ISSUES O8 |

Leads it followed that came to nothing: two users paying one address; a swap or a freed
address reused inside one snapshot; a request for someone else's address or user ID; old
requests, keeps and agreements handed in again; the same record on another chain; a forged
16-character code; two Kessler names with one code; a move completing while the oracles hold
a valid keep.

Not checked by this advisor: the real cost of an ML-DSA check; what Kessler's server does
(whether accounts with no credit are in the file, what an account costs to make, how names
are escaped); real network timing between oracles; reorganisations deeper than 4 blocks; how
much more a thief takes with the 12-hour window.

### Review 3b, advisor 2: can two programs disagree

Verdict in its words: "For the node rules, two careful programmers who read only this text
should build programs that agree on every block, reason code, state fingerprint and byte.
There is one exception: the saturating add in 08 §5 does not state its width", and "The
oracle rules in 08 §9 and §10 are not yet exact."

It wrote its own encoder and reference for file 08 and ran: the sizes (60 and 127,964 bytes,
largest body 470,521, request 3,779 or 7,511, keep record 3,778, 32 numbers in
`PARAMS_HASH`: all as the text says); a table of all 156 combinations for check e and step
C7 (each has one outcome, 27 are valid, each valid one has one effect); and 23 simulation
runs of 135,000 blocks and 11,249 payout days with every kind of confirm, 197,464 falls of a
total and 120 users at the top of the range: 0 invariant failures, 0 days on which the
tidy-up changed a gain, 0 blocks whose fingerprint depended on the order of applying. The
lead read its saved output for X3b-1, X3b-2, X3b-3 and X3b-5 and checked X3b-9 to X3b-11 in
the text. Scripts and output: `rulebook-review-3b/ex/` in the project files.

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| X3b-1 | major | A keep record could be lost for good. An oracle refused a record whose `made` was above its own tip, a wallet sent a keep once, and an oracle passed a record on once. With two oracles one block behind the wallet, one oracle held the keep and two never did; the two matched each other, signed nothing for 7 days and then signed the thief's move | Fixed three ways. The wallet sends its keep again every 5 minutes while the chain shows the move. An oracle sets a record aside whose `made` is up to 6 blocks ahead and takes it when its tip gets there. And the oracles no longer build alone: a proposer sends the records behind its snapshot, a signer adds its own, and neither signs a build that the other's records contradict | 08 §9 Propose, Check and sign; §10.3; §10.4 |
| X3b-2 | minor | Two honest oracles could hold different requests with nothing to bring them together: a record arriving between two builds, and a request deleted by one oracle's tip while another still used it for its `base_height` | Fixed. Records travel with a proposal and with the answer to it. A request is deleted only when no build can use it any more (`made + REQUEST_LIFE_BLOCKS + SNAP_AGE_BLOCKS` below the tip) | 08 §9, §10.3 |
| X3b-3 | minor | `elig + rise` cut at `2^64 - 1` needs 65 bits and the text did not say so. A program that adds in 64 bits gets another `elig` and another fingerprint (shown with two roots) | Fixed: the width is stated in the rule and under it | 08 §5 |
| X3b-4 | minor | "No other `goose:` code" was not defined: any `goose:` text or only the bracketed form, the same code twice, upper case, XML entities. Also no rule for a total that is not a plain decimal number or is too large for the block rules | Fixed: one pattern, exactly one match, on the name after the XML is parsed; and a rule for who is in the file at all | 08 §9 The code, Who is in the file |
| X3b-5 | minor | `base_height` "not below `GENESIS_HEIGHT`" had two readings while no multiple of 60 lies between the first block and 6 below the tip | Fixed: no snapshot is built until there is one | 08 §9 State used |
| X3b-6 | note | "More than 7 days old" in the wallet rule would read as payout days on the test chain. And an agreed move does not happen at the next export while the link is less than `REBIND_BLOCKS` old | Fixed: 10,080 blocks; the condition is written | 08 §10.4 |
| X3b-7 | note | "A valid agreement" in the choice between two requests was not defined | Fixed: `agreed` is 1 (its signature was checked when the request was taken) | 08 §10.3 |
| X3b-8 | note | "A block changes at most ... user hashes" is false on a payout day, when the tidy-up can shorten any user's bookings | Fixed | 08 §7 |
| X3b-9 | note | 02 §1 let checks "2.4 to 5.5" run before the parent is checked; 5.6 and 5.7 need no state either | Fixed: 2.4 to 5.7 | 02 §1 |
| X3b-10 | note | A node's choice of one waiting snapshot had no tie-break, and two valid snapshots of one export are possible | Fixed: latest export, then highest `base_height`, then first seen | 07 §4, 06 §1 |
| X3b-11 | note | Three wrong pointers: ISSUES S1 to 08 §6 for the team rule; 04 §5 to ISSUES O2 for numbers that are in E3-15; CHANGES said a request runs out 14 days after the code is missing | Fixed | ISSUES S1, 04 §5, CHANGES §3 |

Not checked by this advisor: the ML-DSA signatures themselves; the steps that are not about
science; Kessler's real file format; the withholding numbers of 04 §5.

### Review 3b: the science work's check of 08 §9 and §10

| id | point | resolution | where |
|---|---|---|---|
| T3b-1 | Oracles that build alone start their wait at different times, can land on either side of a multiple of 60 and hold different records; the retry after 10 minutes may never meet. Proposed: one proposer per export in turn, the others check and sign its bytes | Taken, with one change: a signer builds from the proposer's records **and its own**, and answers with its own records when the builds differ. Without that, a proposer could leave out a keep record and get a move signed. Two snapshots of one export can both be signed; the chain takes one | 08 §9 Propose, Check and sign, Finished |
| T3b-2 | Start the 20-minute wait at the file's `Last-Modified` time and look for a new file every 2 minutes; tell new users a link takes up to about 4.5 hours | Taken | 08 §9 Fetch, Wait for requests; §10.4 |
| T3b-3 | Passing records on: once, by hash, limited per sender, no login | Taken | 08 §10.3 |
| T3b-4 | Parse the XML first; "no other code" must mean no other match of the bracketed pattern, or a name such as `goose:fan` can never link | Taken (with X3b-4) | 08 §9 The code |
| T3b-5 | The archive is about half a gigabyte a year: release files or a branch of its own, not the main branch | Taken. The size is the science work's estimate | 08 §9 Publish, ISSUES O6 |
| T3b-6 | Every request is public in the archive, so anyone can match a GOOSE address to a Kessler name | Written down for g | 08 §9 Publish, §10.4; ISSUES O6; CHANGES §3 |
| T3b-7 | Asked by the lead after A3b-1, answered from Kessler's files of 2026-11-30 (export of 05:45 UTC): no account without credit is listed (544 users, the lowest total 122.9); an account needs no email check and no captcha, only a public invite code; all 544 totals are plain decimals with six places and no exponent | Written down. A made-up account costs one validated task. The reading rule for totals fits the real file. A new account's link waits for its first validated task, and the wallet says so | 08 §8, §9, §10.4; ISSUES O6 |
| T3b-8 | The science work read the fixes of 17d2490 for 08 §9 and §10 and found that they fit its fetcher design, the proposals with the signer's own records included | Nothing to do | |

### Changes the lead made while fixing review 3b (not reviewed yet)

| id | change | why | where |
|---|---|---|---|
| L3b-1 | The oracles agree by proposal and check, in turns of 5 minutes, in place of building alone | X3b-1, X3b-2, T3b-1 | 08 §9 |
| L3b-2 | A proposal and its answer carry every record for the user IDs on which two builds differ, in both directions | A record can decide a build without standing behind a confirm (a keep that holds a request back; that rule is gone since C3b-1, a newer request that has to wait is the case that is left); sending only the records behind confirms would leave two honest oracles disagreeing for a whole turn | 08 §9 Check and sign |
| L3b-3 | A change of the oracle set is in the list of things that make a signed snapshot stop passing | It was missing; the `signers` bits are positions in the set of the including block | 08 §4.2, §9 Rebuild |
| L3b-4 | `move_at` is never set back. It is the end of a waiting move's wait and, for every user, the first height at which another wait can start. Check e asks `h >= move_at` for every `how` 0 confirm of an existing user | A3b-1. No new field and no new byte: the limit reuses the field that was there | 08 §2, §4.2 e, §5; 03 §5 item 13 |
| L3b-5 | Nobody is linked or moved to a blacklisted address (`E_SNAP_CONFIRM`), and the address a waiting move names can be barred before it has held anything | A3b-6 | 08 §4.2 e; 03 §4.10 |
| L3b-6 | One rise of a total counts for at most `CAP_MILLI` | A3b-7 | 08 §5 |
| L3b-7 | Above the limit, confirms are ranked by kind and then by the total in the file | A3b-1. The lead's choice in place of the advisor's "lowest user ID": old accounts can be kept in store, credit has to be earned | 08 §9 Confirms |
| L3b-8 | A cost for the owner, accepted: after a cancel, the next wait can start only 7 days after the cancelled one started. The owner's own unagreed move from a second wallet is cancelled by the first wallet like a thief's | Follows from L3b-4 and A3b-9. Without the limit after a cancel, 4,096 accounts that start and cancel in turn would fill every snapshot with keeps, which rank first (the lead's reasoning, not run) | 08 §10.4, ISSUES O8 |

### Review 3b, check of the fixes (17d2490)

The same two advisors read the fixes at 17d2490, again without seeing each other's work, and
ran their models and attacks again on the new text. The lead read the saved output for every
row that quotes it. Scripts and output: `rulebook-review-3b/ex/confirm/` and
`rulebook-review-3b/sec/confirm/` in the project files.

What holds:

- Exactness advisor: "The node rules at 17d2490 are still exact." A table of all 357 cases
  of check e and step C7, with barred targets and the new meaning of `move_at`: "valid
  cases: 27 of 357 ; every valid case leaves items 10-14 true". 25 simulation runs with
  126,000 blocks, 12,000 payout days, 50,329 snapshots, 27,325 confirms and 3,322 bars on
  waiting targets: "inv_fail: 0", "gain_tidy_differs: 0", "order_diff: 0".
- The per-rise cap changes no payout (L3b-6), measured by both. Exactness advisor: in the 20
  runs with ordinary totals no payout day differs; in the 5 with huge totals 2,206 differ,
  and in every one a user is stuck at `2^64 - 1` without the cap
  ("gain_cap_differs_no_saturation: 0"). Attack advisor, 300 random chains: "payout days
  compared: 29700; rises above CAP_MILLI on the team: 44904", 0 days with different gains.
- Attack advisor: "All nine findings are fixed as found, and every old attack fails on a
  model of 17d2490." With 600 users at launch and 100 newcomers at each of 8 exports, the
  control run, 2,048 attacker accounts with an early or a late `made`, and 4,096 accounts
  that start and cancel in turn all end with "newcomers linked: 800 of 800". With a wallet
  that signs a new keep every 5 minutes the owner keeps the account in every mode ("h=980
  confirm (7, 'own', 2)"); a wallet that sends one keep still loses after a reorganisation,
  so the resend is what carries that fix. 400 random runs of 600 blocks on the new rules:
  "invariant failures: 0".

Status of the 20 findings of review 3b: X3b-1, X3b-3 and X3b-5 to X3b-11 closed; X3b-2 and
X3b-4 partly (what is left is C3b-1, C3b-2 and C3b-5). A3b-1 to A3b-3 and A3b-5 to A3b-9
closed; A3b-4 partly (what is left is N3b-4).

New findings of the exactness advisor:

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| C3b-1 | major | A keep record held back every request that was not newer than itself, also after the move it had answered was gone. But an oracle takes a keep record only for a user with a waiting move. An oracle that had been down, or was new in the set, could therefore never take it. From day 7 to day 14 it built the old request as a new wait, and the oracle that held the keep refused that: "P hands in keep made 20011: refused: no waiting move at tip", "no agreement after 6 rounds". Under one reading of the text, with the third oracle down, no snapshot at all | Fixed by taking the rule out, not by the advisor's smaller fix (let such a keep record travel without the test). A keep record now only cancels a waiting move. After a keep the chain allows no new wait before `move_at`; from then on the old request starts one, which a newly signed request did in any case. A build tests every record again, against `B` and the file of the export, so it does not matter when or from whom an oracle got it. Held records are written to disk and survive a restart | 08 §9 Confirms, The records of a build; §10.3; §10.4; ISSUES O6, O8 |
| C3b-2 | minor | The loop of answer and new proposal had no end and no pace, and a record set aside on one side came back in every answer | Fixed: the proposer builds again on an answer and when its tip moves, and sends a proposal only when its bytes are new; a signer answers a proposal once | 08 §9 Propose, Check and sign |
| C3b-3 | minor | "At most three confirms in `REBIND_BLOCKS` blocks" is false for a window that slides: keep, agreed move, new wait and keep are four ("most confirms in R consecutive blocks: 4") | Wording fixed: at most four in any `REBIND_BLOCKS` blocks in a row, three on average | 08 §4.2, §8; ISSUES O6 |
| C3b-4 | minor | "The highest total in the file" did not say whether totals are compared as written or in thousandths | Fixed: in thousandths, as an entry reads them | 08 §9 Confirms |
| C3b-5 | minor | "Who is in the file" left open: `007` against `7`, a missing `total_credit`, a total of `.` or of nothing, two `name` elements | Fixed: IDs are compared as numbers; exactly one `id`, one `name` and one `total_credit`; a total is digits, then at most one point and digits. The lead ran the new rule on Kessler's file as downloaded on 2026-11-30: "user elements: 544 | in the file by the rule of 08 section 9: 544 | failures: {}" (`rulebook-review-3b/lead/`) | 08 §9 Who is in the file |
| C3b-6 | note | It was not said that a record that is set aside takes no part in a build or an answer | Said | 08 §9, §10.3 |
| C3b-7 | note | Two wordings in 08 §5: "the one place that needs more than 64 bits" (the `total` of §6 has 128), and "hundreds of millions of snapshots" (more than 10 billion on the test chain, about 760 million with the mainnet cap) | Fixed | 08 §5 |

New findings of the attack advisor:

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| N3b-1 | major | Entry places went to the lowest `at` first, and a user never listed has `at` 0. 2,048 new accounts at every export took every place: "entries for existing honest users=0" at every export, and "payout day 1200: accounts with a gain=0", where it was 600 before | Fixed, but not with the advisor's order (listed users, then users never listed, then new ones). That order lets about 2,048 linked accounts that change team at every export, which is free at Kessler, keep every new account from ever being listed (the lead's reasoning, not run). In the text now: one line for all, the longest wait first, counted from `at` or, for a user never listed, from `since`; users the snapshot creates come last. Not run yet | 08 §8, §9 Entries; ISSUES O4 |
| N3b-2 | major | Only the proposer handed a finished snapshot to nodes, and a rebuild started the turns again at 0. A dishonest oracle with turn 0 got one honest signature, kept the snapshot to itself and proposed again each time it ran out: "(841, 'expired; turns start again')", then "(841, 'turn', 0, 'O2', 'finished')". That export never got in, and that is one export in three. The text said such an oracle costs 5 minutes | Fixed both ways. Every oracle that holds `k` signatures hands the snapshot in; in the advisor's run with that (`withhold_fwd`) it is included at once. And the turns of an export are never counted again from 0 | 08 §9 Propose, Finished, Rebuild |
| N3b-3 | minor | The claim under "Finished" covered a dishonest proposer, not a dishonest signer. Such a signer can complete an honest proposer's snapshot that lacks a record only the third oracle holds (reasoning, not run) | The claim is now a list of what one oracle can do, with this in it | 08 §9 Finished |
| N3b-4 | minor | "Per sender" was not defined, and with no login one IPv6 /64 is an endless number of senders. A thief can fill the keep queue with junk for the one user whose move is waiting (reasoning, not run) | Fixed: a sender is one IPv4 address or one IPv6 /48, and each queue is served in turns over senders, a sender's newest record first. How many senders someone can rent is not bounded | 08 §10.3; 06 §1; ISSUES O6 |
| N3b-5 | note | The list of what can break a signed snapshot did not name a bar on the address of a first link ("E_SNAP_CONFIRM:bar on a first-link target: 75") | Added | 08 §4.2 |

What the attack advisor's runs say an attacker needs now. To make newcomers miss one export:
about 2,048 linked accounts that each started a move earlier and all send their keep at the
same export ("export 6: confirms=2048 {'att-keep': 2048} | newcomers ... linked=0/100", and
100 of 100 plus the 100 delayed ones at the next export); with 2,000 accounts, 48 of 100 get
in. To keep newcomers out for as long as it lasts: 2,048 new accounts at every export, each
with more credit than the newcomers ("newcomers linked: 100 of 800"). Both are in ISSUES O6.

Changes the lead made while fixing these (not reviewed yet):

| id | change | why | where |
|---|---|---|---|
| L3c-1 | `base_height` is never below the newest block with a snapshot or a blacklist entry | Found while fixing C3b-1 and N3b-2. A snapshot built on a state older than such a block can fail check e in the block that takes it, and the "new `base_height`" of a rebuild could be the old one, so that the new snapshot failed in the same way | 08 §9 State used, Propose, Rebuild; 06 §1 |
| L3c-2 | A proposal names the hash of block `B`, and a signer on another chain waits | With C3b-2. Such a signer would otherwise answer with nearly every user ID | 08 §9 Propose, Check and sign |
| L3c-3 | A build tests each record itself (layout, signatures, the file of the export, the state after `B`) and no longer relies on the tests made when the record was handed in | With C3b-1. Those tests look at an oracle's tip and newest file at another moment. It also means a proposer cannot push a signer's good record aside with a newer one that does not count | 08 §9 The records of a build |
| L3c-4 | A keep record is deleted when its user no longer pays its address | An oracle holds one keep record per user ID, the newest. One signed by an address the user used to pay must not stand in the way of one from the address it pays now | 08 §10.3 |
| L3c-5 | Each signer sends its signature to all oracles. Proposals and answers are taken only from oracles of the list; how they know each other on the wire is not written | With N3b-2 | 08 §9 Check and sign, Finished |

Not checked by either advisor in this pass: the cost of ML-DSA; Kessler's real behaviour;
network timing between real oracle programs; the turns when the oracle set changes in the
middle of an export; reorganisations deeper than 4 blocks; how much pay N3b-1 and N3b-2
would have cost; a start-and-cancel attack at full scale, about 86,000 accounts.

### Review 3b, second check of the fixes (d49376e): the exactness advisor

Verdict in its words: "The fixes hold up. C-1 is closed: the protocol cases I ran either
sign or end in a defined wait." It ran its protocol model on the new text
(`rulebook-review-3b/ex/confirm2/`): the old keep that only one side holds now signs both
ways ("S holds it: minute 0: SIGNED", "P holds it: minute 0: SIGNED"); so do an oracle that
restarted with no records, a record above the proposer's tip ("minute 2: SIGNED"), and a
keep signed by an address the user no longer pays. A signer with another block at
`base_height` waits until the turn ends, as the text says. C3b-1, C3b-3, C3b-4, C3b-6 and
C3b-7 closed; C3b-2 and C3b-5 partly (D3b-1, D3b-5). By its reasoning, not run: the entry
order is a total order with one result; "The records of a build" is exact and settles the
two readings; none of L3c-1 to L3c-5 can make two honest oracles disagree.

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| D3b-1 | minor | The proposer holds a newer request that has to wait, the signer an older agreed one. The signer answers with its record, the proposer's build does not change, and under "proposes again each time the bytes are new" it sent nothing. The signer never got the proposer's record and the turn ended unsigned: "P's build is unchanged; P sends nothing until its tip moves", "turn over, NOT signed". A delay, not a split | Fixed: after an answer the proposer always sends a proposal back, with every record it has for the user IDs named, also when its own bytes have not changed. Each record goes to an oracle once in a turn, so the exchange ends | 08 §9 Propose, Check and sign |
| D3b-2 | note | The new rule for `base_height` (L3c-1) holds the next snapshot back by up to about 66 blocks after every blacklist entry (reasoning) | Written down as the price of the rule. Only the admin makes blacklist entries | 08 §9 State used |
| D3b-3 | note | The wait of a signer whose chain has another block at `base_height` had no stated end | Added: until the turn ends | 08 §9 Check and sign |
| D3b-4 | note | One more chain outcome that differs from 17d2490 after C3b-1: an older request that the paying wallet had agreed to, and that a later keep used to hold back, now gives a move with `how` 1 (reasoning). The paying wallet signed it | Noted here. No change | |
| D3b-5 | minor | "Who is in the file" did not say what the text of an element is (an element inside a field, CDATA, comments), whether `user` elements must be children of the top element, or what a file that does not parse means | Fixed: all three said. The real file has none of these cases | 08 §9 Who is in the file |

The advisor then ran the fix for D3b-1 at 1d9ff13 (`rulebook-review-3b/ex/confirm3/`): its
case now signs ("11c ... minute 0: SIGNED []"), every other case signs or ends in the
defined wait, and no case ran into the model's loop guard. D3b-1 and D3b-5 closed. Two more
points:

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| D3b-6 | minor | "The records sent" could be read as the records of this proposal only. With "a record is sent once", a record from an earlier proposal of the turn then dropped out of the signer's build, and the turn ended unsigned with no record above either tip: "[per] ... turn over, NOT signed" against "[turn] ... minute 0: SIGNED" | Fixed: every record the proposer has sent in this turn, with any proposal, stays in the signer's builds; the same for records from answers | 08 §9 The records of a build, Check and sign |
| D3b-7 | minor | "With entities decoded" did not say which. Entities from a document type declaration are expanded by some XML readers and not by others; a processing instruction inside a field was not covered (reasoning, not run) | Fixed: a file with a document type declaration is not used, only XML's own five entities and numbered references are decoded, and a field with a processing instruction inside has no text. Kessler's file has neither | 08 §9 Who is in the file |

Not checked by this advisor: the 544-user file again; a new base inside a turn; more than
two oracles; a new chain simulation at d49376e (the chain rules did not change).

### Review 3b, second check of the fixes (d49376e): the attack advisor

Verdict in its words: "d49376e closes N-1, N-2, N-3 and N-5, and N-4 is partly closed. The
C3b-1 keep fix holds: I found no case where the owner is worse off than at 17d2490. Keep the
new entry order. Of the three orders I ran, it is the only one under which nobody is shut
out for good". Scripts and output: `rulebook-review-3b/sec/confirm2/`. The lead read the
saved output for every row that quotes it.

- N3b-1, the entry order, run three ways. First-link flood on the order in the text:
  "entries for existing honest users=600" up to export 7. 2,048 accounts that change team at
  every export: with the advisor's own order "newcomers linked but never listed by the end:
  780" of 800, with the order in the text 40 (those of the last two exports). A third order,
  accounts whose credit rose first, also ends with 780 never listed once the attacker's
  accounts earn 1 credit per export.
- N3b-2: with every signer handing the snapshot in, the withheld one is included in the same
  block as in the control run ("(10340, 'included', 10320, ...)"); a silent proposer costs
  its own turn.
- C3b-1: the keep runs give the same output as at 17d2490 in every mode ("payout days with a
  gain, by address: {'own': 350}"). A thief who hands in one request and leaves gets a
  second wait by itself, which cannot complete because the request runs out.
- "The records of a build": none of 9 junk records changed a build (bad signature, `made`
  above the tip, an old address, the wrong code, an agreement that does not verify, a user
  not in the file, an old keep).

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| P3b-1 | major | A signer signs only if its build from all the records it holds equals the proposal. Wallets of accounts that are really linked, for at least 7 days, keep sending newly signed requests, in turn with and without the old wallet's signature; each one changes that account's confirm. If one arrives between a proposal and its check, the round ends in an answer. With 150 accounts in the advisor's model of rounds, one export never got in and 360 turns ended "still changing after 50 rounds". Its estimate for real delays of 0.2 to 1 second: about 480 to 2,400 accounts. No dishonest oracle is needed, and this was there since the oracles first agreed by proposal | Fixed as proposed: for one turn an oracle builds from one fixed set of records, a proposer from those it held when its turn began, a signer from those it held when the first proposal of the turn reached it; later records wait for the next turn. A proposal names its turn. The advisor's run with the freeze: every export included 20 blocks after its file, "finished in 1 rounds" | 08 §9 The records of a build, Propose; 06 §1; ISSUES O6 |
| P3b-2 | minor | L3c-1 counted every block with a blacklist entry, also an entry that does nothing and a restore. One admin entry in every hour stopped every snapshot ("MODE hourly ... exports included ...: []"); one badly timed entry delayed an export by 47 blocks. Only the admin can do it. And "the oracles build a new one at once" in 08 §4.2 was no longer true | Fixed: only a snapshot or a bar that took effect counts. §4.2 reworded. The cost that is left is written down | 08 §4.2, §9 State used; 06 §1 |
| P3b-3 | note | A signer did not check that floor, so a dishonest proposer could get a snapshot signed on an older `base_height` ("BAD on base 10320 (honest 10380): finished in 1 rounds"). It costs that proposer's own turn | The signer checks it (item 3) | 08 §9 Check and sign |
| P3b-4 | minor | The order of entries shuts nobody out, but with many made-up accounts everyone waits longer, and a long wait costs pay through the cap. Team changers: 4,096 give waits of up to 480 blocks, 8,192 up to 960. 2,048 new accounts at every export for 120 exports: longest wait 3,120 blocks, and of earned credit 99.6% counts at 10 credit per second, 90% at 15, 79% at 20, 62% at 30, 51% at 40 | No fix inside the order. Written into ISSUES O4 with the numbers; it is the open point of O6 for g | ISSUES O4, O6 |
| P3b-5 | note | A dishonest proposer chooses which signer gets its proposal, and so can leave out a record that only the third oracle holds | Added to the list of what one oracle can do | 08 §9 Finished |
| P3b-6 | note | A flood of first links with more credit than the waiting newcomers still keeps their links out ("newcomers linked: 100 of 800") | Known, ISSUES O6. For g | |

N3b-1, N3b-2, N3b-3 and N3b-5 closed; N3b-4 partly: the cost of a signature check and the
number of senders someone can rent are still open, as the text says.

Not checked by this advisor: real network timing, on which the size of P3b-1 depends; the
fixed set of records under a change of the oracle set, under reorganisations, and when more
than `MAX_SNAP_CONFIRMS` ask; how deep reorganisations move the floor of `base_height`; the
cost of ML-DSA.

### Review 3b, third check (ac54815): the exactness advisor reads the fix for P3b-1

Nobody but the lead had read the wording that fixed P3b-1 to P3b-3, so the exactness advisor
read it once. Its verdict: nothing critical or major. In its model every case ends with a
signed snapshot under every reading of the fixed set it could think of: its earlier cases
11, 11c and D3b-6, a signer that fixes its set later than the proposer, and a stream of
newly signed requests handed to both oracles before every check ("[copy/fixed] -> minute 0:
SIGNED [] after 2 checks"; "SIGNED [(1, '08', 1)] after 1 checks"; no run hit its guard
"LOOP did not end"). The readings differed in how many rounds a turn takes, never in what
was signed. Material: kept with the review notes.

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| F3b-1 | minor | "The records it held when ..." could be a copy taken at that moment, or the records of that moment that are still held now. The readings differ when §10.3 replaces or deletes a record during the turn ("P proposes [(1, '08', 1)]" against "P proposes []"; both end in "SIGNED [(1, '08', 0)] after 2 checks") | It is a copy; a replaced or deleted record stays in it | 08 §9 The records of a build |
| F3b-2 | minor | "Every record it holds" in an answer and in the proposal back: all held records, or the fixed set and what was sent in the turn. All four combinations signed; the longest took 3 checks | Named: the records of the turn. Item 5 said "the ones it holds" too and is reworded | 08 §9 Check and sign |
| F3b-3 | minor | The text did not say whether a signer keeps its fixed set by `t` alone or by proposer and `t`, nor what it does with a proposal whose `t` is not that proposer's turn | One copy for each proposer and `t`; a proposal is taken only if `t` is a turn of the key that signed it (item 1), and one that fails item 1 is dropped. The signer does not compare `t` with its own clock | 08 §9 The records of a build, Propose, Check and sign |
| F3b-4 | note | Three moments were not pinned: a restart in the middle of a turn, an oracle that becomes ready in the middle of a turn, and an oracle that proposes while it checks another oracle's proposal | One sentence each | 08 §9 The records of a build |
| F3b-5 | note | "A bar that took effect" is exact against 03 §4.10 (several entries for one address, bar then restore, a bar on a barred address, a bar on an unused address). One loose phrase: "a bar on an address that nobody uses" is narrower than 03; a bar on a plain coin holder counts | "a bar that changes nothing there" | 08 §9 State used |
| F3b-6 | note | Item 3 against "State used": no honest proposal is refused for ever, and only the proposer chooses `base_height`. The one permanent stop is the admin barring every hour (P3b-2) | No change | |
| F3b-7 | note | 06, ISSUES, CHANGES, README and this log do not contradict 08; the rows that still say "blacklist entry" are history | No change | |

One change the lead made while working these in, read by nobody else:

| id | change | why | where |
|---|---|---|---|
| L3d-1 | A signer drops the fixed set of a proposer's turn 5 minutes after it took it | As written at ac54815 the set lasted as long as proposals named the same `t`. A dishonest proposer could name one `t` early and again hours later; the signer's copy would then lack a keep record that reached it in between, and a move could be signed over the owner's cancel. Reasoned by the lead; the attack advisor then confirmed and ran it (next section, Q3b-1) | 08 §9 The records of a build, Finished; ISSUES O8; 06 §1 |

Not checked by this advisor: more than two oracles; a proposer that sends a wrong `t`; a
restart; readiness in the middle of a turn; a reorganisation that moves the floor of
`base_height`; bars, in a model (all of these reasoned only); a stream of more than one
account; real network timing. It read 03 §4.10 and the changed parts of 06, ISSUES, CHANGES,
README and this log, not the full text of 01, 02, 05, 07 or 09.

### Review 3b, third check (08e9ae6): the attack advisor on the life of a signer's set

The lead asked the attack advisor one question, without saying why the 5-minute life had
been added: how old can the records be that an honest signer builds from, and what does
that allow. Its verdict: "The 5-minute life is needed, and it is enough for theft." It ran
a small model on its earlier build rules (copy taken at minute 0, the owner's keep record
arrives at minute X, the signer checks at minute S):

- "C=0 X=3 S=4.9: d49376e live -> [(5, 'own', 2)]; 08e9ae6 (5 min) -> [(5, 'thief', 0)];
  ac54815 (no life) -> [(5, 'thief', 0)]"
- "C=0 X=3 S=5.1: ... 08e9ae6 (5 min) -> copy dropped, new copy at S: [(5, 'own', 2)];
  ac54815 (no life) -> [(5, 'thief', 0)]"
- "C=0 X=200 S=10000: ... 08e9ae6 ... [(5, 'own', 2)]; ac54815 (no life) -> [(5, 'thief',
  0)]"

Material: kept with the review notes.

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| Q3b-1 | critical at ac54815 | A signer's fixed set had no end. A dishonest oracle that works with a thief sends an honest signer a proposal naming some `t` on the day the thief's wait starts; the signer copies its records. A minute later the owner's wallet sends its keep record. Seven days later the dishonest oracle sends the completing proposal with the same `t`; the signer builds from the old copy, finds no keep record and signs. The account moves although the owner was online all week. If the copy were kept per export the window was still the last 3 hours 40 minutes of an export | Closed by L3d-1 at 08e9ae6: a copy is dropped after 5 minutes. The copy now also belongs to one export | 08 §9 The records of a build |
| Q3b-2 | minor | With the limit, a move can still be signed over a keep record that the signer began to hold less than 5 minutes, plus the time of the check, before it signs. The dishonest oracle has to keep a fresh copy alive at the signer by sending a new `t` every 5 minutes. The same window exists with honest oracles only. Before the fixed set it was seconds. It matters only to an owner whose wallet was offline for the whole 7 days | The bound is stated. A stronger rule (a signer refuses a completing move while it holds a keep record that counts) was written down as a choice for G0. **Taken by g on 2026-11-30**: 08 §9 Check and sign; built in the three test fetchers and measured (fetchers/RESULTS.md) | 08 §9; ISSUES O8 |
| Q3b-3 | minor | One oracle can name thousands of valid `t` values within 5 minutes; each was a full copy and each check a full build | One copy for each proposer; a proposal with another export or `t` replaces it. The computing cost is added to the list of what one oracle can do | 08 §9 The records of a build, Finished |
| Q3b-4 | note | "A record can miss a snapshot only if it reached an oracle less than one turn before" was false as written: what counts is when the signer that signed began to hold it. A record can have reached another oracle long before, can wait behind a flood, or can be lost with a disk | Reworded with the true bound | 08 §9 The records of a build, Finished |
| Q3b-5 | note | The limit does not reopen P3b-1: a signer's copy starts at or after the turn's start and lasts 5 minutes, so it outlives an honest proposer's turn; a dishonest signer cannot stretch a turn. Reasoned, not run: its model finishes a turn within one block | No change | |

Not checked by this advisor: network timing, and the timeline of the priming proposals;
proposals for two exports within 5 minutes; an oracle set that changes during a copy;
reorganisations; how much memory a copy takes.

Owed for revision 3 before gate G0: three real oracle programs run against each other on a test
network, with the attack of P3b-1 and a proposer that holds a turn open (Q3b-1); g's decision
on ISSUES O7, g's look at the numbers listed under S1 and at the open point on made-up accounts
in O6; the worst-case block measured on the machine that runs the pool (ISSUES L1); the tool
that builds the first state, run on a copy of goosecoin-2; payouts compared with the real nodes
(work package 1.6). Done since: the Python rules library is at revision 3 and reviewed by two
advisors, and the worst-case block is measured on it (last section of this file).

## Code review of the revision 3 library, 2026-11-30

A builder brought `chain3/` from revision 2 to revision 3 (builder commit 488cb10: science
state, snapshots, confirms, oracle sets, bookings, the payout day, claims, the carried part
of the first state, and `goose3/records.py` for the two records of 08 §10). Tests: 340
before, 497 after, plus 3 long simulations ("497 passed, 3 deselected in 17.10s" and "3
passed, 497 deselected in 237.60s", both run by the lead). Two advisors then reviewed the
code against the text of 007aeb5 without seeing each other's work, as the build plan requires
for every change to the rules engine. Material: kept with the
review notes.

Advisor A (reading, and its own version beside the library): "I found no critical or major
defect. On every point I checked, the code does what the text says, no more and no less."
Its own model, written from the text alone, ran beside the library on 53,100 blocks and
12,358 bad blocks on four parameter sets, from a first state with 12 carried addresses of
every shape; state roots were compared block by block and reason codes for every bad block.
No line of its 61 output files reports a difference; by its report a deliberately broken
model was caught at block 67. Also: 20,000 damaged bodies against its own framer, no
difference ("SUMMARY codecfuzz 1 20000 {'FRAME': 10670, 'OK': 9277, 'CANON': 53}"); the
pinned Ed25519 against the `cryptography` package ("ed25519 vs cryptography: 1500 agree, 0
differ"); by its report, its own `next_target` on 796 targets with no difference (output not
kept); every parameter of 06 against `params.py`.

Advisor B (breaking): "I could not break the code against the text in any reachable way."
129 targeted bad blocks, each with the code the text names, 13 of them with two faults;
109,936 damaged bodies and 9,692 damaged request and keep records with no crash and no
second encoding; 36,000 hostile blocks on 24 parameter sets beside its own model ("rejected
13080, snaps 12419, confirms 1817, entries 112109, claims 192, bars 8935, osets 2165,
payout_days 5850, sci_mismatch 0, gains_mismatch 0, code_mismatch 0"), with the invariants,
a coin count and an untouched input state checked after every block; 50 scenarios of
moves, keeps, caps, limits and claims, 50 as written; 531 Ed25519 edge inputs, 0
differences.

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| LB-1 | minor in practice, critical if reachable | A gap in the text, not in the code. Nothing bounded the release height of a carried tranche. With a first state that held a tranche released later than the claim's height plus `HOLD_BLOCKS`, a claim on a payout day put it in front of that block's set-aside; the list was out of order, the vault drip stopped at it, and coins were lost ("held[A1] = [1000000, 145, 1000000000, 130]"; "coin count 1769402579 vs mined 2561520281, lost 792117702"). Not reachable from goosecoin-2, whose hold is the same 10,080 blocks (checked by the lead in `chain/goosechain.py`), but no rule and no tool check said so | New bound in "what must always hold": no held release above `h + HOLD_BLOCKS`; the first-state tool checks it through 09 §6 item 1; 09 §4.3 says why. The library checks it in `check_state`, with tests | 03 §5 item 12; 09 §4.3 |
| LA-3 | note | A sentence the lead had added an hour before had two readings: what a claim brings drips "as they would have visited it at `L(old)`" (at the base rate) or with the presence of `to`. The library and 09 §4.3 use the second; the readings give different state roots | Reworded | 03 §3.4 |
| LB-2 | note | The cost of a block grows with the number of science users, not with the block: 76 thousandths of a second for one entry at 300,000 users, 1.84 seconds for a payout day. Inside what the text allows; the number of users has no bound (ISSUES O6) | Written into ISSUES L1 and O6. No rule | ISSUES L1, O6 |
| LB-3 | note | The pinned Ed25519 check in plain Python takes 5.6 thousandths of a second; 80 claims cost 0.45 seconds per block | In ISSUES L1 | |
| LB-4 | note | A mixed-order Ed25519 key is accepted, as the text says (only a key with `8 * A` neutral is refused). No attack seen, because the old address or `claim_key` fixes the key | No change | 09 §4.1 |
| LA-1 | minor | No test barred a carried address that is in the state (09 §3: it "MAY be named in a blacklist entry") and checked the result. The code is right (710 such bars in the side-by-side run) | Test added | `chain3/tests` |
| LA-2 | minor | `test_claim_and_bar_in_one_block` barred the claim's target, not `L(old)`, so the sentence of 09 §4.3 on a bar and a claim of the same old address had no test. The code is right (19 such blocks in the side-by-side run) | Test added | `chain3/tests` |

The builder's open questions: Q7, Q8, Q9 and Q10 are answered by the text (three of them by
sentences added at 007aeb5) and both advisors read them the same way as the library. Q2, Q3
and Q6 are choices of the library's interface, not of the rules.

After the review the builder added the check of LB-1 and the tests of LA-1 and LA-2 (builder
commit 8ba8860; "502 passed, 3 deselected in 20.23s" and, by the builder's run, "3 passed,
502 deselected in 274.62s"). That last round changed four lines of the library outside the
tests and was read by the lead, not by the advisors. The library was then merged into the
working branch as a30f845, and the worst-case block was measured on it (ISSUES L1, third
measurement: 7.8 and 6.9 seconds).

Not checked by either advisor: real RandomX; version-change blocks; a block that waits for
its parent, with revision 3 bodies; reorganisations; parameters at mainnet size; the node
policy entry points for single transactions and snapshots (02 §9); the native ML-DSA
library, taken as given; chain work and the choice of the best chain beyond `next_target`.
Advisor B's own model shares its reading of Q8 to Q10 with the library; advisor A's model
reuses the library's body decoder and checked the decoder separately.

## Work package 1.3, first step: the state file layout, 2026-11-30

05 §6 left the exact layout of a state file to this work package. It is written now, before
the builder starts on the test vectors, because the vectors give every first state as such a
file. Written by the lead; no advisor has read it yet. It goes to the advisors with the
vectors.

| what | where |
|---|---|
| The exact layout: a magic, a format number, `NET_ID`, the height, the globals, the science state in the bytes that `ext_root` hashes, every account in the leaf layout with its full lists, then the public keys | 05 §6 |
| Six conditions a node checks before it uses a file. One state at one height has exactly one file | 05 §6 |
| "No science user has ID 0" is now among the things that must always hold. 08 §4.1 already relied on it: an entry for user 0 fails check f because no such user exists. A state that comes from a file could have held one | 03 §5 item 13 |
| Variants of goosecoin-3-test for tests: other values, another first height or time, or a first state from a file. Each has its own `CHAIN_ID` | 06 §1 |
| The constants of goosecoin-3-test (`PARAMS_HASH`, the root of the first state, `CHAIN_ID`), taken from the library at a30f845 | 06 §2 |

No rule on blocks changed. The library does not yet check the new sentence of item 13 and
has no reader or writer for the file; both are part of the builder's task.

### The state file text read by an advisor (7085349)

The advisor that had compared the library with the rulebook read the new text and wrote its
own reader and writer from it. Nothing critical. By its report the layout has one reading
("no ROUNDTRIP_DIFF, no WRONG_COND, no ACCEPTED_BAD and no FUZZ_NOT_ONE_ENCODING" over four
runs of its own file test), the stated sizes are right, and its own model gives the three
constants of 06 §2. Ten points, all on what a file may hold and on wording:

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| SF-1 | minor | "Nothing signed for one variant is valid on another" was false: `VERSION_SCHEDULE` is in no hash, so a variant that differs only there has the same `CHAIN_ID` | Said so; a test must not count on it | 06 §1 |
| SF-2 | minor | 05 §5 said the science state starts the same on every network, but a variant's file may hold users and another oracle set. Nothing compared the file's set with `ORACLE_KEYS`, which no hash covers, so one node could take the set from the file and another from its parameters | A variant starts with what its file holds. On goosecoin-3 and a rehearsal network the first state file must hold the starting science state and an `admin_nonce` of 0 | 05 §5, §6 condition 6 |
| SF-3 | minor | A file with `admin_nonce` or a `nonce` of `2^64 - 1` was accepted; the next entry would leave 64 bits. A height near `2^64` did the same to the sums of 03 §5 item 12 | `height`, `admin_nonce` and every `nonce` in a file fit in 32 bits | 05 §6 condition 4 |
| SF-4 | minor | The count of accounts is a u64, so `n * 97` does not fit in 64 bits and a wrapped test could pass | The test is `n > r // m` | 05 §6 condition 2 |
| SF-5 | minor | A file could hold what 05 §1 says never exists: a `claim_key` on a key address, a reserved address other than the three in use, the pool with presence or a bar, the treasury with a lot. A node that skips the treasury's lots would differ from one that reads them | New item 16 of what must always hold, which a file is checked against | 03 §5 item 16, 05 §1, §6 |
| SF-6 | note | Values that blocks cannot produce and no rule relies on (a waiting set that starts at `2^64 - 1`, a `milli` above `2^63 - 1`, and others) | The start of a waiting set is now bounded like `move_at`. The others stay allowed: no rule reads them in a way that could differ | 03 §5 item 14 |
| SF-7 | note | "Item 4" in condition 2 read as 03 §5 item 4 | Reworded | 05 §6 condition 2 |
| SF-8 | note | Condition 6 did not say where the expected root comes from, and for a variant it checks nothing | Said | 05 §6 condition 6 |
| SF-9 | note | "A change to any of those values changes all three" was false | Said which value changes which constant | 06 §2 |
| SF-10 | note | "The same proof of work", though tests change the two targets; and nothing kept variants off the real networks in words | "The same `POW_ALGO`"; variants exist only under the test `NET_ID` | 06 §1 |

Found by the lead while fixing SF-3: `size(t)` of 03 §4.8 multiplies `gross` by
`DEV_FUND_PCT` with no wider product stated. Blocks keep every `gross` at or below `mined`,
but a file could hold one near `2^64`. 03 §5 item 4 now says that no `orig` and no `gross`
is above `mined`, and a file is checked against it.

The advisor did not check: the builder's code, a file at its largest size, the Rust side.

### The same advisor on those fixes (e9f60b0)

SF-1 to SF-10 are closed. The three new sentences of 03 §5 (no `orig` or `gross` above
`mined`, the bound on a waiting set's start, item 16) hold by the text and in the advisor's
own model: 24 runs of 1,500 blocks from an empty first state, a carried one and a variant
started from a file, with no line of a broken item. The totals of the 8 runs of two of the
kinds, added up again by the lead from the summary line each run saved:

```
empty runs 8 bars=4693 checked=12008 claims=0 … keeps=801 moves_how0_1=3637 next_waiting_blocks=5882 oracle_sets=512
carried runs 8 bars=4675 checked=12008 claims=96 claims_to_treasury=31 keeps=794 moves_how0_1=3488 next_waiting_blocks=5869 oracle_sets=535 treasury_with_vesting_blocks=81
```

Its search for widths that a file can still break found two more, both from files only:

| id | rank | finding | resolution | where |
|---|---|---|---|---|
| SF-11 | major, files only | The sums of 03 §5 items 1 and 3 had no stated width. A file with two balances of `2^63` and `2^63 + 1000` and `mined = 1000` passed a reader that adds in 64 bits ("W1 item 1 sum mod 2^64 == mined: True") and failed one with unbounded numbers | Every sum and product in the check of a file is worked out in 128 bits | 05 §6 condition 4 |
| SF-12 | major, files only | Item 3 bounded only live lots. A file could hold a stale lot of `2^64 - 1`; one claim that merges a lot of the same arrival into it then leaves 64 bits ("fits in u64: False") | Item 3 now covers all lots of an address, the stale ones included. The advisor proposed a bound of `mined` on each lot; the lead took the stronger sentence, because many claims of lots with one arrival could still add up past 64 bits under the weaker one. It holds for blocks: coins and lots arrive together, a send leaves only live lots that the balance covers (03 §3.2), and nothing else lowers a balance | 03 §5 item 3 |
| SF-13 | minor | "A change to any of those values changes `CHAIN_ID`" contradicted the new sentence on `VERSION_SCHEDULE`, and left out `ORACLE_K` | Reworded | 06 §2 |
| SF-14 | note | Whether a variant with a state file still states `ORACLE_K` and `ORACLE_KEYS` had two readings | It does not: the file replaces them | 05 §5, 06 §1 |
| SF-15 | note | "No counter can reach the end of its 64 bits" was too strong as written | Says what the bound gives | 05 §6 condition 4 |
| SF-16 | note | The sentence on `orig` and `gross` holds on goosecoin-3 only if goosecoin-2 kept its own supply. If the real data breaks it, the tool of 09 §6 refuses to build the first state, so the launch stops and the chain does not split | Owed: one look at the real goosecoin-2 state when the tool exists | 09 §6 |

The stronger item 3 is the lead's sentence and its proof is the lead's. The lead ran it on
the library's random simulation after every block, five runs of 1,500 blocks with sends,
claims and payout days; in the run with the most stale lots:

```
longday seed=5 blocks=1500 accounts_with_lots_checked=172110 with_a_stale_lot=134510 broken=0 claims=4 sends=3666
```

The advisor checks it in its own model with the test vectors. Not checked: files at their
largest size, the one-time state changes of 01 §9, real goosecoin-2 data.

## Work package 1.3, second step: the test vectors, 2026-11-30

The vectors are in `spec/vectors/`. `chain3/vecgen/gen.py` writes them and `run.py` beside it
runs them against the Python rules library; a check on every change makes them again and
compares. A builder made them in three passes and one last small touch. Two advisors judged
them and did not see each other's work: one ran them through a model of its own, the other
planted bugs in the library to see which the vectors catch. The numbers are of the final set
(32c12eb).

### What is in the set

3,413 vectors in 123 files, about 25.9 MB: 37 networks (goosecoin-3-test and variants of it,
most with a deep first state given as a state file, and one rehearsal network with the real
values for the RandomX vectors), 58 chains with 4,802 blocks in all, 2,156 single blocks
offered on those chains with the verdict, and 1,199 single operations (hashes, addresses,
keys and signatures, encodings, state files, targets, proof of work, parameter sets). Every
one of the 33 reason codes ends at least 10 block vectors. Thirteen chains are 300 to 420
blocks long and scripted for the money rules of 03 and 08 §5, §6; each says in its first line
what it exercises and how often (`covers`), and the generator stops if a count it needs is
not reached. The lead's own runs of the final set:

```
554 passed, 4 deselected in 39.30s
wrote 3413 vectors in 123 files in 13 s
{"summary":{"failed":"0","passed":"3451","seconds":"7","skipped":"0","total":"3451"}}
```

A fresh generation under another hash seed gave the same bytes (`diff -r` empty). The
runner's 3,451 are the 3,413, one result for each network, and one for the manifest. The
check on GitHub makes the set again on every change and compares it with the folder.

### Advisor A: its own model against every vector

The advisor who compared the library with the text wrote a second model of the rules from
the text alone, and a runner from the vectors' README alone. Its code imports nothing from
the library. On the first set (419e925) and the second (7e1034a):

```
SUMMARY runner3 total=3035 partial=20 pass=2995 skip=20 seconds=13
SUMMARY runner3 total=3208 partial=20 pass=3168 skip=20 seconds=36
```

No difference in either, and none in the second when every key is compared in both
directions. `partial` is the 20 `mldsa_sign` vectors: its ML-DSA library cannot sign with the
zero randomness of 01 §4, so it checked the given signature instead. `skip` is the 20
RandomX vectors, which it could not run. The lead counted the same numbers in the result
files it left. Over every state of the second set its model also checked the items of
03 §5, and that no coin appears or vanishes:

```
SUMMARY chaininv case_states=753 chain_states=4927 max_lots_one_addr=34 stale_lots_seen=105427
```

with no broken item and `conservation_breaks=0` in each of the 13 long chains. It counted 32
of the `covers` events with counters of its own: 325 counts equal, 17 differ, all 17 because
a counter counted entries that had no effect. The counters now count effects.

On the third set (3b90607) its model needed one change, the bound on a user's `milli` that
03 §5 item 10 now states, and then:

```
SUMMARY runner3 total=3441 partial=20 pass=3401 skip=20 seconds=37
SUMMARY chaininv case_states=785 chain_states=4858 max_lots_one_addr=34 stale_lots_seen=104083
```

again with no difference and no broken item. The `expected_root` of all 178 blocks refused
with `E_STATE_ROOT` is the root its own transition gives, and its own checks accept all 100
twins of the refused networks. Its planted faults are counted below, with advisor B's.

Its points on the format, each about what a second runner cannot guess from the README:

| id | finding | resolution |
|---|---|---|
| V-1 | The README did not say whether `ok` of a `tx` or `snapshot` vector covers the frame only | It says: the frame only. New vectors are entries that frame and that a block refuses |
| V-2 | The keys of each op were not listed, and some were not the rulebook's names (`sender` for `from`) | A table per op; every JSON view uses the rulebook's names, and a test says so |
| V-3 | Chain files have another line shape than every other file, and were not in the op table | Described as their own kind |
| V-4 | What a "pending" or "invalid" parent is, and how a runner brings it about, was not said | Said, also for a `prev` that is not the tip |
| V-5 | A refused state file named an `item`, though 05 §6 gives the conditions no order | `item` moved to a key no runner compares |
| V-6 | 105 of 110 `net_bad` vectors expected a refusal, and a block refused with `E_STATE_ROOT` did not say which root was right: a runner that refuses everything passed them | An accepted twin at the edge of every refused constraint; `expected_root` in such a block's `out` |
| V-7 | `mldsa_sign` needs the zero randomness of 01 §4; the README did not say so | Said |
| V-8 | Variants name versions 2 and 3, for which the text has no rules | 06 §1: a version above 1 in a variant changes only the number a header must carry (8defc9f) |
| V-9 | The RandomX vectors ran on a network called a rehearsal with shortened values, against 06 §1 | That network now has the goosecoin-3 values. No block is mined on it: its target is the real one |

### Advisor B: bugs planted in the library

The advisor who attacked the library planted 192 single bugs in `goose3/` (13 files), one at
a time, and ran the vectors against each. On the first set:

```
MUTANTS: 188 run, 151 killed, 37 survived, 0 patch failures
```

and four more added afterwards, all survivors: 192 planted, 151 caught, 41 not. Seven of the
41 change nothing a vector can see: three reorder a step or add zero; two are encodings of
an Ed25519 point that only someone who knows a discrete logarithm could turn into a
signature; one is the one-time state change of 01 §9, which no network defines; one drops
the count test of a state file, where the reader refuses the same file a few bytes later.
The other 34 were real holes. The second set, built for the money rules before this result
was known, closed 11 of them. The 23 that it left:

| where | what no vector told apart |
|---|---|
| 08 §4.2 e | an agreed move one block early; a link or move to a barred address |
| 03 §4.10, step D | a bar of an absent address that a waiting move names; of two oracle set entries in one block, which one stands |
| 03 §2.3, §2.4, §4.8 | three products and sums that need 128 bits |
| 03 §4.4 | the pool share of a science user paid at `TREASURY` |
| 03 §3.4 | the order of vesting after a claim |
| 02 §6.6 | the last byte of the hash of the old key |
| 08 §4.2 c | the signature of the eighth oracle |
| 09 §4.1 | small-order `R` and small-order key, each alone |
| 08 §10.1 | a request whose key is not the key of its address |
| 06 §1 | `FLOOR_MILLI` one above `CAP_MILLI` |
| 05 §1, §6 | an account with nothing but a `claim_key`; six conditions on a state file whose vectors also broke the sum of item 1, and one with no vector |

Advisor A's 98 faults in its own model pointed at the same rules: 17 survived the first set,
10 the second, and the 7 of those that can change a result are all in this table. The third
pass adds a single block or a single file for each, with the twin on the other side of the
edge, and a second case for every rule that only one vector held. The lead's rerun of all
192 against the third set, and the builder's against the final set, whose log the lead
read, end in the same two lines:

```
MUTANTS: 192 run, 183 killed, 7 survived, 2 patch failures
SURVIVED: ed-04 ed-05 par-09 sci-19 sci-30 sf-02 trA-08
```

Two patches no longer apply, because the `trace` lines moved the line they change. Put in
by hand, both are caught (933 and 101 vectors fail). So 185 of the 192 are caught, and the
7 that are left are the ones that change nothing visible.

Advisor B's other findings:

| id | rank | finding | resolution |
|---|---|---|---|
| V-10 | medium | The runner never read `MANIFEST.json`: a folder with one file emptied and one cut to 5 lines passed with "failed 0" | The runner checks the manifest first: a missing, extra, cut or changed file fails the run |
| V-11 | medium | Without the RandomX library the runner skipped 20 vectors and still ended with success | A missing library fails those vectors unless a flag is given on purpose; the summary then says the run is not a full pass. The check on every change does not give the flag |
| V-12 | medium | Nine refused state files broke two conditions at once, so the named one never decided | Every file refused for condition 4 breaks exactly one item, and a test says so |
| V-13 | low | The library refused a state file with a user's `milli` of `2^63`, and no item of 03 §5 said so. Blocks keep it: a `milli` is 0 or comes from a snapshot entry (08 §3.2) | 03 §5 item 10 says it (9d720bd) |
| V-14 | note | `last_export` has no bound that a file can be checked against. A file with `2^64 - 1` loads, and no snapshot can pass after it | Left. Only a test variant can load such a file: the first state of goosecoin-3 must hold 0 (05 §6 condition 6), and any other file is pinned by the root of its block |
| V-15 | low | A network that failed to load ended the run with a traceback and no count | Its vectors fail with that reason and the run goes on |
| V-16 | note | Six ids with `/accept/` in them were refused blocks; one id named a how 0 case and held how 2; one note said "u8" for a `u32` | Renamed and added; a test holds an id to what its vector ends in |

What came out clean, quoted from the logs it left:

```
VACUITY: 105 single changes, 105 made the runner fail on exactly that vector, 0 missed
STATS {'tried': 355572, 'accepted': 36877}
CRASHES 0
ROUNDTRIP-MISMATCH 0
INDEPENDENT (all): differences 0
FUNDS: agree 42 differ 0
```

The first line: 105 single changes to expected values, each caught by the runner. The next
three: 355,572 damaged state files; none crashed the reader, and none that was accepted
wrote back to other bytes. Counts of `2^32 - 1` users and `2^64 - 1` accounts were refused
with under 5 KB of memory in use. The fifth: 383 vectors of hashes, addresses, Ed25519, the
test proof of work, work and user hashes worked out again with code of its own. The last:
the 42 vectors at the edge of "enough coins with the tax" against a tax function written
from 03 §3.2.

### The last touch: four thin spots from advisor A's run of the third set

Of advisor A's 98 faults 3 survive the third set, and none of the 3 can change a result.
Four rules were still thin:

| id | finding | resolution |
|---|---|---|
| V-17 | "No share is left: no payout and no developer fee" (03 §2.4) was decided only by the chain with `DEV_FUND_PCT = 100`. The single block over a pool of 4 could not show it: 1% of 4 is 0 either way | A payout day with `DEV_FUND_PCT = 50`, a pool of 3 and three equal gains: the fee would be 1 and the budget 2, every share is 0, and nothing leaves the pool |
| V-18 | Two framed entries were named for a random signature, but the blocks that hold them end in `E_TX_FUNDS` and `E_CLAIM_NONE`: 02 §6.4 and §6.6 check those first. No framed entry ended in a signature code | Named for the code they end in. Two new ones, with a funded sender and with a carried account that exists, end in `E_TX_SIG` and `E_CLAIM_SIG` |
| V-19 | What a claim leaves unpaid at `h - 1` (03 §3.4) was held by one vector | A second: a claim into a barred target, the old address with one tranche released 3 blocks earlier and one not yet released |
| V-20 | Step D seeing a carried address that is still in the state (03 §4.10) was held by one vector. The block that claims and bars one address does not show it: the claim has emptied the account before step D runs | A bar on a carried address that nobody claims in the block and that holds a started and a waiting tranche |

The last touch (1ee088e) adds nine vectors for them.

Advisor A then ran its own model on that final set (32c12eb), with nothing different in
either direction:

```
SUMMARY runner3 total=3451 partial=20 pass=3411 skip=20 seconds=38
{"summary": {"failed": "0", "passed": "3431", "seconds": "38", "skipped": "20", "total": "3451"}}
20 vectors were skipped on purpose (--allow-skip): this is not a full pass.
SUMMARY mutcmp faults=98 survivors_v1=3 survivors_v2=3
SUMMARY chaininv case_states=788 chain_states=4860 max_lots_one_addr=34 stale_lots_seen=104085
```

The 20 skipped vectors are the RandomX ones, which its model does not compute. Of its 98
faults the same 3 survive (the default view in 6.6a, the trim of bookings at `h >= WB`, and
one that is the same rule written twice), and none of them can change a result. The dev fee
case, the claim's unpaid amount and step D on a carried address are now each decided by two
vectors. The two faults in the wait before a move with `how` 1 (08 §4.2: one block early,
and exactly at `REBIND_BLOCKS`) are still decided by one vector each. They are a boundary
pair, and a second pair on another user was not added.

### A second ML-DSA library

The thread that plans the wallet's signatures ran the key and signature vectors of the
third set (0a42ba1) through another ML-DSA library, @noble/post-quantum 0.7.1, and reports:
the public keys of all 11 `wallet_keys` vectors, the signatures of all 20 `mldsa_sign`
vectors byte for byte, the verdicts of all 38 `mldsa_verify` vectors, and the address of
every key agree. That is the byte-exact signing which advisor A's library could not do. The
lead did not run it again.

### Three things the chains showed that follow from the text

None is a fault, and each is now said where a reader meets it (8defc9f, 568e863, 0a42ba1):

- With `DEV_FUND_PCT = 100` the goose pool never pays out (03 §2.4). The real value is 1.
- A send never meets a lot of age 0: sends run in step B, before the block's own lots
  arrive in step C (03 §3.2). The highest tax rate a send can pay is therefore the rate of
  age 1.
- Once fewer than `EMISSION_K` base units are left to mine the reward is 0 for good, so
  `mined` stops just short of `MAX_SUPPLY` (03 §2.1). With the real values that is less
  than 0.05 GOOSE.

### The lead's reading of the library changes

`goose3/statefile.py` (new, 194 lines), the new lines of `invariants.py`, the call in
`params.py`, and the `trace` lines of `transition.py`, which change nothing unless a trace
is asked for, were read line by line against 05 §6 and 03 §5 by the lead: nothing to
change. The two advisors' code review of the library was before these lines; advisor B's
attack on the state file code and advisor A's own reader came after.

### Not covered

- The entry of 02 §9 for one transaction offered alone (not in the library).
- RandomX and byte-exact ML-DSA signing in advisor A's runs. The Python runner does both,
  and the signing was repeated with a second library (above).
- The real first state of goosecoin-3; the one-time state change of 01 §9; a state file at
  its largest size; real goosecoin-2 data against 03 §5 item 4 (SF-16).
- Advisor B did not plant bugs in `block.py`, `chain.py`, the ML-DSA wrapper or the cached
  paths of `state.py`, and did not work out the roots of accepted blocks itself. Advisor A
  did the roots, with its model.
- A second implementation has not run the vectors yet. Until the Rust node does, "a runner
  can be written from the README" rests on advisor A's runner alone.

## Work package 1.2b: a node that is behind and the reorg limit, 2026-11-30

Found by the lead while outlining the Python node, then checked and measured by the attack
advisor. No rule on blocks is involved: every block of the branch below is valid.

**N-Q1 (blocker for a node, policy only).** 07 §2 refused any chain that forks more than
`REORG_LIMIT = 1,440` blocks below the node's tip, whatever its work. 04 §2 lets the target
double against the window average, and 07 §1 bounds a block's time only by the node's clock.
So anyone can build on an old block `T_old` with times far apart, walk the difficulty down
to `POW_LIMIT`, and add blocks at 256 hashes each. A node whose tip is `T_old`, or a new
node, connects them if it hears them first, and after 1,441 of them refuses the real chain
for good. The advisor's runs with the library's `next_target_at` and the goosecoin-3 values:

```
fork at START_TARGET (120,000 hashes a block): blocks to POW_LIMIT 126, work of 1,441 blocks = 26.56 blocks at the fork, wall-clock gap 26.12 h, a block at POW_LIMIT = 256 hashes
fork at 1,000 x harder: blocks to POW_LIMIT 262, work of 1,441 blocks = 23.80 blocks at the fork, wall-clock gap 28.38 h, a block at POW_LIMIT = 256 hashes
fork at 2^40 x harder: blocks to POW_LIMIT 671, work of 1,441 blocks = 23.79 blocks at the fork, wall-clock gap 35.20 h, a block at POW_LIMIT = 256 hashes
```

and on goosecoin-3-test, built with the library and checked block by block:

```
attacker blocks accepted by apply_block: 1441; tip height 1541; tip.height - fork.height = 1441 > REORG_LIMIT 1440: True
blocks to POW_LIMIT 59; branch work = 108.91 blocks at T_old; time span 25.00 h; built and checked in 1 s
```

The wall-clock gap is how long the node must have been off, because the branch's times must
stay under its clock. The lead had estimated 48 hours and 22 blocks' worth of work; the
advisor's numbers stand. For a new node the fork is the newest checkpoint or the first
block, which is months old, so time is no bound at all.

**The same finding in the minimum chain work.** 07 §2 said a node does not make a chain its
tip "until that chain's headers show at least the minimum chain work". Read as work whose
proof was checked, a new node never starts: by 07 §5 it has RandomX data only up to the
epoch after its first block's, and the minimum lies further on. Read as the work that
02 §2 alone adds up, it protects nothing, because headers one second apart claim work
without a hash:

```
paper work of the fake headers passes 1e+06 honest blocks after 259 headers (259 seconds of timestamps)
paper work of the fake headers passes 1.84e+19 honest blocks after 1009 headers (1009 seconds of timestamps)
```

Review 2 had met this sentence (R2S-4) and neither reading was tried then.

| id | what changed | where |
|---|---|---|
| N-Q1a | The reorg limit counts work: the node refuses the other chain if the work of its own blocks above the fork is more than `REORG_LIMIT` times the work of the block at the fork. With steady difficulty that is the same depth as before. A walked-down branch has about 24 such units above the fork, so it can always be left | 07 §2, §5; 06 §1 (table) |
| N-Q1b | The minimum chain work is reached by checked blocks only. Below it a node is catching up: it builds nothing, says that it is not in step, and the reorg limit does not apply to it | 07 §2 |
| N-Q1c | A node keeps what it needs to leave its chain wherever the limit still lets it, which after a cheap branch is more than 1,440 blocks down. For a side branch that passed the tests before the proof of work it builds RandomX data for that branch's epochs in order, at most three at a time | 07 §2, §5 |
| N-Q1d | In a side sequence the first failed proof of work drops the whole sequence and nothing of it is stored. The text had left open whether the part before the failure is kept | 07 §2 |

The advisor weighed four other fixes. Accepting a deep chain that has `K` times the work
also stops the lock, but lets a miner with a share above `K / (K + 1)` rewrite history at
any depth. Counting a block as final only after hours on the node's own clock makes two
nodes with the same blocks decide differently. Checking the proof of work of all headers
before any body helps a new node and not one that was switched off. Advice to operators
stops nothing. For the minimum chain work the advisor proposed to let the RandomX epochs
follow the header being checked, so that a new node checks the work of all headers up to
the minimum before it connects a block. The lead took the simpler form of N-Q1b, which
gives a new node the same protection: blocks are connected as they come, and below the
minimum the node leaves its chain for any chain with more work. What is left open is in
ISSUES T3.

Not checked: the hash share an attacker needs against the new limit (reasoned: about `1/D`
against a node off for `D` days), a collapse of the real chain's hash power, the cost of
RandomX data for many epochs, and any of it in a running node, since none exists yet. The
new sentences have been read by the lead only; both advisors read 07 again when they review
the node core.

## Work package 1.2b: what the rules library owes the node, 2026-11-30

A node needs four things of the library that the check of a whole block does not give
(4d0c02d, merged as a076e82):

| id | what | where |
|---|---|---|
| N-L1 | The header checks of 02 §2 without the proof of work, and check 3.1 alone after them, so that a node can run §2 over a run of headers before any hash (07 §2). A second switch leaves out check 2.5 and nothing else, for the alarm of 07 §5; a header checked that way is never accepted | `validity.check_header`, `validity.check_pow` |
| N-L2 | One transaction or one snapshot offered alone (02 §9). No check was copied: the loop bodies of 02 §5.3 and §6.3 became two functions, which the block check and the offer both call | `goose3/offer.py`, `validity.check_tx_stateless`, `validity.check_and_apply_tx` |
| N-L3 | The state after a block that a producer is making: every check of 02 but 3.1 and 7.1 | `block.template_state` |
| N-L4 | 138 vectors for offered entries (33 accepted, 87 refused, 18 that are not an entry) on four new chains. Each of the 18 codes that a single entry can end in has 3 to 10 | `spec/vectors/cases/offer.jsonl`, ops `offer_tx` and `offer_snapshot` |

Two places where 02 §9 left a second implementation to guess. Both are settled in the text:

| id | finding | resolution |
|---|---|---|
| N-O1 | Offered bytes that are not one entry in its one encoding, or that break a content rule of 01 §8 (blacklist addresses out of order, a confirm with `how` 3). A block that carries them ends in `E_BODY` or `E_CANON`, and 02 §9 named only the checks of §5 and §6 "for its type" | They are not an entry and get no reason code (02 §9). The vectors say `not_an_entry` |
| N-O2 | "The node's current state", when the next block is the first of a version that changes the state (01 §9) | The state that the next block would read, `S'` (02 §9). No version defines a change, so no vector shows it |

The builder read "judged by 08 §4" as with 4.1, which a block meets as check 5.7 of 02: a
confirm to a reserved or carried address ends in `E_SNAP_ADDR` when the snapshot is offered
alone. The vector guide now says so.

The lead changed one thing in the builder's work. `template_state` checked the body root
alone of 02 §4. It now runs all of §4 on the bytes that the body will have in the block, so
that a template which is too large or cannot be framed fails before work is spent on it
(two tests).

Runs of the lead on the merged tree, the generator under another hash seed, its output
compared with `spec/vectors` byte for byte:

```
561 passed, 4 deselected in 39.51s
wrote 3555 vectors in 128 files in 15 s
{"summary":{"failed":"0","passed":"3593","seconds":"6","skipped":"0","total":"3593"}}
```

The folder is 26,720,935 bytes. Its limit went from 26,000,000 to 27,000,000.

The builder ran advisor B's 192 planted bugs against the new set, and the lead read the log:

```
MUTANTS: 192 run, 182 killed, 7 survived, 3 patch failures
SURVIVED: ed-04 ed-05 par-09 sci-19 sci-30 sf-02 trA-08
```

The 7 are the ones that change nothing visible, as before. Three patches no longer apply
as written: the two of the earlier runs, and one whose lines moved into
`check_tx_stateless`. Applied by hand, all three are caught (933, 101 and 3 vectors fail).

Reviewed after this was written: see below.

### The library's additions run by advisor A's own model (a942fc4)

Advisor A extended its model to 02 §9 from the text alone, wrote down 17 readings before it
looked at any expected result, and then ran every vector:

```
SUMMARY runner3 total=3593 partial=20 pass=3553 skip=20 seconds=44
{"summary": {"failed": "0", "passed": "3573", "seconds": "43", "skipped": "20", "total": "3593"}}
SUMMARY offerfault faults=61 none=4 one=19
```

No difference on any of the 138 offer vectors, and none of its readings was contradicted
(two cannot be tested: `S'`, and framing under a later version, because no version changes
anything). The 20 skipped vectors are the RandomX ones. Of 61 faults planted in the offer
path of its model, 4 were decided by no vector and 19 by one.

| id | finding | resolution |
|---|---|---|
| N-O3 | "The content rules of 01 §8 that speak of that entry" has two readings on a network with `MAX_TXS = 0`, which 06 §1 allows: the count of transactions in the body is a content rule, and is it about the entry? | 02 §9 defines an entry through the body that holds nothing else: checks 4.1, 4.2 and 5.0 of that body, one entry and nothing more, the same bytes (5036e1f) |
| N-O4 | 02 §9 named "the checks of §5 and §6", and §5 holds 5.0, whose code is `E_CANON`. A reader of that paragraph alone could report it | The paragraph names checks 5.4 to 5.6 and 6.4 to 6.7 |
| N-O5 | Framing needs a header version (01 §8), and an offer has no header | "under the version of height `tip height + 1`" |
| N-O6 | An entry longer than any body can be was still an entry: it could wait but never be in a block | Check 4.1 on the body that holds nothing else is part of the definition, and the library refuses such bytes before it frames them. Six vectors on the network whose bodies end at 121 bytes: a snapshot whose body is exactly 121 bytes is judged, one of 126 is not an entry |
| N-O7 | Three confirm rules of 08 §4.2 were decided by no offer vector: the one vector for a barred address used an address that is also a user's, and no vector had a user whose own address is barred | Vectors for each of the three (a barred address that is nobody's, a user's address that is not barred, a user whose own address is barred), with twins that pass, on a new test network `offer-users` |
| N-O8 | 19 rules of the offer path were each decided by one vector | A second vector of another shape for each: another address class, another type of entry, or the network with `MIN_FEE` 1,000 |

The advisor judged the check that the entry read back has the same bytes to be without
effect. It is not: a snapshot followed by a count of one and a transaction that ends in four
zero bytes, with those four bytes cut off, frames in the body the runner builds, as one
snapshot and one transaction. The lead checked that with the codec on the new vector's bytes:
it frames into 1 snapshot and 1 transaction, the content rules pass, and the snapshot read
back is not the bytes offered. Only that comparison makes it "not an entry".

Also noted, for 07 §4 and not for 02: an admin entry has no sender, so 07 §4's "on top of the
transactions of the same sender already waiting" says nothing about a second admin entry
offered while the first waits. It is settled with the node core's open points.

The follow-up (c400b7d, merged as f065fea) adds 53 offer vectors, four chains without blocks
and one network. Runs of the lead on the merged tree, the generator under another hash seed:

```
562 passed, 4 deselected in 43.02s
wrote 3612 vectors in 133 files in 12 s
{"summary":{"failed":"0","passed":"3651","seconds":"6","skipped":"0","total":"3651"}}
```

The folder is 26,985,379 bytes; its limit is now 28,000,000. A send with nonce 0 and the key
of another wallet, from an address that has a key, ends in `E_TX_KEY` and not `E_TX_NONCE`:
5.4 d comes before 6.4 a. Advisor A's model said the same.

Advisor A has not run the 53 new vectors. Advisor B's review of the same change was still
running when this was written.

### The same additions attacked by advisor B (a942fc4)

Advisor B compared the new functions with what a block decides, on random inputs, and planted
bugs in them. Its verdict: the additions do what they claim, and the move of the two loop
bodies in `validity.py` changes no behaviour (every moved line is the same but for its
indentation). Its three runs, from its logs:

```
STATS {"pairs": 3250, "agree": 3249, "disagree": 1, "expected_time_edge": 28, "send_cost": 308, "sig_checked": 260, "sig_checked_bad_sig_then": {"accept": 1}}
STATS {"n": 1352, "agree": 1352, "disagree": 0}
STATS {"n": 8585, "bad": 0, "full": {"ok": 2016, "E_TARGET": 1096, "E_POW": 2627, "E_HEIGHT": 976, "E_VERSION": 1193, "E_TIME": 332, "unknown_parent": 168, "E_PARENT": 59, "E_SIZE": 13, "E_MINER": 105}}
```

The first line is offers against blocks that hold only that entry, on ten states. The one
disagreement is bytes that are no entry and are also longer than a body may be: the offer says
"not an entry", the block `E_BODY_SIZE`, and both are right. The 28 are snapshots whose export
time is one second after the tip's time: an offer is judged with the tip's time (02 §9), a
block with its own. The second line is `template_state` against `apply_block` on random
templates, the third `check_header(pow=False)` followed by `check_pow` against `check_header`.

Of 37 bugs planted in the new code (`{'NOTHING': 15, 'both': 12, 'tests only': 10}`), 15
were caught by neither the vectors nor the tests. By the list the advisor gives, 10 of the 15
are real and 5 change nothing that can be seen; its text says 8 and 7, which does not fit its
own list, and the list is what was acted on.

| id | finding | resolution |
|---|---|---|
| N-O9 | `check_pow(params, hdr, hb)` hashed the bytes it was given and nothing tied them to `hdr`. Given the whole block it refused a valid block; given the bytes of another, mined header it took a header without work | `check_pow` hashes the header's own 194 bytes. Bytes given with it must be those bytes, or it raises a `ValueError` (the caller's fault, not a verdict on a block). The header's write-back was compared with its bytes on 20,000 random headers: no difference |
| N-O10 | `check_tx` with a caller's view does not apply the one-time change `S'` of 01 §9, and `send_cost` reads whatever it is given. A waiting list that keeps its view across a version change would judge against the wrong state | The docstrings say that the caller answers for where a view started. A test shows the three cases (no view, a view of `S`, a view of `S'`). The node core is to rebuild its view at such a height; that goes into its review |
| N-O11 | `template_state` followed the bytes a `Body` object had kept. A producer that took the body root and then added a transaction got a state for the old bytes, without a word | `template_state` writes the body from its lists as they are. The case is now `E_BODY_ROOT` |
| N-O12 | Ten planted bugs that nothing caught: the read-back comparison of an entry; `sig_checked` (two); `S'` in an offered snapshot; `send_cost` (the height of the tax, exact cover, the fee in the debit); a template whose version is wrong; the stale `Body`; `check_pow` with the RandomX key of the next height | The read-back comparison has had a vector since c400b7d. Nine tests for the rest (`chain3/tests/test_offer_review.py`, b4a7709), with RandomX headers at the last height of an epoch and the first of the next that meet a target under one key and miss it under the other |

A bug that makes `check_tx` ignore `S'` counted as "changes nothing" because no test defined a
change that moves a transaction's verdict. One of the new tests does (a change that raises the
admin nonce), so that bug is caught now. `S'` is still tested with made-up changes only: no
network defines one.

The lead planted the ten again in the changed tree, with six more of the same kind
(`sig_checked` for an oracle set and for a claim, the key of the height before, the three
forms of N-O9 and N-O11), and ran the two test files of the offer path:

```
SUMMARY kill3 planted=16 caught=14 survived=2
```

The two that survive there: the read-back comparison, which is a vector's to catch and not
these tests' (the runner with that bug planted: `"failed":"1","passed":"3650"`), and a form of
N-O9 that cannot differ, because the comparison before it has already refused other bytes.

The advisor also applied by hand the three old planted bugs that no longer applied to the
moved code: all three are caught (by 933, 101 and 3 vectors). And it ran the 40 old survivors
of work package 1.3 against the new vectors: 33 are caught, the 7 left are the ones that
change nothing visible.

Runs of the lead on b4a7709, the generator under another hash seed, no vector changed:

```
571 passed, 4 deselected in 40.67s
wrote 3612 vectors in 133 files in 12 s
{"summary":{"failed":"0","passed":"3651","seconds":"5","skipped":"0","total":"3651"}}
```

Not done: advisor B has not run its attack again on the changed tree, and advisor A has not
run the 53 new vectors. Known and left as it is: two sends with the same nonce, each offered
without a view, are both taken (the view is what tells them apart, and the waiting list has
one).

## Work package 1.2b: the node in parts, reviewed and set aside, 2026-11-30

The Python node for goosecoin-3 was built in parts around `chain3/goose3/`, each part by its
own builder on its own branch, each then given to two advisors who did not see each other's
work. On 2026-11-30 the owner set the work aside to watch the live chain for some days, and
said that nothing is merged. So this section records reviews of code that is **not in this
branch**. The branches are kept outside the repository with the briefs, the advisors'
reports and scripts, and the fix lists (`rust-node-plan/` in the project's files). What is in
this branch from these reviews is the text they changed (07, 09 §6, 06 §1, `INTERFACE.md`)
and three small additions to the library.

| part | branch, reviewed at | reviewed | head after the fix round |
|---|---|---|---|
| node core `chain3/goosenode/` | `wp/1.2b-node-core`, 479e974 | two advisors | 74e04ee, checked by the lead |
| first-state tool `chain3/firststate/` (09 §6) | `wp/first-state-tool`, 14277cd | two advisors | 7c20e4b, checked by the lead |
| mining and pool mode `chain3/goosenode/mine/` | `wp/1.2d-mining-pool`, f6e4bf0 | two advisors | 0c46f4a, checked by the lead |
| network, wallet interface, local controls `chain3/goosenode/net/` | `wp/1.2c-node-net`, dd6b0bf | **no** | none |

No advisor has looked at a fix round. "Checked by the lead" means the runs quoted in each
part below.

### The node core as a hostile peer sees it

The advisor wrote its own model of 07 and drove both with the same random offers, then
attacked. Lines from its logs, read by the lead; the second and third the lead ran again:

```
seeds=1200 seeds_with_diffs=0 total_diffs=0
variants where the node ended on the real chain: 25/25
1 passed in 176.17s (0:02:56)
```

The second line is N-Q1 against the real core: in 25 variants of the cheap branch heard first,
the node ended on the real chain. The third is 400 kills of the process with the store read
back each time.

| id | finding | what was done |
|---|---|---|
| N-C1 | A block that was the tip and lost could be built on for good with blocks of the easiest difficulty. Each was checked, stored and never removed: `after 12.0 h of clock: tip 920 (honest), side blocks fully valid and kept: 776`, the store grew from 4,335,630 to 5,264,759 bytes | 07 §2: headers on a stored block that is not the tip are a sequence like any other, with that block's chain work added, and the reorg limit is judged for them before any work; what is kept off the node's chain has a bound, weakest leaf first. In the core's fix list (F-1) |
| N-C2 | A header without work costs one hash, and the list of bad headers forgets after 10,000, so the same bytes cost again | Left: such a header costs its sender points, and the network part refuses an address at 100 (its test H-7 on the real core). 07 §5 now says what is remembered |
| N-C3 | The 20 claim signatures a second are for all peers together (07 §4). Peers that take turns can keep an honest claim out while they keep it up | By design; not driven end to end by the advisor. A test is in the fix list (F-6) |

### The node core against 07, sentence by sentence

The second advisor held 86 sentences of 07 §1 to §5 and §7, and of 02 §1, §2, §9, 04 §4 and
01 §9, against the code: 67 done as written, 9 not done, 4 done differently, 2 that can be
read two ways, 4 not the core's. It planted 96 bugs:

```
SUMMARY: 96 planted bugs; 42 caught by a scenario, 35 by a test only, 19 by nothing
```

The lead ran its nine probes again on the core's newer head (63c00a2): the first finding no
longer raises there, the other eight stood.

| id | finding | what was done |
|---|---|---|
| N-C4 | At a version change with a one-time change `S'` the waiting list judged against `S`, and `offer_tx` then raised for anything a peer sent | Views start from `S'` since 63c00a2 (N-O10). Owed (F-2): never raise for an entry that no longer passes; an entry that fails in a template leaves with the sender's later nonces (07 §3) |
| N-C5 | A header on a stored side branch past the reorg limit had its work checked and was stored | 07 §2 and §5, with N-C1 (F-1) |
| N-C6 | A block cost three proof-of-work hashes, not one, and the counter in the tests missed two of them | 07 §5: once. `apply_block_ex(pow_checked=True)` leaves out check 3.1 for a caller that has checked it (f8de471), with a test. F-3 |
| N-C7 | "Dropped after 24 hours" failed for an entry that a block had moved in the list | 07 §4: an entry's own 24 hours, a replacement its own, later nonces go along. F-4 |
| N-C8 | After a switch the waiting list held 6 with a bound of 3 | 07 §4 "After a switch". F-5 |
| N-C9 | The clock check compared a peer's old clock value with the node's later clock | 07 §1: the difference at the moment it was stated. F-7 |
| N-C10 | A snapshot exported after the tip's time was refused at offer, so one that the next block could carry was lost | 07 §4: kept aside, judged again at every tip, seen by the producer. 07 §3 judges with the block's own time. F-8 |
| N-C11 | `template()` built while catching up or under a version alarm | 07 §3 first bullet. F-9 |
| N-C12 | A node whose stored chain contradicts a checkpoint kept it, called itself ready, and refused the real chain when it forked deeper than the limit | 07 §2: it gives up those blocks, and a node is catching up until its chain holds the highest checkpoint. F-10 |
| N-C13 | Which three peers are asked for a body depended on Python's string hashing | The order in which they offered the header. F-11 |
| N-C14 | A snapshot's signers and signatures cost a peer points, though they depend on the oracle set of the node's state | 07 §5 "Penalties": only what the bytes show whatever the node's state, tip or clock. F-12 |
| N-C15 | The scenarios cannot yet be the contract for a second node: words, codes, events and alarm keys are defined only in the Python code, exact points and English alarm text are compared | F-13 |
| N-C16 | 19 planted bugs seen by nothing (16 of them visible), 35 by a test only, among them "a send's signature is never checked" | F-14 |

Readings that 07 now states because the two nodes must take the same one: on equal work the
chain fully checked first stays; the reorg limit is judged when headers come and again at the
switch; one header or one whole block is a sequence of one; what leaves a full waiting list;
8 admin entries; equal fees go by age.

One change is the lead's and no advisor asked for it: claims wait apart from sends, at most
1,000 (07 §4). In the core as built a claim counted as fee 0 in the one list, so on a busy
chain no claim could get in, while 07 §3 keeps places in every block for claims.

The builder then made the changes on its branch (74e04ee): F-1 to F-14 for the findings
above, and F-15, two reads that the pool asks of the core (`next_target`, `knows`). The
lead's runs there: the whole test set, the scenarios, every block and offer vector through
the core, the second advisor's probes 1 to 9, and the first advisor's attacks.

```
751 passed, 5 deselected in 99.67s (0:01:39)
71 scenarios, 833 steps, 0 failed, 1.9 s
block cases through the core: 2156, failed 0
offer cases through the core: 191 {"offer_tx": 110, "offer_snapshot": 81}, failed 0
after 24 h of clock: tip 1640 (honest), side blocks fully valid and kept: 1
  statuses of the attacker's offers: {'dropped': 1, 'unknown_parent': 1494}
variants where the node ended on the real chain: 25/25
```

The fifth line is N-C1 again: 1 block kept where the core as reviewed kept 776. What the
probes show on the changed core, in the order of the table: no `NodeFault` in the four cases
of N-C4; a header past the limit on a stored branch is `refused_deep REORG_LIMIT` with no
hash and nothing stored (N-C5); three hashes for three blocks (N-C6); an entry gone at its own
24 hours plus one second (N-C7); 3 of 3 waiting after the switch (N-C8); no clock warning at
61 and at 3,600 seconds (N-C9); the template at the tip's time plus 60 carries the snapshot
(N-C10); `NOT_READY` (N-C11); a node whose store contradicts a checkpoint gives up its blocks
from that height, is not ready, raises the alarm, and takes the real chain's headers (N-C12).
The order of N-C13 under five hash seeds is the builder's word, not run again by the lead.

What follows from F-1 and must be known by the network part: one block alone on a stored
block that is not the tip, with no more work than the tip, is `dropped` and not stored, so
its child is answered `unknown_parent`. The node gets onto that branch only by its headers
as one sequence. The first advisor's second leaf script builds its losing block in that way
and so no longer sets up its case; it was not rewritten.

Not done, or left:

- No advisor has looked at the changes.
- The first advisor's model run (1,200 seeds) was not run again: the model is of 07 as it
  was, and differs from the new text by design.
- Of the planted bugs that nothing saw, three still live: C07 and C36 sit in code that
  cannot be reached since F-1 (to be taken out), W03 is a check done twice. The plants C29
  and W20 no longer fit the changed code. The ten bugs seen by a test only were run against
  the scenarios, not against the whole test set again.
- N-C2 is as it was (`cycling 51 headers for 3 rounds (153 offers): pow checks = 153`).
- Readings the builder took where 07 is silent, for the second node to take too: the sign
  of the clock warning (the node's clock minus the peers'); a snapshot kept aside that
  passes at a new tip but ranks behind the waiting one is dropped (`NOT_BEST`); a
  checkpoint at or below the first height is ignored.
- The bound on side branches is held in memory and built again from the store at start;
  blocks judged invalid are not counted in it. The list of peers paused for a bad claim
  forgets its oldest entry at 4,096.

### The first-state tool (09 §6)

The tool replays goosecoin-2 with the node's own code and writes the first state of
goosecoin-3. On a copy of the live chain of 2026-11-30 (1,054 blocks) the lead's run gave
23,163,762,890 base units mined = 7,256,318,263 in balances + 215,802,256 locked +
15,691,642,371 held; 17 carried addresses with 22,453,996,380; 14 of them have never sent, so
no key is on record for them and each is claimed with the key whose hash it is.

Advisor A wrote the conversion again from 09 alone and compared, at 28 heights of the sample
and at 31 heights of a made-up goosecoin-2 chain of 20,400 blocks with the real constants:

```
SAME bytes_equal=True
account differences in all: 0
replay 1054 blocks, pow_hash calls 1054, 30 s
```

Advisor B tried to get a wrong state out of it: none from honest input, the same bytes under
28 variations of the run, and

```
random stories done {'runs': 936, 'agree': 936, 'disagree': 0, 'refused': 0}
SUMMARY 94 planted bugs: 23 NOT CAUGHT: no difference on any input tried; 5 NOT CAUGHT: wrong report, state file right; 66 caught by the tests
```

| id | finding | what was done |
|---|---|---|
| N-F1 | The tool refused to run when a key on record was 32 zero bytes. goosecoin-2 lets anyone link such a key to an address of their own for nothing, so anyone could stop every first state | 09 §6: a text on record that is no key, or is all zeros, gives `claim_key` = 32 zero bytes, which reads as "no key" (§4.2 b), and the report lists it. Nobody else's coins are touched by it |
| N-F2 | The report named only `goosechain.py` by hash; the replay also runs the node's other files | 09 §6: every file the replay runs is named by SHA-256 in the launch values |
| N-F3 | Every block check of goosecoin-2 is a Python `assert`. Run with assertions off, the tool took a forged chain and wrote a state: `proof_of_work_checked False hashes 0`, exit 0 | 09 §6: the tool MUST refuse to run with assertions off, and to write a file unless the proof of work of every block was computed. (The same holds for a goosecoin-2 node started that way; told to the owner's coordinator) |
| N-F4 | A `TREASURY` that is a carried address was accepted | 06 §1 and `params.check_constraints` (641d3e2), with a test |
| N-F5 | An odd key text linked to an empty address stopped the tool; Python's limit on the digits of an integer was not pinned | 09 §6 (the key with N-F1; the limit pinned to 4,300) |

The sample ends before the first held tranche is released (block 10,080), so the drip at the
real constants is covered by advisor A's made-up chain only.

The builder then made the seven changes on its branch (7c20e4b). The lead's runs there: the
tool's tests with the chain sample, a full run at H = 1,053 with every node file named in
the launch file, and the same run with assertions off.

```
151 passed in 80.51s (0:01:20)
state file  114117 bytes, sha256 b795ac6f32aecb2a07eb806a1088a088ce9ddec11606dd539baf507c8ce15f79
proof of work checked: yes (1054 block hashes)
REFUSED: Python runs with assertions switched off (-O, -OO or PYTHONOPTIMIZE); the goosecoin-2 node checks its blocks with assertions, so this tool will not run so
```

The state file is byte for byte the one from before the changes, and the refused run wrote
no file. Not done: no advisor has looked at the changes, and the review's 94 planted bugs
were not run again.

### Mining and pool mode

Advisor A wrote a model of the split from the texts and drove it beside the pool:

```
TOTAL: 14 runs, 2968 blocks, 7413 templates compared, 0 split differences from the model, 0 block or payment differences, 0 window differences at 105 restarts, 88 reorgs, 51 templates where a greedy reading of the MAX_SPLIT cut differs; 295 s
SUMMARY: 32 kills, 2 wrong
SUMMARY: 89 planted bugs: caught by a scenario 44, by a test only 24, by nothing 21
```

Advisor B mined dishonestly: no share counted twice or without its work, and no withholding,
timing or address-splitting paid more than honest mining (`-0.87%` and `-11.97% per share`
for the two dumping strategies). 200,000 hostile calls left memory flat and the file whole.

| id | finding | what was done |
|---|---|---|
| N-P1 | A sign-in is bound to nothing. Whoever sees one can replay it, gets the owner's live session, hands in 20 bad shares and has the owner's ADDRESS barred for 10 minutes, again and again: `victim tries a FRESH honest sign-in while barred: {'ok': False, 'error': 'not_allowed', ...}` | `INTERFACE.md` §4: a session belongs to the peer that opened it; bad shares bar that peer, never the address; an active session is not ended by another sign-in; a sign-in travels over TLS only. Fix list P-1. Open: binding a sign-in to one node |
| N-P2 | More newcomers than the window can bring in are never paid: `flood of 200 newcomers (424 shares): paid per share -56.4% against the average; 56 of them (112 shares) paid nothing at all`. At a launch every miner is a newcomer. 07 §3 promises that they are brought in | **Open, for the owner**: it changes what members are paid. Written into `INTERFACE.md` as a known limit with two ways out |
| N-P3 | A member mined work one block ahead of its own tip at any target the pool named, without an alarm | At most 20 seconds on a parent the node does not know, then the alarm `pool_ahead`. P-4 |
| N-P4 | One actor with about 5,000 made-up addresses can hold all 20,000 sessions by asking for work, and honest miners get `busy` | A peer holds at most 32 sessions, and a session lives on accepted shares, not on asking for work. P-2 |
| N-P5 | With no peers the pool and solo mining went on building blocks, and a share for work handed out before made a block while the node was not ready | The three classes take a `ready` function from the network part; no work and no block while not ready, the share still counts. P-3 |
| N-P6 | The order of the window after a restart is tested by nothing (a planted bug that reverses it changes 73 to 186 splits a run); a kill between the core taking a pool block and the count being written loses one from "blocks found" (the 2 of 32 above; no pay is touched) | P-5 |
| N-P7 | Small: a fourth nonce set kept for each session, a pool name that no sign-in can verify is taken, a sum check in the long run that is always true | P-6 |

The builder's long run (2,000 blocks, 30 members) as the lead ran it:
`operator paid 0, members paid 4,394,913,486, rewards 43,949,440,175; worst member off 0.58%`.
The advisor's run with random arrival gives up to 2.46% against a member's accepted shares
at 1,512 blocks: that is the window's noise, not a fault.

The builder then made the six changes on its branch (0c46f4a), from a copy of the lead's
text, since nothing is merged. The lead ran the first advisor's pay model against the changed
pool and it found a slip of the fix round itself: the share that finds a block was put into
the window after the next template had been built (`1467 split differences from the model,
566 block or payment differences`). The builder put it back, with a test. The lead's runs on
0c46f4a: the pay model, the tests, the slow set, the scenarios, and the dishonest miner's
replay attack.

```
TOTAL: 12 runs, 1944 blocks, 4829 templates compared, 0 split differences from the model, 0 block or payment differences, 0 window differences at 60 restarts, 56 reorgs, 87 templates where a greedy reading of the MAX_SPLIT cut differs; 85 s
114 passed, 3 deselected in 21.77s
3 passed, 114 deselected in 42.91s
18 scenarios, 297 steps, 0 failed, 0.3 s
victim's live sessions now: 1
victim tries a FRESH honest sign-in while barred: {'ok': True, ...}
```

Left as it is: a kill in the instant between the core taking a pool block and the commit of
its share leaves "blocks found" one low and loses that one unanswered share (the block
itself is in the chain; the order protects the block). A reorg to a tip that is not higher
is not tested. Sessions do not outlive a restart of the pool. No advisor has looked at the
changes, and the 89 planted bugs were not run again.

### The network part

Built on the real core (63c00a2) and run by the lead, not reviewed:

```
93 passed, 3 deselected in 102.36s (0:01:42)
3 passed, 93 deselected in 37.28s
```

The second line is the slow set. The private-network tests run real node processes over
loopback sockets: a node that hears a cheap branch of 1,441 blocks first ends on the honest
chain (in the slow set), a node behind a router pushes what a public node lacks, and a node
with no answer from a peer for 60 seconds is not ready unless started `--alone`. The builder
reports one test that fails about once in eight loaded runs without a found cause (the 503
for a 257th connection does not arrive).
That is the first thing to look at when the work is taken up.

### Owed when the work is taken up

- The fix lists of the core (F-1 to F-15), the first-state tool (seven points) and the pool
  (P-1 to P-6): what their builders finished is noted with the saved branches. Each fix
  round wants one advisor on the changes.
- Two advisors for the network part, after it has been moved onto the fixed core (the
  `early` snapshot and its event, no template while not ready, the `ready` function of the
  pool, and a branch that is taken only as a sequence of headers).
- The owner's decision on N-P2.
- Then: the parts into one branch, a private network run with mining, and the rest of the
  plan (apps, old against new payouts, gate G0 with three advisors).

## Rule changes of 2026-12-01: no dev fund, no maturity tax, the spread first payout in the library

g decided on 2026-12-01 that goosecoin-3 has no dev fund and no maturity tax (ISSUES F1, F2).
The same round put the spread first payout of 08 §6.1 (ISSUES O7, decided on 2026-11-30) into
the library. No advisor has read these changes yet.

| what | where in the text | in the library |
|---|---|---|
| No `TREASURY` and no `DEV_FUND_PCT`. A payout day shares out the whole budget; a vault release pays its whole `gross`; no address is a special case | 03 §2.4, §2.5, §4.4, §4.8, §4.10; 06 §1, §3; 09 §4.3 | `params.py`, `transition.py` |
| No `MATURE_BLOCKS`, `TAX_MAX_PPM`, `LOT_BUCKET`, lots, `tax_and_lots` or `add_lot`. A send needs `balance >= amount + fee`; the leaf has no `lots_hash` (121 bytes at least), an account in the state file 93 | 02 §6.4b; 03 §3.1, §3.2 ("not used"), §4; 05 §1 to §3, §6 | `transition.py`, `validity.py`, `offer.py`, `state.py`, `statefile.py` |
| The spread first payout: `pile` in the science state and in `ext_root`, 17 bytes in the state file after `last_export`, `SPREAD_DAYS` (1 to 254) in `PARAMS_HASH`, and the first state starting at (255, 0, 0) | 08 §6.1, §7; 05 §6; 06 §1, §3 | `transition.spread`, `state.py`, `statefile.py`, `params.py` |
| Item 17 of 03 §5: the pile, and the pool and the vault never holding less than it still locks. Items 3, 5 and 7, which were about lots and the tax, stay as "not used" | 03 §5 | `invariants.py` |
| A wallet's quote is amount plus fee | 07 §4 | `offer.send_cost`, the node's quote call |
| goosecoin-2's fresh coins are plain balance; a tranche already dripping is carried as its size | 09 §6 | `firststate/conversion.py` |

The new pinned values (06 §2): `PARAMS_HASH` `2d8f17e5…0725`, the root of the first state
`c19224b4…ea59`, `CHAIN_ID` `cc77ac56…dfc0`.

Two choices the text did not make by itself:

- **A tranche that goosecoin-2 is already dripping.** goosecoin-2 paid its 1% to the dev fund
  at the release and drips the rest, the size. Carried with its `gross`, goosecoin-3 would pay
  that 1% a second time, to its owner, and the sum of 03 §5 item 1 would not hold. It is
  carried as `(size, release)`, so it drips on exactly as before; refusal 2 of 09 §6 checks
  the unpaid amount against that. A tranche not yet released is carried with its `gross` and
  paid whole.
- **When the pile moves.** On every payout day with gains, also when every share rounds to 0.
  A payout day without gains leaves it alone (08 §6.1).

Runs on the branch, by the lead:

```
python3 chain3/vecgen/gen.py --out spec/vectors   wrote 3537 vectors in 132 files (same bytes twice)
python3 chain3/vecgen/run.py spec/vectors         3577 passed, 0 failed, 0 skipped
pytest chain3 (default)                           1097 passed, 2 skipped, 11 deselected
pytest chain3 -m slow                             11 passed
node scenarios                                    71 scenarios, 833 steps, 0 failed
pool scenarios                                    18 scenarios, 297 steps, 0 failed
pytest fetchers/a, b, c                           153 passed
fetchers/testnet scenarios.py basic (a,b,c)       7 checks passed, 0 failed, RESULT OK
```

Removed vectors: the dev fund chains `eco-dev0`, `eco-dev1`, `eco-dev100` and the taxed sends
`tax-age-*`. New: `eco-drip7` (`SPREAD_DAYS` 1), `eco-spread254`, `eco-saturated`,
`spread-walk` (the first payout day, a payout day without gains, the last part, a pool and a
vault that goosecoin-2 left full) and `whole-balance-1`, `whole-balance-2`. Node scenario W-1
on the quote of the tax is replaced by a send of the whole balance and one unit more.

Owed: the Rust node, and one advisor on these changes.

## Node fix round of 2026-12-01

Two reviews of the Python reference node (draft, nothing live) found fifteen points. Node
policy and the node only: no rule of 01 to 06, 08 or 09, no vector and nothing of `goose3`
changed. Each finding has a regression test named `R<n>` in
`chain3/tests/node/test_node_fixes_1201.py`, `chain3/tests/nodenet/test_n_fixes_1201.py` or
`chain3/tests/nodemine/test_fixes_1201.py`; the reviewers' scripts are among them.

| # | Finding | Resolution | Where |
|---|---|---|---|
| 1 | CRITICAL. The bracket scan of a JSON body (`_TOKENS` regex) backtracked quadratically on an unterminated string full of escapes: 32 KB took 4 s with the GIL held, from any request and from answers a pool sent a member | One linear pass: the next quote or bracket is searched for, a string is consumed by one anchored match with no alternative to try. 600 KB of the hostile body is refused in about 0.04 s; a fuzz test shows the same verdicts as the old scan on valid JSON | `net/wire.py` `check_depth` |
| 2 | CRITICAL. One failed body fetch stopped catching up for good: ids stayed asked for the life of the connection, and a named peer's connection never ends | A failed ask (sync reports it with `ask_failed`, or no body within `ASK_TIMEOUT`) frees its slot at once; peers never asked for that body come first; the same peer is asked again after 10 s, doubling up to 120 s. 07 §5 "Missing bodies" reworded; scenario B-8 replaced | `core.py` `wanted`, `asked`, `ask_failed`; `net/sync.py` `_bodies`, `_asks_over`; `limits.py` `ASK_RETRY`, `ASK_RETRY_MAX` |
| 3 | MAJOR. The side bound counted the best header chain ahead of the tip and trimmed headers right after their proof of work; the next batch was `unknown_parent` and most hashing was wasted | The kept chain with the most work, when it is ahead of the tip, does not count against `SIDE_BLOCKS` (its bytes still count against `SIDE_BYTES`; it is bounded by its proofs of work and `MAX_MISSING`); a header is never trimmed by the call that stored it; the bound is also met after a new tip. 07 §2 "What is kept of side branches" says so; scenario B-3 (side bound) rebuilt | `core.py` `_trim_side`, `_ahead_chain`, `_fresh`; `side.py` |
| 4 | MAJOR. `_offer_block` read a header that `_trim_side` had just forgotten: AttributeError, answered INTERNAL | Cannot happen with `_fresh`; a guard answers `dropped` should it ever | `core.py` `_offer_block` |
| 5 | MAJOR (policy, the lead's decision). One newer-version header with one block of work made `ready()` false until a restart | The alarm `version` is raised and logged as soon as a chain of headers that fail only 02 §2.5 has more work than the tip, but it blocks building only while that chain is more than `VERSION_LEAD` (6) blocks of the tip's work ahead; it is judged again when the tip moves and when such headers come again, and it goes away by itself. `/local/status` has `version_alarm`: null, `listed` or `blocking`. 07 §3 and §5 "Versions", INTERFACE §2 and §5, scenario B-9 | `core.py` `version_state`, `_version_update`, `_version_probe`; `net/app.py` `local_extra`; `limits.py` `VERSION_LEAD` |
| 6 | Minor. Solo mining offered a found block before its ready check | Readiness first; finds made while not ready are dropped with a warning, as the pool does | `mine/solo.py` `tick` |
| 7 | Minor. Every accepted block was relayed (side blocks, catch-up blocks) | The core marks a block for relay only when it is the tip after the call; sync posts only the last block of a run it fetched, and never to the peer it fetched it from. INTERFACE §2 "News" | `core.py` `_take_body`; `net/sync.py` `_run`, `_after_peer`; `net/peers.py` `post_news` |
| 8 | Minor. A named peer that claims more work and gives no headers was only penalised | Its wait doubles each time, up to a minute; a poll with headers, or with no such claim, ends it | `net/peers.py` `schedule`; `net/sync.py` `_poll`, `_catch_up` |
| 9 | Minor. `/p2p/waiting` listed at most 5,000 ids in arrival order with admin entries last | Every list is listed (at most 6,008: 5,000 sends, 1,000 claims, 8 admin entries), admin entries first, then claims, then sends. INTERFACE §2 | `waiting.py` `_in_order`; `net/limits.py` `WAITING_MAX`; `net/sync.py` `LISTING_MAX` |
| 10 | Minor. When even the 503 did not fit the answer budget, `answer_taken` was set anyway and the budget drifted below zero | Only what was taken is given back | `net/server.py` `_drain_done` |
| 11 | Minor. Blocks given up for a checkpoint at start were stored as INVALID/CHECKPOINT for good | They are deleted with what builds on them, and the block at the checkpoint height is remembered as refused in memory only, as at run time; such verdicts an earlier version stored are deleted at start. 07 §2 | `core.py` `_checkpoints_at_start` |
| 12 | Minor. A member raised `pool_work` on a block race and could keep a stale job; a member behind its pool after a restart kept `pool_work` until `/local/pool` was called again | Work on another block of the tip's height is taken: checked against the header chain when the node knows that parent; when it does not (the node keeps no block of equal work, 07 §2) it is mined for the 20 s of INTERFACE §4, then `pool_ahead` is listed without sending the node mining alone. Work more than one block ahead is waited for. `pool_work` and `pool_behind` are listed only while they last; an alarm always stops the work it came with. INTERFACE §4; the open point on it is closed | `mine/member.py` `check_work`, `_take_work`, `_alarm`, `_over`, `_check_ahead` |
| 13 | Minor. `/api/quote` said enough: true for a fee below `MIN_FEE` | The quote runs the amount and fee checks of 02 §5.4 a and b; `enough` false comes with the code `POST /api/tx` would give (`E_TX_AMOUNT`, `E_TX_FEE`, `E_TX_FUNDS`). INTERFACE §3 | `net/api.py` `quote` |
| 14 | Minor. The launcher read `s["tip"]` unguarded; an error object killed it with every node | Every field of the status line is read with a guard | `testnet/run_local.py` `status_line`, `balance` |
| 15 | Wording and ids. `POST /p2p/snapshot` answered `id` null; the core's `snapshot` event used SHA-256; INTERFACE §4 did not say a pool name holds no port | Every snapshot result and the event carry the id INTERFACE §2 defines (one function, `waiting.snapshot_id`); INTERFACE §4 says the name is the host without a port | `waiting.py`; `net/entries.py`; INTERFACE §2, §4; `mine/pool.py` (message) |

Decided differently from the wording of the findings, with the reason:

- **5.** The rule "blocks readiness only while headers with the newer version form a chain
  with more work than our tip" would still stop every node on the one cheap header of the
  review: that header extends the tip, so its chain has one block more work than the tip
  for as long as nobody builds, and nobody builds while not ready. Blocking therefore needs
  a margin, `VERSION_LEAD` = 6 blocks of the tip's work, a node's own number. The alarm itself
  is still raised and listed from one block on. A minority cannot keep a newer-version chain
  6 blocks ahead of the network; a network that has really moved on does so in a few blocks.
- **12.** "Work at our tip height whose parent we know": a node never keeps a block of the
  same work as its tip (07 §2 drops it), so in a race it usually does not know the pool's
  parent. Such work is taken under the existing 20-second rule for unknown parents, and the
  `pool_ahead` that may follow is no fault of the pool.

Recorded, not fixed:

- A body that does not belong to its header, offered for a block the node already has, is
  answered `known` with no penalty (lenient, harmless: nothing is stored or checked).
- The RandomX hashes of shares run on the core thread; their cost has not been measured.

## Fresh balances (g, 2026-12-02): carry-over and claim taken out, reviewed

g decided that goosecoin-3 starts with fresh balances. Carried addresses, the claim (type 0x03),
the Ed25519 check, `claim_key`, the claim codes, invariant 15 and the node's claim handling were
taken out (file 09 lists them). Two independent reviewers read the change; neither saw the other's
report. No consensus bug was found in the rules library. Worked in:

- The goosecoin-3 rule "height 0, empty first state" was checked only on two keywords of
  `get_params`; an override or `replace()` got past it. It is now a constraint as well (06 §1),
  with a test.
- `goosenode/INTERFACE.md` and `goosenode/scenarios/README.md` still described the waiting
  claims, `claim_key` in `/api/account` and `/api/carried`; updated. CHANGES rows 18 and 19 still
  pointed at the removed 09 §6; updated.
- The node's store schema goes from 1 to 2, so a data folder written before the change is refused
  instead of misread (the leaf lost `claim_key`). The Railway test network keeps its files in a
  new folder (`CHAIN_DIR`, deploy/README) and the old chain's files stay on the volume.
- The "type 0x03 is not used" offer case is now long enough to reach the type byte.
- Stale comments (params, limits, `__main__`, invariants) and an unused import fixed.

Recorded, not changed: the state file `format` stays 1, because no goosecoin-3 state file was ever
published. A test network with the empty first state has the same `CHAIN_ID` before and after the
change, so an old node and a new one would connect and refuse each other's blocks; only private
test networks are affected.

## Rust R3 (mining, the goose pool, pool members): two reviews, 2026-12-02

Two independent reviewers read the Rust port (node/crates/goose-node/src/mine, net/mining.rs) at
d0b24c8: one against the Python reference line by line, one as an attacker of `/pool/` and as a
malicious pool. Neither found a way to pay the wrong address, credit another miner's shares, mint a
block that was not mined, or crash the node from outside. Worked in (the Rust node now differs from
the Python reference here; none of it is a chain rule):

- A share whose write to `pool.sqlite3` fails is answered `busy`; it no longer stops the node.
- A job of the core thread that panics loses its answer, not the core thread (as the Python loop).
- A RandomX cache build that panics still wakes whoever waits for it.
- `/pool/` checks pool mode with a flag, not the pool's lock, so strangers do not queue behind a hash.
- A damaged pool file (an unreadable address or block count) refuses to start instead of reading as
  a shorter window.
- The pool counts an IPv6 sender by its /64 for sign-ins, sessions and bars.
- The 32-sessions-per-peer bound also holds when a sign-in replaces another peer's silent session.
- A peer barred for bad shares loses all its sessions, not only the one that sent them.
- A template with the same bytes as the last one gets no new job id, so one nonce cannot be credited
  on two jobs.
- A clock that goes back no longer rebuilds the template at every call.
- A member waits RETRY_SECONDS after work it refuses, and after a sign-in answer that has run out.

Recorded, not fixed: the pool checks every share's RandomX hash on the core thread. Sessions that
send up to 19 bad shares in 10 minutes each can keep that thread busy (estimated, not measured:
about 630 light hashes a second at 20,000 sessions), which delays transactions and members' shares
but not blocks. Moving share checks to their own threads is owed before a public pool (R5).
