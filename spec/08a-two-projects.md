# 08a. A second science project: Asteroids@home

**Not at launch (g, 2026-12-03): goosecoin-3 launches with Kessler@Home alone; Asteroids@home is
added after launch by a rule change at a block height (§2).**

**Status: text approved by g at 09:47 UTC on 2026-12-02, for the Rust build (written before launch; Goose3 has since launched without Asteroids@home, see above). Written 2026-12-02, after g chose Kessler +
Asteroids@home as goosecoin-3's two science projects (09:15 UTC) and asked to fold it into the Rust
build if feasible (09:27 UTC). g's picks so far: the project list is fixed in the rules (09:37
UTC), and all science pay stays on Kessler, with Asteroids only as a fallback (09:39 UTC), and Asteroids runs on GPUs only (09:40 UTC). It amends 08, 06 §1 and
§3, 05 §4 and 03 §2.3 to §2.5; where this file is silent, those files hold as written.**

Plain-language review, measurements and the picks g has to make: the thread
"[goosecoin-3] Review the Asteroids@home add-in plan". This file is the rule text that follows from
those picks: a fixed list in priority order, and no stored "dry" state.

## 1. In plain words

- goosecoin-3 knows a short, fixed list of science projects. The list is a launch parameter, like
  `SCI_TEAM` today: at launch it holds Kessler@Home (project 1, team 79) alone; Asteroids@home
  (project 2, team 5248) is added after launch (§2). Changing the list is a rule change at a block
  height, with g's approval. No key can change it.
- Everything in 08 now happens **per project**: a user is a pair `(project, user ID)`, a snapshot
  names its project, each project has its own `last_export`, and an address can be paid by at most
  one user **per project**. So one wallet can link one Kessler account and one Asteroids account.
- Still at most one snapshot per block. Seven exports a day (six Kessler, one Asteroids) never
  need two in one block.
- One window (48 hours), one cap and one floor for both. A 48-hour window always holds two daily
  Asteroids exports, so Asteroids needs no window of its own.
- **Kessler first, Asteroids as fallback.** The list is in priority order. On a payout day the
  whole science budget goes to the **first** project in the list that has gains that day, shared
  among its gains exactly as 08 §6 shares it today. Kessler is first, so while Kessler has gains
  Asteroids is paid nothing.
- Kessler is "dry" on a payout day when it has no gains (fewer than `MIN_ACCOUNTS`): its file
  stopped, or nobody on the team earned credit in the last 48 hours. Then Asteroids is paid that
  day. When Kessler has gains again it takes over again by itself. There is no "dry" state to
  store. If no project has gains, the pool and the vault wait, as today.
- Asteroids credit is booked all along, so the switch pays at once: on the first day Kessler is
  dry, Asteroids users are paid for their credit of the last 48 hours.
- **With one project, every byte is as today.** A network whose list holds only project 1 has the
  same parameter hash, state root, snapshot rules and payouts as the current text, so the vectors
  of `spec/vectors` (how many is the `total` of its `MANIFEST.json`) stay valid unchanged and keep
  checking the Rust port against the Python reference.

## 2. Parameters (06 §1, §3)

New: `SCI_PROJECTS`, a list of 1 to 8 rows `(id u8, team u32)`, in priority order.

| network | `SCI_PROJECTS` |
|---|---|
| goosecoin-3, goosecoin-3-rehearsal, goosecoin-3-test | `(1, 79)`: Kessler@Home alone at launch (see below) |
| every network of `spec/vectors/nets` made so far | `(1, SCI_TEAM)` |
| the two-project vectors (§11) | their own networks, `(1, 79), (2, 5248)` |

**Asteroids@home comes after launch (g, 2026-12-03).** Every built-in network starts with
Kessler@Home alone, so a built-in network hashes, roots and pays exactly as a one-project network
(§1). Adding `(2, 5248)` later is a rule change at a block height with g's approval, and needs the
off-chain half (link records, wallet and fetchers for project 2) and an independent check of this
file first. This file is the rule text for a network with two projects from its first block; the
Rust rules keep that code, tested by the two-project vectors on their own networks. The switch on a
running chain still needs its own text: as written here, a second row changes `PARAMS_HASH` and so
`CHAIN_ID` (06 §2, §3), which a live chain cannot do. That text must keep both unchanged, add
project 2's state (§4, §8 and the state file) at the switch height, and name a new version in
`VERSION_SCHEDULE` (01 §9).

Constraints (06 §2): ids distinct, the first row is id 1, every id between 1 and 8, every team
between 1 and 2^32 - 1 (a new user has team 0, so a team of 0 would count credit from anyone); the
team of row 1 equals `SCI_TEAM`. The order of the rows is the priority order. (`SCI_TEAM` stays as
a parameter so that one-project networks hash as today.)

`PARAMS_HASH` (06 §3): when `SCI_PROJECTS` has one row, the hash input is unchanged. When it has more,
append at the very end:

```
|| u8(number of rows) || for each row, in list order: u8(id) || u32(team)
```

## 3. Bytes (08 §3, §10)

- Snapshot `project` (08 §3.2): an id in `SCI_PROJECTS`. Any other value is a content failure
  (`E_CANON`), as a value other than 1 is today.
- Request and keep record `project` (08 §10.1, §10.2): an id in `SCI_PROJECTS`; otherwise the bytes
  are not a request (oracle rule, not a chain rule). `project` is already inside the signed `core`,
  so a request for one project can never be used for the other.
- The science section keeps `snapshots: count u32, MUST be <= 1`. `sci_version` stays 1.

## 4. State (08 §2)

- `last_export` becomes one u64 per project in `SCI_PROJECTS`, each 0 at the start.
- `users` is keyed by `(project, user_id)`. A user's fields are unchanged.
- "A user ID pays one address, and an address is paid by at most one user ID" becomes: a
  `(project, user_id)` pays one address, and an address is paid by at most one user **of each
  project**.

## 5. Checks (08 §4.2)

Read every "user" as "user of the snapshot's project" and every `last_export` as that project's:

- c: `export_time > S.last_export[project]`; the rest of c unchanged.
- e: `a MUST NOT be the address of any user in S` becomes "of any user of this project in S". The
  rest of e reads `S.users[(project, u)]`.
- f: every entry's `user_id` is a user of this project in `S` or confirmed by this snapshot.
- d and h are unchanged: one oracle set signs for every project, and the signed `core` already
  holds the `project` byte.

## 6. What the records do (08 §5)

C7 runs on the users of the snapshot's project, with that project's team in place of `SCI_TEAM`:

```
team(p) = the team of project p in SCI_PROJECTS
    if users[(p,u)].team == team(p) and team == team(p) and milli > users[(p,u)].milli: ...
last_export[p] = export_time
```

Bookings: for each member `a` of the block, and for **each** project `p` in ascending order, if `a`
is the address of a user `(p, u)` (after this block's confirms), book that user as today. One
member can therefore add a booking to two users, one per project.

## 7. Payout day (08 §6, 03 §2.3 to §2.5)

```
for each project p in SCI_PROJECTS, in list order (the priority order):
    gain_p[a] = the 08 §6 rule over the users of p only (same WINDOW_BLOCKS, CAP_MILLI, FLOOR_MILLI)
    if the number of gains in gain_p >= MIN_ACCOUNTS:
        gain = gain_p;  stop                                 (the first project with gains is paid)
if no project had gains:  there are no gains today            (as today: pile, pool, vault wait)
```

Then 03 §2.3 to §2.5 and 08 §6.1 run exactly as written today, on that one `gain`.

- With one project this is the rule of today, word for word.
- 08 §6.1 (the first payout, spread) starts on the first payout day on which **any** project has
  gains. It does not start again when payouts switch from one project to the other (g's pick of
  2026-12-02 08:45: no spread of built-up science pay after outages).
- Why no stored "dry" rule: a project whose file stops has no new rises, so its gains fall to zero
  within one window (48 hours) and the next project in the list is paid. When its file comes back,
  the rises arrive with the next snapshot and it is paid first again.
- What this means in practice: if Kessler's file stops, Asteroids is paid from at most 48 hours
  later. If Kessler runs out of work but a few team members still earn some Kessler credit, Kessler
  stays first and those few share the whole budget until their gains stop too. (A threshold such as
  "dry below N accounts" would change that; it is not proposed here, to keep the rule small.)

## 8. Fingerprint (08 §7, 05 §4)

```
users_hash(p) = H("sci-users", u32(number of users of p) || user_hash(u) for each user of p, ascending by id)
ext_root      = H("ext", oracle_hash || u64(last_export[1]) || pile_bytes || users_hash(1) || extra)
extra         = nothing                                     if SCI_PROJECTS has one row
              = for each project p >= 2, ascending: u8(p) || u64(last_export[p]) || users_hash(p)
```

`user_hash` is unchanged (the project is given by which `users_hash` holds it). The state file
(05 §6) gets the same rule: one-project networks write exactly today's bytes. With more projects,
right after the users of project 1 (and before the accounts), for each project `p >= 2` in
ascending order:

```
u8(p) || u64(last_export[p]) || u32(number of users of p) || the users of p, as 05 §6 writes a user
```

A file whose further projects are not exactly those of `SCI_PROJECTS`, ascending, fails item 3 (the
one encoding). Invariant 13 holds per project: within one project no two users pay the same
address.

## 9. Oracles (08 §9, not chain rules)

- **Per-project configuration:** the base address of the statistics folder
  (`https://kesslerathome.org/stats/`, `https://asteroidsathome.net/boinc/stats/`), how often
  `tables.xml` is polled (Kessler every 2 minutes; Asteroids every 15 minutes, with
  `If-Modified-Since`), and the turn period `P` below (Kessler 14,400; Asteroids 86,400).
- **Accepting a file (fixes a rule that would never accept Asteroids):** today an oracle refuses
  `user.gz` when its `Last-Modified` is before that of `tables.xml`. Kessler writes both at the same
  second; Asteroids writes `user.gz` first (22:15:09 UTC on 12-01) and `tables.xml` last (22:16:46),
  so that rule refuses every Asteroids export. New rule, for every project: download `tables.xml`,
  then `user.gz`, then `tables.xml` again; use the pair only if both `tables.xml` downloads show the
  same `update_time`, and the two `Last-Modified` times are no more than 3,600 seconds apart. The
  oracle is ready 20 minutes after the **later** of the two `Last-Modified` times.
- **State used / check and sign item 3 / rebuild:** "a block that holds a snapshot" becomes "a block
  that holds a snapshot **of the same project**". Snapshots of different projects read and write
  different users and different `last_export` values, so neither can break the other.
- **Turns:** turn `t` belongs to the oracle at position `(export_time / P + t) mod n`, with `P` of
  the snapshot's project. With `P` = 14,400 a daily export would give turn 0 to the same oracle
  every day; 86,400 turns it round.
- **Archive:** Asteroids' `user.gz` is about 9.5 MB a day (about 3.5 GB a year). Oracles keep every
  full file they signed for at least 30 days, and forever the part that a snapshot used (the
  users with a code, the users in the state) together with the full file's hash.
- **Politeness:** one plain User-Agent with no personal details; never `show_user.php` in a loop.
- One block producer rule (07 §3): with two waiting snapshots of different projects, include the
  one with the lower `base_height` first, then the other in a later block.

## 10. Wallets (08 §10.4, not chain rules)

- One code (`code(addr)` of 08 §9) serves both projects. The wallet signs one request per project,
  so the Asteroids link is already on the chain when Kessler runs dry.
- The wallet attaches Asteroids with a BOINC **resource share of 0**. BOINC treats such a project
  as a backup: it asks it for work only when the other attached projects have none. So the
  computer runs Kessler while Kessler has work and moves to Asteroids by itself when it has not,
  with no wallet code. (Short gaps in Kessler's queue also make it run some Asteroids work; that
  credit is paid only if Kessler is dry on a payout day.)
- Tell the user that an Asteroids link can take a day or more to show: the next daily file, plus the
  time until their first task is checked. Every Asteroids task is sent to two computers
  (minimum quorum 2), and credit is granted only when the second one has reported.
- Set the account's "Use CPU" off (`no_cpu`) only on Asteroids accounts the wallet itself
  creates. On an existing account it would also stop that person's CPU work on their other
  computers, so the wallet asks first. GPU-only is a wallet setting: the chain cannot see whether
  credit came from a CPU or a GPU.

## 11. Test vectors to add (Rust)

The vectors of `spec/vectors` run unchanged on one-project networks. New two-project networks and
cases, written by the Rust generator and checked by hand:

1. A two-project network whose parameter hash, genesis and first payout day are worked by hand.
2. A snapshot of project 2 on a one-project network: `E_CANON`. A snapshot of project 3 on a
   two-project network: `E_CANON`.
3. `export_time` rises per project: a project-2 snapshot with an `export_time` below project 1's
   `last_export` passes; one at or below project 2's own fails `E_SNAP_TIME`.
4. One address linked to a Kessler user and an Asteroids user; a confirm that gives one address a
   second user of the **same** project fails `E_SNAP_CONFIRM`.
5. A block whose member is the address of two users books both.
6. Payout with both projects having gains (all to Kessler), with only Asteroids having gains (all
   to Asteroids), and with none (nothing paid, pile waits). An address with gains in both is paid
   only its Kessler gain.
7. A link move on project 2 while the same address stays linked on project 1.
8. The switch: Kessler's last snapshot ages out of the window, Asteroids is paid that payout day;
   a new Kessler snapshot with rises, Kessler is paid again.
