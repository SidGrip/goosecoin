# Test vectors for a second science project (08a)

These vectors check spec 08a (Kessler@Home first, Asteroids@home as the fallback). The Python
reference has no 08a, so they are written by the Rust rules library, not by `chain3/vecgen/gen.py`,
and they live here so that `spec/vectors` stays exactly what the reference writes. The layout and
every op are those of `spec/vectors/README.md`; a network's `params` also holds `SCI_PROJECTS`, a
list of `{id, team}` in priority order.

    cd node && cargo run --release -p goose-vectors --bin gen-two-projects -- ../spec/vectors-2proj --report <report.json>
    cd node && cargo run --release -p goose-vectors --bin goose-vectors -- ../spec/vectors-2proj
    cd node && cargo run --release -p goose-vectors --bin core-vectors -- ../spec/vectors-2proj
    python3 -I node/tools/check_two_projects.py spec/vectors-2proj <report.json>

The generator states the verdict it expects for every block and stops if the rules give another.
`check_two_projects.py` is the hand check: with hashlib alone it works out again the parameter hash,
the first state root, the first block and CHAIN_ID of `two-projects`, the layout of its first state
file, and on every payout day of `two-main` and `two-spread` which project is paid, the budgets after the
spread, and the pool and vault lists.

What is here (08a §11):

| item | where |
|---|---|
| 1. a two-project network, its hash and first block worked by hand | `nets/two-projects.json`, the hand check |
| 2. project 2 on a one-project network, project 3 on a two-project network: `E_CANON` | `cases/`: `block/one/E_CANON/project-2`, `block/two/E_CANON/project-3` |
| 3. `export_time` rises per project | `cases/`: `accept/asteroids-export-below-kessler`, `E_SNAP_TIME/asteroids-export-not-above-its-own`, `E_SNAP_TIME/kessler-export-not-above-its-own` |
| 4. one address with a Kessler and an Asteroids user; a second user of one project fails | `chains/two-main` blocks 1 and 2; `E_SNAP_CONFIRM/second-user-same-project` |
| 5. one member books two users | `chains/two-main` block 5 (address A books users 101 and 201) |
| 6. payout with both, only Asteroids, none; A paid only its Kessler gain | `chains/two-main` payout days 8, 12, 16 (and 4: only Kessler) |
| 7. a move on project 2 while the address stays linked on project 1 | `chains/two-main` block 9 |
| 8. the switch to Asteroids and back to Kessler | `chains/two-main` payout days 12 and 20 |

Also: `E_SNAP_USER/kessler-entry-for-asteroids-user` (08a §5 f: entries name users of the
snapshot's own project), and `chains/two-spread` on `nets/two-spread` (MIN_ACCOUNTS 2, SPREAD_DAYS
3): a project with one gain counts as dry (payout days 4 and 8), both projects have enough gains
and Kessler wins (day 12), and the first payout's spread (08 §6.1) starts on an Asteroids day and
goes on, not started again, when Kessler takes over (days 8, 12, 16).
