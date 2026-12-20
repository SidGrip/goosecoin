# Desktop Wallet Faucet QA & Regnet Verification Suite

Self-contained, clone-and-run verification scripts for the native desktop wallet Faucet tab
(`node/crates/goose-wallet-app`) and `goosewallet send --nonce`.

## Quick Start

### 1. Standalone Wallet Checks (no external faucet checkout required)

Runs repository policy checks, JavaScript syntax + frontend invariant checks, web-bundle exclusion
verification, and all Rust unit/integration test suites:

```bash
./tools/faucet-regnet-test/run.sh --standalone
```

Or run the lightweight Node.js UI invariant check directly:

```bash
node tools/faucet-regnet-test/ui_faucet_checks.mjs
```

### 2. Full Live Regnet Honest vs. Recompiled Wrong-Metrics Verification

Requires a local checkout of the standalone Goosecoin faucet server (`server.py` + `bech32m.py`):

```bash
./tools/faucet-regnet-test/run.sh --faucet-dir /path/to/goosecoin-faucet
```

You can also pass `FAUCET_DIR=/path/to/goosecoin-faucet` in the environment. Add
`--skip-release-check` on headless machines without GTK/WebKit development libraries (skips step 3:
the `shell::` tests and release `goosecoin-wallet --check` desktop binary checks, while still
running all other Rust unit and integration suites, the live regnet node, honest and tampered
wallet probes, and the adversarial edge-case suite).

What `run.sh` verifies end-to-end without modifying your working tree:

1. **Policy & Web Isolation:** `python3 -I tools/repo_policy.py`, `node --check`,
   `ui_faucet_checks.mjs`, and `web/build.py` exclusion of `faucet.js` / `faucet-scene.js`.
2. **Rust Test Suites:** `goose-node` HTTP client tests and `goose-wallet-app` `--no-default-features`
   unit + integration suites (`faucet`, `wording`, `network`, `tab_panels`, `lang_packs`,
   `pool_pages`).
3. **Shell Tests & CLI Override Guards (unless `--skip-release-check`):** `goose-wallet-app`
   `shell::` tests plus release `goosecoin-wallet --check` verifying both `goosecoin-main` and
   `goosecoin-3-test` pins ship inactive (`configured: false`, `dev: false`, `payments: false`),
   refusing a valid loopback override on `goosecoin-main`, `goosecoin-3`, `goosecoin-3-rehearsal`,
   and `goosecoin-main-rehearsal` even with `--dev-test-net` (and on `goosecoin-3-test` without
   `--dev-test-net`), and accepting it only on `goosecoin-3-test` with `--dev-test-net`
   (`configured: true`, `dev: true`, `payments: false`).
4. **Live Regnet Honest Wallet (`regnet_good_wallet_probe.rs`):** Spins up a real compiled
   `goosenode` (`goosecoin-3-test`), real `goosewallet` hot wallet, and real `server.py --mode live`.
   Confirms wrong-genesis rejection, server metric parity, slow-sneak payout broadcast + on-chain
   confirmation, exact faucet hot-wallet debit (`payout + min_fee`), and 20-minute cooldown.
5. **Live Regnet Tampered Wrong-Metrics Wallet (`tamper_wallet_metrics.py` +
   `regnet_wrong_metrics_probe.rs`):** Copies the wallet source into an isolated temp directory,
   mutates compiled speed/step limits (`99999`), roundtrip (`10 ms`), cooldown (`0`), `escape_mult`
   (`0.1`), wire `goose_ko`/`force_egg`/`amount_goose`, and `DEFAULT_ROCKET_UNIT_BASE` (`0.001 GOOSE`),
   compiles it separately, and runs it against the same live regnet node and faucet server. Verifies
   all tampered wallets stay at `0.00000000 GOOSE` on-chain, the faucet pool balance stays unchanged,
   and an underpaid `0.001 GOOSE` mined rocket transaction grants `0` credits.
6. **Live-Mode Adversarial Edge Cases (`wallet_abuse_adversarial.py`):** Exercises 13 server-side
   abuse vectors (fast sprint, spoofed KO, forged timestamps, robotic straight paths, trajectory
   replay, cookie wiping, `/24` Sybil subnet caps, daily cap exhaustion, and unpaid rocket firing).

### Standalone Adversarial Edge-Case Run

```bash
FAUCET_DIR=/path/to/goosecoin-faucet python3 tools/faucet-regnet-test/wallet_abuse_adversarial.py
```

## Security Boundary Note

Server-side enforcement rejects modified client metrics, forged flags, and underpaid rocket orders,
as demonstrated by this suite. Because the wallet is open source and speaks standard HTTPS JSON, a
modified client or script that obeys all official server speed and timing rules remains bounded by
server-side cooldowns, subnet hourly limits, the daily GOOSE pool cap, real hot-wallet balance
limits, and optional edge/reverse-proxy rate limiting.
