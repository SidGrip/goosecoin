#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

FAUCET_DIR="${FAUCET_DIR:-}"
WORK_DIR=""
KEEP_WORKDIR=0
STANDALONE=0
SKIP_RELEASE_CHECK=0

usage() {
  cat <<'EOF'
Usage: run.sh [options]

Options:
  --faucet-dir PATH       Path to standalone faucet server checkout (or set FAUCET_DIR)
  --standalone            Run policy, UI, web-isolation, and Rust tests only (no live faucet server)
  --work-dir PATH         Custom scratch directory (default: temporary directory removed on exit)
  --keep-workdir          Keep the scratch directory after completion
  --skip-release-check    Skip building the release GTK/WebKit desktop binary (for headless hosts)
  -h, --help              Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --faucet-dir)
      [[ $# -ge 2 ]] || { echo "ERROR: --faucet-dir requires a path" >&2; exit 2; }
      FAUCET_DIR="$2"
      shift 2
      ;;
    --standalone)
      STANDALONE=1
      shift
      ;;
    --work-dir)
      [[ $# -ge 2 ]] || { echo "ERROR: --work-dir requires a path" >&2; exit 2; }
      WORK_DIR="$2"
      shift 2
      ;;
    --keep-workdir)
      KEEP_WORKDIR=1
      shift
      ;;
    --skip-release-check)
      SKIP_RELEASE_CHECK=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "$STANDALONE" -eq 0 ]]; then
  if [[ -z "$FAUCET_DIR" ]]; then
    echo "ERROR: pass --faucet-dir /path/to/goosecoin-faucet (or FAUCET_DIR=...) or use --standalone" >&2
    exit 2
  fi
  FAUCET_DIR="$(cd "$FAUCET_DIR" && pwd)"
  if [[ ! -f "$FAUCET_DIR/server.py" || ! -f "$FAUCET_DIR/bech32m.py" ]]; then
    echo "ERROR: $FAUCET_DIR does not look like a faucet server checkout (missing server.py / bech32m.py)" >&2
    exit 2
  fi
fi

if [[ -z "$WORK_DIR" ]]; then
  RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/goose-faucet-qa.XXXXXX")"
else
  WORK_DIR="$(python3 - "$REPO_ROOT" "$WORK_DIR" <<'PY'
import sys
from pathlib import Path
repo = Path(sys.argv[1]).resolve()
work = Path(sys.argv[2]).resolve(strict=False)
if work == repo or repo in work.parents:
    print(f"ERROR: --work-dir ({work}) must be outside the repository checkout ({repo})", file=sys.stderr)
    sys.exit(2)
print(work)
PY
)"
  mkdir -p "$WORK_DIR"
  RUN_DIR="$(mktemp -d "$WORK_DIR/faucet-qa-run.XXXXXX")"
fi

cleanup() {
  if [[ "$KEEP_WORKDIR" -eq 0 ]]; then
    rm -rf "$RUN_DIR"
  else
    echo "Kept run directory: $RUN_DIR"
  fi
}
trap cleanup EXIT

export PYTHONDONTWRITEBYTECODE=1

echo "[1/6] Running repository policy, JS checks, and web-bundle exclusion"
if [[ -e "$REPO_ROOT/.git" ]]; then
  python3 -I "$REPO_ROOT/tools/repo_policy.py" "$REPO_ROOT"
else
  echo "[warn] $REPO_ROOT has no .git metadata; skipping git-indexed repo_policy.py"
fi

if command -v node >/dev/null 2>&1; then
  node --check "$REPO_ROOT/node/crates/goose-wallet-app/ui/faucet.js"
  node --check "$REPO_ROOT/node/crates/goose-wallet-app/ui/faucet-scene.js"
  node --check "$REPO_ROOT/node/crates/goose-wallet-app/ui/app.js"
  node --check "$REPO_ROOT/node/crates/goose-wallet-app/ui/dev/mock.js"
  for lang_js in "$REPO_ROOT"/node/crates/goose-wallet-app/ui/lang/*.js; do
    node --check "$lang_js"
  done
  node "$SCRIPT_DIR/ui_faucet_checks.mjs" "$REPO_ROOT"
else
  echo "[warn] node not found on PATH; skipping JS syntax and ui_faucet_checks.mjs"
fi

WEB_CHECK_DIR="$RUN_DIR/web-check"
rm -rf "$WEB_CHECK_DIR"
python3 "$REPO_ROOT/web/build.py" --out "$WEB_CHECK_DIR"
test ! -e "$WEB_CHECK_DIR/faucet.js"
test ! -e "$WEB_CHECK_DIR/faucet-scene.js"
echo "[PASS] WEB_BUILD_EXCLUDES_FAUCET"

echo "[2/6] Running Rust unit and integration test suites"
HONEST_COPY="$RUN_DIR/wallet-honest"
HONEST_TARGET="$RUN_DIR/target-honest"
mkdir -p "$HONEST_COPY"
python3 - "$REPO_ROOT" "$HONEST_COPY" <<'PY'
import shutil, sys
from pathlib import Path

src = Path(sys.argv[1]).resolve()
dst = Path(sys.argv[2]).resolve()
if dst.exists():
    shutil.rmtree(dst)

def ignore(_d: str, names: list[str]) -> set[str]:
    return {n for n in names if n in ("target", ".git", "__pycache__")}

shutil.copytree(src, dst, ignore=ignore)
PY

(
  cd "$HONEST_COPY/node"
  CARGO_TARGET_DIR="$HONEST_TARGET" cargo test --locked -p goose-node --lib net::client
  CARGO_TARGET_DIR="$HONEST_TARGET" cargo test --locked -p goose-wallet-app --no-default-features --lib
  CARGO_TARGET_DIR="$HONEST_TARGET" cargo test --locked -p goose-wallet-app --no-default-features \
    --test faucet --test wording --test network --test tab_panels --test lang_packs --test pool_pages
)

if [[ "$SKIP_RELEASE_CHECK" -eq 0 ]]; then
  echo "[3/6] Running shell tests & release goosecoin-wallet CLI override tamper checks"
  (
    cd "$HONEST_COPY/node"
    CARGO_TARGET_DIR="$HONEST_TARGET" cargo test --locked -p goose-wallet-app --lib shell::
    CARGO_TARGET_DIR="$HONEST_TARGET" cargo build --release --locked -p goose-wallet-app --bin goosecoin-wallet
    CHECK_DATA="$RUN_DIR/check-data"
    mkdir -p "$CHECK_DATA"
    CHECK_OUT="$("$HONEST_TARGET/release/goosecoin-wallet" --data "$CHECK_DATA" --net goosecoin-main --check)"
    echo "$CHECK_OUT"
    echo "$CHECK_OUT" | grep -q '"ui_files":34'
    echo "$CHECK_OUT" | grep -q '"faucet":{"configured":false,"dev":false,"payments":false}'
    echo "[PASS] CLI_CHECK_MAINNET_PIN_INACTIVE"

    CHECK_TEST_OUT="$("$HONEST_TARGET/release/goosecoin-wallet" --data "$CHECK_DATA/test-check" --net goosecoin-3-test --dev-test-net --check)"
    echo "$CHECK_TEST_OUT"
    echo "$CHECK_TEST_OUT" | grep -q '"faucet":{"configured":false,"dev":false,"payments":false}'
    echo "[PASS] CLI_CHECK_TESTNET_PIN_INACTIVE"

    TEST_PIN="goose17q2n5huy4880xxpav2r6e50krdqxtz406nu3usmg3ked0lppge4sq3nav6"
    if [[ -n "$FAUCET_DIR" ]]; then
      TEST_PIN="$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); from bech32m import sample_demo_address; print(sample_demo_address(77))' "$FAUCET_DIR")"
    fi
    VALID_DEV_URL="http://127.0.0.1:8787"

    if "$HONEST_TARGET/release/goosecoin-wallet" --data "$CHECK_DATA" --net goosecoin-main --dev-test-net --faucet-url "$VALID_DEV_URL" --faucet-address "$TEST_PIN" --check >"$RUN_DIR/cli1.log" 2>&1; then
      echo "ERROR: goosecoin-main accepted --faucet-url" >&2
      exit 1
    fi
    grep -q 'refused on goosecoin-main:' "$RUN_DIR/cli1.log"
    echo "[PASS] CLI_REFUSE_MAINNET_EVEN_WITH_DEV_FLAG: $(tr '\n' ' ' < "$RUN_DIR/cli1.log")"

    if "$HONEST_TARGET/release/goosecoin-wallet" --data "$CHECK_DATA" --net goosecoin-3 --dev-test-net --faucet-url "$VALID_DEV_URL" --faucet-address "$TEST_PIN" --check >"$RUN_DIR/cli2.log" 2>&1; then
      echo "ERROR: goosecoin-3 accepted --faucet-url" >&2
      exit 1
    fi
    grep -q 'refused on goosecoin-3:' "$RUN_DIR/cli2.log"
    echo "[PASS] CLI_REFUSE_GOOSECOIN3_EVEN_WITH_DEV_FLAG: $(tr '\n' ' ' < "$RUN_DIR/cli2.log")"

    if "$HONEST_TARGET/release/goosecoin-wallet" --data "$CHECK_DATA" --net goosecoin-3-rehearsal --dev-test-net --faucet-url "$VALID_DEV_URL" --faucet-address "$TEST_PIN" --check >"$RUN_DIR/cli3.log" 2>&1; then
      echo "ERROR: goosecoin-3-rehearsal accepted --faucet-url" >&2
      exit 1
    fi
    grep -q 'refused on goosecoin-3-rehearsal:' "$RUN_DIR/cli3.log"
    echo "[PASS] CLI_REFUSE_REHEARSAL_EVEN_WITH_DEV_FLAG: $(tr '\n' ' ' < "$RUN_DIR/cli3.log")"

    if "$HONEST_TARGET/release/goosecoin-wallet" --data "$CHECK_DATA" --net goosecoin-main-rehearsal --dev-test-net --faucet-url "$VALID_DEV_URL" --faucet-address "$TEST_PIN" --check >"$RUN_DIR/cli4.log" 2>&1; then
      echo "ERROR: goosecoin-main-rehearsal accepted --faucet-url" >&2
      exit 1
    fi
    grep -q 'refused on goosecoin-main-rehearsal:' "$RUN_DIR/cli4.log"
    echo "[PASS] CLI_REFUSE_MAIN_REHEARSAL_EVEN_WITH_DEV_FLAG: $(tr '\n' ' ' < "$RUN_DIR/cli4.log")"

    if "$HONEST_TARGET/release/goosecoin-wallet" --data "$CHECK_DATA" --net goosecoin-3-test --faucet-url "$VALID_DEV_URL" --faucet-address "$TEST_PIN" --check >"$RUN_DIR/cli5.log" 2>&1; then
      echo "ERROR: goosecoin-3-test accepted --faucet-url without --dev-test-net" >&2
      exit 1
    fi
    grep -qE 'refuses goosecoin-3-test:.*--dev-test-net|refused on goosecoin-3-test:.*--dev-test-net' "$RUN_DIR/cli5.log"
    echo "[PASS] CLI_REFUSE_TESTNET_WITHOUT_DEV_FLAG: $(tr '\n' ' ' < "$RUN_DIR/cli5.log")"

    DEV_OV_OUT="$("$HONEST_TARGET/release/goosecoin-wallet" --data "$CHECK_DATA/dev-ov" --net goosecoin-3-test --dev-test-net --faucet-url "$VALID_DEV_URL" --faucet-address "$TEST_PIN" --check)"
    echo "$DEV_OV_OUT" | grep -q '"faucet":{"configured":true,"dev":true,"payments":false}'
    echo "[PASS] CLI_ACCEPT_TESTNET_DEV_OVERRIDE"
  )
else
  echo "[3/6] Skipping release GTK/WebKit desktop check (--skip-release-check)"
fi

if [[ "$STANDALONE" -eq 1 ]]; then
  echo "STANDALONE WALLET FAUCET QA SUITE PASSED"
  exit 0
fi

echo "[4/6] Compiling goosenode, goosewallet, honest regnet probe, and tampered wrong-metrics probe"
cp "$SCRIPT_DIR/regnet_good_wallet_probe.rs" "$HONEST_COPY/node/crates/goose-wallet-app/tests/regnet_good_wallet_probe.rs"
(
  cd "$HONEST_COPY/node"
  CARGO_TARGET_DIR="$HONEST_TARGET" cargo build --locked -p goose-node --bin goosenode -p goose-wallet --bin goosewallet
  CARGO_TARGET_DIR="$HONEST_TARGET" cargo test --locked -p goose-wallet-app --no-default-features --test regnet_good_wallet_probe --no-run
)

GOOD_PROBE_BIN="$(python3 - "$HONEST_TARGET" <<'PY'
import glob, os, sys
base = sys.argv[1]
cands = [p for p in glob.glob(f"{base}/debug/deps/regnet_good_wallet_probe-*") if os.access(p, os.X_OK) and not p.endswith(".d")]
assert len(cands) == 1, f"expected 1 good probe binary, found {cands}"
print(cands[0])
PY
)"

TAMPERED_COPY="$RUN_DIR/wallet-tampered"
TAMPERED_TARGET="$RUN_DIR/target-tampered"
python3 "$SCRIPT_DIR/tamper_wallet_metrics.py" "$HONEST_COPY" "$TAMPERED_COPY"
rm -f "$TAMPERED_COPY/node/crates/goose-wallet-app/tests/regnet_good_wallet_probe.rs"
cp "$SCRIPT_DIR/regnet_wrong_metrics_probe.rs" "$TAMPERED_COPY/node/crates/goose-wallet-app/tests/regnet_wrong_metrics_probe.rs"
(
  cd "$TAMPERED_COPY/node"
  CARGO_TARGET_DIR="$TAMPERED_TARGET" cargo test --locked -p goose-wallet-app --no-default-features --test regnet_wrong_metrics_probe --no-run
)

WRONG_PROBE_BIN="$(python3 - "$TAMPERED_TARGET" <<'PY'
import glob, os, sys
base = sys.argv[1]
cands = [p for p in glob.glob(f"{base}/debug/deps/regnet_wrong_metrics_probe-*") if os.access(p, os.X_OK) and not p.endswith(".d")]
assert len(cands) == 1, f"expected 1 wrong-metrics probe binary, found {cands}"
print(cands[0])
PY
)"

echo "[5/6] Running live regnet verification: honest vs. recompiled wrong-metrics wallet"
python3 "$SCRIPT_DIR/regnet_orchestrator.py" \
  --faucet-dir "$FAUCET_DIR" \
  --goosenode "$HONEST_TARGET/debug/goosenode" \
  --goosewallet "$HONEST_TARGET/debug/goosewallet" \
  --good-probe "$GOOD_PROBE_BIN" \
  --wrong-probe "$WRONG_PROBE_BIN" \
  --work-dir "$RUN_DIR"

echo "[6/6] Running live-mode adversarial abuse edge-case suite"
FAUCET_DIR="$FAUCET_DIR" python3 "$SCRIPT_DIR/wallet_abuse_adversarial.py"

echo "ALL FAUCET REGNET AND ADVERSARIAL QA CHECKS PASSED"
