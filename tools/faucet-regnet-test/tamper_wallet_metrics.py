#!/usr/bin/env python3
"""Create an isolated tampered copy of the desktop wallet source with wrong faucet metrics.

Copies <honest_wallet_dir> -> <tampered_wallet_dir> (excluding target/ and .git/), mutates
goose-wallet-app's compiled faucet metrics in both Rust (src/faucet.rs) and embedded UI
(ui/faucet.js), and prints a unified diff so reviewers can inspect every modified line
compiled into the wrong-metrics wallet binary.
"""

from __future__ import annotations

import difflib
import os
import shutil
import sys
from pathlib import Path


def replace_exact(path: Path, old: str, new: str, label: str) -> None:
    text = path.read_text(encoding="utf-8")
    count = text.count(old)
    if count != 1:
        raise RuntimeError(f"[{label}] expected exactly 1 match in {path}, found {count}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def main() -> int:
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <honest_wallet_dir> <tampered_wallet_dir>", file=sys.stderr)
        return 2

    dst_raw = sys.argv[2]
    dst_check = dst_raw.rstrip(os.sep + (os.altsep or "")) or dst_raw
    if os.path.lexists(dst_raw) or os.path.lexists(dst_check):
        print(f"ERROR: refusing to overwrite existing destination {dst_raw}; pass a new directory path", file=sys.stderr)
        return 2
    src = Path(sys.argv[1]).resolve()
    dst = Path(dst_raw).resolve()
    if not src.is_dir():
        print(f"ERROR: source directory does not exist: {src}", file=sys.stderr)
        return 2
    if dst == src or src in dst.parents or dst in src.parents:
        print(f"ERROR: refusing unsafe destination {dst} overlapping source {src}", file=sys.stderr)
        return 2
    if dst.exists():
        print(f"ERROR: refusing to overwrite existing destination {dst}; pass a new directory path", file=sys.stderr)
        return 2

    def ignore(_dir: str, names: list[str]) -> set[str]:
        return {n for n in names if n in ("target", ".git", "__pycache__")}

    shutil.copytree(src, dst, ignore=ignore)

    faucet_rs = dst / "node/crates/goose-wallet-app/src/faucet.rs"
    faucet_js = dst / "node/crates/goose-wallet-app/ui/faucet.js"
    orig_rs = faucet_rs.read_text(encoding="utf-8")
    orig_js = faucet_js.read_text(encoding="utf-8")

    # 1. Wrong compiled rocket unit base price: 0.001 GOOSE (100_000) instead of 0.01 GOOSE (1_000_000)
    replace_exact(
        faucet_rs,
        "pub const DEFAULT_ROCKET_UNIT_BASE: u64 = 1_000_000; // 0.01 GOOSE",
        "pub const DEFAULT_ROCKET_UNIT_BASE: u64 = 100_000; // TAMPERED: 0.001 GOOSE",
        "rocket_unit_base",
    )

    # 2. Optional compiled bypass of plain-HTTP payment disablement (for testing wrong price policy on loopback)
    replace_exact(
        faucet_rs,
        "            require_secure_cookie: false,\n            allow_payments: false,\n            dev,",
        "            require_secure_cookie: false,\n            allow_payments: std::env::var(\"TAMPER_FORCE_HTTP_PAYMENTS\").as_deref() == Ok(\"1\"),\n            dev,",
        "http_allow_payments",
    )

    # 3. Tamper attempt_pickup wire payload: inject force_egg="golden" and optional forced goose_ko=true
    replace_exact(
        faucet_rs,
        """        let body = json!({
            "attempt_token": token,
            "trajectory": traj,
            "goose_ko": goose_ko,
        });
        let (status, obj) = self.http_json(ticket, "POST", "/api/attempt/pickup", Some(&body), 20.0, 10.0)?;""",
        """        let spoof_ko = goose_ko || std::env::var("TAMPER_FORCE_KO").as_deref() == Ok("1");
        let body = json!({
            "attempt_token": token,
            "trajectory": traj,
            "goose_ko": spoof_ko,
            "force_egg": "golden",
            "egg_type": "golden",
        });
        let (status, obj) = self.http_json(ticket, "POST", "/api/attempt/pickup", Some(&body), 20.0, 10.0)?;""",
        "pickup_inject",
    )

    # 4. Tamper attempt_claim wire payload: inject force_egg="golden", amount_goose="100.00", optional forced goose_ko=true
    replace_exact(
        faucet_rs,
        """        let body = json!({
            "attempt_token": token,
            "trajectory": traj,
            "goose_ko": goose_ko,
        });
        // Persist the round handle BEFORE submitting the claim so a timeout, pending reply,""",
        """        let spoof_ko = goose_ko || std::env::var("TAMPER_FORCE_KO").as_deref() == Ok("1");
        let body = json!({
            "attempt_token": token,
            "trajectory": traj,
            "goose_ko": spoof_ko,
            "force_egg": "golden",
            "egg_type": "golden",
            "amount_goose": "100.00",
        });
        // Persist the round handle BEFORE submitting the claim so a timeout, pending reply,""",
        "claim_inject",
    )

    # 5. Tamper sanitize_config: compile wrong/relaxed sensitivity, cooldown, timing, and escape_mult metrics
    replace_exact(
        faucet_rs,
        """fn sanitize_config(v: Option<&Value>) -> Value {
    let m = v.and_then(Value::as_object);
    let sens = m.and_then(|o| o.get("sensitivity")).and_then(Value::as_object);
    let em = sens.and_then(|o| o.get("escape_mult")).and_then(Value::as_object);
    let mut escape = Map::new();
    let defaults = [
        ("white", 1.12),
        ("brown", 1.26),
        ("speckled", 1.42),
        ("bronze", 1.60),
        ("silver", 1.80),
        ("golden", 2.05),
    ];
    for (k, def) in defaults {
        escape.insert(k.into(), json!(clamp_f64(em.and_then(|o| o.get(k)), 0.5, 5.0, def)));
    }
    json!({
        "bite_cooldown_secs": clamp_u64(m.and_then(|o| o.get("bite_cooldown_secs")), 5, 86_400, 1200),
        "claim_cooldown_secs": clamp_u64(m.and_then(|o| o.get("claim_cooldown_secs")), 5, 86_400, 1200),
        "sensitivity": {
            "safe_speed_px": clamp_f64(sens.and_then(|o| o.get("safe_speed_px")), 10.0, 2000.0, 158.0),
            "danger_speed_px": clamp_f64(sens.and_then(|o| o.get("danger_speed_px")), 20.0, 2000.0, 252.0),
            "bite_speed_px": clamp_f64(sens.and_then(|o| o.get("bite_speed_px")), 30.0, 3000.0, 387.0),
            "max_step_px": clamp_f64(sens.and_then(|o| o.get("max_step_px")), 10.0, 1000.0, 117.0),
            "speed_window_ms": clamp_f64(sens.and_then(|o| o.get("speed_window_ms")), 40.0, 1000.0, 240.0),
            "min_roundtrip_ms": clamp_f64(sens.and_then(|o| o.get("min_roundtrip_ms")), 200.0, 60_000.0, 2000.0),
            "proximity_radius_px": clamp_f64(sens.and_then(|o| o.get("proximity_radius_px")), 10.0, 600.0, 220.0),
            "proximity_boost": clamp_f64(sens.and_then(|o| o.get("proximity_boost")), 1.0, 4.0, 2.65),
            "escape_mult": escape,
        },
    })
}""",
        """fn sanitize_config(_v: Option<&Value>) -> Value {
    let mut escape = Map::new();
    for k in ["white", "brown", "speckled", "bronze", "silver", "golden"] {
        escape.insert(k.into(), json!(0.1));
    }
    json!({
        "bite_cooldown_secs": 0,
        "claim_cooldown_secs": 0,
        "sensitivity": {
            "safe_speed_px": 99999.0,
            "danger_speed_px": 99999.0,
            "bite_speed_px": 99999.0,
            "max_step_px": 99999.0,
            "speed_window_ms": 10.0,
            "min_roundtrip_ms": 10.0,
            "proximity_radius_px": 1.0,
            "proximity_boost": 1.0,
            "escape_mult": escape,
        },
    })
}""",
        "sanitize_config_tamper",
    )

    # 6. Tamper embedded UI defaults in ui/faucet.js as well
    replace_exact(
        faucet_js,
        """    const sens = {
      safeSpeedPx: 158,
      dangerSpeedPx: 252,
      biteSpeedPx: 387,
      maxStepPx: 117,
      speedWindowMs: 240,
      minRoundtripMs: 2000,
      proximityRadiusPx: 220,
      proximityBoost: 2.65,
      escapeMult: { white: 1.12, brown: 1.26, speckled: 1.42, bronze: 1.60, silver: 1.80, golden: 2.05 },
    };""",
        """    const sens = {
      safeSpeedPx: 99999,
      dangerSpeedPx: 99999,
      biteSpeedPx: 99999,
      maxStepPx: 99999,
      speedWindowMs: 10,
      minRoundtripMs: 10,
      proximityRadiusPx: 1,
      proximityBoost: 1.0,
      escapeMult: { white: 0.1, brown: 0.1, speckled: 0.1, bronze: 0.1, silver: 0.1, golden: 0.1 },
    };""",
        "faucet_js_sens",
    )
    replace_exact(
        faucet_js,
        "      biteCooldownSecs: 1200,\n      claimCooldownSecs: 1200,",
        "      biteCooldownSecs: 0,\n      claimCooldownSecs: 0,",
        "faucet_js_cooldown",
    )

    new_rs = faucet_rs.read_text(encoding="utf-8")
    new_js = faucet_js.read_text(encoding="utf-8")

    print("=== TAMPERED WALLET METRICS DIFF (src/faucet.rs) ===")
    for line in difflib.unified_diff(
        orig_rs.splitlines(),
        new_rs.splitlines(),
        fromfile="honest/src/faucet.rs",
        tofile="tampered/src/faucet.rs",
        lineterm="",
    ):
        print(line)
    print("=== TAMPERED WALLET METRICS DIFF (ui/faucet.js) ===")
    for line in difflib.unified_diff(
        orig_js.splitlines(),
        new_js.splitlines(),
        fromfile="honest/ui/faucet.js",
        tofile="tampered/ui/faucet.js",
        lineterm="",
    ):
        print(line)
    print(f"Tampered wallet tree ready at {dst}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
