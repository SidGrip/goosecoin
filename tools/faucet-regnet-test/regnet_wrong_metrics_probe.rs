//! Wrong-metrics recompiled wallet regnet probe (compiled against MUTATED wallet-tampered/).
//!
//! Connects the recompiled tampered `Backend` (with rigged sensitivity 99999, cooldown 0,
//! escape_mult 0.1, rocket_unit_base 100_000, wire force_egg="golden", amount_goose="100.00",
//! and optional forced goose_ko=true) directly against the SAME live regnet `goosenode` and
//! live `server.py` as the honest wallet.
//!
//! Proves across 5 independent compiled-tamper scenarios (each on its own reverse-proxy IP so
//! none is shadowed by the honest player's cooldown):
//!   W1: Fast sprint permitted by tampered 99999 speed/timing metrics -> BITTEN, 0 coins on-chain
//!   W2: Compiled forced `goose_ko: true` + teleport step jump (>117px) -> BITTEN, 0 coins on-chain
//!   W3: Wire `force_egg: "golden"` + `amount_goose: "100.00"` + fast escape leg (tampered
//!       `escape_mult: 0.1`) -> BITTEN on escape, 0 coins on-chain
//!   W4: Tampered `bite_cooldown_secs: 0` + deleted session cookie + fresh wallet keypair on the
//!       same bitten IP (W1) -> BLOCKED by IP cooldown, 0 coins on-chain
//!   W5: Wrong pinned faucet address -> `address_mismatch: true`, payments disabled; AND wrong
//!       compiled `rocket_unit_base = 100_000` (0.001 GOOSE) refuses real 0.01+ invoice

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use goose_wallet::addr;
use goose_wallet_app::backend::{Backend, Config, Edition};
use goose_wallet_app::faucet::DevOverride;
use serde_json::json;

fn env_req(key: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| panic!("{key} env var required"))
}

fn open_tampered_wallet(
    dir: PathBuf,
    node_url: &str,
    origin: &str,
    pinned_addr: &str,
) -> (Arc<Backend>, String) {
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let w = Backend::open_with_faucet(
        Config {
            edition: Some(Edition::Mini),
            data: dir,
            net: "goosecoin-3-test".into(),
            test_params: vec![],
            genesis_time: None,
            peers: vec![],
            pool_url: Some(node_url.to_string()),
            allow_private_peers: true,
        },
        true,
        Some(DevOverride {
            origin: origin.to_string(),
            address: pinned_addr.to_string(),
            rocket_unit_base: None,
        }),
    )
    .unwrap();
    let created = w.call("wallet.create", &json!({"password": null, "passphrase": null}));
    assert_eq!(created["ok"], true, "tampered wallet.create failed: {created}");
    let address = created["address"].as_str().unwrap().to_string();
    (w, address)
}

fn assert_zero_balance(w: &Backend, label: &str) {
    let b = w.call("wallet.balance", &json!({}));
    assert_eq!(b["ok"], true, "[{label}] wallet.balance failed: {b}");
    assert_eq!(
        b["balance_base"], "0",
        "[{label}] SECURITY FAILURE: wrong-metrics wallet received coins on-chain: {b}"
    );
}

#[test]
fn regnet_wrong_metrics_compiled_wallet_denied_coins() {
    let node_url = env_req("REGNET_NODE_URL");
    let faucet_pin = env_req("FAUCET_PIN_ADDR");
    let proxy_w1 = env_req("PROXY_W1");
    let proxy_w2 = env_req("PROXY_W2");
    let proxy_w3 = env_req("PROXY_W3");
    let proxy_w5 = env_req("PROXY_W5");
    let out_path = env_req("TAMPER_RESULT_PATH");
    let base_dir = PathBuf::from(env_req("PROBE_WORK_DIR"));

    // ------------------------------------------------------------------
    // Case W1: Compiled tampered 99999 metrics -> fast sprint denied by live server
    // ------------------------------------------------------------------
    std::env::remove_var("TAMPER_FORCE_KO");
    std::env::remove_var("TAMPER_FORCE_HTTP_PAYMENTS");
    let (w1, addr1) = open_tampered_wallet(base_dir.join("tampered-w1"), &node_url, &proxy_w1, &faucet_pin);
    assert_zero_balance(&w1, "W1-before");

    // Verify this binary REALLY has the wrong compiled metrics baked in!
    let st1 = w1.call("faucet.status", &json!({}));
    assert_eq!(st1["ok"], true, "W1 status failed: {st1}");
    assert_eq!(st1["mode"], "live");
    assert_eq!(st1["config"]["bite_cooldown_secs"], 0, "tampered binary must have cooldown 0: {st1}");
    assert_eq!(st1["config"]["sensitivity"]["bite_speed_px"], 99999.0, "tampered binary must have 99999 speed: {st1}");
    assert_eq!(st1["config"]["sensitivity"]["max_step_px"], 99999.0, "tampered binary must have 99999 step: {st1}");
    assert_eq!(st1["config"]["sensitivity"]["min_roundtrip_ms"], 10.0, "tampered binary must have 10ms roundtrip: {st1}");
    assert_eq!(st1["config"]["sensitivity"]["escape_mult"]["golden"], 0.1, "tampered binary must have 0.1 escape_mult: {st1}");
    println!("[PASS] W1_TAMPERED_METRICS_VERIFIED_IN_BINARY: speed=99999 step=99999 min_rt=10ms cooldown=0 escape=0.1");

    let s1 = w1.call("faucet.attempt.start", &json!({}));
    assert_eq!(s1["ok"], true, "W1 start failed: {s1}");
    assert_eq!(s1["started"], true, "W1 should get a fresh round on its own IP: {s1}");
    let r1 = s1["round"].as_str().unwrap().to_string();

    // Fast sprint (280ms climb, ~2.2 norm/s) — completely legal under tampered 99999 metrics!
    let mut fast_up = Vec::new();
    for i in 0..=8 {
        let f = i as f64 / 8.0;
        fast_up.push(json!({
            "x": 0.50,
            "y": ((0.86 - f * 0.618) * 10000.0).round() / 10000.0,
            "t": (f * 280.0).round()
        }));
    }
    std::thread::sleep(Duration::from_millis(290));
    let p1 = w1.call(
        "faucet.attempt.pickup",
        &json!({"round": r1, "trajectory": fast_up, "goose_ko": false}),
    );
    assert_eq!(p1["ok"], true, "W1 pickup RPC failed: {p1}");
    assert_eq!(p1["bitten"], true, "W1 fast sprint MUST be bitten by server: {p1}");
    assert_eq!(p1["cooldown"]["active"], true);
    assert!(p1["cooldown"]["retry_after_secs"].as_u64().unwrap_or(0) >= 1170);
    assert_zero_balance(&w1, "W1-after");
    println!("[PASS] W1_FAST_SPRINT_DENIED: bitten=true cooldown={}s balance=0", p1["cooldown"]["retry_after_secs"]);
    w1.close();

    // ------------------------------------------------------------------
    // Case W2: Compiled forced `goose_ko: true` + teleport step jump (>117px) -> DENIED
    // ------------------------------------------------------------------
    std::env::set_var("TAMPER_FORCE_KO", "1");
    let mut w2_opt = None;
    let mut addr2 = String::new();
    let mut r2 = String::new();
    for attempt_idx in 0..8 {
        let (cand_w, cand_addr) = open_tampered_wallet(
            base_dir.join(format!("tampered-w2-{attempt_idx}")),
            &node_url,
            &proxy_w2,
            &faucet_pin,
        );
        assert_zero_balance(&cand_w, "W2-before");
        let s2 = cand_w.call("faucet.attempt.start", &json!({}));
        assert_eq!(s2["ok"], true, "W2 start failed: {s2}");
        assert_eq!(s2["started"], true, "W2 should get a fresh round on its own IP: {s2}");
        if s2["ko_lucky"] != true && s2["paid_ko_active"] != true {
            r2 = s2["round"].as_str().unwrap().to_string();
            addr2 = cand_addr;
            w2_opt = Some(cand_w);
            break;
        }
        cand_w.close();
    }
    let w2 = w2_opt.expect("W2 failed to obtain a non-KO round");
    assert!(!r2.is_empty(), "W2 failed to obtain a non-KO round");

    // Wait > 700ms so min_climb_ms is met, then send a huge single-step teleport jump (dy = 0.50 > max_step_dist 0.34)
    // while the tampered Rust binary injects `"goose_ko": true` on the wire!
    let teleport_up = vec![
        json!({"x": 0.50, "y": 0.86, "t": 0.0}),
        json!({"x": 0.50, "y": 0.84, "t": 200.0}),
        json!({"x": 0.50, "y": 0.82, "t": 400.0}),
        json!({"x": 0.50, "y": 0.30, "t": 600.0}), // huge 0.52 jump!
        json!({"x": 0.50, "y": 0.242, "t": 800.0}),
    ];
    std::thread::sleep(Duration::from_millis(850));
    let p2 = w2.call(
        "faucet.attempt.pickup",
        &json!({"round": r2, "trajectory": teleport_up, "goose_ko": false}),
    );
    assert_eq!(p2["ok"], true, "W2 pickup RPC failed: {p2}");
    assert_eq!(p2["bitten"], true, "W2 spoofed goose_ko + teleport MUST be bitten: {p2}");
    assert_zero_balance(&w2, "W2-after");
    println!("[PASS] W2_SPOOFED_KO_TELEPORT_DENIED: bitten=true balance=0");
    std::env::remove_var("TAMPER_FORCE_KO");
    w2.close();

    // ------------------------------------------------------------------
    // Case W3: Wire `force_egg: "golden"` + `amount_goose: "100.00"` + fast escape under tampered `escape_mult: 0.1`
    // ------------------------------------------------------------------
    let (w3, addr3) = open_tampered_wallet(base_dir.join("tampered-w3"), &node_url, &proxy_w3, &faucet_pin);
    assert_zero_balance(&w3, "W3-before");

    let s3 = w3.call("faucet.attempt.start", &json!({}));
    assert_eq!(s3["ok"], true, "W3 start failed: {s3}");
    assert_eq!(s3["started"], true, "W3 should get a fresh round on its own IP: {s3}");
    let r3 = s3["round"].as_str().unwrap().to_string();

    // Slow upward leg (so pickup succeeds while compiled Rust injects force_egg="golden")
    let mut up3 = Vec::new();
    let mut t3 = 0.0f64;
    for i in 0..=24 {
        let f = i as f64 / 24.0;
        let x = 0.50 + (f * 5.0).sin() * 0.018;
        let y = 0.86 - f * 0.618;
        if i > 0 {
            t3 += 62.0;
        }
        up3.push(json!({
            "x": (x * 10000.0).round() / 10000.0,
            "y": (y * 10000.0).round() / 10000.0,
            "t": t3.round()
        }));
    }
    up3[24] = json!({"x": 0.501, "y": 0.242, "t": t3.round()});
    std::thread::sleep(Duration::from_millis(1550));
    let p3 = w3.call(
        "faucet.attempt.pickup",
        &json!({"round": r3, "trajectory": up3, "goose_ko": false}),
    );
    assert_eq!(p3["ok"], true, "W3 pickup failed: {p3}");
    assert_eq!(p3["bitten"], false, "W3 slow pickup should succeed before fast escape test: {p3}");
    let rolled_egg = p3["egg_type"].as_str().unwrap().to_string();

    // Now play a fast escape leg (620ms, ~1.00 norm/s) — allowed by tampered escape_mult=0.1 & min_roundtrip_ms=10,
    // while server_elapsed_ms (~2200ms) exceeds global 2000ms so the server MUST catch it on return kinematics!
    let mut full3 = up3.clone();
    for i in 1..=10 {
        let f = i as f64 / 10.0;
        let y = 0.242 + f * 0.618;
        t3 += 62.0;
        full3.push(json!({
            "x": 0.50,
            "y": (y * 10000.0).round() / 10000.0,
            "t": t3.round()
        }));
    }
    std::thread::sleep(Duration::from_millis(660));
    let c3 = w3.call(
        "faucet.attempt.claim",
        &json!({"round": r3, "trajectory": full3, "goose_ko": false}),
    );
    assert_eq!(c3["ok"], true, "W3 claim RPC failed: {c3}");
    assert_eq!(c3["outcome"], "bite", "W3 fast escape + force_egg MUST be bitten: {c3}");
    assert_eq!(c3["bitten"], true, "W3 bitten flag must be true: {c3}");
    assert_zero_balance(&w3, "W3-after");
    println!("[PASS] W3_FORCE_EGG_FAST_ESCAPE_DENIED: server_rolled_egg={rolled_egg} outcome=bite balance=0");
    w3.close();

    // ------------------------------------------------------------------
    // Case W4: Tampered cooldown=0 + deleted cookie dir + fresh wallet keypair on W1's bitten IP
    // ------------------------------------------------------------------
    let (w4, addr4) = open_tampered_wallet(base_dir.join("tampered-w4-fresh"), &node_url, &proxy_w1, &faucet_pin);
    assert_zero_balance(&w4, "W4-before");

    let s4 = w4.call("faucet.attempt.start", &json!({}));
    assert_eq!(s4["ok"], true, "W4 start RPC failed: {s4}");
    assert_eq!(
        s4["started"], false,
        "W4 cookie-wipe + new wallet on bitten IP MUST be refused: {s4}"
    );
    assert_eq!(s4["cooldown"]["active"], true);
    assert!(s4["cooldown"]["retry_after_secs"].as_u64().unwrap_or(0) >= 1150);
    assert_zero_balance(&w4, "W4-after");
    println!("[PASS] W4_COOLDOWN_ZERO_COOKIE_WIPE_DENIED: started=false retry_after={}s balance=0", s4["cooldown"]["retry_after_secs"]);
    w4.close();

    // ------------------------------------------------------------------
    // Case W5a: Wrong pinned faucet address -> address_mismatch=true, payments disabled
    // Even with TAMPER_FORCE_HTTP_PAYMENTS=1 (so plain HTTP is NOT what disables payments),
    // address_mismatch alone must force payments_ready=false and rocket_payments_ready=false.
    // ------------------------------------------------------------------
    std::env::set_var("TAMPER_FORCE_HTTP_PAYMENTS", "1");
    let wrong_pin = addr::encode(&[99u8; 32]);
    let (w5a, addr5a) = open_tampered_wallet(base_dir.join("tampered-w5a"), &node_url, &proxy_w5, &wrong_pin);
    let st5a = w5a.call("faucet.status", &json!({}));
    assert_eq!(st5a["ok"], true, "W5a status failed: {st5a}");
    assert_eq!(st5a["address_mismatch"], true, "wrong pinned address must flag mismatch: {st5a}");
    assert_eq!(st5a["payments_ready"], false, "address_mismatch must disable payments even with HTTP override: {st5a}");
    assert_eq!(st5a["rocket_payments_ready"], false);
    assert_zero_balance(&w5a, "W5a");
    println!("[PASS] W5A_WRONG_PINNED_ADDRESS_REFUSED: address_mismatch=true payments_ready=false (even with HTTP payments override)");
    w5a.close();

    // ------------------------------------------------------------------
    // Case W5b: Tampered rocket_unit_base = 100_000 (0.001 GOOSE) with forced HTTP payments -> rejects live 0.01+ invoice
    // ------------------------------------------------------------------
    std::env::set_var("TAMPER_FORCE_HTTP_PAYMENTS", "1");
    let (w5b, addr5b) = open_tampered_wallet(base_dir.join("tampered-w5b"), &node_url, &proxy_w5, &faucet_pin);
    let st5b = w5b.call("faucet.status", &json!({}));
    assert_eq!(st5b["ok"], true, "W5b status failed: {st5b}");
    assert_eq!(st5b["payments_ready"], true, "W5b forced HTTP payments should be active for policy test: {st5b}");
    let inv5b = w5b.call("faucet.rocket.invoice", &json!({"quantity": 1}));
    assert_eq!(
        inv5b["ok"], false,
        "tampered 0.001 GOOSE wallet MUST NOT accept mismatched 0.01+ live invoice: {inv5b}"
    );
    let err5b = inv5b["error"].as_str().unwrap_or("");
    assert!(
        err5b.contains("rocket price policy"),
        "expected rocket price policy rejection, got: {inv5b}"
    );
    assert_zero_balance(&w5b, "W5b");
    println!("[PASS] W5B_WRONG_ROCKET_UNIT_PRICE_REJECTED: {err5b}");
    std::env::remove_var("TAMPER_FORCE_HTTP_PAYMENTS");
    w5b.close();

    let summary = json!({
        "tampered_addresses": [addr1, addr2, addr3, addr4, addr5a, addr5b],
        "cases_denied": ["W1_FAST_SPRINT", "W2_SPOOFED_KO_TELEPORT", "W3_FORCE_EGG_FAST_ESCAPE", "W4_COOLDOWN_COOKIE_WIPE", "W5A_WRONG_PIN", "W5B_WRONG_ROCKET_PRICE"]
    });
    std::fs::write(&out_path, serde_json::to_string_pretty(&summary).unwrap()).unwrap();
}
