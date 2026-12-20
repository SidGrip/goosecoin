//! Honest compiled wallet regnet probe (compiled against UNMODIFIED goose-wallet-app).
//!
//! Connects a real `Backend` (Edition::Mini, net="goosecoin-3-test") to:
//!   - REAL compiled `goosenode` mining regnet blocks (`REGNET_NODE_URL`)
//!   - REAL `goosecoin-faucet/server.py --mode live` backed by a real password-protected
//!     `goosewallet` hot wallet (`PROXY_HONEST`, `FAUCET_PIN_ADDR`)
//!
//! Proves:
//!   1. Wrong-chain/wrong-genesis wallet (`genesis_time = 1_800_000_999`) is immediately
//!      rejected by `NodeClient` `CHAIN_ID` verification against the real regnet node.
//!   2. Honest compiled wallet receives exact official faucet metrics from live `server.py`
//!      (158/252/387/117/240/2000/220/2.65, 1200s cooldowns, 6 egg tiers, 1.12..2.05 escape_mult)
//!      and enforces `payments_ready == false` over plain HTTP.
//!   3. Honest compiled wallet plays a valid slow sneak round (`start` -> `pickup` -> `claim`),
//!      gets a real 64-hex regnet `txid`, waits for the real regnet `goosenode` to mine it into
//!      a canonical block, and confirms its own on-chain `wallet.balance` increased from 0 to
//!      the exact egg payout amount.
//!   4. Immediate second attempt from the same honest wallet is refused by the 1200s cooldown.

use std::time::{Duration, Instant};

use goose_wallet::send;
use goose_wallet_app::backend::{Backend, Config, Edition};
use goose_wallet_app::faucet::DevOverride;
use serde_json::json;

const COIN: u64 = 100_000_000;

fn env_req(key: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| panic!("{key} env var required"))
}

#[test]
fn regnet_honest_compiled_wallet_receives_real_coins() {
    let node_url = env_req("REGNET_NODE_URL");
    let faucet_origin = env_req("PROXY_HONEST");
    let faucet_pin = env_req("FAUCET_PIN_ADDR");
    let out_path = env_req("HONEST_RESULT_PATH");
    let base_dir = std::path::PathBuf::from(env_req("PROBE_WORK_DIR"));

    // ------------------------------------------------------------------
    // 1. Wrong-chain / wrong-genesis wallet MUST fail CHAIN_ID check against real regnet node
    // ------------------------------------------------------------------
    let bad_chain_dir = base_dir.join("wrong-genesis-wallet");
    let _ = std::fs::remove_dir_all(&bad_chain_dir);
    std::fs::create_dir_all(&bad_chain_dir).unwrap();
    let bad_chain = Backend::open_with_faucet(
        Config {
            edition: Some(Edition::Mini),
            data: bad_chain_dir,
            net: "goosecoin-3-test".into(),
            test_params: vec![],
            genesis_time: Some(1_800_000_999),
            peers: vec![],
            pool_url: Some(node_url.clone()),
            allow_private_peers: true,
        },
        true,
        Some(DevOverride {
            origin: faucet_origin.clone(),
            address: faucet_pin.clone(),
            rocket_unit_base: None,
        }),
    )
    .unwrap();
    assert_eq!(
        bad_chain.call("wallet.create", &json!({"password": null, "passphrase": null}))["ok"],
        true
    );
    let bad_bal = bad_chain.call("wallet.balance", &json!({}));
    assert_eq!(
        bad_bal["ok"], false,
        "wrong-genesis wallet unexpectedly passed CHAIN_ID check: {bad_bal}"
    );
    let bad_err = bad_bal["error"].as_str().unwrap_or("");
    assert!(
        bad_err.contains("CHAIN_ID") || bad_err.contains("another chain"),
        "expected CHAIN_ID mismatch error, got: {bad_bal}"
    );
    println!("[PASS] HONEST_CHECK_WRONG_GENESIS_REFUSED: {bad_err}");
    bad_chain.close();

    // ------------------------------------------------------------------
    // 2. Honest compiled wallet with exact regnet params & pinned faucet address
    // ------------------------------------------------------------------
    let good_dir = base_dir.join("honest-wallet");
    let _ = std::fs::remove_dir_all(&good_dir);
    std::fs::create_dir_all(&good_dir).unwrap();

    let w = Backend::open_with_faucet(
        Config {
            edition: Some(Edition::Mini),
            data: good_dir,
            net: "goosecoin-3-test".into(),
            test_params: vec![],
            genesis_time: None, // exact goosecoin-3-test genesis_time (1_800_000_000)
            peers: vec![],
            pool_url: Some(node_url.clone()),
            allow_private_peers: true,
        },
        true,
        Some(DevOverride {
            origin: faucet_origin,
            address: faucet_pin,
            rocket_unit_base: None,
        }),
    )
    .unwrap();

    let created = w.call("wallet.create", &json!({"password": null, "passphrase": null}));
    assert_eq!(created["ok"], true, "wallet.create failed: {created}");
    let wallet_addr = created["address"].as_str().unwrap().to_string();

    let bal0 = w.call("wallet.balance", &json!({}));
    assert_eq!(bal0["ok"], true, "initial wallet.balance failed: {bal0}");
    assert_eq!(bal0["balance_base"], "0", "fresh wallet must start at 0: {bal0}");
    assert!(
        bal0["height"].as_u64().unwrap_or(0) >= 70,
        "expected live regnet height >= 70: {bal0}"
    );

    // Verify live faucet status & exact unmodified official metrics
    let st = w.call("faucet.status", &json!({}));
    assert_eq!(st["ok"], true, "faucet.status failed: {st}");
    assert_eq!(st["mode"], "live", "expected live mode: {st}");
    assert_eq!(st["address_mismatch"], false, "expected matching pinned address: {st}");
    assert_eq!(st["payments_ready"], false, "plain HTTP must keep payments disabled: {st}");
    assert_eq!(st["config"]["bite_cooldown_secs"], 1200);
    assert_eq!(st["config"]["claim_cooldown_secs"], 1200);
    assert_eq!(st["config"]["sensitivity"]["safe_speed_px"], 158.0);
    assert_eq!(st["config"]["sensitivity"]["danger_speed_px"], 252.0);
    assert_eq!(st["config"]["sensitivity"]["bite_speed_px"], 387.0);
    assert_eq!(st["config"]["sensitivity"]["max_step_px"], 117.0);
    assert_eq!(st["config"]["sensitivity"]["speed_window_ms"], 240.0);
    assert_eq!(st["config"]["sensitivity"]["min_roundtrip_ms"], 2000.0);
    assert_eq!(st["config"]["sensitivity"]["proximity_radius_px"], 220.0);
    assert_eq!(st["config"]["sensitivity"]["proximity_boost"], 2.65);
    assert_eq!(st["config"]["sensitivity"]["escape_mult"]["white"], 1.12);
    assert_eq!(st["config"]["sensitivity"]["escape_mult"]["brown"], 1.26);
    assert_eq!(st["config"]["sensitivity"]["escape_mult"]["speckled"], 1.42);
    assert_eq!(st["config"]["sensitivity"]["escape_mult"]["bronze"], 1.60);
    assert_eq!(st["config"]["sensitivity"]["escape_mult"]["silver"], 1.80);
    assert_eq!(st["config"]["sensitivity"]["escape_mult"]["golden"], 2.05);
    let odds = st["odds"].as_array().expect("odds array");
    assert_eq!(odds.len(), 6, "{st}");
    assert_eq!(odds[0]["egg_type"], "white");
    assert_eq!(odds[0]["pct_label"], "52%");
    assert_eq!(odds[5]["egg_type"], "golden");
    assert_eq!(odds[5]["pct_label"], "1.5%");
    println!("[PASS] HONEST_METRICS_MATCH_SERVER: 158/252/387/117/240/2000/220/2.65 cooldown=1200s");

    // ------------------------------------------------------------------
    // 3. Play an honest sneak round and claim REAL regnet coins
    // ------------------------------------------------------------------
    let s1 = w.call("faucet.attempt.start", &json!({}));
    assert_eq!(s1["ok"], true, "attempt.start failed: {s1}");
    assert_eq!(s1["started"], true, "attempt not started: {s1}");
    let round = s1["round"].as_str().unwrap().to_string();

    let chk = w.call("faucet.attempt.check", &json!({"round": round}));
    assert_eq!(chk["ok"], true, "attempt.check failed: {chk}");
    assert_eq!(chk["outcome"], "active", "{chk}");

    // Honest slow upward climb: 25 steps over 1500 ms (speed ~0.41 norm/s << 0.80)
    let mut up = Vec::new();
    let mut t = 0.0f64;
    for i in 0..=25 {
        let f = i as f64 / 25.0;
        let x = 0.50 + (f * 5.8).sin() * 0.02;
        let y = 0.86 - f * 0.618;
        if i > 0 {
            t += 60.0;
        }
        up.push(json!({
            "x": (x * 10000.0).round() / 10000.0,
            "y": (y * 10000.0).round() / 10000.0,
            "t": t.round()
        }));
    }
    up[25] = json!({"x": 0.501, "y": 0.242, "t": t.round()});

    std::thread::sleep(Duration::from_millis(1550));
    let p1 = w.call(
        "faucet.attempt.pickup",
        &json!({"round": round, "trajectory": up, "goose_ko": false}),
    );
    assert_eq!(p1["ok"], true, "pickup failed: {p1}");
    assert_eq!(p1["bitten"], false, "unexpected bite on honest pickup: {p1}");
    let egg_type = p1["egg_type"].as_str().unwrap().to_string();
    let escape_mult = p1["escape_mult"].as_f64().unwrap();
    println!("[PASS] HONEST_PICKUP: egg_type={egg_type} escape_mult={escape_mult}");

    // Honest slow return leg: 36 steps over 2592 ms (speed ~0.24 norm/s << 0.558 even for Golden 2.05x)
    let mut full = up.clone();
    for i in 1..=36 {
        let f = i as f64 / 36.0;
        let x = 0.50 + (f * 6.5).cos() * 0.022;
        let y = 0.242 + f * 0.618;
        t += 72.0;
        full.push(json!({
            "x": (x * 10000.0).round() / 10000.0,
            "y": (y * 10000.0).round() / 10000.0,
            "t": t.round()
        }));
    }

    std::thread::sleep(Duration::from_millis(2650));
    let cl = w.call(
        "faucet.attempt.claim",
        &json!({"round": round, "trajectory": full, "goose_ko": false}),
    );
    assert_eq!(cl["ok"], true, "honest claim failed: {cl}");
    assert_eq!(cl["outcome"], "claim", "expected live claim win: {cl}");
    assert_eq!(cl["mode"], "live", "expected live mode claim: {cl}");
    let txid = cl["txid"].as_str().expect("64-hex txid required").to_string();
    assert_eq!(txid.len(), 64, "invalid live txid: {txid}");
    assert!(
        txid.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "txid must be lowercase hex: {txid}"
    );
    let amount_goose = cl["amount_goose"].as_str().unwrap().to_string();
    let amount_base = send::parse_amount(&amount_goose, COIN).expect("valid amount_goose");
    assert!(amount_base > 0, "payout must be > 0: {cl}");
    assert_eq!(cl["cooldown"]["active"], true);
    assert!(
        cl["cooldown"]["retry_after_secs"].as_u64().unwrap_or(0) >= 1180,
        "expected ~1200s claim cooldown: {cl}"
    );
    println!(
        "[PASS] HONEST_CLAIM_BROADCAST: addr={wallet_addr} egg={egg_type} amount={amount_goose} GOOSE ({amount_base} base) txid={txid}"
    );

    // Wait for real regnet goosenode to mine the payout tx and reflect it in wallet.balance
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut final_bal = 0u64;
    let mut confirmed_height = 0u64;
    while Instant::now() < deadline {
        let b = w.call("wallet.balance", &json!({}));
        if b["ok"] == true {
            let cur: u64 = b["balance_base"]
                .as_str()
                .unwrap_or("0")
                .parse()
                .unwrap_or(0);
            confirmed_height = b["height"].as_u64().unwrap_or(0);
            if cur == amount_base {
                final_bal = cur;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert_eq!(
        final_bal, amount_base,
        "honest wallet did not receive exact on-chain regnet payout within 60s (got {final_bal}, want {amount_base})"
    );
    println!(
        "[PASS] HONEST_ONCHAIN_CONFIRMED: wallet.balance={final_bal} base ({amount_goose} GOOSE) at regnet height={confirmed_height}"
    );

    // ------------------------------------------------------------------
    // 4. Immediate retry from honest wallet MUST be blocked by 1200s cooldown
    // ------------------------------------------------------------------
    let s2 = w.call("faucet.attempt.start", &json!({}));
    assert_eq!(s2["ok"], true, "{s2}");
    assert_eq!(
        s2["started"], false,
        "immediate retry after honest claim must be blocked: {s2}"
    );
    assert_eq!(s2["cooldown"]["active"], true);
    println!("[PASS] HONEST_COOLDOWN_ENFORCED: retry refused ({}s left)", s2["cooldown"]["retry_after_secs"]);

    let summary = json!({
        "address": wallet_addr,
        "egg_type": egg_type,
        "amount_goose": amount_goose,
        "amount_base": amount_base,
        "txid": txid,
        "confirmed_height": confirmed_height,
    });
    std::fs::write(&out_path, serde_json::to_string_pretty(&summary).unwrap()).unwrap();
    w.close();
}
