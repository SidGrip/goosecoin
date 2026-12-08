//! Many light wallets at once on the public Rust test network (its goose pool on Railway). Manual:
//! `GOOSE_TESTNET=1 cargo test -p goose-wallet-app --release --test testnet_many -- --ignored --nocapture`.
//! GOOSE_WALLETS (default 12) wallets; GOOSE_MINERS (default 1) of them mine one thread each only until
//! the pool has paid enough for the test, then fan GOOSE out to the rest; then every other wallet sends
//! to the next one, all at once. Every request goes to the real pool over TLS (a pool's sign-in names its
//! host, so a forwarder in between is refused, as it should be).

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use goose_wallet_app::backend::{Backend, Config, Edition, TEST_NET_GENESIS, TEST_NET_POOL};

/// A test never touches the GPU mode of a real BOINC on the PC that runs it: the science look goes to a
/// port nothing answers on.
fn quiet(b: std::sync::Arc<Backend>) -> std::sync::Arc<Backend> {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    b.set_science_port(l.local_addr().unwrap().port());
    drop(l);
    b
}

fn env(k: &str, d: usize) -> usize {
    std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d)
}

fn wallet(dir: &std::path::Path) -> Arc<Backend> {
    quiet(Backend::open(Config {
        edition: Some(Edition::Mini),
        data: dir.to_path_buf(),
        net: "goosecoin-3-test".into(),
        test_params: vec![],
        genesis_time: Some(TEST_NET_GENESIS),
        peers: vec![],
        pool_url: Some(TEST_NET_POOL.into()),
        allow_private_peers: false,
    })
    .unwrap())
}

fn ok(v: Value) -> Value {
    assert_eq!(v["ok"], Value::Bool(true), "{v}");
    v
}

/// A send, asked again (as a person would) while the pool cannot be reached over the internet: a send
/// the pool never heard of is not on its way, so asking again cannot pay twice.
fn send(w: &Backend, to: &str, amount: &str) {
    for _ in 0..6 {
        let v = w.call("wallet.send", &json!({"to": to, "amount": amount}));
        if v["ok"] == Value::Bool(true) {
            return;
        }
        let e = v["error"].as_str().unwrap_or("");
        assert!(e.contains("did not answer"), "{v}");
        eprintln!("send asked again: {e}");
        std::thread::sleep(Duration::from_secs(10));
    }
    panic!("the pool did not answer a send six times");
}

fn until(what: &str, secs: u64, w: &[Arc<Backend>], mut f: impl FnMut() -> bool) -> f64 {
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(secs) {
        for x in w {
            x.tick();
        }
        if f() {
            let s = t0.elapsed().as_secs_f64();
            eprintln!("{what}: {s:.0} s");
            return s;
        }
        std::thread::sleep(Duration::from_secs(3));
    }
    panic!("timed out: {what}");
}

fn base(w: &Backend) -> u64 {
    w.call("wallet.balance", &json!({}))["balance_base"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn sends(w: &Backend) -> (usize, usize, usize) {
    let a = w.call("wallet.activity", &json!({}));
    let mut n = (0, 0, 0); // landed, on its way, refused
    for x in a["items"].as_array().cloned().unwrap_or_default() {
        if x["kind"] != "sent" {
            continue;
        }
        let s = x["status"].as_str().unwrap_or("");
        if s.starts_with("in block") {
            n.0 += 1
        } else if s == "on its way" {
            n.1 += 1
        } else {
            n.2 += 1
        }
    }
    n
}

#[test]
#[ignore]
fn many_light_wallets_on_the_test_network() {
    if std::env::var("GOOSE_TESTNET").is_err() {
        eprintln!("set GOOSE_TESTNET=1 to run against the internet");
        return;
    }
    let (n, m) = (env("GOOSE_WALLETS", 12), env("GOOSE_MINERS", 1));
    assert!(m >= 1 && n > m && (n - m).div_ceil(m) <= 16, "each miner pays at most 16 wallets at once");
    let tmp = std::env::temp_dir().join(format!("goose-many-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let t0 = Instant::now();
    let ws: Vec<Arc<Backend>> = (0..n).map(|i| wallet(&tmp.join(format!("w{i}")))).collect();
    let addrs: Vec<String> = ws
        .iter()
        .map(|w| ok(w.call("wallet.create", &json!({"password": null})))["address"].as_str().unwrap().to_string())
        .collect();
    eprintln!("{n} wallets made in {:.1} s; chain {}", t0.elapsed().as_secs_f64(), ws[0].call("chain.status", &json!({})));
    let (miners, rest) = ws.split_at(m);
    for w in miners {
        ok(w.call("mining.set", &json!({"on": true, "threads": 1})));
    }

    // each miner pays its share of the others 0.02 GOOSE (enough for a send on and its 0.01 fee)
    let per = (n - m).div_ceil(m);
    let need = format!("{:.2}", 0.031 * per as f64);
    until("every miner can pay its share", 3600, &ws, || {
        miners.iter().all(|w| {
            w.call("wallet.quote", &json!({"to": addrs[m], "amount": need}))["enough"] == Value::Bool(true)
        })
    });
    for w in miners {
        ok(w.call("mining.set", &json!({"on": false})));
    }
    let t1 = Instant::now();
    for (k, to) in addrs[m..].iter().enumerate() {
        send(&miners[k % m], to, "0.02");
    }
    eprintln!("fan-out: {} sends in {:.1} s", n - m, t1.elapsed().as_secs_f64());
    until("the fan-out lands", 1800, &ws, || {
        miners.iter().map(|w| sends(w).0).sum::<usize>() == n - m
    });
    until("every wallet sees its GOOSE", 600, &ws, || rest.iter().all(|w| base(w) >= 2_000_000));

    // every other wallet sends to the next one, all at once
    let t2 = Instant::now();
    for (k, w) in rest.iter().enumerate() {
        let to = &addrs[m + (k + 1) % (n - m)];
        until("spendable", 600, &ws, || {
            w.call("wallet.quote", &json!({"to": to, "amount": "0.001"}))["enough"] == Value::Bool(true)
        });
        send(w, to, "0.001");
    }
    eprintln!("ring: {} sends in {:.1} s", n - m, t2.elapsed().as_secs_f64());
    // every ring send settles: in a block, or refused (a refused one is named below, with its reason)
    let land = until("the ring settles", 1800, &ws, || {
        rest.iter().all(|w| {
            let (l, _, x) = sends(w);
            l + x == 1
        })
    });
    for w in &ws {
        for x in w.call("wallet.activity", &json!({}))["items"].as_array().cloned().unwrap_or_default() {
            let st = x["status"].as_str().unwrap_or("");
            if x["kind"] == "sent" && !st.starts_with("in block") && st != "on its way" {
                eprintln!("REFUSED send: {x}");
            }
        }
    }
    let refused: usize = ws.iter().map(|w| sends(w).2).sum();
    eprintln!(
        "RESULT: {n} wallets, {} sends, {refused} refused, ring landed in {land:.0} s, whole test {:.0} s, chain {}",
        2 * (n - m),
        t0.elapsed().as_secs_f64(),
        ws[0].call("chain.status", &json!({}))
    );
    assert_eq!(refused, 0);
    for w in &ws {
        w.close();
    }
    let _ = std::fs::remove_dir_all(&tmp);
}
