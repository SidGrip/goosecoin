//! The stress test (R5): many wallets sending at once to one node. A node alone mines to wallet M on a
//! test chain with fast blocks; M sends to N new wallets with chained nonces, in rounds of 16 (the
//! most sends a node keeps waiting per sender, spec 07 §4); then the N wallets all send back at the
//! same moment, each from its own thread. Every send must be taken and land; the test prints how fast
//! the node took them and how full the blocks got (MAX_TXS is 80 sends a block). Slow: `cargo test -p
//! goose-wallet-app --release --test stress -- --ignored --nocapture` (GOOSE_STRESS_N, default 200).

use std::sync::Arc;
use std::time::{Duration, Instant};

use goose_node::core::Core;
use goose_node::limits::Limits;
use goose_node::net::limits::NetLimits;
use goose_node::net::node::{Node, Options};
use goose_rules::bigint::U512;
use goose_rules::params::Params;
use goose_wallet::keys::Keys;
use goose_wallet::node::NodeClient;
use goose_wallet::send;
use serde_json::Value;

const NET: &str = "goosecoin-3-test";
const START_TARGET: &str = "904625697166532776746648320380374280103671755200316906558262375061821325311";
const POW_LIMIT: &str = "7237005577332262213973186563042994240829374041602535252466099000494570602495";

fn secret(i: u64) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[..8].copy_from_slice(&i.to_le_bytes());
    s[31] = 0x5a;
    s
}

fn height(c: &NodeClient) -> u64 {
    c.status().unwrap()["height"].as_str().unwrap().parse().unwrap()
}

fn wait(what: &str, secs: u64, mut f: impl FnMut() -> bool) -> Duration {
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(secs) {
        if f() {
            return t0.elapsed();
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    panic!("timed out: {what}");
}

#[test]
#[ignore]
fn many_wallets_send_at_once() {
    let n: u64 = std::env::var("GOOSE_STRESS_N")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(200);
    let dir = std::env::temp_dir().join(format!("goose-stress-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let genesis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i128
        - 120;
    let tp = vec![format!("START_TARGET={START_TARGET}"), format!("POW_LIMIT={POW_LIMIT}")];
    let p: Arc<Params> = Arc::new(goose_wallet::params_for(NET, &tp, Some(genesis)).unwrap());
    let core = Core::open(p.clone(), &dir, None, &[], U512::ZERO, Limits::default()).unwrap();
    let d = NetLimits::default();
    let mut lim = d.clone();
    lim.rate_read = d.rate_read * 1000.0;
    lim.rate_post = d.rate_post * 1000.0;
    // every wallet here comes from 127.0.0.1; real wallets come from their own addresses
    lim.conn_per_addr = lim.conn_max;
    let opts = Options {
        host: "127.0.0.1".into(),
        port: 0,
        public: false,
        peers: vec![],
        proxies: vec![],
        allow_private: true,
        origins: vec![],
        alone: true,
        discovery: false,
        start_sync: true,
        clock_offset: 0,
    };
    let node = Node::new(core, lim, opts, Some(&dir)).unwrap();
    let m = Keys::from_secret(&secret(u64::MAX));
    node.set_mining(true, 2, Some(m.addr)).unwrap();
    node.start();
    let url = format!("http://127.0.0.1:{}", node.port());
    let c = NodeClient::new(&url, &p).unwrap();
    let each = p.min_fee * 20; // what M gives every wallet: enough for its send back and the fee
    let need = n * (each + p.min_fee);
    wait("M has mined enough", 600, || {
        c.account(&m.addr).map(|a| a.balance >= need).unwrap_or(false)
    });

    // 1. M sends to N wallets, nonces chained: N sends waiting at once from one sender
    let wallets: Vec<Keys> = (0..n).map(|i| Keys::from_secret(&secret(i))).collect();
    let n0 = c.account(&m.addr).unwrap().nonce;
    // a node keeps at most 16 waiting sends per sender (spec 07 §4): M sends in rounds of 16
    let h0 = height(&c);
    let per = 16u64;
    let mut posting = Duration::ZERO;
    for (i, w) in wallets.iter().enumerate() {
        let i = i as u64;
        if i > 0 && i.is_multiple_of(per) {
            wait("M's round lands", 600, || {
                c.account(&m.addr).map(|a| a.nonce >= n0 + i).unwrap_or(false)
            });
        }
        let (_, raw) = send::build_send(&p, &m, w.addr, each, p.min_fee, n0 + i).unwrap();
        let t = Instant::now();
        let r = c.post_tx(&raw).unwrap();
        posting += t.elapsed();
        assert_eq!(r.get("ok"), Some(&Value::Bool(true)), "send {i} from M: {r:?}");
    }
    let took_out = posting;
    let landed_out = wait("M's sends land", 600, || {
        c.account(&m.addr).map(|a| a.nonce >= n0 + n).unwrap_or(false)
    });
    let h1 = height(&c);

    // 2. all N wallets send back at the same moment, each from its own thread
    let start = Arc::new(std::sync::Barrier::new(n as usize));
    let t1 = Instant::now();
    let hs: Vec<_> = wallets
        .into_iter()
        .map(|w| {
            let (p, url, start, to) = (p.clone(), url.clone(), start.clone(), m.addr);
            std::thread::spawn(move || {
                let c = NodeClient::new(&url, &p).unwrap();
                let (_, raw) = send::build_send(&p, &w, to, each - p.min_fee, p.min_fee, 0).unwrap();
                start.wait();
                let t = Instant::now();
                let r = c.post_tx(&raw).unwrap();
                (r.get("ok") == Some(&Value::Bool(true)), t.elapsed(), w.addr)
            })
        })
        .collect();
    let rs: Vec<_> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    let took_in = t1.elapsed();
    let refused = rs.iter().filter(|r| !r.0).count();
    let slowest = rs.iter().map(|r| r.1).max().unwrap();
    let h2 = height(&c);
    let addrs: Vec<_> = rs.iter().map(|r| r.2).collect();
    let landed_in = wait("the N sends land", 600, || {
        addrs
            .iter()
            .all(|a| c.account(a).map(|x| x.nonce == 1).unwrap_or(false))
    });
    let h3 = height(&c);
    // how full the blocks were
    let mut most = 0usize;
    for h in h0..=h3 {
        if let Ok(b) = c.call("GET", &format!("/api/block?height={h}"), None) {
            let k = b
                .get("block")
                .and_then(Value::as_str)
                .and_then(|x| goose_rules::codec::from_hex(x).ok())
                .and_then(|raw| goose_rules::block::decode_block(&p, &raw).ok())
                .map(|(_, body)| body.txs.len())
                .unwrap_or(0);
            most = most.max(k);
        }
    }
    println!(
        "{{\"wallets\":{n},\"one_sender_chained\":{{\"posted_s\":{:.2},\"landed_s\":{:.2},\"blocks\":{}}},\
         \"all_at_once\":{{\"posted_s\":{:.2},\"slowest_answer_s\":{:.2},\"refused\":{refused},\"landed_s\":{:.2},\"blocks\":{}}},\
         \"most_sends_in_a_block\":{most},\"max_txs\":{}}}",
        took_out.as_secs_f64(),
        landed_out.as_secs_f64(),
        h1 - h0,
        took_in.as_secs_f64(),
        slowest.as_secs_f64(),
        landed_in.as_secs_f64(),
        h3 - h2,
        p.max_txs
    );
    assert_eq!(refused, 0, "every send is taken");
    node.request_stop("the test ends");
    node.stop();
    let _ = std::fs::remove_dir_all(&dir);
}
