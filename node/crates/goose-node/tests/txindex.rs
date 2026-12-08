//! The lookup by transaction id: which block of the best chain holds a send. It follows the best chain
//! (a block that joins it adds its sends, a block that leaves it takes them out, a reorg does both), and
//! a data folder made before it existed, or moved on by another node, gets it made at start.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use goose_node::core::Core;
use goose_node::limits::Limits;
use goose_node::net::limits::NetLimits;
use goose_node::net::node::{Node, Options, TxStatus};
use goose_node::testnet::test_values;
use goose_rules::bigint::U512;
use goose_rules::codec::{self, Send, Tx};
use goose_rules::crypto;
use goose_rules::hash::{address_of, Addr, Hash};
use goose_rules::params::Params;
use goose_rules::pow;

const START_TARGET: &str = "904625697166532776746648320380374280103671755200316906558262375061821325311";
const POW_LIMIT: &str = "7237005577332262213973186563042994240829374041602535252466099000494570602495";
const GENESIS: u64 = 1_800_000_000;

fn params() -> Arc<Params> {
    let tp = vec![
        format!("START_TARGET={START_TARGET}"),
        format!("POW_LIMIT={POW_LIMIT}"),
        "HOLD_BLOCKS=1".to_string(),
    ];
    Arc::new(Params::new(test_values("goosecoin-3-test", &tp, Some(GENESIS as i128)).unwrap()).unwrap())
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("goose-txindex-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn open(d: &Path) -> Core {
    Core::open(params(), d, None, &[], U512::ZERO, Limits::default()).unwrap()
}

struct Wallet {
    sk: crypto::SecretKey,
    pk: Vec<u8>,
    addr: Addr,
}

fn wallet(n: u8) -> Wallet {
    let (pk, sk) = crypto::wallet_keys(&[n; 32]);
    let addr = address_of(&pk);
    Wallet { sk, pk, addr }
}

/// A signed send and its id.
fn send(p: &Params, w: &Wallet, to: Addr, amount: u64, nonce: u64) -> (Hash, Vec<u8>) {
    let mut s = Send {
        from: w.addr,
        to,
        amount,
        fee: p.min_fee,
        nonce,
        pk: (nonce == 0).then(|| w.pk.clone()),
        sig: Vec::new(),
    };
    let mut msg = p.chain_id().to_vec();
    msg.extend_from_slice(&s.core());
    s.sig = crypto::sign(&w.sk, &msg, &p.ctx_tx, &[9u8; 32]);
    let tx = Tx::Send(s);
    (tx.txid(p), tx.encode())
}

/// The clock of the block at `height`.
fn at(height: u64) -> u64 {
    GENESIS + 30 * height
}

/// Mines one block on `core`'s tip, paying `miner`, and gives it to the core. Returns the block's bytes.
fn mine(core: &mut Core, miner: Addr) -> Vec<u8> {
    let p = core.params.clone();
    let now = at(core.tip.height + 1);
    let t = core.template(miner, &[], now, 0).unwrap();
    let (h, b) = (t.header.unwrap(), t.body.unwrap());
    let mut hdr = h.clone();
    hdr.extend_from_slice(&[0u8; 8]);
    let mut target = [0u8; 32];
    target.copy_from_slice(&hdr[50..82]);
    let mut nonce = 0u64;
    loop {
        hdr[186..194].copy_from_slice(&nonce.to_le_bytes());
        if pow::meets_target(&pow::pow_hash(&p, &hdr), &target) {
            break;
        }
        nonce += 1;
    }
    let mut blk = hdr;
    blk.extend_from_slice(&b);
    assert_eq!(core.offer_block(&None, &blk, now).unwrap().status, "accepted");
    blk
}

/// Gives `core` a block another core mined.
fn feed(core: &mut Core, blk: &[u8]) {
    let h = u64::from_le_bytes(blk[2..10].try_into().unwrap());
    let r = core.offer_block(&None, blk, at(h)).unwrap();
    assert_eq!(r.status, "accepted", "{:?}", r.code);
}

/// Mines until `w` can spend.
fn fund(core: &mut Core, w: &Wallet) {
    for _ in 0..4 {
        mine(core, w.addr);
    }
    assert!(core.tip.state.get(&w.addr).balance > 100 * core.params.min_fee);
}

fn on_best(core: &Core, txid: &Hash) -> Option<(u64, Hash)> {
    core.tx_on_best(txid).unwrap()
}

#[test]
fn a_send_is_found_in_its_block_and_an_unknown_id_is_not() {
    let d = dir("found");
    let mut core = open(&d);
    let (a, b) = (wallet(1), wallet(2));
    fund(&mut core, &a);
    let p = core.params.clone();
    let (id, raw) = send(&p, &a, b.addr, 5 * p.min_fee, 0);
    assert_eq!(on_best(&core, &id), None, "not in a block yet");
    assert_eq!(
        core.offer_tx(&None, &raw, at(core.tip.height + 1)).unwrap().status,
        "accepted"
    );
    assert_eq!(on_best(&core, &id), None, "waiting is not in a block");
    mine(&mut core, a.addr);
    let h = core.tip.height;
    assert_eq!(on_best(&core, &id), Some((h, core.id_at(h).unwrap().unwrap())));
    for _ in 0..3 {
        mine(&mut core, a.addr);
    }
    assert_eq!(on_best(&core, &id).unwrap().0, h, "later blocks do not move it");
    assert_eq!(on_best(&core, &[0xee; 32]), None);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_reorg_takes_the_send_out_and_the_block_that_holds_it_later_puts_it_back() {
    let (da, db) = (dir("reorg-a"), dir("reorg-b"));
    let (mut a, mut b) = (open(&da), open(&db));
    let (w, to) = (wallet(1), wallet(2));
    fund(&mut a, &w);
    // b follows a up to here
    for h in 1..=a.tip.height {
        let blk = a.block(&a.id_at(h).unwrap().unwrap()).unwrap().unwrap();
        feed(&mut b, &blk);
    }
    let p = a.params.clone();
    let (id, raw) = send(&p, &w, to.addr, 5 * p.min_fee, 0);
    assert_eq!(
        a.offer_tx(&None, &raw, at(a.tip.height + 1)).unwrap().status,
        "accepted"
    );
    mine(&mut a, w.addr);
    let h_a = a.tip.height;
    assert_eq!(on_best(&a, &id).unwrap().0, h_a);

    // b mines two blocks without the send: more work, so a leaves its block
    let fork = b.tip.height;
    mine(&mut b, [0x33; 32]);
    mine(&mut b, [0x33; 32]);
    // (a block that does not beat the tip alone is not kept, so the headers come first)
    let blks: Vec<Vec<u8>> = (fork + 1..=b.tip.height)
        .map(|h| b.block(&b.id_at(h).unwrap().unwrap()).unwrap().unwrap())
        .collect();
    let hs: Vec<Vec<u8>> = blks.iter().map(|x| x[..codec::HEADER_LEN].to_vec()).collect();
    assert_eq!(
        a.offer_headers(&None, &hs, at(b.tip.height)).unwrap().status,
        "accepted"
    );
    for blk in &blks {
        feed(&mut a, blk);
    }
    assert_eq!(a.tip.height, fork + 2);
    assert_eq!(
        on_best(&a, &id),
        None,
        "the block that held the send is off the best chain"
    );

    // the send reaches b and a block of b holds it at another height; a follows
    assert_eq!(
        b.offer_tx(&None, &raw, at(b.tip.height + 1)).unwrap().status,
        "accepted"
    );
    mine(&mut b, [0x33; 32]);
    let h_b = b.tip.height;
    assert_ne!(h_b, h_a);
    let blk = b.block(&b.id_at(h_b).unwrap().unwrap()).unwrap().unwrap();
    feed(&mut a, &blk);
    assert_eq!(on_best(&a, &id), Some((h_b, a.id_at(h_b).unwrap().unwrap())));
    assert_eq!(on_best(&a, &id), on_best(&b, &id));
    let _ = (std::fs::remove_dir_all(&da), std::fs::remove_dir_all(&db));
}

/// Changes the data folder's store the way an older node (or a second node) leaves it.
fn sql(d: &Path, text: &str) {
    let db = rusqlite::Connection::open(d.join(goose_node::store::DB_NAME)).unwrap();
    db.execute_batch(text).unwrap();
}

/// A chain of 12 blocks with one send among them; its id and height.
fn chain_with_send(d: &Path) -> (Hash, u64) {
    let mut core = open(d);
    let (w, to) = (wallet(1), wallet(2));
    fund(&mut core, &w);
    let p = core.params.clone();
    let (id, raw) = send(&p, &w, to.addr, 5 * p.min_fee, 0);
    core.offer_tx(&None, &raw, at(core.tip.height + 1)).unwrap();
    mine(&mut core, w.addr);
    let h = core.tip.height;
    while core.tip.height < 12 {
        mine(&mut core, w.addr);
    }
    (id, h)
}

#[test]
fn a_data_folder_from_before_the_lookup_gets_it_at_start() {
    let d = dir("backfill");
    let (id, h) = chain_with_send(&d);
    sql(&d, "DROP TABLE txindex; DELETE FROM meta WHERE k='txindex_tip';");
    let core = open(&d);
    assert_eq!(core.tx_on_best(&id).unwrap().map(|x| x.0), Some(h));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_lookup_that_stopped_part_way_carries_on_from_there() {
    let d = dir("part");
    let (id, h) = chain_with_send(&d);
    // the lookup holds only the first blocks (the send came later), as if the node stopped while making it
    let upto = h - 1;
    let mut v = upto.to_be_bytes().to_vec();
    v.extend_from_slice(&open(&d).id_at(upto).unwrap().unwrap());
    sql(
        &d,
        &format!(
            "DELETE FROM txindex WHERE height>{upto}; UPDATE meta SET v=x'{}' WHERE k='txindex_tip'",
            hexs(&v)
        ),
    );
    let core = open(&d);
    assert_eq!(core.tx_on_best(&id).unwrap().map(|x| x.0), Some(h));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_lookup_that_does_not_match_the_best_chain_is_made_again() {
    let d = dir("stale");
    let (id, h) = chain_with_send(&d);
    // another node moved the best chain: the lookup's last block is not on it, and a wrong row is left behind
    let mut v = 9u64.to_be_bytes().to_vec();
    v.extend_from_slice(&[0xab; 32]);
    sql(
        &d,
        &format!(
            "UPDATE meta SET v=x'{}' WHERE k='txindex_tip'; DELETE FROM txindex WHERE height={h}; \
             INSERT OR REPLACE INTO txindex VALUES (x'{}', 3);",
            hexs(&v),
            hexs(&[0xcd; 32])
        ),
    );
    let core = open(&d);
    assert_eq!(core.tx_on_best(&id).unwrap().map(|x| x.0), Some(h));
    assert_eq!(
        core.tx_on_best(&[0xcd; 32]).unwrap(),
        None,
        "a row no block of the best chain holds is gone"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_lookup_is_the_same_after_a_restart() {
    let d = dir("restart");
    let (id, h) = chain_with_send(&d);
    let before = open(&d).tx_on_best(&id).unwrap();
    assert_eq!(before.map(|x| x.0), Some(h));
    assert_eq!(open(&d).tx_on_best(&id).unwrap(), before);
    let _ = std::fs::remove_dir_all(&d);
}

fn hexs(b: &[u8]) -> String {
    codec::to_hex(b)
}

#[test]
fn the_node_answers_mined_waiting_and_unknown_over_the_wire_and_in_process() {
    let d = dir("wire");
    let (w, to) = (wallet(1), wallet(2));
    let mut core = open(&d);
    fund(&mut core, &w);
    let p = core.params.clone();
    let (mined, raw) = send(&p, &w, to.addr, 5 * p.min_fee, 0);
    core.offer_tx(&None, &raw, at(core.tip.height + 1)).unwrap();
    mine(&mut core, w.addr);
    let h = core.tip.height;
    let tip_block = core.id_at(h).unwrap().unwrap();
    let (waiting, raw2) = send(&p, &w, to.addr, 6 * p.min_fee, 1);
    core.offer_tx(&None, &raw2, at(core.tip.height + 1)).unwrap();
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
        start_sync: false,
        clock_offset: 0,
    };
    let node = Node::new(core, NetLimits::default(), opts, Some(&d)).unwrap();
    node.start();

    assert_eq!(
        node.tx_status(mined).unwrap(),
        TxStatus::Mined {
            height: h,
            block: tip_block,
            confirmations: 1
        }
    );
    assert_eq!(node.tx_status(waiting).unwrap(), TxStatus::Waiting);
    assert_eq!(node.tx_status([0xee; 32]).unwrap(), TxStatus::Unknown);

    let get = |q: &str| {
        goose_node::net::client::fetch(
            "http",
            "127.0.0.1",
            node.port(),
            "GET",
            q,
            None,
            1 << 20,
            false,
            &NetLimits::default(),
        )
        .unwrap()
    };
    let (st, a, _) = get(&format!("/api/tx?id={}", hexs(&mined)));
    assert_eq!(st, 200);
    assert_eq!(a["status"], "mined");
    assert_eq!(a["height"], h.to_string());
    assert_eq!(a["block"], hexs(&tip_block));
    assert_eq!(a["confirmations"], "1");
    let (st, a, _) = get(&format!("/api/tx?id={}", hexs(&waiting)));
    assert_eq!((st, a["status"].as_str()), (200, Some("waiting")));
    let (st, a, _) = get(&format!("/api/tx?id={}", hexs(&[0xee; 32])));
    assert_eq!(
        (st, a["status"].as_str()),
        (200, Some("unknown")),
        "not found is an answer, not a missing call"
    );
    let (st, _, _) = get("/api/tx?id=zz");
    assert_eq!(st, 400);
    let (st, _, _) = get("/api/tx");
    assert_eq!(st, 400);
    node.request_stop("the test ends");
    node.stop();
    let _ = std::fs::remove_dir_all(&d);
}
