//! The numbers of `GET /api/stats`: what the best chain did on the UTC day, read back from its blocks.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use goose_node::core::Core;
use goose_node::limits::Limits;
use goose_node::chainstats::{day, DAY};
use goose_node::testnet::test_values;
use goose_rules::bigint::U512;
use goose_rules::codec::{Send, Tx};
use goose_rules::crypto;
use goose_rules::hash::{address_of, Addr, Hash, BURN};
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
    let d = std::env::temp_dir().join(format!("goose-chainstats-{name}-{}", std::process::id()));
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

/// Mines until `w` can spend.
fn fund(core: &mut Core, w: &Wallet) {
    for _ in 0..4 {
        mine(core, w.addr);
    }
    assert!(core.tip.state.get(&w.addr).balance > 100 * core.params.min_fee);
}



#[test]
fn the_day_counts_sends_fees_burns_and_active_addresses_of_the_blocks_of_that_day_only() {
    let d = dir("day");
    let mut core = open(&d);
    let (a, b) = (wallet(1), wallet(2));
    fund(&mut core, &a);
    let p = core.params.clone();
    let before = day(&core, at(core.tip.height)).unwrap();
    assert_eq!((before.txs, before.sent, before.fees, before.burned, before.active), (0, 0, 0, 0, 0));
    assert!(before.complete && before.blocks == core.tip.height - core.g0);
    let (_, t1) = send(&p, &a, b.addr, 5 * p.min_fee, 0);
    let (_, t2) = send(&p, &a, BURN, 2 * p.min_fee, 1);
    for t in [&t1, &t2] {
        assert_eq!(core.offer_tx(&None, t, at(core.tip.height + 1)).unwrap().status, "accepted");
    }
    mine(&mut core, a.addr);
    let now = at(core.tip.height);
    let s = day(&core, now).unwrap();
    assert_eq!(s.txs, 2);
    assert_eq!(s.sent, 7 * p.min_fee as u128);
    assert_eq!(s.fees, 2 * p.min_fee as u128);
    // 30% of each fee, and what was sent to the burn address
    assert_eq!(s.burned, 2 * (p.min_fee * 3 / 10) as u128 + 2 * p.min_fee as u128);
    assert_eq!(s.active, 2, "the sender and the receiver; the burn address is no one");
    assert_eq!(core.tip.state.get(&BURN).balance as u128, s.burned);
    // a day later none of it counts
    let next = day(&core, now + DAY).unwrap();
    assert_eq!((next.blocks, next.txs, next.sent, next.active), (0, 0, 0, 0));
    let _ = std::fs::remove_dir_all(&d);
}
