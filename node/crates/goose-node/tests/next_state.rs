//! 01 §9 in the node: the waiting list and the template judge entries on the state the next block
//! reads, which is S' when the next block is the first of a version with a one-time change. No
//! version defines one, so the tests give a second version a change of their own (the admin nonce
//! goes up by one), as chain3/tests/node/test_node_next_state.py does.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use goose_node::core::Core;
use goose_node::limits::Limits;
use goose_rules::bigint::U512;
use goose_rules::codec::{decode_body, Header, OracleSetTx, Tx};
use goose_rules::crypto;
use goose_rules::params::{Params, StateChange, Values, TEST_SECRET};
use goose_rules::pow::{meets_target, pow_hash};
use goose_rules::state::State;

const MINER: [u8; 32] = [0xAA; 32];

fn next_admin_nonce(s: &State) -> State {
    let mut t = s.clone();
    t.admin_nonce += 1;
    t
}

/// A change that empties the accounts: only for what the node reads of S', never applied by a block.
fn no_accounts(s: &State) -> State {
    State::from_accounts(Vec::new(), s.mined, s.admin_nonce, s.sci.clone())
}

/// The test network with version 2 from height `h`, and `change` for version 2 if given.
fn params_at(h: u64, change: Option<StateChange>) -> Arc<Params> {
    let mut v = Values::network("goosecoin-3-test").unwrap();
    v.version_schedule = vec![(0, 1), (h, 2)];
    let p = Params::new(v).unwrap();
    Arc::new(match change {
        Some(f) => p.with_state_changes(vec![(2, f)]),
        None => p,
    })
}

/// A core in a fresh folder of its own; the folder is removed when it is dropped.
struct Open {
    core: Core,
    dir: PathBuf,
}

impl Drop for Open {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn open(p: &Arc<Params>) -> Open {
    // the tests run side by side in one process: every core gets a folder of its own
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("goose-next-state-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let core = Core::open(p.clone(), &dir, None, &[], U512::ZERO, Limits::default()).unwrap();
    Open { core, dir }
}

fn admin_entry(p: &Params, n: u64) -> Vec<u8> {
    let (_, sk) = crypto::wallet_keys(&TEST_SECRET);
    let mut o = OracleSetTx {
        n,
        k: p.oracle_k,
        keys: p.oracle_keys.iter().map(|k| k.to_vec()).collect(),
        sig: Vec::new(),
    };
    let mut msg = p.chain_id().to_vec();
    msg.extend_from_slice(&o.core());
    o.sig = crypto::sign(&sk, &msg, &p.ctx_admin, &[0; 32]);
    Tx::OracleSet(o).encode()
}

/// A block from the node's own template, mined; and the template's body.
fn mined(p: &Params, core: &mut Core, now: u64) -> (Vec<u8>, Vec<u8>) {
    let t = core.template(MINER, &[], now, 0).unwrap();
    assert!(t.ok(), "{:?} {:?}", t.code, t.error);
    let (head, body) = (t.header.unwrap(), t.body.unwrap());
    let mut nonce = 0u64;
    loop {
        let mut hb = head.clone();
        hb.extend_from_slice(&nonce.to_le_bytes());
        let hdr = Header::decode(&hb).unwrap();
        if meets_target(&pow_hash(p, &hb), &hdr.target) {
            let mut blk = hb;
            blk.extend_from_slice(&body);
            return (blk, body);
        }
        nonce += 1;
    }
}

fn status(core: &mut Core, raw: &[u8], now: u64) -> (&'static str, Option<String>) {
    let r = core.offer_tx(&Some("x".to_string()), raw, now).unwrap();
    (r.status, r.code)
}

/// Version 2 (with the change) from height 2: two cores that both hold block 1.
fn at_tip_one(p: &Arc<Params>) -> (Open, Open, u64) {
    let mut a = open(p);
    let mut b = open(p);
    let now = p.genesis_time + 600;
    let (b1, _) = mined(p, &mut a.core, now);
    assert_eq!(a.core.offer_block(&None, &b1, now).unwrap().status, "accepted");
    assert_eq!(b.core.offer_block(&None, &b1, now).unwrap().status, "accepted");
    assert_eq!(a.core.tip.height, 1);
    assert_eq!(a.core.tip.state.admin_nonce, 0);
    (a, b, now)
}

#[test]
fn an_entry_right_only_in_the_changed_state_is_taken_and_put_in_the_template() {
    let p = params_at(2, Some(next_admin_nonce));
    let (mut a, _b, now) = at_tip_one(&p);
    let core = &mut a.core;
    // the next block is the first of version 2 and reads S', where the admin nonce is 1
    assert_eq!(
        status(core, &admin_entry(&p, 0), now),
        ("rejected", Some("E_ADMIN_NONCE".into()))
    );
    assert_eq!(status(core, &admin_entry(&p, 1), now).0, "accepted");
    assert_eq!(status(core, &admin_entry(&p, 2), now).0, "accepted");
    // the template for block 2 holds both, and the block made from it is valid
    let (b2, body) = mined(&p, core, now);
    let body = decode_body(&p, 2, &body).unwrap();
    let ns: Vec<u64> = body
        .txs
        .iter()
        .map(|t| match t {
            Tx::OracleSet(o) => o.n,
            _ => panic!("not an admin entry"),
        })
        .collect();
    assert_eq!(ns, vec![1, 2]);
    assert_eq!(core.offer_block(&None, &b2, now).unwrap().status, "accepted");
    assert_eq!(core.tip.height, 2);
    assert_eq!(core.tip.state.admin_nonce, 3);
    assert!(core.waiting_txs().is_empty());
}

#[test]
fn the_entries_stay_through_the_judgment_after_a_new_tip() {
    let p = params_at(2, Some(next_admin_nonce));
    let (mut a, mut b, now) = at_tip_one(&p);
    let (e1, e2) = (admin_entry(&p, 1), admin_entry(&p, 2));
    for e in [&e1, &e2] {
        assert_eq!(status(&mut a.core, e, now).0, "accepted");
    }
    // block 2, made elsewhere, holds the first only
    assert_eq!(status(&mut b.core, &e1, now).0, "accepted");
    let (b2, _) = mined(&p, &mut b.core, now);
    assert_eq!(a.core.offer_block(&None, &b2, now).unwrap().status, "accepted");
    assert_eq!(a.core.tip.height, 2);
    // the second is judged again and stays
    assert_eq!(a.core.waiting_txs(), vec![e2]);
}

#[test]
fn without_the_change_the_same_entries_are_judged_on_the_state_itself() {
    let p = params_at(2, None);
    let (mut a, _b, now) = at_tip_one(&p);
    assert_eq!(
        status(&mut a.core, &admin_entry(&p, 1), now),
        ("rejected", Some("E_ADMIN_NONCE".into()))
    );
    assert_eq!(status(&mut a.core, &admin_entry(&p, 0), now).0, "accepted");
}

#[test]
fn a_change_ahead_judges_again_the_entries_a_block_did_not_touch() {
    // version 2 from height 3: block 2 is plain, block 3 reads S'
    let p = params_at(3, Some(next_admin_nonce));
    let (mut a, mut b, now) = at_tip_one(&p);
    // the next block is block 2 (no change): n = 0 is right
    assert_eq!(status(&mut a.core, &admin_entry(&p, 0), now).0, "accepted");
    // block 2 made elsewhere, without the entry
    let (b2, _) = mined(&p, &mut b.core, now);
    assert_eq!(a.core.offer_block(&None, &b2, now).unwrap().status, "accepted");
    assert_eq!(a.core.tip.height, 2);
    // the next block (3) reads S' where the admin nonce is 1: n = 0 can no longer go in
    assert!(a.core.waiting_txs().is_empty(), "a stale admin entry is still waiting");
    // and n = 1 is taken
    assert_eq!(status(&mut a.core, &admin_entry(&p, 1), now).0, "accepted");
}

#[test]
fn knows_reads_the_state_the_next_block_reads() {
    let p = params_at(2, Some(no_accounts));
    let (a, _b, _) = at_tip_one(&p);
    // the miner of block 1 is in the tip's state, but not in S', which block 2 reads
    assert!(a.core.tip.state.contains(&MINER));
    assert!(!a.core.knows(&MINER));
    let plain = params_at(2, None);
    let (c, _d, _) = at_tip_one(&plain);
    assert!(c.core.knows(&MINER));
}

#[test]
fn an_entry_judged_before_the_block_ahead_of_the_change_is_judged_again_after_it() {
    // version 2 from height 2: at tip 0 the next block (1) reads the state as it is
    let p = params_at(2, Some(next_admin_nonce));
    let mut a = open(&p);
    let mut b = open(&p);
    let now = p.genesis_time + 600;
    assert_eq!(status(&mut a.core, &admin_entry(&p, 0), now).0, "accepted");
    // an empty block 1 arrives: the next block (2) reads S', where n = 0 can no longer go in
    let (b1, _) = mined(&p, &mut b.core, now);
    assert_eq!(a.core.offer_block(&None, &b1, now).unwrap().status, "accepted");
    assert_eq!(a.core.tip.height, 1);
    assert!(a.core.waiting_txs().is_empty(), "a stale admin entry is still waiting");
}
