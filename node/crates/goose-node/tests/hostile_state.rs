//! 05 §4: the node works the tip's state root out again from nothing every `fresh_root_every`
//! blocks and after every switch of branch. A normal chain, and a chain that switches branch, pass
//! the check; remembered hashes that no longer match the state make the node stop with a clear
//! fault before that state becomes its tip.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use goose_node::core::{Core, Tip};
use goose_node::limits::Limits;
use goose_node::testnet::test_values;
use goose_node::{Fault, Id};
use goose_rules::bigint::U512;
use goose_rules::hash::Addr;
use goose_rules::params::Params;
use goose_rules::pow;
use goose_rules::state::{state_root, state_root_fresh, State};

const START_TARGET: &str = "904625697166532776746648320380374280103671755200316906558262375061821325311";
const POW_LIMIT: &str = "7237005577332262213973186563042994240829374041602535252466099000494570602495";
const GENESIS: u64 = 1_800_000_000;
const A: Addr = [0x11; 32];
const B: Addr = [0x22; 32];

fn params() -> Arc<Params> {
    let tp = vec![format!("START_TARGET={START_TARGET}"), format!("POW_LIMIT={POW_LIMIT}")];
    Arc::new(Params::new(test_values("goosecoin-3-test", &tp, Some(GENESIS as i128)).unwrap()).unwrap())
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let d = std::env::temp_dir().join(format!("goose-hostile-state-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        TempDir(d)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open(dir: &Path, lim: Limits) -> Core {
    Core::open(params(), dir, None, &[], U512::ZERO, lim).unwrap()
}

fn now_at(core: &Core) -> u64 {
    GENESIS + 30 * (core.tip.height + 1 - core.params.genesis_height)
}

/// Mines one block on the tip, paid to `miner`; the block and what the core said.
fn mine_to(core: &mut Core, miner: Addr) -> (Vec<u8>, Result<&'static str, Fault>) {
    let p = core.params.clone();
    let now = now_at(core);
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
    let r = core.offer_block(&None, &blk, now).map(|r| r.status);
    (blk, r)
}

fn mine(core: &mut Core, miner: Addr) -> Vec<u8> {
    let (blk, r) = mine_to(core, miner);
    assert_eq!(r.unwrap(), "accepted");
    blk
}

/// Gives `core` a copy of the state after block `bid` in which one account holds a different
/// balance under the leaf hash it remembers from before: what an edit in place under a remembered
/// hash would leave behind.
fn corrupt_remembered_leaf(core: &mut Core, bid: &Id, addr: &Addr) {
    let p = core.params.clone();
    let old = core.states.window.get(bid).expect("the state is in the window").clone();
    assert!(old.contains(addr), "the account exists");
    let mut acc = old.get(addr).clone();
    acc.balance += 1;
    // the new balance under the leaf hash remembered for the old one
    let s: Arc<State> = Arc::new(old.with_stale_leaf(&p, addr, acc));
    assert_eq!(state_root(&p, &s), state_root(&p, &old), "the remembered hash hides the change");
    assert_ne!(state_root_fresh(&p, &s), state_root_fresh(&p, &old));
    core.states.window.insert(*bid, s.clone());
    if core.tip.id == *bid {
        let mut t: Tip = (*core.tip).clone();
        t.state = s;
        core.tip = Arc::new(t);
    }
}

/// Offers the headers of a branch that has more work than the tip, as a peer does before the
/// bodies (a lone side block with less work is not kept); the clock to offer the bodies at.
fn offer_branch_headers(core: &mut Core, blocks: &[Vec<u8>]) -> u64 {
    let now = now_at(core) + 60;
    let hs: Vec<Vec<u8>> = blocks.iter().map(|b| b[..194].to_vec()).collect();
    assert_eq!(core.offer_headers(&None, &hs, now).unwrap().status, "accepted");
    now
}

/// After the fault: the node opened again on the same folder is back on `old_tip`, the block that
/// failed the check is not fully valid and has no state file, and with its state worked out anew the
/// node takes that block.
fn reopen_and_take(dir: &Path, lim: Limits, checkpoints: &[(u64, Id)], old_tip: Id, blk: &[u8], now: u64) {
    let mut core = Core::open(params(), dir, None, checkpoints, U512::ZERO, lim).unwrap();
    assert_eq!(core.tip.id, old_tip, "back on the old tip");
    let bid = core.bid(&blk[..194]);
    let status = core.status(&bid).unwrap();
    assert!(
        status == "header" || status == "unknown",
        "the failed block is {status}"
    );
    let h = u64::from_le_bytes(blk[2..10].try_into().unwrap());
    assert!(core.store.statefiles().unwrap().iter().all(|(b, _, _)| *b != bid));
    let name = format!("state-{h}-{}", goose_node::hex(&bid[..8]));
    assert!(!core.store.state_path(&name).exists(), "no state file {name}");
    assert_eq!(core.offer_block(&None, blk, now).unwrap().status, "accepted");
    assert_eq!(core.tip.id, bid);
}

fn header_root(blk: &[u8]) -> [u8; 32] {
    let mut r = [0u8; 32];
    r.copy_from_slice(&blk[146..178]);
    r
}

#[test]
fn a_normal_chain_passes_the_fresh_root_check_past_1000_blocks() {
    let d = TempDir::new("normal");
    let mut core = open(d.path(), Limits::default());
    assert_eq!(core.limits.fresh_root_every, 1000);
    let g0 = core.params.genesis_height;
    while core.tip.height < g0 + 1002 {
        let m = if core.tip.height.is_multiple_of(2) { A } else { B };
        mine(&mut core, m);
    }
    assert_eq!(core.tip.height, g0 + 1002);
    let p = core.params.clone();
    assert_eq!(state_root_fresh(&p, &core.tip.state), header_root(&core.tip.header));
}

#[test]
fn a_switch_of_branch_passes_the_fresh_root_check() {
    let (da, db) = (TempDir::new("switch-a"), TempDir::new("switch-b"));
    let lim = Limits {
        fresh_root_every: 4,
        ..Limits::default()
    };
    let mut a = open(da.path(), lim.clone());
    let mut b = open(db.path(), lim);
    for _ in 0..6 {
        let blk = mine(&mut a, A);
        let now = now_at(&b);
        assert_eq!(b.offer_block(&None, &blk, now).unwrap().status, "accepted");
    }
    mine(&mut a, A);
    mine(&mut a, A);
    let mut other = Vec::new();
    for _ in 0..3 {
        other.push(mine(&mut b, B));
    }
    let old_tip = a.tip.id;
    let now = offer_branch_headers(&mut a, &other);
    for blk in &other {
        assert_eq!(a.offer_block(&None, blk, now).unwrap().status, "accepted");
    }
    assert_ne!(a.tip.id, old_tip);
    assert_eq!(a.tip.id, b.tip.id);
    // and the chain goes on past a multiple of the interval
    for _ in 0..5 {
        mine(&mut a, A);
    }
}

#[test]
fn a_remembered_hash_that_no_longer_matches_stops_the_node_at_the_next_interval() {
    let d = TempDir::new("interval");
    let lim = Limits {
        fresh_root_every: 8,
        state_every: 8,
        ..Limits::default()
    };
    let mut core = open(d.path(), lim.clone());
    let g0 = core.params.genesis_height;
    while core.tip.height < g0 + 6 {
        mine(&mut core, A);
    }
    let tip = core.tip.id;
    corrupt_remembered_leaf(&mut core, &tip, &A);
    // a block below the interval goes through: the check runs only at the interval
    mine(&mut core, B);
    let before = core.tip.id;
    let h = core.tip.height + 1;
    assert!(h.is_multiple_of(8));
    let now = now_at(&core);
    let (blk, r) = mine_to(&mut core, B);
    let f = r.expect_err("the node must stop at the next check");
    assert!(f.0.contains("worked out from nothing"), "{}", f.0);
    assert!(f.0.contains(&format!("height {h}")), "{}", f.0);
    assert_eq!(core.tip.id, before, "the state that failed the check is not the tip");
    drop(core);
    reopen_and_take(d.path(), lim, &[], before, &blk, now);
}

#[test]
fn a_remembered_hash_that_no_longer_matches_stops_the_node_at_a_switch_of_branch() {
    let (da, db) = (TempDir::new("reorg-a"), TempDir::new("reorg-b"));
    let mut a = open(da.path(), Limits::default());
    let mut b = open(db.path(), Limits::default());
    for _ in 0..6 {
        let blk = mine(&mut a, A);
        let now = now_at(&b);
        assert_eq!(b.offer_block(&None, &blk, now).unwrap().status, "accepted");
    }
    let fork = a.tip.id;
    mine(&mut a, A);
    mine(&mut a, A);
    let mut other = Vec::new();
    for _ in 0..3 {
        other.push(mine(&mut b, B));
    }
    // the state the other branch is built on, in `a`, carries a remembered hash that does not match
    corrupt_remembered_leaf(&mut a, &fork, &A);
    let old_tip = a.tip.id;
    let now = offer_branch_headers(&mut a, &other);
    assert_eq!(a.offer_block(&None, &other[0], now).unwrap().status, "accepted");
    assert_eq!(a.offer_block(&None, &other[1], now).unwrap().status, "accepted");
    assert_eq!(a.tip.id, old_tip, "equal work: the first chain stays");
    let f = a
        .offer_block(&None, &other[2], now)
        .expect_err("the node must stop when it switches to a branch whose state fails the check");
    assert!(f.0.contains("worked out from nothing"), "{}", f.0);
    assert_eq!(a.tip.id, old_tip, "the state that failed the check is not the tip");
    drop(a);
    reopen_and_take(da.path(), Limits::default(), &[], old_tip, &other[2], now);
}

#[test]
fn a_remembered_hash_that_no_longer_matches_stops_the_node_when_a_stored_branch_grows_past_the_tip() {
    // `a` holds a fully valid side block X at height 3 whose child Y comes later. After a start with
    // a checkpoint at X, `a` is back at height 2, and Y moves its tip by two blocks without a switch
    // of branch, over the interval at height 3.
    let (da, db, dc) = (TempDir::new("grow-a"), TempDir::new("grow-b"), TempDir::new("grow-c"));
    let lim = Limits {
        fresh_root_every: 3,
        ..Limits::default()
    };
    let mut a = open(da.path(), lim.clone());
    let mut b = open(db.path(), lim.clone());
    let mut c = open(dc.path(), lim.clone());
    for _ in 0..2 {
        let blk = mine(&mut a, A);
        for o in [&mut b, &mut c] {
            let now = now_at(o);
            assert_eq!(o.offer_block(&None, &blk, now).unwrap().status, "accepted");
        }
    }
    let base = a.tip.id;
    let x = mine(&mut b, B);
    let y = mine(&mut b, B);
    let now = now_at(&a) + 60;
    assert_eq!(a.offer_block(&None, &x, now).unwrap().status, "accepted");
    let other = vec![mine(&mut c, A), mine(&mut c, A)];
    let now = offer_branch_headers(&mut a, &other);
    for blk in &other {
        assert_eq!(a.offer_block(&None, blk, now).unwrap().status, "accepted");
    }
    assert_eq!(a.tip.id, c.tip.id);
    let xid = a.bid(&x[..194]);
    assert_eq!(a.status(&xid).unwrap(), "valid");
    drop(a);
    let cps = [(3u64, xid)];
    let mut a = Core::open(params(), da.path(), None, &cps, U512::ZERO, lim.clone()).unwrap();
    assert_eq!(a.tip.id, base);
    assert_eq!(a.status(&xid).unwrap(), "valid");
    corrupt_remembered_leaf(&mut a, &base, &A);
    let f = a
        .offer_block(&None, &y, now)
        .expect_err("the node must stop when its tip moves over the interval");
    assert!(f.0.contains("worked out from nothing"), "{}", f.0);
    assert_eq!(a.tip.id, base, "the state that failed the check is not the tip");
    drop(a);
    reopen_and_take(da.path(), lim, &cps, base, &y, now);
}
