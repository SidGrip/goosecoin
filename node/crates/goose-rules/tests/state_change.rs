//! 01 §9: the one-time change to the state that a version may define. No version defines one, so
//! these tests give a second version a change of their own and check that the block path, the
//! template path and the offer path all read S' in the first block of that version, and only there.

use std::borrow::Cow;

use goose_rules::block::{apply_block_ex, compute_next_state, template_state, Applied, ParentIs};
use goose_rules::codec::{body_root, Body, Header, OracleSetTx, Snapshot, Tx};
use goose_rules::crypto;
use goose_rules::difficulty::HeaderChain;
use goose_rules::errors::{ApplyError, Code};
use goose_rules::hash::sha3;
use goose_rules::offer::{self, OfferError};
use goose_rules::params::{Params, Values, NETWORKS, ORACLE_SECRETS, STATE_CHANGES, TEST_SECRET};
use goose_rules::pow::{meets_target, pow_hash};
use goose_rules::state::{state_root, State, View};

const MINER: [u8; 32] = [0xAA; 32];

/// The change of the tests: the admin nonce goes up by one.
fn next_admin_nonce(s: &State) -> State {
    let mut t = s.clone();
    t.admin_nonce += 1;
    t
}

/// A second change: project 1's last export moves far ahead, so a snapshot is too old in S'.
fn far_last_export(s: &State) -> State {
    let mut t = s.clone();
    t.sci.projs.get_mut(&1).unwrap().last_export = 1 << 40;
    t
}

/// The test network with version 2 from height 2, with or without a change for version 2.
fn two_versions(change: Option<fn(&State) -> State>) -> Params {
    let mut v = Values::network("goosecoin-3-test").unwrap();
    v.version_schedule = vec![(0, 1), (2, 2)];
    let p = Params::new(v).unwrap();
    match change {
        Some(f) => p.with_state_changes(vec![(2, f)]),
        None => p,
    }
}

fn header(p: &Params, hc: &HeaderChain, body: &Body) -> Header {
    let h = hc.tip_height() + 1;
    Header {
        version: p.version_at(h).unwrap() as u16,
        height: h,
        prev: hc.tip_id(),
        time: p.genesis_time + 30 * (h - p.genesis_height),
        target: hc.next_target(p),
        miner: MINER,
        body_root: body_root(p, body),
        state_root: [0; 32],
        extranonce: 0,
        nonce: 0,
    }
}

/// A block on (state, chain) with the state root that the template path gives, mined.
fn make_block(p: &Params, st: &State, hc: &HeaderChain, txs: Vec<Tx>) -> Result<Vec<u8>, ApplyError> {
    let body = Body::new(vec![], vec![], txs);
    let mut hdr = header(p, hc, &body);
    let ns = template_state(p, st, hc, &hdr, &body)?;
    // the template path and compute_next_state agree
    let (direct, _) = compute_next_state(p, st, &hdr, &body, true)?;
    assert_eq!(state_root(p, &direct), state_root(p, &ns));
    hdr.state_root = state_root(p, &ns);
    loop {
        let hb = hdr.encode();
        if meets_target(&pow_hash(p, &hb), &hdr.target) {
            let mut out = hb.to_vec();
            out.extend_from_slice(&body.encode());
            return Ok(out);
        }
        hdr.nonce += 1;
    }
}

fn apply(p: &Params, st: &State, hc: &HeaderChain, blk: &[u8]) -> Result<Applied, ApplyError> {
    apply_block_ex(p, st, hc, blk, ParentIs::Known, false, None)
}

fn code(r: Result<impl Sized, ApplyError>) -> Option<Code> {
    match r {
        Ok(_) => None,
        Err(ApplyError::Block(e)) => Some(e.code),
        Err(e) => panic!("not a reason code: {e}"),
    }
}

fn offer_code<T>(r: Result<T, OfferError>) -> Option<Code> {
    match r {
        Ok(_) => None,
        Err(OfferError::Rejected(ApplyError::Block(e))) => Some(e.code),
        Err(e) => panic!("not a reason code: {e:?}"),
    }
}

/// An admin entry with nonce n, signed by the public test admin key, naming the oracle set in force.
fn admin_entry(p: &Params, n: u64) -> Tx {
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
    Tx::OracleSet(o)
}

/// A snapshot of project 1 with no confirms and no entries, signed by the first two public oracles.
fn empty_snapshot(p: &Params, export_time: u64, base_height: u64) -> Vec<u8> {
    let mut sn = Snapshot {
        ver: 1,
        kind: 1,
        project: 1,
        export_time,
        base_height,
        file_hash: sha3(b"user.gz"),
        confirms: vec![],
        entries: vec![],
        signers: 0b011,
        sigs: Vec::new(),
    };
    let mut msg = p.chain_id().to_vec();
    msg.extend_from_slice(&sn.core());
    for pos in [0usize, 1] {
        let sk = ORACLE_SECRETS
            .iter()
            .map(crypto::wallet_keys)
            .find(|(pk, _)| pk[..] == p.oracle_keys[pos][..])
            .expect("a public oracle key")
            .1;
        sn.sigs.push(crypto::sign(&sk, &msg, &p.ctx_snap, &[0; 32]));
    }
    sn.encode()
}

/// Blocks 1 to `to` with no entries; the states after each block (index 0 is the first state).
fn chain(p: &Params, to: u64) -> (Vec<State>, HeaderChain) {
    let mut states = vec![p.first_state()];
    let mut hc = HeaderChain::new(p);
    for _ in 0..to {
        let st = states.last().unwrap();
        let blk = make_block(p, st, &hc, vec![]).unwrap();
        let a = apply(p, st, &hc, &blk).unwrap();
        hc.append(a.block_id, a.header.time, a.header.target);
        states.push(a.state);
    }
    (states, hc)
}

#[test]
fn no_network_defines_a_change() {
    assert!(STATE_CHANGES.is_empty());
    for net in NETWORKS {
        let Ok(v) = Values::network(net) else { continue };
        let Ok(p) = Params::new(v) else { continue };
        assert!(p.state_changes.is_empty(), "{net}");
        for h in 0..10_000 {
            assert!(p.state_change_at(h).is_none(), "{net} {h}");
        }
    }
    // a second version without a change changes nothing either
    let p = two_versions(None);
    assert!((0..10).all(|h| p.state_change_at(h).is_none()));
}

#[test]
fn the_change_is_found_only_at_the_first_block_of_its_version() {
    let p = two_versions(Some(next_admin_nonce));
    let plain = two_versions(None);
    // not hashed: the network is the same
    assert_eq!(p.params_hash, plain.params_hash);
    assert_eq!(p.chain_id(), plain.chain_id());
    for h in 0..10 {
        assert_eq!(p.state_change_at(h).is_some(), h == 2, "{h}");
    }
    // a change given to a version that never starts is never found
    let other = plain.with_state_changes(vec![(3, next_admin_nonce)]);
    assert!((0..10).all(|h| other.state_change_at(h).is_none()));
    // with_first_state keeps the changes
    let again = p.with_first_state(p.first_state()).unwrap();
    assert!(again.state_change_at(2).is_some());
}

#[test]
fn the_block_and_template_paths_read_the_changed_state_in_that_block_only() {
    let p = two_versions(Some(next_admin_nonce));
    let plain = two_versions(None);
    let (states, hc) = chain(&p, 4);
    // the change runs once, before block 2, and is carried on
    let nonces: Vec<u64> = states.iter().map(|s| s.admin_nonce).collect();
    assert_eq!(nonces, vec![0, 0, 1, 1, 1]);
    // without the change the same chain keeps nonce 0, and block 2 has another state root
    let (plain_states, plain_hc) = chain(&plain, 4);
    assert_eq!(state_root(&p, &states[1]), state_root(&plain, &plain_states[1]));
    assert_ne!(state_root(&p, &states[2]), state_root(&plain, &plain_states[2]));
    assert_eq!(plain_states[4].admin_nonce, 0);
    // block 2 made with the change is refused without it, and the other way round
    let hc1 = hc.truncated(1);
    let with = make_block(&p, &states[1], &hc1, vec![]).unwrap();
    let without = make_block(&plain, &plain_states[1], &plain_hc.truncated(1), vec![]).unwrap();
    assert_eq!(code(apply(&plain, &states[1], &hc1, &with)), Some(Code::EStateRoot));
    assert_eq!(code(apply(&p, &states[1], &hc1, &without)), Some(Code::EStateRoot));
    assert!(apply(&p, &states[1], &hc1, &with).is_ok());
}

#[test]
fn an_entry_right_only_in_the_changed_state_passes_the_offer_template_and_block_paths() {
    let p = two_versions(Some(next_admin_nonce));
    let plain = two_versions(None);
    let (states, hc) = chain(&p, 1);
    let s1 = &states[1];
    // the state the next block reads: S' only when the next block is block 2
    assert!(matches!(offer::next_state(&p, &states[0], 0), Cow::Borrowed(_)));
    assert!(matches!(offer::next_state(&p, s1, 1), Cow::Owned(_)));
    assert_eq!(offer::next_state(&p, s1, 1).admin_nonce, 1);
    assert!(matches!(offer::next_state(&plain, s1, 1), Cow::Borrowed(_)));
    // n = 1 is right only in S'
    let e1 = admin_entry(&p, 1).encode();
    let next = offer::next_state(&p, s1, 1);
    assert_eq!(
        offer_code(offer::check_tx(&p, &mut View::new(&next), 1, &e1, false)),
        None
    );
    // a caller that starts its view from the tip's own state answers for it
    assert_eq!(
        offer_code(offer::check_tx(&p, &mut View::new(s1), 1, &e1, false)),
        Some(Code::EAdminNonce)
    );
    // the template and the block with the entry: both read S'
    let tx = admin_entry(&p, 1);
    let blk = make_block(&p, s1, &hc, vec![tx.clone()]).unwrap();
    let a = apply(&p, s1, &hc, &blk).unwrap();
    assert_eq!(a.state.admin_nonce, 2);
    // without the change the same entry is refused, in the template as in the block
    assert_eq!(code(make_block(&plain, s1, &hc, vec![tx])), Some(Code::EAdminNonce));
    assert_eq!(code(apply(&plain, s1, &hc, &blk)), Some(Code::EAdminNonce));
    // block 3 is not the first of its version: n = 2 is judged on the state after block 2 as it is
    let mut hc2 = hc.clone();
    hc2.append(a.block_id, a.header.time, a.header.target);
    let e2 = admin_entry(&p, 2).encode();
    let next = offer::next_state(&p, &a.state, 2);
    assert!(matches!(next, Cow::Borrowed(_)));
    assert_eq!(
        offer_code(offer::check_tx(&p, &mut View::new(&next), 2, &e2, false)),
        None
    );
}

#[test]
fn an_offered_snapshot_reads_the_changed_state() {
    let p = two_versions(Some(far_last_export));
    let plain = two_versions(None);
    let (states, hc) = chain(&p, 2);
    let at = |h: u64| hc.time_at(h).unwrap();
    // tip 0: the next block is block 1, still version 1, and the snapshot is fine
    let s0 = empty_snapshot(&p, at(0), 0);
    assert_eq!(offer_code(offer::check_snapshot(&p, &states[0], 0, at(0), &s0)), None);
    // tip 1: the next block is the first of version 2 and reads S', where the export is too old
    let s1 = empty_snapshot(&p, at(1), 0);
    assert_eq!(
        offer_code(offer::check_snapshot(&p, &states[1], 1, at(1), &s1)),
        Some(Code::ESnapTime)
    );
    assert_eq!(
        offer_code(offer::check_snapshot(&plain, &states[1], 1, at(1), &s1)),
        None
    );
    // the template for block 2 with that snapshot gives the same answer
    let snap = offer::decode_snapshot(&p, 1, &s1).unwrap();
    let body = Body::new(vec![], vec![snap], vec![]);
    let hc1 = hc.truncated(1);
    let hdr = header(&p, &hc1, &body);
    assert_eq!(
        code(template_state(&p, &states[1], &hc1, &hdr, &body)),
        Some(Code::ESnapTime)
    );
    assert_eq!(code(template_state(&plain, &states[1], &hc1, &hdr, &body)), None);
}
