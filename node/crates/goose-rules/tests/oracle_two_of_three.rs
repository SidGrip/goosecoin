//! 01 §7.4, 06 §1, 03 §5 item 14: every oracle set is 2 of 3 keys, from the first block. The admin
//! key chooses the three keys, never k or the count. Mirrors chain3/tests/test_oracle_two_of_three.py.

use goose_rules::codec::{body_root, Header};
use goose_rules::codec::{check_content, decode_body, Body, OracleSetTx, Snapshot, Tx};
use goose_rules::crypto;
use goose_rules::difficulty::HeaderChain;
use goose_rules::hash::ZERO32;
use goose_rules::invariants::check_state;
use goose_rules::params::TEST_SECRET;
use goose_rules::params::{public_oracle_pks, Params, Values, ORACLE_COUNT, ORACLE_SET_K};
use goose_rules::pow::{meets_target, pow_hash};
use goose_rules::science::{apply_admin_entries, check_snapshot, falls_due};
use goose_rules::state::{Pk, SciState, State, View};
use goose_rules::{apply_block, ApplyError, Code};

fn test_values() -> Values {
    Values::network("goosecoin-3-test").unwrap()
}

fn params() -> Params {
    Params::new(test_values()).unwrap()
}

/// The (pk, sk) of the wallet secret 31 zero bytes then `b`.
fn keys_of(b: u8) -> (Vec<u8>, crypto::SecretKey) {
    let mut s = [0u8; 32];
    s[31] = b;
    crypto::wallet_keys(&s)
}

/// `n` distinct 1,312-byte keys, ascending, not real keys (the content rules do not verify them).
fn filler(n: usize) -> Vec<Vec<u8>> {
    (0..n).map(|i| vec![0x10 + i as u8; 1312]).collect()
}

fn entry(k: u8, keys: Vec<Vec<u8>>) -> Body {
    Body::new(
        Vec::new(),
        Vec::new(),
        vec![Tx::OracleSet(OracleSetTx {
            n: 0,
            k,
            keys,
            sig: vec![0; 2420],
        })],
    )
}

#[test]
fn the_constants() {
    assert_eq!((ORACLE_SET_K, ORACLE_COUNT), (2, 3));
}

#[test]
fn launch_parameters_must_be_two_of_three() {
    assert!(Params::new(test_values()).is_ok());
    let pks = public_oracle_pks().to_vec();
    let mut more = pks.clone();
    more.push(vec![0xff; 1312]);
    for (k, keys, why) in [
        (1, pks.clone(), "k 1 of 3"),
        (3, pks.clone(), "k 3 of 3"),
        (0, pks.clone(), "k 0"),
        (2, pks[..2].to_vec(), "2 of 2"),
        (1, pks[..1].to_vec(), "1 of 1"),
        (1, pks[..2].to_vec(), "1 of 2"),
        (2, more.clone(), "2 of 4"),
        (3, more, "3 of 4"),
        (2, Vec::new(), "no keys"),
    ] {
        let mut v = test_values();
        v.oracle_k = k;
        v.oracle_keys = keys;
        assert!(Params::new(v).is_err(), "{why}");
    }
}

/// 06 §1: MAX_ORACLES is between 3 and 8. No other constraint reads MAX_ORACLES, so the values refused
/// here are refused by this one alone, and the test names its message.
#[test]
fn max_oracles_is_at_least_three() {
    for (m, ok) in [(2, false), (0, false), (3, true), (8, true), (9, false)] {
        let mut v = test_values();
        assert!(v.set("MAX_ORACLES", m));
        match Params::new(v) {
            Ok(_) => assert!(ok, "MAX_ORACLES {m} was accepted"),
            Err(e) => {
                assert!(!ok, "MAX_ORACLES {m} was refused: {e}");
                assert_eq!(e.0, "MAX_ORACLES must be between 3 and 8", "MAX_ORACLES {m}");
            }
        }
    }
}

#[test]
fn an_entry_that_is_not_two_of_three_breaks_a_content_rule() {
    let p = params();
    assert!(check_content(&p, &entry(2, filler(3))).is_ok());
    for (k, n, why) in [
        (1, 3, "k 1"),
        (3, 3, "k 3"),
        (0, 3, "k 0"),
        (255, 3, "k 255"),
        (2, 1, "count 1"),
        (2, 2, "count 2"),
        (2, 4, "count 4"),
        (2, 0, "count 0"),
        (1, 1, "1 of 1"),
        (3, 4, "3 of 4"),
    ] {
        let b = entry(k, filler(n));
        assert!(check_content(&p, &b).is_err(), "{why}");
        // the layout is unchanged: the bytes frame, and the content rule refuses them
        let bytes = b.encode();
        assert!(goose_rules::codec::frame_body(1, &bytes).is_ok(), "{why} frames");
        assert!(decode_body(&p, 1, &bytes).is_err(), "{why}");
    }
    // the keys must still ascend
    let mut keys = filler(3);
    keys.swap(0, 1);
    assert!(check_content(&p, &entry(2, keys)).is_err());
}

#[test]
fn a_state_whose_oracle_set_is_not_two_of_three_breaks_item_14() {
    let p = params();
    let pks: Vec<Pk> = public_oracle_pks().iter().map(|k| Pk::from(&k[..])).collect();
    let st = |k: u8, keys: Vec<Pk>, next: Option<(u8, Vec<Pk>, u64)>| {
        let mut sci = SciState::initial(k, keys, &p.sci_projects);
        sci.next_oracles = next;
        State::from_accounts(Vec::new(), 0, 0, sci)
    };
    assert!(check_state(&p, &st(2, pks.clone(), None), 0, true).is_ok());
    assert!(check_state(&p, &st(2, pks.clone(), Some((2, pks.clone(), 5))), 0, true).is_ok());
    let mut four = pks.clone();
    four.push(Pk::from(&[0xffu8; 1312][..]));
    for (k, keys) in [
        (1, pks.clone()),
        (3, pks.clone()),
        (2, pks[..2].to_vec()),
        (1, pks[..1].to_vec()),
        (2, four),
    ] {
        assert!(
            check_state(&p, &st(k, keys.clone(), None), 0, true).is_err(),
            "in force {k} of {}",
            keys.len()
        );
        assert!(
            check_state(&p, &st(2, pks.clone(), Some((k, keys.clone(), 5))), 0, true).is_err(),
            "waiting {k} of {}",
            keys.len()
        );
    }
}

/// A snapshot with nothing in it, signed at the positions given by the keys given.
fn snapshot(p: &Params, keys: &[&crypto::SecretKey], positions: &[usize], base: u64) -> Snapshot {
    let mut s = Snapshot {
        ver: 1,
        kind: 1,
        project: 1,
        export_time: 1,
        base_height: base,
        file_hash: ZERO32,
        confirms: Vec::new(),
        entries: Vec::new(),
        signers: 0,
        sigs: Vec::new(),
    };
    for &i in positions {
        s.signers |= 1 << i;
    }
    let mut msg = p.chain_id().to_vec();
    msg.extend_from_slice(&s.core());
    s.sigs = positions
        .iter()
        .map(|&i| crypto::sign(keys[i], &msg, &p.ctx_snap, &[0; 32]))
        .collect();
    s
}

#[test]
fn a_two_of_three_key_swap_works_end_to_end() {
    let p = params();
    let s0 = p.first_state();
    // the old keys: the public oracle secrets 2, 3 and 4, in the order of the set
    let old: Vec<(Vec<u8>, crypto::SecretKey)> = {
        let mut v: Vec<_> = [2u8, 3, 4].iter().map(|&b| keys_of(b)).collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    };
    let mut new: Vec<(Vec<u8>, crypto::SecretKey)> = [7u8, 8, 9].iter().map(|&b| keys_of(b)).collect();
    new.sort_by(|a, b| a.0.cmp(&b.0));
    let osk: Vec<&crypto::SecretKey> = old.iter().map(|x| &x.1).collect();
    let nsk: Vec<&crypto::SecretKey> = new.iter().map(|x| &x.1).collect();

    // block 1 holds the entry; the new set starts at 1 + ORACLE_DELAY_BLOCKS
    let body = entry(2, new.iter().map(|x| x.0.clone()).collect());
    assert!(check_content(&p, &body).is_ok());
    let mut view = View::new(&s0);
    apply_admin_entries(&p, &mut view, &body, 1);
    let s1 = view.build();
    check_state(&p, &s1, 1, false).unwrap();
    let start = 1 + p.oracle_delay_blocks;
    assert_eq!(s1.sci.next_oracles.as_ref().unwrap().2, start);

    let before = start - 1;
    let at = |keys: &[&crypto::SecretKey], pos: &[usize], h: u64| {
        check_snapshot(&p, &s1, &snapshot(&p, keys, pos, h - 1), h, u64::MAX, true).map_err(|e| e.code)
    };
    assert!(at(&osk, &[0, 1], before).is_ok());
    assert!(at(&nsk, &[0, 1], before).is_err());
    assert!(at(&nsk, &[0, 1], start).is_ok());
    assert!(at(&nsk, &[1, 2], start).is_ok());
    assert!(at(&osk, &[0, 2], start).is_err());
    assert!(at(&nsk, &[2], start).is_err(), "one of the new keys is not enough");

    // C6 at the start: the waiting set becomes the set in force
    let mut view = View::new(&s1);
    falls_due(&mut view, start);
    let s2 = view.build();
    assert!(s2.sci.next_oracles.is_none());
    assert_eq!(s2.sci.oracles.0, 2);
    assert_eq!(s2.sci.oracles.1.len(), 3);
    check_state(&p, &s2, start, false).unwrap();
}

/// The first block of goosecoin-3-test with this body, mined. The state root is left zero: a content
/// failure (02 §5.0) is found before the root is compared (02 §7).
fn first_block(p: &Params, body: &Body) -> Vec<u8> {
    let parent = HeaderChain::new(p);
    let mut hdr = Header {
        version: 1,
        height: parent.tip_height() + 1,
        prev: parent.tip_id(),
        time: parent.tip_time() + p.block_time,
        target: parent.next_target(p),
        miner: [0x61; 32],
        body_root: body_root(p, body),
        state_root: ZERO32,
        extranonce: 0,
        nonce: 0,
    };
    while !meets_target(&pow_hash(p, &hdr.encode()), &hdr.target) {
        hdr.nonce += 1;
    }
    let mut b = hdr.encode().to_vec();
    b.extend_from_slice(&body.encode());
    b
}

/// An oracle set entry signed by the admin key of goosecoin-3-test.
fn signed_entry(p: &Params, k: u8, keys: Vec<Vec<u8>>) -> Body {
    let (_, sk) = crypto::wallet_keys(&TEST_SECRET);
    let mut o = OracleSetTx {
        n: 0,
        k,
        keys,
        sig: Vec::new(),
    };
    let mut msg = p.chain_id().to_vec();
    msg.extend_from_slice(&o.core());
    o.sig = crypto::sign(&sk, &msg, &p.ctx_admin, &[0; 32]);
    Body::new(Vec::new(), Vec::new(), vec![Tx::OracleSet(o)])
}

#[test]
fn a_block_with_an_entry_that_is_not_two_of_three_is_e_canon() {
    let p = params();
    let s0 = p.first_state();
    let parent = HeaderChain::new(&p);
    let mut keys: Vec<Vec<u8>> = [7u8, 8, 9, 10].iter().map(|&b| keys_of(b).0).collect();
    keys.sort();
    for (k, n) in [(1, 3), (3, 3), (2, 2), (2, 4), (1, 1)] {
        let blk = first_block(&p, &signed_entry(&p, k, keys[..n].to_vec()));
        match apply_block(&p, &s0, &parent, &blk) {
            Err(ApplyError::Block(e)) => assert_eq!(e.code, Code::ECanon, "{k} of {n}"),
            other => panic!("{k} of {n}: {:?}", other.map(|_| ())),
        }
    }
    // the control: 2 of 3 passes the content rules and reaches the state root check (02 §7)
    let blk = first_block(&p, &signed_entry(&p, 2, keys[..3].to_vec()));
    match apply_block(&p, &s0, &parent, &blk) {
        Err(ApplyError::Block(e)) => assert_eq!(e.code, Code::EStateRoot),
        other => panic!("2 of 3: {:?}", other.map(|_| ())),
    }
}
