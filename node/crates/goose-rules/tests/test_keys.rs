//! 06 §1: goosecoin-3 refuses the five public test keys and their addresses in every role, and the
//! test networks that are meant to use them still load.

use goose_rules::crypto::wallet_keys;
use goose_rules::hash::address_of;
use goose_rules::params::{public_test_keys_and_addresses, Params, Values, DEV_SECRET, ORACLE_SECRETS, TEST_SECRET};

/// The five public keys, made here from their secrets so that the test does not trust the list it checks.
fn five() -> Vec<(&'static str, Vec<u8>)> {
    let mut v = vec![
        ("test admin key", wallet_keys(&TEST_SECRET).0),
        ("public dev key", wallet_keys(&DEV_SECRET).0),
    ];
    for (i, s) in ORACLE_SECRETS.iter().enumerate() {
        v.push((
            ["test oracle key 1", "test oracle key 2", "test oracle key 3"][i],
            wallet_keys(s).0,
        ));
    }
    v
}

fn clean() -> Values {
    let oracles = vec![vec![7u8; 1312], vec![8u8; 1312], vec![9u8; 1312]];
    Values::launch(vec![5u8; 1312], [6u8; 32], 5, oracles).unwrap()
}

/// The error of a parameter set that must be refused.
fn refused(v: Values) -> String {
    match Params::new(v) {
        Ok(_) => "accepted".into(),
        Err(e) => e.0,
    }
}

const MSG: &str = "goosecoin-3 must not use a public test key";

#[test]
fn the_list_holds_all_five_keys_and_their_addresses() {
    let (pks, addrs) = public_test_keys_and_addresses();
    assert_eq!(pks.len(), 5);
    assert_eq!(addrs.len(), 5);
    let distinct: std::collections::HashSet<_> = pks.iter().collect();
    assert_eq!(distinct.len(), 5, "the five keys are all different");
    for (name, pk) in five() {
        assert!(pks.contains(&pk), "{name}");
        assert!(addrs.contains(&address_of(&pk)), "{name}");
    }
}

#[test]
fn clean_launch_values_pass() {
    assert!(Params::new(clean()).is_ok());
}

#[test]
fn the_test_networks_still_load() {
    for net in ["goosecoin-3-test", "goosecoin-3-rehearsal"] {
        assert!(Params::new(Values::network(net).unwrap()).is_ok(), "{net}");
    }
}

#[test]
fn every_public_key_is_refused_in_every_role() {
    for (name, pk) in five() {
        // as ADMIN_PK
        let mut v = clean();
        v.admin_pk = pk.clone();
        assert_eq!(refused(v), MSG, "admin: {name}");

        // its address as DEV_ADDR
        let mut v = clean();
        v.dev_addr = address_of(&pk).to_vec();
        assert_eq!(refused(v), MSG, "dev: {name}");

        // as one of ORACLE_KEYS, in each place
        for slot in 0..3 {
            let mut v = clean();
            v.oracle_keys[slot] = pk.clone();
            v.oracle_keys.sort();
            assert_eq!(refused(v), MSG, "oracle {slot}: {name}");
        }
    }
}
