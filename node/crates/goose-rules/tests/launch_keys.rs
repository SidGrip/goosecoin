//! 06 §1: goosecoin-3's launch keys are built in (crate::launch, written from spec/launch-keys.json),
//! and its GENESIS_TIME is still 0, which is refused until the launch pin sets it.

use goose_rules::launch;
use goose_rules::params::{
    launch_admin_pk, launch_dev_addr, launch_oracle_keys, public_test_keys_and_addresses, Params, Values,
};

#[test]
fn goosecoin_3_has_the_launch_keys_built_in() {
    let v = Values::network("goosecoin-3").unwrap();
    assert_eq!(v.admin_pk, launch_admin_pk());
    assert_eq!(v.dev_addr, launch_dev_addr().to_vec());
    assert_eq!(v.oracle_keys, launch_oracle_keys());
    assert_eq!(v.admin_pk.len(), 1312);
    assert!(v.oracle_keys.iter().all(|k| k.len() == 1312));
    assert!(v.oracle_keys.windows(2).all(|w| w[0] < w[1]), "ascending, no repeat");
    let (pks, addrs) = public_test_keys_and_addresses();
    assert!(!pks.contains(&v.admin_pk) && !addrs.iter().any(|a| a[..] == v.dev_addr[..]));
    assert!(!v.oracle_keys.iter().any(|k| pks.contains(k)));
    assert_eq!(launch::ORACLE_KEYS_HEX.len(), 3);
}

#[test]
fn goosecoin_3_is_refused_until_its_first_time_is_set() {
    let mut v = Values::network("goosecoin-3").unwrap();
    assert_eq!(v.genesis_time, goose_rules::pinned::LAUNCH_GENESIS_TIME);
    v.genesis_time = 0;
    let e = Params::new(v.clone()).err().expect("time 0 is refused");
    assert!(e.0.contains("GENESIS_TIME"), "{e}");
    // with a first time, the built-in keys pass every constraint
    let mut t = v;
    t.genesis_time = 1_800_000_000;
    Params::new(t).unwrap();
}
