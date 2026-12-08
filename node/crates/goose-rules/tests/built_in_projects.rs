//! Every built-in network launches with Kessler@Home alone (08a §2, g 2026-12-03). The ids of the
//! built-in networks are pinned and tested in `tests/pinned.rs`.

use goose_rules::params::Values;

#[test]
fn every_built_in_network_lists_kessler_alone() {
    for net in ["goosecoin-3", "goosecoin-3-test", "goosecoin-3-rehearsal"] {
        let v = Values::network(net).unwrap();
        assert_eq!(v.sci_projects, vec![(1, 79)], "{net}");
    }
}
