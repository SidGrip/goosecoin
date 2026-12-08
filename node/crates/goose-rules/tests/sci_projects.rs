//! 08a §2: the constraints on SCI_PROJECTS and the parameter hash.

use goose_rules::params::{Params, Values};

fn with(rows: Vec<(u64, u64)>) -> Result<Params, String> {
    let mut v = Values::network("goosecoin-3-test").unwrap();
    v.sci_projects = rows;
    Params::new(v).map_err(|e| e.0)
}

#[test]
fn constraints() {
    assert!(with(vec![(1, 79)]).is_ok());
    assert!(with(vec![(1, 79), (2, 5248)]).is_ok());
    assert!(with(vec![(1, 79), (8, 1)]).is_ok());
    for (rows, why) in [
        (vec![], "no row"),
        (vec![(2, 79)], "first row not id 1"),
        (vec![(1, 80)], "row 1 team is not SCI_TEAM"),
        (vec![(1, 79), (2, 0)], "team 0 counts credit from any new user"),
        (vec![(1, 79), (0, 5)], "id 0"),
        (vec![(1, 79), (9, 5)], "id above 8"),
        (vec![(1, 79), (1, 5)], "ids not distinct"),
        (vec![(1, 79), (2, 1 << 32)], "team over 32 bits"),
        ((1..=9).map(|i| (i, if i == 1 { 79 } else { i })).collect(), "more than 8 rows"),
    ] {
        assert!(with(rows).is_err(), "{why}");
    }
}

#[test]
fn one_row_hash_is_unchanged_and_more_rows_change_it() {
    let one = with(vec![(1, 79)]).unwrap();
    let def = Params::new(Values::network("goosecoin-3-test").unwrap()).unwrap();
    assert_eq!(one.params_hash, def.params_hash);
    let two = with(vec![(1, 79), (2, 5248)]).unwrap();
    let swapped = with(vec![(1, 79), (3, 5248)]).unwrap();
    assert_ne!(two.params_hash, one.params_hash);
    assert_ne!(two.params_hash, swapped.params_hash);
}

#[test]
fn sci_team_moves_row_one() {
    let mut v = Values::network("goosecoin-3-test").unwrap();
    assert!(v.set("SCI_TEAM", 1234));
    assert_eq!(v.sci_projects[0], (1, 1234));
    assert!(Params::new(v).is_ok());
}
