//! 08: the science records. The checks of a snapshot (08 §4, 02 §5.7 and §6.8), what it does to the
//! science state (08 §5, 03 steps C6, C7 and D), and the gains of a payout day (08 §6), with the
//! science projects of 08a: every check and record works on the users of the snapshot's project, and
//! a payout day pays the first project in SCI_PROJECTS that has gains. Mirrors
//! `chain3/goose3/science.py` (which has one project; 08a is Rust-only so far).

use std::collections::{BTreeMap, HashSet};

use crate::codec::{Body, Snapshot, Tx};
use crate::crypto;
use crate::errors::{BlockError, Code};
use crate::hash::{is_reserved, Addr, ZERO32};
use crate::params::Params;
use crate::state::{Proj, State, User, View};

pub const HOW_ASKED: u8 = 0;
pub const HOW_AGREED: u8 = 1;
pub const HOW_KEEP: u8 = 2;

/// 08 §4.1 a: the addr of every confirm is not reserved (E_SNAP_ADDR).
pub fn check_snapshot_addrs(snap: &Snapshot) -> Result<(), BlockError> {
    for (_, a, _) in &snap.confirms {
        if is_reserved(a) {
            return Err(BlockError::new(Code::ESnapAddr));
        }
    }
    Ok(())
}

/// 08 §4.2 c to h, in that order, against S (not against the running view of 02 §6). c, e and f
/// read the users and the last_export of the snapshot's project (08a §5).
pub fn check_snapshot(
    p: &Params,
    s: &State,
    snap: &Snapshot,
    h: u64,
    time: u64,
    verify_sigs: bool,
) -> Result<(), BlockError> {
    let sci = &s.sci;
    // the content rules (08a §3) already refuse a project outside SCI_PROJECTS
    let Some(pr) = sci.projs.get(&snap.project) else {
        return Err(BlockError::new(Code::ECanon));
    };
    // c
    if !(snap.export_time > pr.last_export
        && snap.export_time <= time
        && snap.base_height < h
        && h - snap.base_height <= p.snap_age_blocks)
    {
        return Err(BlockError::new(Code::ESnapTime));
    }
    // d
    let (k, keys) = sci.oracles_at(h);
    if (snap.signers as u32) >> keys.len() != 0 || snap.signers.count_ones() < k as u32 {
        return Err(BlockError::new(Code::ESnapSigners));
    }
    // e
    let mut seen = HashSet::new();
    for &(u, a, how) in &snap.confirms {
        if !confirm_ok(p, pr, u, &a, how, h) {
            return Err(BlockError::with(Code::ESnapConfirm, format!("user {u}, how {how}")));
        }
        if !seen.insert(a) {
            return Err(BlockError::with(
                Code::ESnapConfirm,
                "two confirms name the same address",
            ));
        }
    }
    // f: an entry for user 0 fails here, because no user has ID 0
    let confirmed: HashSet<u32> = snap.confirms.iter().map(|c| c.0).collect();
    for &(u, _, _) in &snap.entries {
        if pr.user(u).is_none() && !confirmed.contains(&u) {
            return Err(BlockError::with(Code::ESnapUser, format!("user {u}")));
        }
    }
    // h
    if verify_sigs {
        let mut msg = p.chain_id().to_vec();
        msg.extend_from_slice(&snap.core());
        for (pos, sig) in snap.signer_positions().into_iter().zip(&snap.sigs) {
            if !crypto::verify(&keys[pos], &msg, &p.ctx_snap, sig) {
                return Err(BlockError::with(Code::ESnapSig, format!("position {pos}")));
            }
        }
    }
    Ok(())
}

/// 08 §4.2, check e, for one confirm (u, a, how), against the users of the snapshot's project.
fn confirm_ok(p: &Params, pr: &Proj, u: u32, a: &Addr, how: u8, h: u64) -> bool {
    if (how == HOW_ASKED || how == HOW_AGREED) && pr.uid_of(a).is_some() {
        return false; // the address of any user of this project in S, the user's own too
    }
    let Some(user) = pr.user(u) else {
        return how == HOW_ASKED;
    };
    match how {
        HOW_AGREED => h as i128 - user.since as i128 >= p.rebind_blocks as i128,
        HOW_ASKED => h >= user.move_at,
        _ => *a == user.addr && user.move_to != ZERO32, // keep
    }
}

/// C6: a waiting oracle set whose start has come becomes the set in force.
pub fn falls_due(view: &mut View, h: u64) {
    let sv = &mut view.sci;
    if let Some((k, keys, start)) = &sv.next_oracles {
        if *start <= h {
            sv.oracles = (*k, keys.clone());
            sv.next_oracles = None;
        }
    }
}

/// C7, first part: the confirms, then the entries, then last_export, all of the snapshot's project,
/// with team(project) in place of SCI_TEAM (08a §6).
pub fn apply_snapshot(p: &Params, view: &mut View, snap: &Snapshot, h: u64) {
    let team = p.team_of(snap.project).expect("a checked snapshot names a project of SCI_PROJECTS") as u64;
    let sv = view.sci.proj(snap.project);
    for &(uid, a, how) in &snap.confirms {
        let move_to = match sv.user(uid) {
            None => {
                sv.add_user(User::new(uid, a, h, ZERO32, 0, 0, 0, 0, 0, vec![(h, 0)]));
                continue;
            }
            Some(u) => u.move_to,
        };
        if how == HOW_AGREED || (how == HOW_ASKED && move_to == a) {
            // the move happens; move_at stays
            sv.set_addr(uid, a, h);
            sv.set_move(uid, ZERO32);
        } else if how == HOW_ASKED {
            // a wait starts
            sv.set_move(uid, a);
            sv.mut_user(uid).move_at = h + p.rebind_blocks;
        } else {
            // keep
            sv.set_move(uid, ZERO32);
        }
    }
    let cap = p.cap_milli();
    for &(uid, milli, tm) in &snap.entries {
        let u = sv.mut_user(uid);
        if u.team as u64 == team && tm as u64 == team && milli > u.milli {
            let rise = std::cmp::min(milli - u.milli, cap);
            u.elig = std::cmp::min(u.elig as u128 + rise as u128, u64::MAX as u128) as u64;
        }
        u.milli = milli;
        u.team = tm;
        u.at = h;
    }
    sv.last_export = snap.export_time;
}

/// C7, second part: for each member of the block, and for each project in ascending id order
/// (08a §6), if the member is the address of a user of that project (after the confirms above) and
/// the user's elig is above the elig of its latest booking, append (h, elig).
pub fn book(view: &mut View, members: &[Addr], h: u64) {
    for a in members {
        for sv in view.sci.projs.values_mut() {
            let Some(uid) = sv.uid_of(a) else { continue };
            let u = sv.user(uid).expect("an indexed user exists");
            if u.elig > u.booked.last().expect("a user has a booking").1 {
                let u = sv.mut_user(uid);
                let e = u.elig;
                u.booked.push((h, e));
            }
        }
    }
}

/// Step D: each oracle set entry of the block, in body order, writes next_oracles, and each admin key
/// entry writes next_admin; a later entry of a kind replaces an earlier one.
pub fn apply_admin_entries(p: &Params, view: &mut View, body: &Body, h: u64) {
    for tx in &body.txs {
        match tx {
            Tx::OracleSet(o) => {
                view.sci.next_oracles = Some((
                    o.k,
                    o.keys.iter().map(|k| k[..].into()).collect(),
                    h + p.oracle_delay_blocks,
                ))
            }
            Tx::Send(_) => {}
        }
    }
}

/// 08 §6 (03 §2.3) and 08a §7: the gain of each address on a payout day, from the bookings in S, of
/// the first project in SCI_PROJECTS (the priority order) with at least MIN_ACCOUNTS gains. Empty if
/// no project has that many.
pub fn gains(p: &Params, s: &State, h: u64) -> BTreeMap<Addr, u64> {
    for &(id, _) in &p.sci_projects {
        let g = project_gains(p, s.sci.proj(id), h);
        if g.len() as u64 >= p.min_accounts {
            return g;
        }
    }
    BTreeMap::new()
}

/// The 08 §6 rule over the users of one project: each address's gain, where it reaches FLOOR_MILLI.
fn project_gains(p: &Params, pr: &Proj, h: u64) -> BTreeMap<Addr, u64> {
    let window = p.window_blocks();
    let tip = h - 1;
    let boundary = tip.saturating_sub(window);
    let (cap, floor) = (p.cap_milli(), p.floor_milli);
    let mut out = BTreeMap::new();
    for (_, u) in pr.users() {
        let b = &u.booked;
        let now = b.last().unwrap().1;
        let k = b.partition_point(|&(bh, _)| bh <= boundary);
        let then = if k > 0 { b[k - 1].1 } else { b[0].1 };
        let g = std::cmp::min(now - then, cap); // the cap first, then the floor
        if g >= floor {
            out.insert(u.addr, g);
        }
    }
    out
}

/// 08 §9: `code(addr)`, the text a user puts into the Kessler user name (in brackets) to prove a
/// link: `goose:` and the first 16 characters of the lowercase base32 (RFC 4648, no padding) of
/// SHA3-256("goosecoin|sci-code|" || addr).
pub fn sci_code(addr: &Addr) -> String {
    let mut m = b"goosecoin|sci-code|".to_vec();
    m.extend_from_slice(addr);
    let d = crate::hash::sha3(&m);
    const ALPHA: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    // 16 characters are 80 bits: the first 10 bytes
    let mut bits: u128 = 0;
    for b in &d[..10] {
        bits = (bits << 8) | *b as u128;
    }
    let mut s = String::from("goose:");
    for i in (0..16).rev() {
        s.push(ALPHA[((bits >> (5 * i)) & 31) as usize] as char);
    }
    s
}

/// 08 §9: a name shows `code(addr)` when it holds exactly one match of `\[goose:[a-z2-7]{16}\]` and
/// that match is `[` code(addr) `]`, compared byte by byte.
pub fn name_shows_code(name: &str, addr: &Addr) -> bool {
    let b = name.as_bytes();
    let mut found: Option<&[u8]> = None;
    let mut i = 0;
    while i + 24 <= b.len() {
        let m = &b[i..i + 24];
        if m.starts_with(b"[goose:")
            && m[23] == b']'
            && m[7..23].iter().all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(c))
        {
            if found.is_some() {
                return false;
            }
            found = Some(m);
            i += 24;
        } else {
            i += 1;
        }
    }
    found.is_some_and(|m| m[1..23] == *sci_code(addr).as_bytes())
}

#[cfg(test)]
mod code_tests {
    use super::*;

    #[test]
    fn the_code_and_a_name() {
        let a = [7u8; 32];
        let c = sci_code(&a);
        assert_eq!(c.len(), 22);
        // made independently: Python hashlib.sha3_256 + base64.b32encode (see the test below's comment)
        assert_eq!(c, CODE_OF_SEVENS);
        assert!(name_shows_code(&format!("Ann [{c}]"), &a));
        assert!(name_shows_code(&format!("[{c}] goose:fan"), &a));
        assert!(!name_shows_code(&format!("[{c}][{c}]"), &a));
        assert!(!name_shows_code(&format!("[{}]", c.to_uppercase()), &a));
        assert!(!name_shows_code("Ann", &a));
        assert!(!name_shows_code(&format!("[{c}]"), &[8u8; 32]));
        assert!(!name_shows_code(&format!("[{c}] [goose:aaaaaaaaaaaaaaaa]"), &a));
    }

    // python3 -c "import hashlib,base64;print('goose:'+base64.b32encode(hashlib.sha3_256(b'goosecoin|sci-code|'+bytes([7]*32)).digest()).decode().lower()[:16])"
    const CODE_OF_SEVENS: &str = "goose:tqcqociekjbhlbvd";
}
