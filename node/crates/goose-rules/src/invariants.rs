//! 03 §5: what must always hold. Both implementations test these after every block.
//! Mirrors `chain3/goose3/invariants.py`, except that Rust has no `moves` index to check (see
//! `state.rs`) and checks its own `drip` index instead.

use std::collections::BTreeMap;

use crate::block::Trace;
use crate::errors::InvariantError;
use crate::hash::{is_reserved, BURN, POOL, VAULT, ZERO32};
use crate::params::{Params, ORACLE_COUNT, ORACLE_SET_K};
use crate::state::State;

fn need(cond: bool, msg: &str) -> Result<(), InvariantError> {
    if cond {
        Ok(())
    } else {
        Err(InvariantError(msg.to_string()))
    }
}

/// Invariants 1, 2, 4, 9 to 14, 16 and 17 of 03 §5 for the state after the block at height h, plus:
/// no default account is in the state and a key is kept exactly when nonce > 0. With `conservation`
/// false items 1 and 2 and the bounds against `mined` are left out (for states built by hand).
pub fn check_state(p: &Params, s: &State, h: u64, conservation: bool) -> Result<(), InvariantError> {
    let mut total: u128 = 0;
    for (addr, acc) in s.accounts() {
        total += acc.balance as u128;
        // 1 and 4
        for &(orig, left) in &acc.vesting {
            need(0 < left && left <= orig, "invariant 4: vesting tranche")?;
            need(!conservation || orig <= s.mined, "invariant 4: an orig above mined")?;
            total += left as u128;
        }
        // 1, 4 and 9
        let mut last_release: i128 = -1;
        for &(gross, release) in &acc.held {
            need(
                release as i128 >= last_release,
                "invariant 9: held tranches not in ascending order of release",
            )?;
            need(gross > 0, "invariant 9: held tranche with gross 0")?;
            need(!conservation || gross <= s.mined, "invariant 4: a gross above mined")?;
            need(
                release as u128 <= h as u128 + p.hold_blocks as u128,
                "invariant 12: held release above h + HOLD_BLOCKS",
            )?;
            last_release = release as i128;
            if release > h {
                total += gross as u128;
            } else {
                let drip = p.vault_drip_blocks as u128;
                let paid = gross as u128 * std::cmp::min(drip, (h - release) as u128 + 1) / drip;
                need(
                    paid < gross as u128,
                    "invariant 4: a started tranche has paid all of it",
                )?;
                total += gross as u128 - paid;
            }
        }
        // 16
        if is_reserved(addr) {
            need(
                *addr == BURN || *addr == POOL || *addr == VAULT,
                "invariant 16: a reserved address other than BURN, POOL and VAULT",
            )?;
            need(
                acc.nonce == 0 && acc.vesting.is_empty() && acc.held.is_empty() && acc.presence.is_empty(),
                "invariant 16: a reserved address holds more than a balance",
            )?;
        }
        // 11 and 12
        for (i, &q) in acc.presence.iter().enumerate() {
            if i > 0 {
                need(q > acc.presence[i - 1], "invariant 11: presence not strictly rising")?;
            }
            need(q <= h, "invariant 12: presence height above h")?;
        }
        need(!acc.is_default(), "a default account is in the state")?;
        need(
            (acc.nonce > 0) == acc.pk.is_some(),
            "key present exactly when nonce > 0",
        )?;
    }
    need(
        s.dripping().map(|(a, _)| a).eq(s
            .accounts()
            .filter(|(_, acc)| !acc.vesting.is_empty() || !acc.held.is_empty())
            .map(|(a, _)| a)),
        "drip index out of date",
    )?;
    if conservation {
        need(total == s.mined as u128, "invariant 1: the sum is not mined")?;
        need(s.mined <= p.max_supply, "invariant 2: mined over MAX_SUPPLY")?;
    }
    check_sci(p, s, h, conservation)
}

/// Invariants 10, 12, 13, 14 and 17 of 03 §5, and the indexes of the science state.
pub fn check_sci(p: &Params, s: &State, h: u64, conservation: bool) -> Result<(), InvariantError> {
    let sci = &s.sci;
    let r = p.rebind_blocks as u128;
    // 08a §4: one set of users for each project of SCI_PROJECTS
    let mut ids: Vec<u8> = p.sci_projects.iter().map(|r| r.0).collect();
    ids.sort_unstable();
    need(sci.projs.keys().copied().eq(ids), "the science projects are not those of SCI_PROJECTS")?;
    for pr in sci.projs.values() {
        let mut by_addr = BTreeMap::new();
        for (uid, u) in pr.users() {
            need(u.uid == uid, "user id")?;
            need(uid >= 1, "invariant 13: a science user has ID 0")?;
            need(
                !by_addr.contains_key(&u.addr),
                "invariant 13: two science users of one project pay the same address",
            )?;
            by_addr.insert(u.addr, uid);
            need(!is_reserved(&u.addr), "invariant 13: a user pays a reserved address")?;
            if u.move_to != ZERO32 {
                need(
                    !is_reserved(&u.move_to) && u.move_to != u.addr,
                    "invariant 13: a waiting move names a reserved or own address",
                )?;
                need(
                    u.move_at as u128 >= u.since as u128 + r,
                    "invariant 13: move_at below since + REBIND_BLOCKS",
                )?;
            }
            // 10
            let b = &u.booked;
            need(!b.is_empty(), "invariant 10: a science user without a booking")?;
            for (i, &(bh, be)) in b.iter().enumerate() {
                if i > 0 {
                    need(
                        bh > b[i - 1].0 && be > b[i - 1].1,
                        "invariant 10: bookings not strictly rising",
                    )?;
                }
                need(bh <= h, "invariant 12: booking height above h")?;
            }
            need(b.last().unwrap().1 <= u.elig, "invariant 10: latest booking above elig")?;
            // 12
            need(u.since <= h && u.at <= h, "invariant 12: since or at above h")?;
            need(
                u.move_at as u128 <= h as u128 + r,
                "invariant 12: move_at above h + REBIND_BLOCKS",
            )?;
            need(u.milli < 1 << 63, "elig or milli out of range")?;
        }
        need(
            pr.addr_index().eq(by_addr.iter().map(|(a, &uid)| (a, uid))),
            "by_addr out of date",
        )?;
    }
    // 14
    let ok_set = |k: u8, keys: &[crate::state::Pk]| {
        keys.len() == ORACLE_COUNT && k == ORACLE_SET_K && keys.windows(2).all(|w| w[0] < w[1])
    };
    need(ok_set(sci.oracles.0, &sci.oracles.1), "invariant 14: oracle set")?;
    if let Some((nk, nkeys, start)) = &sci.next_oracles {
        need(ok_set(*nk, nkeys), "invariant 14: waiting oracle set")?;
        need(*start > h, "invariant 14: a waiting set whose start has come")?;
        need(
            *start as u128 <= h as u128 + p.oracle_delay_blocks as u128,
            "invariant 14: a waiting set that starts after h + ORACLE_DELAY_BLOCKS",
        )?;
    }
    // 17
    let (days, pool, vault) = sci.pile;
    if days == 255 {
        need(
            pool == 0 && vault == 0,
            "invariant 17: a pile with amounts before the first payout day with gains",
        )?;
    } else {
        need(
            (days as u64) < p.spread_days,
            "invariant 17: pile days not below SPREAD_DAYS",
        )?;
        need(
            !conservation || (pool <= s.mined && vault <= s.mined),
            "invariant 17: a pile amount above mined",
        )?;
        let sd = p.spread_days as u128;
        need(
            s.balance(&POOL) as u128 >= pool as u128 * days as u128 / sd
                && s.balance(&VAULT) as u128 >= vault as u128 * days as u128 / sd,
            "invariant 17: the goose pool or the science vault holds less than the pile still locks",
        )?;
    }
    Ok(())
}

/// Invariant 6 of 03 §5 for one block.
pub fn check_block(t: &Trace) -> Result<(), InvariantError> {
    need(
        t.pool_paid <= t.pool_budget && t.pool_budget <= t.pool_balance,
        "pool overpaid",
    )?;
    need(
        t.set_aside <= t.vault_budget && t.vault_budget <= t.vault_balance,
        "vault overpaid",
    )
}
