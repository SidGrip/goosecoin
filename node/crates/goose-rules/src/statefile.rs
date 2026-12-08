//! 05 §6: the state file. One state at one height has exactly one file, byte for byte.
//! Mirrors `chain3/goose3/statefile.py`.

use crate::errors::StateFileError;
use crate::hash::{address_of, Addr};
use crate::invariants;
use crate::params::Params;
use crate::state::{
    pile_bytes, put_pairs, set_bytes, state_root_fresh, user_bytes, Account, Pair, Pk, Proj, SciState,
    State, User, PILE_START,
};
use std::collections::BTreeMap;

pub const MAGIC: &[u8; 8] = b"GOOSE3ST";
/// 2 since 2026-12-02: no flags byte in an account (no blacklist).
pub const FORMAT: u32 = 2;
const PK_LEN: usize = 1312;
const USER_MIN: usize = 116;
const ACCOUNT_MIN: usize = 60;
const ENTRY: usize = 16;
const PRESENCE: usize = 8;

/// The state file of `state`, the state after the block at `height`.
pub fn write_state(p: &Params, s: &State, height: u64) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&FORMAT.to_le_bytes());
    out.push(p.net_id.len() as u8);
    out.extend_from_slice(p.net_id.as_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&s.mined.to_le_bytes());
    out.extend_from_slice(&s.admin_nonce.to_le_bytes());
    let sci = &s.sci;
    out.extend_from_slice(&set_bytes(sci.oracles.0, &sci.oracles.1));
    match &sci.next_oracles {
        None => out.push(0),
        Some((k, keys, start)) => {
            out.push(1);
            out.extend_from_slice(&set_bytes(*k, keys));
            out.extend_from_slice(&start.to_le_bytes());
        }
    }
    let first = sci.proj(1);
    out.extend_from_slice(&first.last_export.to_le_bytes());
    out.extend_from_slice(&pile_bytes(sci.pile));
    let put_users = |out: &mut Vec<u8>, pr: &Proj| {
        out.extend_from_slice(&(pr.user_count() as u32).to_le_bytes());
        for (_, u) in pr.users() {
            out.extend_from_slice(&user_bytes(u));
        }
    };
    put_users(&mut out, first);
    // 08a §8: each further project, ascending by id (nothing on a one-project network)
    for (&id, pr) in sci.projs.range(2..) {
        out.push(id);
        out.extend_from_slice(&pr.last_export.to_le_bytes());
        put_users(&mut out, pr);
    }
    out.extend_from_slice(&(s.account_count() as u64).to_le_bytes());
    let mut keys = Vec::new();
    for (addr, a) in s.accounts() {
        out.extend_from_slice(addr);
        out.extend_from_slice(&a.balance.to_le_bytes());
        out.extend_from_slice(&a.nonce.to_le_bytes());
        put_pairs(&mut out, &a.vesting);
        put_pairs(&mut out, &a.held);
        out.extend_from_slice(&(a.presence.len() as u32).to_le_bytes());
        for x in &a.presence {
            out.extend_from_slice(&x.to_le_bytes());
        }
        if a.nonce > 0 {
            keys.push(a.pk.clone().ok_or("an address with nonce > 0 has no public key")?);
        }
    }
    for k in keys {
        out.extend_from_slice(&k);
    }
    Ok(out)
}

struct Rd<'a> {
    d: &'a [u8],
    p: usize,
}

impl<'a> Rd<'a> {
    fn left(&self) -> usize {
        self.d.len() - self.p
    }
    fn take(&mut self, n: usize, what: &str) -> Result<&'a [u8], StateFileError> {
        if n > self.left() {
            return Err(StateFileError::new(2, format!("the file ends inside {what}")));
        }
        let b = &self.d[self.p..self.p + n];
        self.p += n;
        Ok(b)
    }
    fn u8(&mut self, what: &str) -> Result<u8, StateFileError> {
        Ok(self.take(1, what)?[0])
    }
    fn u32(&mut self, what: &str) -> Result<u32, StateFileError> {
        Ok(u32::from_le_bytes(self.take(4, what)?.try_into().unwrap()))
    }
    fn u64(&mut self, what: &str) -> Result<u64, StateFileError> {
        Ok(u64::from_le_bytes(self.take(8, what)?.try_into().unwrap()))
    }
    fn arr32(&mut self, what: &str) -> Result<[u8; 32], StateFileError> {
        Ok(self.take(32, what)?.try_into().unwrap())
    }
    /// A count whose entries (at least `size` bytes each) must fit in what remains.
    fn count(&mut self, size: usize, what: &str, wide: bool) -> Result<usize, StateFileError> {
        let n = if wide { self.u64(what)? } else { self.u32(what)? as u64 };
        if n > (self.left() / size) as u64 {
            return Err(StateFileError::new(
                2,
                format!("the count of {what} does not fit in the bytes that remain"),
            ));
        }
        Ok(n as usize)
    }
    fn pairs(&mut self, what: &str) -> Result<Vec<Pair>, StateFileError> {
        let n = self.count(ENTRY, what, false)?;
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push((self.u64(what)?, self.u64(what)?));
        }
        Ok(v)
    }
    fn set(&mut self, what: &str) -> Result<(u8, Vec<Pk>), StateFileError> {
        let k = self.u8(what)?;
        let n = self.u8(what)? as usize;
        if n > self.left() / PK_LEN {
            return Err(StateFileError::new(
                2,
                "the count of oracle keys does not fit in the bytes that remain",
            ));
        }
        let mut keys = Vec::with_capacity(n);
        for _ in 0..n {
            keys.push(Pk::from(self.take(PK_LEN, what)?));
        }
        Ok((k, keys))
    }
}

/// The (state, height) of a state file, or the failed item of 05 §6. Items 1 to 5 are checked
/// always, item 6 when `expect_root` is given.
pub fn read_state(p: &Params, data: &[u8], expect_root: Option<&[u8; 32]>) -> Result<(State, u64), StateFileError> {
    // item 1 (as far as it can be read; a file too short for it fails item 2 below)
    if data.len() >= 8 && &data[..8] != MAGIC {
        return Err(StateFileError::new(1, "magic"));
    }
    if data.len() >= 12 && u32::from_le_bytes(data[8..12].try_into().unwrap()) != FORMAT {
        return Err(StateFileError::new(1, format!("format is not {FORMAT}")));
    }
    let mut r = Rd { d: data, p: 0 };
    r.take(8, "the magic")?;
    r.take(4, "the format")?;
    let nl = r.u8("net_len")? as usize;
    let net = r.take(nl, "net")?;
    if net != p.net_id.as_bytes() {
        return Err(StateFileError::new(1, "the file is for another network"));
    }
    let height = r.u64("height")?;
    let mined = r.u64("mined")?;
    let admin_nonce = r.u64("admin_nonce")?;
    let oracles = r.set("oracles")?;
    let marker = r.u8("next")?;
    let mut nxt = None;
    if marker == 1 {
        let (k, keys) = r.set("next")?;
        nxt = Some((k, keys, r.u64("next start")?));
    }
    let last_export = r.u64("last_export")?;
    let pile = (r.u8("pile")?, r.u64("pile")?, r.u64("pile")?);
    let read_users = |r: &mut Rd| -> Result<Vec<User>, StateFileError> {
        let nu = r.count(USER_MIN, "users", false)?;
        let mut users = Vec::with_capacity(nu);
        for _ in 0..nu {
            let uid = r.u32("user")?;
            let addr = r.arr32("user")?;
            let since = r.u64("user")?;
            let move_to = r.arr32("user")?;
            let move_at = r.u64("user")?;
            let milli = r.u64("user")?;
            let team = r.u32("user")?;
            let at = r.u64("user")?;
            let elig = r.u64("user")?;
            let booked = r.pairs("bookings")?;
            users.push(User::new(
                uid, addr, since, move_to, move_at, milli, team, at, elig, booked,
            ));
        }
        Ok(users)
    };
    // (id written in the file, id expected, last_export, users), project 1 first
    let mut projs = vec![(1u8, 1u8, last_export, read_users(&mut r)?)];
    let mut more: Vec<u8> = p.sci_projects.iter().map(|r| r.0).filter(|&id| id != 1).collect();
    more.sort_unstable();
    for want in more {
        let id = r.u8("project")?;
        let le = r.u64("last_export")?;
        projs.push((id, want, le, read_users(&mut r)?));
    }
    let na = r.count(ACCOUNT_MIN, "accounts", true)?;
    let mut accounts: Vec<(Addr, Account)> = Vec::with_capacity(na);
    for _ in 0..na {
        let addr = r.arr32("account")?;
        let mut a = Account {
            balance: r.u64("account")?,
            nonce: r.u64("account")?,
            vesting: r.pairs("vesting")?,
            held: r.pairs("held")?,
            ..Account::default()
        };
        let np = r.count(PRESENCE, "presence", false)?;
        for _ in 0..np {
            a.presence.push(r.u64("presence")?);
        }
        accounts.push((addr, a));
    }
    let nkeys = accounts.iter().filter(|(_, a)| a.nonce > 0).count();
    if nkeys > r.left() / PK_LEN {
        return Err(StateFileError::new(2, "the file ends inside the keys"));
    }
    let mut keys = Vec::with_capacity(nkeys);
    for _ in 0..nkeys {
        keys.push(Pk::from(r.take(PK_LEN, "key")?));
    }
    if r.left() != 0 {
        return Err(StateFileError::new(2, "bytes follow the last key"));
    }
    // item 3: the one encoding
    if marker > 1 {
        return Err(StateFileError::new(3, "the first byte of next is not 0 or 1"));
    }
    if projs.iter().any(|(id, want, _, _)| id != want) {
        return Err(StateFileError::new(3, "the projects are not those of SCI_PROJECTS, ascending"));
    }
    if projs.iter().any(|(_, _, _, users)| users.windows(2).any(|w| w[0].uid >= w[1].uid)) {
        return Err(StateFileError::new(3, "user IDs do not strictly ascend"));
    }
    if accounts.windows(2).any(|w| w[0].0 >= w[1].0) {
        return Err(StateFileError::new(3, "addresses do not strictly ascend"));
    }
    if accounts.iter().any(|(_, a)| a.is_default()) {
        return Err(StateFileError::new(3, "an account has every field at its default"));
    }
    // build the state, then item 4 and item 5
    let mut ki = keys.into_iter();
    for (_, a) in accounts.iter_mut() {
        if a.nonce > 0 {
            a.pk = ki.next();
        }
    }
    let key_ok: Vec<bool> = accounts
        .iter()
        .map(|(addr, a)| a.pk.as_ref().is_none_or(|k| address_of(k) == *addr))
        .collect();
    let max_nonce = accounts.iter().map(|(_, a)| a.nonce).max().unwrap_or(0);
    let projs: BTreeMap<u8, Proj> = projs.into_iter().map(|(id, _, le, users)| (id, Proj::new(le, users))).collect();
    let sci = SciState::new(oracles, nxt, pile, projs);
    let state = State::from_accounts(accounts, mined, admin_nonce, sci);
    // item 4
    if height >= 1 << 32 || admin_nonce >= 1 << 32 || max_nonce >= 1 << 32 {
        return Err(StateFileError::new(
            4,
            "height, admin_nonce or a nonce does not fit in 32 bits",
        ));
    }
    invariants::check_state(p, &state, height, true).map_err(|e| StateFileError::new(4, e.0))?;
    // item 5
    if key_ok.iter().any(|ok| !ok) {
        return Err(StateFileError::new(5, "a key is not the key of its address"));
    }
    // item 6
    if let Some(root) = expect_root {
        if state_root_fresh(p, &state) != *root {
            return Err(StateFileError::new(6, "the root is not the expected one"));
        }
    }
    Ok((state, height))
}

/// 05 §6 item 6, second part: on a rehearsal network the first state holds the starting science
/// state of 05 §5 and an admin_nonce of 0. A test network starts with whatever its file holds.
pub fn check_first_state(p: &Params, s: &State) -> Result<(), StateFileError> {
    if p.net_id == "goosecoin-3-test" {
        return Ok(());
    }
    let sci = &s.sci;
    if sci.oracles.0 != p.oracle_k
        || sci.oracles.1 != p.oracle_keys
        || sci.next_oracles.is_some()
        || sci.pile != PILE_START
        || sci.projs.values().any(|pr| pr.last_export != 0 || pr.user_count() != 0)
        || s.admin_nonce != 0
    {
        return Err(StateFileError::new(
            6,
            "the first state does not hold the starting science state and an admin_nonce of 0",
        ));
    }
    Ok(())
}
