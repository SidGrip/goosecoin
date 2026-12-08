//! 05 and 08 §2, §7: the state, the daily tidy-up, the leaf hashes and the state root.
//! Mirrors `chain3/goose3/state.py`, except that Rust no longer keeps the `moves` index (address
//! of a waiting move to the number of users waiting for it) that the Python keeps and checks: it is
//! not state, nothing in the rules reads it, and it is in no hash and no state file.
//!
//! A [`State`] maps every address that is not all-default to an [`Account`]. Accounts and users in
//! a State are never changed again: each is held as a [`Frozen`] value, which gives no way to change
//! it. A block works on a [`View`] (a private overlay that copies an account when it first touches
//! it), and [`View::build`] makes the next State, sharing every untouched account with the old one.
//! The hash of every leaf and every science user is remembered on its frozen value (for one
//! network), so a block re-hashes only what it touched, and a remembered hash can never go stale.

use std::collections::BTreeMap;
use std::ops::Deref;
use std::sync::{Arc, LazyLock, OnceLock};

use crate::cowmap::CowMap;
use crate::hash::{h, Addr, Hash, Tagged, ZERO32};
use crate::params::Params;

/// An ML-DSA-44 public key (1,312 bytes), shared.
pub type Pk = Arc<[u8]>;

/// (orig, left) of a vesting tranche, (gross, release) of a held tranche.
pub type Pair = (u64, u64);

/// A value that can no longer change, with the hash of it remembered for one network. It hands out
/// only shared references, so the remembered hash always belongs to the value it sits beside; to
/// change the value, copy it out (`(*frozen).clone()`) and freeze the copy again.
pub struct Frozen<T> {
    v: T,
    hash: OnceLock<(Hash, Hash)>,
}

impl<T> Frozen<T> {
    pub fn new(v: T) -> Frozen<T> {
        Frozen {
            v,
            hash: OnceLock::new(),
        }
    }

    /// The hash of the value for the network whose fingerprint is `fp`, made by `f` the first time.
    fn hash_with(&self, fp: &Hash, f: impl FnOnce(&T) -> Hash) -> Hash {
        if let Some((have, hs)) = self.hash.get() {
            if have == fp {
                return *hs;
            }
        }
        let hs = f(&self.v);
        let _ = self.hash.set((*fp, hs));
        hs
    }
}

impl<T> Deref for Frozen<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.v
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for Frozen<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.v.fmt(f)
    }
}

/// One address's fields (05 §1). `pk` is the public key learned from the first send (kept for every
/// address with nonce > 0; not hashed: the address commits to it).
#[derive(Default, Clone)]
pub struct Account {
    pub balance: u64,
    pub nonce: u64,
    pub vesting: Vec<Pair>,
    pub held: Vec<Pair>,
    pub presence: Vec<u64>,
    pub pk: Option<Pk>,
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account")
            .field("balance", &self.balance)
            .field("nonce", &self.nonce)
            .field("vesting", &self.vesting)
            .field("held", &self.held)
            .field("presence", &self.presence)
            .field("pk", &self.pk.is_some())
            .finish()
    }
}

impl Account {
    /// An address whose fields are all default is not in the state (05 §1).
    pub fn is_default(&self) -> bool {
        self.balance == 0
            && self.nonce == 0
            && self.vesting.is_empty()
            && self.held.is_empty()
            && self.presence.is_empty()
    }

    /// Adds to the balance; a balance over u64 is a width fault (01 §1), never a block rule.
    pub fn add_balance(&mut self, n: u64) -> Result<(), String> {
        self.balance = self
            .balance
            .checked_add(n)
            .ok_or_else(|| "balance over u64".to_string())?;
        Ok(())
    }

    /// The same fields, compared.
    pub fn same(&self, o: &Account) -> bool {
        self.balance == o.balance
            && self.nonce == o.nonce
            && self.vesting == o.vesting
            && self.held == o.held
            && self.presence == o.presence
            && self.pk == o.pk
    }
}

static DEFAULT: LazyLock<Account> = LazyLock::new(Account::default);

/// Whether the science drip or the vault drip (03 §4, C3 and C8) may have work on the account.
fn drips(acc: &Account) -> bool {
    !acc.vesting.is_empty() || !acc.held.is_empty()
}

// ---------------------------------------------------------------- 08 §2 the science state

/// One science user (08 §2). `booked` holds (height, elig) pairs in ascending height.
#[derive(Default, Clone)]
pub struct User {
    pub uid: u32,
    pub addr: Addr,
    pub since: u64,
    pub move_to: Addr,
    pub move_at: u64,
    pub milli: u64,
    pub team: u32,
    pub at: u64,
    pub elig: u64,
    pub booked: Vec<Pair>,
}

impl std::fmt::Debug for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "User({}, elig={}, booked={})",
            self.uid,
            self.elig,
            self.booked.len()
        )
    }
}

impl User {
    pub fn new(
        uid: u32,
        addr: Addr,
        since: u64,
        move_to: Addr,
        move_at: u64,
        milli: u64,
        team: u32,
        at: u64,
        elig: u64,
        booked: Vec<Pair>,
    ) -> User {
        User {
            uid,
            addr,
            since,
            move_to,
            move_at,
            milli,
            team,
            at,
            elig,
            booked,
        }
    }

    pub fn same(&self, o: &User) -> bool {
        user_bytes(self) == user_bytes(o)
    }
}

/// 08 §7: u32(user_id) || addr || u64(since) || move_to || u64(move_at) || u64(milli) || u32(team)
/// || u64(at) || u64(elig) || u32(count) || count x { height u64, elig u64 }
pub fn user_bytes(u: &User) -> Vec<u8> {
    let mut v = Vec::with_capacity(116 + 16 * u.booked.len());
    v.extend_from_slice(&u.uid.to_le_bytes());
    v.extend_from_slice(&u.addr);
    v.extend_from_slice(&u.since.to_le_bytes());
    v.extend_from_slice(&u.move_to);
    v.extend_from_slice(&u.move_at.to_le_bytes());
    v.extend_from_slice(&u.milli.to_le_bytes());
    v.extend_from_slice(&u.team.to_le_bytes());
    v.extend_from_slice(&u.at.to_le_bytes());
    v.extend_from_slice(&u.elig.to_le_bytes());
    put_pairs(&mut v, &u.booked);
    v
}

pub fn user_hash(p: &Params, u: &User) -> Hash {
    h(&p.net_id, "sci-user", &user_bytes(u))
}

/// 08 §7: u8(k) || u8(number of keys) || each key, in list order
pub fn set_bytes(k: u8, keys: &[Pk]) -> Vec<u8> {
    let mut v = vec![k, keys.len() as u8];
    for key in keys {
        v.extend_from_slice(key);
    }
    v
}

/// 08 §2: `pile` at the start, (days, pool, vault).
pub const PILE_START: (u8, u64, u64) = (255, 0, 0);

/// An oracle set: (k, keys).
pub type OracleSet = (u8, Vec<Pk>);

/// The users of one science project (08 §2 and 08a §4). `by_addr` (address to user ID) is an index,
/// not state. The users and the index are private, so the remembered `users_hash` always belongs to
/// the users beside it: a block changes them only through a [`ProjView`], which builds a new Proj.
#[derive(Clone)]
pub struct Proj {
    pub last_export: u64,
    users: CowMap<u32, Arc<Frozen<User>>>,
    by_addr: CowMap<Addr, u32>,
    users_hash: OnceLock<(Hash, Hash)>,
}

impl Proj {
    pub fn new(last_export: u64, users: Vec<User>) -> Proj {
        let mut by_addr = CowMap::new();
        let mut map = Vec::with_capacity(users.len());
        for u in users {
            by_addr.insert(u.addr, u.uid);
            map.push((u.uid, Arc::new(Frozen::new(u))));
        }
        let map: CowMap<u32, Arc<Frozen<User>>> = map.into_iter().collect();
        Proj {
            last_export,
            users: map,
            by_addr,
            users_hash: OnceLock::new(),
        }
    }

    pub fn empty() -> Proj {
        Proj::new(0, Vec::new())
    }

    /// The user with ID `uid`.
    pub fn user(&self, uid: u32) -> Option<&User> {
        self.users.get(&uid).map(|u| &***u)
    }

    /// Every user, by ascending ID.
    pub fn users(&self) -> impl Iterator<Item = (u32, &User)> + '_ {
        self.users.iter().map(|(&uid, u)| (uid, &***u))
    }

    pub fn user_count(&self) -> usize {
        self.users.len()
    }

    /// The ID of the user that pays `addr`.
    pub fn uid_of(&self, addr: &Addr) -> Option<u32> {
        self.by_addr.get(addr).copied()
    }

    /// The address index (address to user ID), by ascending address.
    pub fn addr_index(&self) -> impl Iterator<Item = (&Addr, u32)> + '_ {
        self.by_addr.iter().map(|(a, &uid)| (a, uid))
    }
}

/// The science state of 05 §1, 08 §2 and 08a §4: the oracle sets and the pile, shared, and one
/// [`Proj`] for each project of SCI_PROJECTS, by ascending id.
#[derive(Clone)]
pub struct SciState {
    pub oracles: OracleSet,
    /// (k, keys, start)
    pub next_oracles: Option<(u8, Vec<Pk>, u64)>,
    pub pile: (u8, u64, u64),
    pub projs: BTreeMap<u8, Proj>,
}

impl SciState {
    pub fn new(
        oracles: OracleSet,
        next_oracles: Option<(u8, Vec<Pk>, u64)>,
        pile: (u8, u64, u64),
        projs: BTreeMap<u8, Proj>,
    ) -> SciState {
        SciState {
            oracles,
            next_oracles,
            pile,
            projs,
        }
    }

    /// 05 §5: the science state of a first state: the launch oracle set, nothing waiting,
    /// pile (255, 0, 0), and for each project of SCI_PROJECTS last_export 0 and no users.
    pub fn initial(k: u8, keys: Vec<Pk>, projects: &[(u8, u32)]) -> SciState {
        let projs = projects.iter().map(|&(id, _)| (id, Proj::empty())).collect();
        SciState::new((k, keys), None, PILE_START, projs)
    }

    /// The users of project `id` (one of SCI_PROJECTS; a caller's fault otherwise).
    pub fn proj(&self, id: u8) -> &Proj {
        &self.projs[&id]
    }

    /// 08 §2: next_oracles if there is one and its start <= h, otherwise oracles.
    pub fn oracles_at(&self, h: u64) -> (u8, &[Pk]) {
        match &self.next_oracles {
            Some((k, keys, start)) if *start <= h => (*k, keys),
            _ => (self.oracles.0, &self.oracles.1),
        }
    }
}

/// The running users of one project in one block (step C7 and the tidy-up change them).
pub struct ProjView<'a> {
    pub base: &'a Proj,
    pub last_export: u64,
    pub touched: BTreeMap<u32, User>,
    by_addr: CowMap<Addr, u32>,
}

impl<'a> ProjView<'a> {
    pub fn new(base: &'a Proj) -> ProjView<'a> {
        ProjView {
            base,
            last_export: base.last_export,
            touched: BTreeMap::new(),
            by_addr: base.by_addr.clone(),
        }
    }

    pub fn user(&self, uid: u32) -> Option<&User> {
        match self.touched.get(&uid) {
            Some(u) => Some(u),
            None => self.base.user(uid),
        }
    }

    /// A private working copy of an existing user. Panics if there is none (a caller's fault).
    pub fn mut_user(&mut self, uid: u32) -> &mut User {
        let base = self.base;
        self.touched
            .entry(uid)
            .or_insert_with(|| base.user(uid).expect("an existing user").clone())
    }

    pub fn add_user(&mut self, u: User) {
        self.by_addr.insert(u.addr, u.uid);
        self.touched.insert(u.uid, u);
    }

    pub fn uid_of(&self, addr: &Addr) -> Option<u32> {
        self.by_addr.get(addr).copied()
    }

    /// The user pays `addr` from now on, since h (a completed move).
    pub fn set_addr(&mut self, uid: u32, addr: Addr, h: u64) {
        let old = self.mut_user(uid).addr;
        self.by_addr.remove(&old);
        self.by_addr.insert(addr, uid);
        let u = self.mut_user(uid);
        u.addr = addr;
        u.since = h;
    }

    pub fn set_move(&mut self, uid: u32, move_to: Addr) {
        self.mut_user(uid).move_to = move_to;
    }

    /// The next Proj. The users it does not touch are shared with the old one, not copied.
    pub fn build(self) -> Proj {
        let base = self.base;
        let (users, users_hash) = if self.touched.is_empty() {
            (base.users.clone(), base.users_hash.clone())
        } else {
            let mut users = base.users.clone();
            for (uid, u) in self.touched {
                users.insert(uid, Arc::new(Frozen::new(u)));
            }
            (users, OnceLock::new())
        };
        Proj {
            last_export: self.last_export,
            users,
            by_addr: self.by_addr,
            users_hash,
        }
    }
}

/// The running science state of one block (steps C6, C7, D and E change it).
pub struct SciView<'a> {
    pub base: &'a SciState,
    pub oracles: OracleSet,
    pub next_oracles: Option<(u8, Vec<Pk>, u64)>,
    pub pile: (u8, u64, u64),
    pub projs: BTreeMap<u8, ProjView<'a>>,
}

impl<'a> SciView<'a> {
    pub fn new(base: &'a SciState) -> SciView<'a> {
        SciView {
            base,
            oracles: base.oracles.clone(),
            next_oracles: base.next_oracles.clone(),
            pile: base.pile,
            projs: base.projs.iter().map(|(&id, pr)| (id, ProjView::new(pr))).collect(),
        }
    }

    /// The running users of project `id` (one of SCI_PROJECTS; a caller's fault otherwise).
    pub fn proj(&mut self, id: u8) -> &mut ProjView<'a> {
        self.projs.get_mut(&id).expect("a project of SCI_PROJECTS")
    }

    pub fn build(self) -> SciState {
        SciState {
            oracles: self.oracles,
            next_oracles: self.next_oracles,
            pile: self.pile,
            projs: self.projs.into_iter().map(|(id, pv)| (id, pv.build())).collect(),
        }
    }
}

pub fn oracle_hash(p: &Params, sci: &SciState) -> Hash {
    let mut data = set_bytes(sci.oracles.0, &sci.oracles.1);
    match &sci.next_oracles {
        None => data.push(0),
        Some((k, keys, start)) => {
            data.push(1);
            data.extend_from_slice(&set_bytes(*k, keys));
            data.extend_from_slice(&start.to_le_bytes());
        }
    }
    h(&p.net_id, "oracles", &data)
}

/// 08 §7 and 08a §8: users_hash(p) = H("sci-users", u32(count) || user_hash(u) for each user, by id).
pub fn users_hash(p: &Params, pr: &Proj) -> Hash {
    if let Some((fp, hs)) = pr.users_hash.get() {
        if *fp == p.net_fp {
            return *hs;
        }
    }
    let mut t = Tagged::new(&p.net_id, "sci-users");
    t.update(&(pr.users.len() as u32).to_le_bytes());
    for u in pr.users.values() {
        t.update(&u.hash_with(&p.net_fp, |u| user_hash(p, u)));
    }
    let hs = t.finish();
    let _ = pr.users_hash.set((p.net_fp, hs));
    hs
}

/// 08 §7: u8(pile.days) || u64(pile.pool) || u64(pile.vault)
pub fn pile_bytes(pile: (u8, u64, u64)) -> Vec<u8> {
    let mut v = vec![pile.0];
    v.extend_from_slice(&pile.1.to_le_bytes());
    v.extend_from_slice(&pile.2.to_le_bytes());
    v
}

/// 08 §7 and 08a §8: H("ext", oracle_hash || u64(last_export[1]) || pile_bytes || users_hash(1)
/// || extra), where extra is, for each project p >= 2 ascending, u8(p) || u64(last_export[p]) ||
/// users_hash(p). With one project, extra is empty and the bytes are those of 08 §7.
pub fn ext_root(p: &Params, sci: &SciState) -> Hash {
    ext_with(p, sci, &|pr| users_hash(p, pr))
}

fn ext_with(p: &Params, sci: &SciState, uh: &dyn Fn(&Proj) -> Hash) -> Hash {
    let first = sci.proj(1);
    let mut t = Tagged::new(&p.net_id, "ext");
    t.update(&oracle_hash(p, sci));
    t.update(&first.last_export.to_le_bytes());
    t.update(&pile_bytes(sci.pile));
    t.update(&uh(first));
    for (&id, pr) in sci.projs.range(2..) {
        t.update(&[id]);
        t.update(&pr.last_export.to_le_bytes());
        t.update(&uh(pr));
    }
    t.finish()
}

/// The daily tidy-up of one science user (05 §2): if h >= WINDOW_BLOCKS, with c = h - WINDOW_BLOCKS,
/// among the bookings with height <= c keep only the latest and keep all later ones.
pub fn tidy_user(p: &Params, u: &User, h: u64) -> Option<User> {
    let w = p.window_blocks();
    if h < w {
        return None;
    }
    let c = h - w;
    let k = u.booked.partition_point(|&(bh, _)| bh <= c);
    if k < 2 {
        return None;
    }
    let mut n = u.clone();
    n.booked = u.booked[k - 1..].to_vec();
    Some(n)
}

// ---------------------------------------------------------------- the state

/// The accounts are private, so each remembered leaf hash always belongs to its account: a block
/// changes them only through a [`View`], which builds a new State. `drip` (the addresses whose
/// vesting or held list is not empty) is an index, not state: the drips of a block visit only those.
#[derive(Clone)]
pub struct State {
    accounts: CowMap<Addr, Arc<Frozen<Account>>>,
    drip: CowMap<Addr, ()>,
    pub mined: u64,
    pub admin_nonce: u64,
    pub sci: SciState,
}

impl State {
    /// A state built directly. Default accounts are left out.
    pub fn from_accounts(accounts: Vec<(Addr, Account)>, mined: u64, admin_nonce: u64, sci: SciState) -> State {
        let accounts: CowMap<Addr, Arc<Frozen<Account>>> = accounts
            .into_iter()
            .filter(|(_, a)| !a.is_default())
            .map(|(k, a)| (k, Arc::new(Frozen::new(a))))
            .collect();
        let drip = accounts
            .iter()
            .filter(|(_, a)| drips(a))
            .map(|(k, _)| (*k, ()))
            .collect();
        State {
            accounts,
            drip,
            mined,
            admin_nonce,
            sci,
        }
    }

    pub fn get(&self, addr: &Addr) -> &Account {
        self.accounts.get(addr).map(|a| &***a).unwrap_or(&DEFAULT)
    }

    /// Whether the address is in the state (is not all-default).
    pub fn contains(&self, addr: &Addr) -> bool {
        self.accounts.contains_key(addr)
    }

    /// Every address in the state with its account, in address order.
    pub fn accounts(&self) -> impl Iterator<Item = (&Addr, &Account)> + '_ {
        self.accounts.iter().map(|(a, acc)| (a, &***acc))
    }

    /// The number of addresses in the state.
    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }

    /// Every address whose vesting or held list is not empty, with its account, in address order.
    pub fn dripping(&self) -> impl Iterator<Item = (&Addr, &Account)> + '_ {
        self.drip.keys().map(|a| (a, self.get(a)))
    }

    /// For tests of the node's fresh state root check (05 §4) only; nothing in the rules or the
    /// node calls it. A copy of this state in which `addr` holds `acc` but keeps the leaf hash
    /// remembered for the value it held before, as an edit in place under a remembered hash would
    /// leave it. `Frozen` makes that impossible otherwise, so this is the one way to build such a
    /// state on purpose. `addr` must be in the state.
    #[doc(hidden)]
    pub fn with_stale_leaf(&self, p: &Params, addr: &Addr, acc: Account) -> State {
        let old = self.accounts.get(addr).expect("with_stale_leaf: the account exists");
        let stale = old.hash_with(&p.net_fp, |a| leaf_hash(p, addr, a));
        let frozen = Frozen::new(acc);
        let _ = frozen.hash.set((p.net_fp, stale));
        let mut t = self.clone();
        let (now, was) = (drips(&frozen), t.drip.contains_key(addr));
        if now && !was {
            t.drip.insert(*addr, ());
        } else if was && !now {
            t.drip.remove(addr);
        }
        t.accounts.insert(*addr, Arc::new(frozen));
        t
    }

    pub fn balance(&self, addr: &Addr) -> u64 {
        self.get(addr).balance
    }
}

/// The running view of 02 §6 and the private copy of 03: starts as S, changes as the block is
/// applied, becomes the next State only when everything has passed.
pub struct View<'a> {
    pub base: &'a State,
    pub touched: BTreeMap<Addr, Account>,
    pub mined: u64,
    pub admin_nonce: u64,
    pub sci: SciView<'a>,
}

impl<'a> View<'a> {
    pub fn new(base: &'a State) -> View<'a> {
        View {
            base,
            touched: BTreeMap::new(),
            mined: base.mined,
            admin_nonce: base.admin_nonce,
            sci: SciView::new(&base.sci),
        }
    }

    pub fn get(&self, addr: &Addr) -> &Account {
        match self.touched.get(addr) {
            Some(a) => a,
            None => self.base.get(addr),
        }
    }

    /// The account as a private working copy.
    pub fn mut_acc(&mut self, addr: &Addr) -> &mut Account {
        let base = self.base;
        self.touched.entry(*addr).or_insert_with(|| base.get(addr).clone())
    }

    /// The next State. The accounts it does not touch are shared with the old one, not copied.
    pub fn build(self) -> State {
        let mut accounts = self.base.accounts.clone();
        let mut drip = self.base.drip.clone();
        for (addr, acc) in self.touched {
            let (now, was) = (drips(&acc), drip.contains_key(&addr));
            if now && !was {
                drip.insert(addr, ());
            } else if was && !now {
                drip.remove(&addr);
            }
            if acc.is_default() {
                accounts.remove(&addr);
            } else {
                accounts.insert(addr, Arc::new(Frozen::new(acc)));
            }
        }
        State {
            accounts,
            drip,
            mined: self.mined,
            admin_nonce: self.admin_nonce,
            sci: self.sci.build(),
        }
    }
}

// ---------------------------------------------------------------- 05 §2 daily tidy-up

/// The daily tidy-up of one account at a payout-day height h (05 §2): remove every presence height p
/// with p + DAY_BLOCKS <= h. None when nothing changes.
pub fn tidy_account(p: &Params, acc: &Account, h: u64) -> Option<Account> {
    let d = p.day_blocks;
    match acc.presence.first() {
        None => return None,
        Some(&first) if first + d > h => return None,
        _ => {}
    }
    let cut = h - d;
    let k = acc.presence.partition_point(|&x| x <= cut);
    let mut w = acc.clone();
    w.presence = acc.presence[k..].to_vec();
    Some(w)
}

// ---------------------------------------------------------------- 05 §3 leaf

pub fn put_pairs(v: &mut Vec<u8>, pairs: &[Pair]) {
    v.extend_from_slice(&(pairs.len() as u32).to_le_bytes());
    for (a, b) in pairs {
        v.extend_from_slice(&a.to_le_bytes());
        v.extend_from_slice(&b.to_le_bytes());
    }
}

/// 05 §3: H("held", u32(count) || count x (gross u64, release u64)), or 32 zero bytes.
pub fn held_hash(p: &Params, held: &[Pair]) -> Hash {
    if held.is_empty() {
        return ZERO32;
    }
    let mut v = Vec::with_capacity(4 + 16 * held.len());
    put_pairs(&mut v, held);
    h(&p.net_id, "held", &v)
}

pub fn leaf_bytes(addr: &Addr, acc: &Account, held_hash: &Hash) -> Vec<u8> {
    let mut v = Vec::with_capacity(32 + 16 + 4 + 16 * acc.vesting.len() + 32 + 4 + 8 * acc.presence.len());
    v.extend_from_slice(addr);
    v.extend_from_slice(&acc.balance.to_le_bytes());
    v.extend_from_slice(&acc.nonce.to_le_bytes());
    put_pairs(&mut v, &acc.vesting);
    v.extend_from_slice(held_hash);
    v.extend_from_slice(&(acc.presence.len() as u32).to_le_bytes());
    for x in &acc.presence {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v
}

pub fn leaf_hash(p: &Params, addr: &Addr, acc: &Account) -> Hash {
    h(&p.net_id, "leaf", &leaf_bytes(addr, acc, &held_hash(p, &acc.held)))
}

// ---------------------------------------------------------------- 05 §4 root

/// H("state", u64(mined) || u64(admin_nonce) || ext_root || u64(n) || leaf hashes in address order)
pub fn state_root(p: &Params, s: &State) -> Hash {
    let mut t = Tagged::new(&p.net_id, "state");
    t.update(&s.mined.to_le_bytes());
    t.update(&s.admin_nonce.to_le_bytes());
    t.update(&ext_root(p, &s.sci));
    t.update(&(s.accounts.len() as u64).to_le_bytes());
    for (addr, acc) in s.accounts.iter() {
        t.update(&acc.hash_with(&p.net_fp, |acc| leaf_hash(p, addr, acc)));
    }
    t.finish()
}

/// The same root from nothing: every remembered hash is ignored (05 §4 asks a node to do this every
/// 1,000 blocks and after a reorg).
pub fn state_root_fresh(p: &Params, s: &State) -> Hash {
    let mut t = Tagged::new(&p.net_id, "state");
    t.update(&s.mined.to_le_bytes());
    t.update(&s.admin_nonce.to_le_bytes());
    // every remembered users_hash is ignored
    t.update(&ext_with(p, &s.sci, &|pr| {
        let mut uh = Tagged::new(&p.net_id, "sci-users");
        uh.update(&(pr.user_count() as u32).to_le_bytes());
        for (_, u) in pr.users() {
            uh.update(&user_hash(p, u));
        }
        uh.finish()
    }));
    t.update(&(s.accounts.len() as u64).to_le_bytes());
    for (addr, acc) in s.accounts() {
        t.update(&leaf_hash(p, addr, acc));
    }
    t.finish()
}
