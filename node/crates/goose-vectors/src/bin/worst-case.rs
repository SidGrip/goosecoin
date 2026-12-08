//! The worst-case block of spec/ISSUES.md L1, measured on the Rust rules.
//!
//!     cargo run --release -p goose-vectors --bin worst-case -- [--science N] [--plain 100000,1000000]
//!
//! goosecoin-3-test with its real values (a payout day of 120 blocks, a 1-day hold and a 3-day vault
//! drip, 1,024 split members, 80 sends, a snapshot with 2,048 entries and 2,048 confirms). As in
//! `chain3/bench/worst_case.py`, the hostile state is built directly, not block by block, and the
//! invariants of 03 §5 are checked on it before anything is measured:
//!
//! * N science accounts (default 53,760, the count of the earlier measurements). Each is the address
//!   of one science user with two bookings that give a gain, 5 pool tranches still unlocking (one for
//!   each of the last five payout days) and 95 held vault tranches (one for each of the last 95
//!   payout days: 24 still waiting, 71 dripping), the fullest set a paid account can hold.
//! * The first 1,008 of them and 16 new addresses are the split members, each existing one with a
//!   payout day of presence.
//! * 80 senders with a key on record, who each send most of their balance.
//! * One signed snapshot in each block: 2,048 entries and 2,048 confirms of new users.
//!
//! Two blocks are measured: the payout-day block (gains, pool and vault lists, a new tranche for
//! every paid account, the tidy-up of every account) and the block after it (the drips over every
//! account with tranches). The header and its proof of work are not part of the timing (one RandomX
//! hash, the same for every block). `--plain` then measures an ordinary block (1,024 members, no
//! sends, no snapshot) on states of many plain addresses. Peak memory is the high-water mark of the
//! whole process so far, so on the plain lines it includes the hostile run before them; run
//! `--science 0` to see the plain states alone.

use std::time::Instant;

use goose_rules::block::{apply_after_transactions, check_against_state, check_stateless, compute_next_state, step_a};
use goose_rules::codec::{decode_body, Body, Header, Send, Snapshot, Tx};
use goose_rules::crypto;
use goose_rules::hash::{address_of, sha3, Addr, POOL, VAULT};
use goose_rules::invariants::check_state;
use goose_rules::params::{Params, Values, ORACLE_SECRETS};
use goose_rules::state::{state_root, state_root_fresh, Account, Proj, SciState, State, User, View};

const T0: u64 = 1_800_000_000;

fn peak_mb() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    s.lines()
        .find(|l| l.starts_with("VmHWM:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|x| x.parse::<u64>().ok())
        .map_or(0, |kb| kb / 1024)
}

fn tagged(tag: u8, i: u64) -> Addr {
    let mut a = [0u8; 32];
    a[0] = tag;
    a[24..].copy_from_slice(&i.to_be_bytes());
    a
}

fn sci_addr(i: u64) -> Addr {
    tagged(0x53, i)
}

fn new_addr(i: u64) -> Addr {
    tagged(0x4e, i)
}

struct Sender {
    addr: Addr,
    pk: Vec<u8>,
    sk: crypto::SecretKey,
}

fn senders(n: usize) -> Vec<Sender> {
    (0..n)
        .map(|i| {
            let mut s = [0u8; 32];
            s[0] = 0x77;
            s[24..].copy_from_slice(&(50_000 + i as u64).to_be_bytes());
            let (pk, sk) = crypto::wallet_keys(&s);
            Sender {
                addr: address_of(&pk),
                pk,
                sk,
            }
        })
        .collect()
}

/// The hostile state after block h - 1 (see the module text). Returns it with the split members.
/// User i has milli 100,000 + (i - 1).
fn build_state(p: &Params, h: u64, n_sci: u64, n_members: u64, n_new: u64, snd: &[Sender]) -> (State, Vec<Addr>) {
    let d = p.day_blocks;
    let w = p.window_blocks();
    let drip = p.vault_drip_blocks;
    assert!(h.is_multiple_of(d));
    let mut accounts: Vec<(Addr, Account)> = Vec::new();
    let mut users = Vec::new();
    // the most held tranches a paid account can hold after block h - 1: one per payout day whose
    // tranche is not yet fully paid at h - 1
    let n_held = (1u64..)
        .take_while(|k| ((h - 1) as i128 - (h - d * k + p.hold_blocks) as i128) < (drip as i128 - 1))
        .count() as u64;
    for i in 0..n_sci {
        let mut a = Account {
            balance: 1_000_000 + i,
            ..Account::default()
        };
        // two bookings: the older before the boundary of the window, the newer inside it
        let c1 = h - 1 - (i % 400);
        let c0 = h - w - 200 - (i % 50);
        let e0 = 10_000_000 + i;
        let e1 = e0 + 5_000 + (i % 7) * 1_000;
        users.push(User::new(
            i as u32 + 1,
            sci_addr(i),
            0,
            [0; 32],
            0,
            100_000 + i,
            p.sci_team as u32,
            c1,
            e1,
            vec![(c0, e0), (c1, e1)],
        ));
        for j in (0..5u64).rev() {
            let day = h - d * (j + 1);
            let orig = 1_000_000 + (i * 7 + j) % 5_000;
            let left = std::cmp::max(1, orig - orig * (h - 1 - day) / (5 * d));
            a.vesting.push((orig, left));
        }
        for k in (1..=n_held).rev() {
            let day = h - d * k;
            a.held
                .push((500_000 + (i * 31 + k * 17) % 100_000, day + p.hold_blocks));
        }
        accounts.push((sci_addr(i), a));
    }
    let mut members = Vec::new();
    for i in 0..n_members - n_new {
        let a = &mut accounts[i as usize].1;
        a.balance += 5_000_000;
        a.presence = (h - d..h).collect();
        members.push(sci_addr(i));
    }
    for i in 0..n_new {
        members.push(new_addr(i));
    }
    for s in snd {
        let a = Account {
            balance: 60_000_000,
            nonce: 1,
            pk: Some(s.pk[..].into()),
            ..Account::default()
        };
        accounts.push((s.addr, a));
    }
    let balance = |b| Account {
        balance: b,
        ..Account::default()
    };
    accounts.push((POOL, balance(5_000_000_000_000)));
    accounts.push((VAULT, balance(20_000_000_000_000)));
    // conservation: the supply that exists is what the state holds
    let mut total: u128 = 0;
    for (_, a) in &accounts {
        total += a.balance as u128;
        total += a.vesting.iter().map(|x| x.1 as u128).sum::<u128>();
        for &(g, rel) in &a.held {
            total += if rel > h - 1 {
                g as u128
            } else {
                g as u128 - g as u128 * std::cmp::min(drip, h - rel) as u128 / drip as u128
            };
        }
    }
    assert!(total <= p.max_supply as u128);
    let mut sci = SciState::initial(p.oracle_k, p.oracle_keys.clone(), &p.sci_projects);
    sci.projs.insert(1, Proj::new(0, users));
    (State::from_accounts(accounts, total as u64, 0, sci), members)
}

fn snapshot(
    p: &Params,
    export_time: u64,
    base_height: u64,
    confirms: Vec<(u32, Addr, u8)>,
    entries: Vec<(u32, u64, u32)>,
) -> Snapshot {
    let mut sn = Snapshot {
        ver: 1,
        kind: 1,
        project: 1,
        export_time,
        base_height,
        file_hash: sha3(format!("user.gz at {export_time}").as_bytes()),
        confirms,
        entries,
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
    sn
}

/// The worst-case block number `round` (0, 1, ...) at height h on `s`, as bytes of its body.
fn make_block(
    p: &Params,
    s: &State,
    members: &[Addr],
    snd: &[Sender],
    n_users: u64,
    h: u64,
    round: u64,
) -> (Header, Vec<u8>) {
    let time = T0 + 30 * h;
    let entries = (1..=std::cmp::min(p.max_snap_entries, n_users))
        .map(|u| (u as u32, 100_000 + (u - 1) + 1_000 * (round + 1), p.sci_team as u32))
        .collect();
    let first = n_users + round * p.max_snap_confirms;
    let confirms = (0..p.max_snap_confirms)
        .map(|i| ((first + 1 + i) as u32, new_addr(1_000_000 + first + i), 0u8))
        .collect();
    let snap = snapshot(p, T0 + round + 1, h - 1, confirms, entries);
    let mut txs = Vec::new();
    for (i, w) in snd.iter().enumerate() {
        let acc = s.get(&w.addr);
        let mut t = Send {
            from: w.addr,
            to: new_addr(10_000 + i as u64 + 1_000 * round),
            amount: acc.balance * 90 / 100 - p.min_fee,
            fee: p.min_fee,
            nonce: acc.nonce,
            pk: None,
            sig: Vec::new(),
        };
        let mut msg = p.chain_id().to_vec();
        msg.extend_from_slice(&t.core());
        t.sig = crypto::sign(&w.sk, &msg, &p.ctx_tx, &[0; 32]);
        txs.push(Tx::Send(t));
    }
    let mut split: Vec<(Addr, u32)> = members
        .iter()
        .enumerate()
        .map(|(i, a)| (*a, 1 + (i % 5) as u32))
        .collect();
    split.sort();
    let body = Body::new(split, vec![snap], txs);
    let hdr = Header {
        version: p.version_at(h).unwrap() as u16,
        height: h,
        prev: [0; 32],
        time,
        target: [0; 32],
        miner: members[0],
        body_root: [0; 32],
        state_root: [0; 32],
        extranonce: 0,
        nonce: 0,
    };
    (hdr, body.encode())
}

fn secs(t: Instant) -> f64 {
    t.elapsed().as_secs_f64()
}

/// The steps of apply_block_ex after the header, timed one by one. Returns the new state.
fn phases(p: &Params, s: &State, hdr: &Header, bytes: &[u8]) -> State {
    let t0 = Instant::now();
    let t = Instant::now();
    let body = decode_body(p, hdr.version, bytes).unwrap();
    println!("  {:<62} {:8.3} s", "02 s4    body decode and content rules", secs(t));
    let t = Instant::now();
    check_stateless(p, &body).unwrap();
    println!("  {:<62} {:8.3} s", "02 s5    checks without state", secs(t));
    let t = Instant::now();
    let mut view = View::new(s);
    check_against_state(p, hdr, &body, s, &mut view, true).unwrap();
    println!(
        "  {:<62} {:8.3} s",
        "02 s6    state checks + step B (80 signatures, snapshot)",
        secs(t)
    );
    let t = Instant::now();
    let plan = step_a(p, s, hdr.height);
    println!(
        "  {:<62} {:8.3} s",
        format!("03 A     gains, pool and vault lists ({} paid)", plan.vault_list.len()),
        secs(t)
    );
    let t = Instant::now();
    apply_after_transactions(p, &mut view, hdr, &body, &plan).unwrap();
    println!(
        "  {:<62} {:8.3} s",
        "03 C-E   reward, drips, tranches, tidy-up",
        secs(t)
    );
    let t = Instant::now();
    let ns = view.build();
    println!("  {:<62} {:8.3} s", "make the next State", secs(t));
    let t = Instant::now();
    let root = state_root(p, &ns);
    println!("  {:<62} {:8.3} s", "02 s7    state root (remembered hashes)", secs(t));
    println!("  {:<62} {:8.3} s", "TOTAL of the steps", secs(t0));
    let t = Instant::now();
    assert_eq!(root, state_root_fresh(p, &ns));
    println!(
        "  {:<62} {:8.3} s",
        "(not part of a block) state root from nothing",
        secs(t)
    );
    ns
}

/// compute_next_state + state_root, best of `n` runs (the whole check but the header).
fn whole(p: &Params, s: &State, hdr: &Header, bytes: &[u8], n: usize) -> Vec<f64> {
    (0..n)
        .map(|_| {
            let t = Instant::now();
            let body = decode_body(p, hdr.version, bytes).unwrap();
            let (ns, _) = compute_next_state(p, s, hdr, &body, true).unwrap();
            let _ = state_root(p, &ns);
            let dt = secs(t);
            drop(ns);
            dt
        })
        .collect()
}

fn plain(p: &Params, n: u64) {
    let t = Instant::now();
    let mut accounts = Vec::with_capacity(n as usize);
    let h = 10_001 * p.day_blocks + 7; // not a payout day
    for i in 0..n {
        let mut a = Account {
            balance: 1_000 + i,
            ..Account::default()
        };
        if i % 20 == 0 {
            a.presence = (h - 60..h).collect();
        }
        accounts.push((tagged(0x61, i), a));
    }
    let s = State::from_accounts(
        accounts,
        n * 2_000,
        0,
        SciState::initial(p.oracle_k, p.oracle_keys.clone(), &p.sci_projects),
    );
    let built = secs(t);
    let _ = state_root(p, &s);
    let step = std::cmp::max(1, n / 1_024);
    let mut split: Vec<(Addr, u32)> = (0..1_024u64).map(|i| (tagged(0x61, (i * step) % n), 1)).collect();
    split.sort();
    split.dedup();
    let body = Body::new(split.clone(), Vec::new(), Vec::new());
    let hdr = Header {
        version: p.version_at(h).unwrap() as u16,
        height: h,
        prev: [0; 32],
        time: T0 + 30 * h,
        target: [0; 32],
        miner: split[0].0,
        body_root: [0; 32],
        state_root: [0; 32],
        extranonce: 0,
        nonce: 0,
    };
    println!("{n:>9} plain addresses, the steps of one ordinary block:");
    let _ = phases(p, &s, &hdr, &body.encode());
    let mut runs = Vec::new();
    for _ in 0..5 {
        let t = Instant::now();
        let (ns, _) = compute_next_state(p, &s, &hdr, &body, true).unwrap();
        let _ = state_root(p, &ns);
        runs.push(secs(t));
    }
    let best = runs.iter().cloned().fold(f64::MAX, f64::min);
    println!(
        "{n:>9} plain addresses (built in {built:.1} s): an ordinary block of {} members, best {best:.4} s of 5 ({}), process peak memory so far {} MB",
        split.len(),
        runs.iter().map(|x| format!("{x:.4}")).collect::<Vec<_>>().join(", "),
        peak_mb()
    );
}

fn main() {
    let mut n_sci: u64 = 53_760;
    let mut plain_sizes: Vec<u64> = vec![100_000, 1_000_000];
    let mut repeat = 3;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--science" => n_sci = args[i + 1].parse().unwrap(),
            "--plain" => {
                plain_sizes = args[i + 1]
                    .split(',')
                    .filter(|x| !x.is_empty())
                    .map(|x| x.parse().unwrap())
                    .collect()
            }
            "--repeat" => repeat = args[i + 1].parse().unwrap(),
            other => panic!("unknown argument {other}"),
        }
        i += 2;
    }
    let p = Params::new(Values::network("goosecoin-3-test").unwrap()).unwrap();
    println!(
        "goosecoin-3-test: DAY_BLOCKS={} HOLD_BLOCKS={} VAULT_DRIP_BLOCKS={} WINDOW_BLOCKS={} MAX_SPLIT={} MAX_TXS={}",
        p.day_blocks,
        p.hold_blocks,
        p.vault_drip_blocks,
        p.window_blocks(),
        p.max_split,
        p.max_txs
    );
    if n_sci > 0 {
        let h = p.day_blocks * 1_000;
        let snd = senders(p.max_txs as usize);
        let t = Instant::now();
        let (mut s, members) = build_state(&p, h, n_sci, p.max_split, p.max_new_members, &snd);
        let a0 = s.get(&sci_addr(0));
        println!(
            "built the hostile state: {} addresses, {n_sci} science accounts with {} pool and {} held tranches each, in {:.1} s, peak memory {} MB",
            s.account_count(),
            a0.vesting.len(),
            a0.held.len(),
            secs(t),
            peak_mb()
        );
        let t = Instant::now();
        check_state(&p, &s, h - 1, true).expect("the hostile state keeps the invariants");
        println!("the invariants of 03 s5 hold on it (checked in {:.2} s)", secs(t));
        let t = Instant::now();
        let _ = state_root(&p, &s);
        println!("first state root (nothing remembered yet): {:.3} s", secs(t));
        let mut n_users = n_sci;
        for round in 0..2u64 {
            let hh = h + round;
            println!();
            println!(
                "{} (height {hh})",
                if round == 0 {
                    "PAYOUT-DAY BLOCK"
                } else {
                    "BLOCK AFTER THE PAYOUT DAY"
                }
            );
            let (hdr, bytes) = make_block(&p, &s, &members, &snd, n_users, hh, round);
            println!("  body {} bytes of {} allowed", bytes.len(), p.max_body_bytes);
            let ns = phases(&p, &s, &hdr, &bytes);
            let runs = whole(&p, &s, &hdr, &bytes, repeat);
            let best = runs.iter().cloned().fold(f64::MAX, f64::min);
            println!(
                "  whole block (all but the header), best {best:.3} s of {repeat} ({}); peak memory {} MB",
                runs.iter().map(|x| format!("{x:.3}")).collect::<Vec<_>>().join(", "),
                peak_mb()
            );
            check_state(&p, &ns, hh, true).expect("the invariants hold after the block");
            s = ns;
            n_users += p.max_snap_confirms;
        }
        drop(s);
    }
    if !plain_sizes.is_empty() {
        println!();
        println!("ORDINARY BLOCKS ON LARGE STATES (balances only, 1 in 20 with presence)");
        for n in plain_sizes {
            plain(&p, n);
        }
    }
    println!();
    println!("peak memory of this process: {} MB", peak_mb());
}
