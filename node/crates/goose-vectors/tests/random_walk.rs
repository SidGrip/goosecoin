//! A randomized walk (audit 2026-12-03, consensus lane A; G-77) of valid blocks (sends, splits, snapshots
//! with links, moves and keeps on two projects, oracle set changes, payout days, drips, tidy-ups).
//! After every block: invariants of 03 §5, invariant 6, cached root == fresh root, state file
//! round trip, a body mutation is "wrong body", and at the end a replay from genesis gives the same
//! roots. A plain `cargo test` walks 4 short chains; the nightly fuzz workflow walks many more:
//!
//!     AUDIT_SEEDS=200 AUDIT_BLOCKS=400 AUDIT_FIRST_SEED=1 cargo test --release -p goose-vectors --test random_walk -- --nocapture
//!     AUDIT_EXPORT=<dir> cargo test --release -p goose-vectors --test random_walk export_for_python   (then chain3/vecgen/run.py <dir>)

use std::collections::{BTreeMap, BTreeSet};

use goose_rules::bigint::U512;
use goose_rules::block::{apply_block_ex, template_state, ParentIs};
use goose_rules::codec::{body_root, Body, Header, OracleSetTx, Send, Snapshot, Tx};
use goose_rules::crypto::{self, SecretKey};
use goose_rules::difficulty::HeaderChain;
use goose_rules::errors::{ApplyError, Outcome};
use goose_rules::hash::{address_of, Addr, BURN, POOL, ZERO32};
use goose_rules::invariants::{check_block, check_state};
use goose_rules::params::{Params, Values, ORACLE_SECRETS, ORACLE_SET_K, TEST_SECRET};
use goose_rules::pow::{meets_target, pow_hash};
use goose_rules::state::{state_root, state_root_fresh, State};
use goose_rules::statefile::{read_state, write_state};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
    fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }
}

struct W {
    pk: Vec<u8>,
    sk: SecretKey,
    addr: Addr,
}

fn params(two: bool) -> Params {
    let mut v = Values::network("goosecoin-3-test").unwrap();
    v.day_blocks = 4;
    v.window_days = 2;
    v.rebind_blocks = 6;
    v.snap_age_blocks = 12;
    v.spread_days = 3;
    v.min_accounts = 1;
    v.hold_blocks = 10;
    v.vault_drip_blocks = 7;
    v.retarget_window = 6;
    v.oracle_delay_blocks = 7;
    v.min_fee = 1000;
    let lim = U512::pow2(252).sub(&U512::from_u64(1));
    v.start_target = lim;
    v.pow_limit = lim;
    v.sci_projects = if two { vec![(1, 79), (2, 5248)] } else { vec![(1, 79)] };
    Params::new(v).unwrap()
}

fn mine(p: &Params, mut hdr: Header, body: &Body) -> Vec<u8> {
    loop {
        let hb = hdr.encode();
        if meets_target(&pow_hash(p, &hb), &hdr.target) {
            let mut out = hb.to_vec();
            out.extend_from_slice(&body.encode());
            return out;
        }
        hdr.nonce += 1;
    }
}

struct Out { stats: BTreeMap<&'static str, u64>, history: Vec<(Vec<u8>, [u8; 32])>, st: State, hc: HeaderChain, p: Params }

fn run(seed: u64, blocks: u64, two: bool) -> Out {
    let p = params(two);
    let mut rng = Rng(seed);
    let wallets: Vec<W> = (0..24u8)
        .map(|i| {
            let mut s = [0u8; 32];
            s[0] = 0x33;
            s[31] = i;
            let (pk, sk) = crypto::wallet_keys(&s);
            W { addr: address_of(&pk), pk, sk }
        })
        .collect();
    let oracle_sk: Vec<(Vec<u8>, SecretKey)> = ORACLE_SECRETS.iter().map(crypto::wallet_keys).collect();
    let (_, admin_sk) = crypto::wallet_keys(&TEST_SECRET);
    let mut st: State = p.first_state();
    let mut hc = HeaderChain::new(&p);
    let mut history: Vec<(Vec<u8>, [u8; 32])> = Vec::new();
    let mut stats: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut bump = |k: &'static str| *stats.entry(k).or_insert(0) += 1;

    for _ in 0..blocks {
        let h = hc.tip_height() + 1;
        let time = hc.tip_time() + 1 + rng.below(60);
        // split or solo
        let miner = wallets[rng.below(24) as usize].addr;
        let mut split: BTreeMap<Addr, u32> = BTreeMap::new();
        if rng.chance(3, 4) {
            for _ in 0..rng.below(7) {
                split.insert(wallets[rng.below(24) as usize].addr, 1 + rng.below(1000) as u32);
            }
        }
        // sends against a running copy of balances and nonces
        let mut bal: BTreeMap<Addr, u64> = BTreeMap::new();
        let mut non: BTreeMap<Addr, u64> = BTreeMap::new();
        let mut txs = Vec::new();
        // admin entries first
        if rng.chance(1, 25) {
            // 01 §7.4: a fetcher set is always 2 of 3 keys (ORACLE_SECRETS holds exactly 3)
            let mut keys: Vec<Vec<u8>> = oracle_sk.iter().map(|(pk, _)| pk.clone()).collect();
            keys.sort();
            let k = ORACLE_SET_K;
            let mut o = OracleSetTx { n: st.admin_nonce, k, keys, sig: Vec::new() };
            let mut msg = p.chain_id().to_vec();
            msg.extend_from_slice(&Tx::OracleSet(o.clone()).core());
            o.sig = crypto::sign(&admin_sk, &msg, &p.ctx_admin, &[0; 32]);
            txs.push(Tx::OracleSet(o));
            bump("oracle_set");
        }
        for _ in 0..rng.below(5) {
            let w = &wallets[rng.below(24) as usize];
            let b = *bal.entry(w.addr).or_insert(st.balance(&w.addr));
            let fee = p.min_fee + rng.below(5000);
            if b < fee + 1 {
                continue;
            }
            let amount = 1 + rng.below(b - fee);
            let to = match rng.below(10) {
                0 => POOL,
                1 => BURN,
                _ => wallets[rng.below(24) as usize].addr,
            };
            if to == w.addr {
                continue;
            }
            let nonce = *non.entry(w.addr).or_insert(st.get(&w.addr).nonce);
            let mut s = Send { from: w.addr, to, amount, fee, nonce, pk: (nonce == 0).then(|| w.pk.clone()), sig: Vec::new() };
            let mut msg = p.chain_id().to_vec();
            msg.extend_from_slice(&s.core());
            s.sig = crypto::sign(&w.sk, &msg, &p.ctx_tx, &[0; 32]);
            *bal.get_mut(&w.addr).unwrap() -= amount + fee;
            *bal.entry(to).or_insert(st.balance(&to)) += amount;
            *non.get_mut(&w.addr).unwrap() += 1;
            txs.push(Tx::Send(s));
            bump("send");
        }
        // a snapshot
        let mut snaps = Vec::new();
        if rng.chance(1, 2) {
            let project = if !two || rng.chance(2, 3) { 1u8 } else { 2u8 };
            let team = p.team_of(project).unwrap();
            let pr = st.sci.proj(project);
            let in_s: BTreeSet<Addr> = pr.users().map(|(_, u)| u.addr).collect();
            let mut used: BTreeSet<Addr> = BTreeSet::new();
            let mut confirms = Vec::new();
            let fresh = |rng: &mut Rng, used: &mut BTreeSet<Addr>| -> Option<Addr> {
                for _ in 0..8 {
                    let a = wallets[rng.below(24) as usize].addr;
                    if !in_s.contains(&a) && !used.contains(&a) {
                        used.insert(a);
                        return Some(a);
                    }
                }
                None
            };
            let uids: BTreeSet<u32> = (0..rng.below(5)).map(|_| 1 + rng.below(30) as u32).collect();
            for uid in uids {
                match pr.user(uid) {
                    None => {
                        if let Some(a) = fresh(&mut rng, &mut used) {
                            confirms.push((uid, a, 0u8));
                            bump("link");
                        }
                    }
                    Some(u) => {
                        let r = rng.below(3);
                        if r == 0 && u.move_to != ZERO32 && !used.contains(&u.addr) {
                            used.insert(u.addr);
                            confirms.push((uid, u.addr, 2));
                            bump("keep");
                        } else if r == 1 && h - u.since >= p.rebind_blocks {
                            if let Some(a) = fresh(&mut rng, &mut used) {
                                confirms.push((uid, a, 1));
                                bump("agreed_move");
                            }
                        } else if h >= u.move_at {
                            if u.move_to != ZERO32 && !in_s.contains(&u.move_to) && !used.contains(&u.move_to) && rng.chance(1, 2) {
                                used.insert(u.move_to);
                                confirms.push((uid, u.move_to, 0));
                                bump("move_completes");
                            } else if let Some(a) = fresh(&mut rng, &mut used) {
                                confirms.push((uid, a, 0));
                                bump("wait_starts");
                            }
                        }
                    }
                }
            }
            let mut ent: BTreeMap<u32, (u64, u32)> = BTreeMap::new();
            for (_, u) in pr.users() {
                if rng.chance(3, 4) {
                    let milli = match rng.below(10) {
                        0 => u.milli.saturating_sub(rng.below(5_000_000)),
                        1 => u.milli + p.cap_milli() + rng.below(1000),
                        _ => u.milli + rng.below(3_000_000),
                    };
                    let tm = if rng.chance(9, 10) { team } else { rng.below(3) as u32 };
                    ent.insert(u.uid, (milli, tm));
                }
            }
            for &(uid, _, _) in &confirms {
                if pr.user(uid).is_none() && rng.chance(1, 2) {
                    ent.insert(uid, (rng.below(1_000_000), team));
                }
            }
            let entries: Vec<(u32, u64, u32)> = ent.into_iter().map(|(u, (m, t))| (u, m, t)).collect();
            let (k, keys) = st.sci.oracles_at(h);
            let mut signers = 0u8;
            while (signers.count_ones() as u8) < k {
                signers |= 1 << rng.below(keys.len() as u64);
            }
            let mut sn = Snapshot {
                ver: 1,
                kind: 1,
                project,
                export_time: time - rng.below(time - st.sci.proj(project).last_export).min(5),
                base_height: h - 1 - rng.below(h.min(p.snap_age_blocks)),
                file_hash: [9; 32],
                confirms,
                entries,
                signers,
                sigs: Vec::new(),
            };
            let mut msg = p.chain_id().to_vec();
            msg.extend_from_slice(&sn.core());
            for pos in sn.signer_positions() {
                let sk = &oracle_sk.iter().find(|(pk, _)| pk[..] == keys[pos][..]).unwrap().1;
                sn.sigs.push(crypto::sign(sk, &msg, &p.ctx_snap, &[0; 32]));
            }
            snaps.push(sn);
            bump("snapshot");
        }
        let body = Body::new(split.into_iter().collect(), snaps, txs);
        let mut hdr = Header {
            version: 1,
            height: h,
            prev: hc.tip_id(),
            time,
            target: hc.next_target(&p),
            miner,
            body_root: body_root(&p, &body),
            state_root: [0; 32],
            extranonce: rng.next(),
            nonce: 0,
        };
        let ns = template_state(&p, &st, &hc, &hdr, &body).unwrap_or_else(|e| panic!("seed {seed} h {h}: generator made an invalid block: {e}"));
        hdr.state_root = state_root(&p, &ns);
        let blk = mine(&p, hdr, &body);

        // a body mutation is never valid and is "wrong body" (02 §1, §4)
        if blk.len() > 194 {
            let mut bad = blk.clone();
            let i = 194 + rng.below((blk.len() - 194) as u64) as usize;
            bad[i] ^= 1 << rng.below(8);
            match apply_block_ex(&p, &st, &hc, &bad, ParentIs::Known, false, None) {
                Err(ApplyError::Block(e)) => assert_eq!(e.outcome(), Outcome::WrongBody, "seed {seed} h {h}: {e}"),
                Ok(_) => panic!("seed {seed} h {h}: a mutated body was accepted"),
                Err(e) => panic!("seed {seed} h {h}: {e}"),
            }
        }

        let a = apply_block_ex(&p, &st, &hc, &blk, ParentIs::Known, false, None)
            .unwrap_or_else(|e| panic!("seed {seed} h {h}: {e}"));
        check_state(&p, &a.state, h, true).unwrap_or_else(|e| panic!("seed {seed} h {h}: {e}"));
        check_block(&a.trace).unwrap();
        let root = state_root(&p, &a.state);
        assert_eq!(root, state_root_fresh(&p, &a.state), "seed {seed} h {h}: cached root differs");
        assert_eq!(root, a.header.state_root);
        let f = write_state(&p, &a.state, h).unwrap();
        let (back, hh) = read_state(&p, &f, Some(&root)).unwrap_or_else(|e| panic!("seed {seed} h {h}: {e}"));
        assert_eq!(hh, h);
        assert_eq!(write_state(&p, &back, h).unwrap(), f, "state file is not one encoding");
        if a.trace.payout_day && a.trace.pool_paid > 0 {
            bump("payout_with_gains");
        }
        if a.state.sci.pile.0 != 255 {
            bump("pile_started_blocks");
        }
        hc.append(a.block_id, a.header.time, a.header.target);
        history.push((blk, root));
        st = a.state;
    }

    // replay from genesis: same roots
    let mut st2 = p.first_state();
    let mut hc2 = HeaderChain::new(&p);
    for (blk, root) in &history {
        let a = apply_block_ex(&p, &st2, &hc2, blk, ParentIs::Known, false, None).unwrap();
        assert_eq!(state_root_fresh(&p, &a.state), *root);
        hc2.append(a.block_id, a.header.time, a.header.target);
        st2 = a.state;
    }
    let users: usize = st.sci.projs.values().map(|pr| pr.user_count()).sum();
    stats.insert("users_at_end", users as u64);
    stats.insert("accounts_at_end", st.account_count() as u64);
    Out { stats, history, st, hc, p }
}

#[test]
fn random_walks() {
    let seeds: u64 = std::env::var("AUDIT_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(4);
    let blocks: u64 = std::env::var("AUDIT_BLOCKS").ok().and_then(|s| s.parse().ok()).unwrap_or(150);
    let first: u64 = std::env::var("AUDIT_FIRST_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    for seed in first..first + seeds {
        let o = run(0x9E37_79B9_7F4A_7C15 ^ seed, blocks, true);
        eprintln!("seed {seed}: {blocks} blocks ok, {:?}", o.stats);
    }
}

/// Writes single-project random chains in the layout of spec/vectors (nets, chains, MANIFEST.json),
/// so that the Python reference (chain3/vecgen/run.py) and the Rust runner can both replay them.
#[test]
fn export_for_python() {
    use std::fmt::Write as _;
    let Ok(dir) = std::env::var("AUDIT_EXPORT") else { return };
    let seeds: u64 = std::env::var("AUDIT_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(4);
    let blocks: u64 = std::env::var("AUDIT_BLOCKS").ok().and_then(|s| s.parse().ok()).unwrap_or(150);
    let first: u64 = std::env::var("AUDIT_FIRST_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    let hx = |b: &[u8]| b.iter().fold(String::new(), |mut s, x| { let _ = write!(s, "{x:02x}"); s });
    let sha256 = |t: &str| {
        use sha2::Digest as _;
        hx(&sha2::Sha256::digest(t.as_bytes()))
    };
    let root = std::path::PathBuf::from(dir);
    std::fs::create_dir_all(root.join("nets")).unwrap();
    std::fs::create_dir_all(root.join("chains")).unwrap();
    let mut files: Vec<(String, String, u64)> = Vec::new();
    let p = params(false);
    let v = &p.values;
    let mut q = serde_like::Obj::default();
    for name in goose_rules::params::HASHED_U64.iter().chain(["POW_ALGO"].iter()) {
        q.s(name, &v.get(name).unwrap().to_string());
    }
    q.s("START_TARGET", &hx(&p.start_target));
    q.s("POW_LIMIT", &hx(&p.pow_limit));
    q.s("ADMIN_PK", &hx(&p.admin_pk));
    q.s("DEV_ADDR", &hx(&p.dev_addr));
    let fs = write_state(&p, &p.first_state(), p.genesis_height).unwrap();
    let mut out = serde_like::Obj::default();
    out.s("params_hash", &hx(&p.params_hash));
    out.s("first_state_root", &hx(&p.genesis_state_root()));
    out.s("first_block", &hx(&p.genesis_header()));
    out.s("chain_id", &hx(&p.chain_id()));
    let net = format!(
        "{{\"name\":\"audit\",\"note\":\"audit random walk net\",\"net_id\":\"{}\",\"params\":{},\"genesis_height\":\"{}\",\"genesis_time\":\"{}\",\"version_schedule\":[[\"0\",\"1\"]],\"first_state\":\"{}\",\"out\":{}}}\n",
        p.net_id, q.done(), p.genesis_height, p.genesis_time, hx(&fs), out.done());
    std::fs::write(root.join("nets/audit.json"), &net).unwrap();
    files.push(("nets/audit.json".into(), sha256(&net), 0));
    for seed in first..first + seeds {
        let o = run(0xA0D1_7000 ^ seed, blocks, false);
        let mut t = format!("{{\"chain\":\"audit-{seed}\",\"net\":\"audit\",\"blocks\":\"{}\",\"note\":\"random walk\"}}\n", o.history.len());
        for (i, (b, _)) in o.history.iter().enumerate() {
            let _ = writeln!(t, "{{\"h\":\"{}\",\"block\":\"{}\"}}", i + 1, hx(b));
        }
        let sf = write_state(&o.p, &o.st, o.hc.tip_height()).unwrap();
        let _ = writeln!(t, "{{\"end\":{{\"height\":\"{}\",\"tip\":\"{}\",\"state_root\":\"{}\",\"state_sha3\":\"{}\",\"work\":\"{}\"}}}}",
            o.hc.tip_height(), hx(&o.hc.tip_id()), hx(&state_root_fresh(&o.p, &o.st)),
            hx(&goose_rules::hash::sha3(&sf)), o.hc.work.to_decimal());
        let rel = format!("chains/audit-{seed}.jsonl");
        std::fs::write(root.join(&rel), &t).unwrap();
        files.push((rel, sha256(&t), 1));
        eprintln!("seed {seed}: {:?}", o.stats);
    }
    let mut m = String::from("{\"format\":\"1\",\"seeds\":[],\"files\":{");
    for (i, (f, h, n)) in files.iter().enumerate() {
        if i > 0 { m.push(','); }
        let _ = write!(m, "\"{f}\":{{\"sha256\":\"{h}\",\"vectors\":\"{n}\"}}");
    }
    let _ = writeln!(m, "}},\"reason_codes\":{{}},\"total\":\"{}\"}}", seeds);
    std::fs::write(root.join("MANIFEST.json"), m).unwrap();
}

mod serde_like {
    #[derive(Default)]
    pub struct Obj(Vec<String>);
    impl Obj {
        pub fn s(&mut self, k: &str, v: &str) { self.0.push(format!("\"{k}\":\"{v}\"")); }
        pub fn done(&self) -> String { format!("{{{}}}", self.0.join(",")) }
    }
}
