//! A stateful, structure-aware mutation fuzz of the block path (audit 2026-12-03, consensus lane B;
//! G-77). Ignored by a plain `cargo test`; the nightly fuzz workflow runs it for longer.
//!
//! For every block of every chain in spec/vectors/chains, against the real parent state:
//! decode the body, mutate its fields towards edge values (split, snapshot, transactions, header
//! time/miner), re-encode it, and run 02 §5 to 03 on it:
//!   mode A (sigs checked):  apply_block_ex with the body root fixed and the work skipped;
//!   mode B (sigs skipped):  compute_next_state(verify_sigs = false), which models a block whose
//!                           signers (oracle quorum, admin key, senders) signed anything;
//!                           every state it accepts must pass the invariants of 03 §5.
//! A panic, a NodeFault, or an accepted state that breaks an invariant is a finding.
//!
//!     AUDIT_SECONDS=240 AUDIT_SEED=7 cargo test --release -p goose-vectors --test stateful_fuzz -- --ignored --nocapture

use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};

use goose_rules::block::{apply_block_ex, compute_next_state, ParentIs};
use goose_rules::codec::{body_root, frame_body, Body, Header, Snapshot, Tx, HEADER_LEN};
use goose_rules::difficulty::HeaderChain;
use goose_rules::errors::ApplyError;
use goose_rules::hash::{Addr, BURN, POOL, VAULT};
use goose_rules::invariants;
use goose_rules::params::Params;
use goose_rules::state::State;
use goose_vectors::{params_from_net, unhex};
use serde_json::Value;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    fn coin(&mut self) -> bool {
        self.next() & 1 == 1
    }
}

fn pick_u64(r: &mut Rng, h: u64, p: &Params, cur: u64) -> u64 {
    let c = [
        0,
        1,
        2,
        u64::MAX,
        u64::MAX - 1,
        (1 << 63) - 1,
        1 << 63,
        p.max_supply,
        p.max_supply.wrapping_add(1),
        h,
        h.wrapping_sub(1),
        h.wrapping_add(1),
        h.wrapping_sub(p.snap_age_blocks),
        cur.wrapping_add(1),
        cur.wrapping_sub(1),
        cur.wrapping_mul(2),
        r.next(),
    ];
    c[r.below(c.len())]
}

fn pick_u32(r: &mut Rng, cur: u32) -> u32 {
    let c = [0, 1, 2, 79, 80, u32::MAX, u32::MAX - 1, cur.wrapping_add(1), cur.wrapping_sub(1), r.next() as u32];
    c[r.below(c.len())]
}

fn pick_addr(r: &mut Rng, pool: &[Addr]) -> Addr {
    let mut fixed = vec![BURN, POOL, VAULT, [0xff; 32]];
    let mut rnd = [0u8; 32];
    for b in rnd.iter_mut() {
        *b = r.next() as u8;
    }
    fixed.push(rnd);
    if !pool.is_empty() && r.below(3) > 0 {
        return pool[r.below(pool.len())];
    }
    fixed[r.below(fixed.len())]
}

/// Addresses and user ids that the state knows, so that mutations hit real records.
fn known(p: &Params, s: &State, body: &Body, hdr: &Header) -> (Vec<Addr>, Vec<u32>) {
    let mut a: Vec<Addr> = s.accounts().map(|(a, _)| *a).take(64).collect();
    let mut u = Vec::new();
    for pr in s.sci.projs.values() {
        for (id, us) in pr.users().take(64) {
            u.push(id);
            a.push(us.addr);
            if us.move_to != [0; 32] {
                a.push(us.move_to);
            }
        }
    }
    a.push(hdr.miner);
    a.push(p.dev_addr);
    a.extend(body.split.iter().map(|e| e.0));
    (a, u)
}

fn mutate(r: &mut Rng, p: &Params, s: &State, hdr: &Header, body: &Body) -> (Header, Body) {
    let (addrs, uids) = known(p, s, body, hdr);
    let h = hdr.height;
    let mut hd = hdr.clone();
    let mut split = body.split.clone();
    let mut snaps: Vec<Snapshot> = body.snapshots.clone();
    let mut txs: Vec<Tx> = body.txs.clone();
    let rounds = 1 + r.below(3);
    for _ in 0..rounds {
        match r.below(12) {
            0 => {
                // split: add, drop, change weight or address
                match r.below(4) {
                    0 => split.push((pick_addr(r, &addrs), 1 + r.below(1_000_000_000) as u32)),
                    1 if !split.is_empty() => {
                        let i = r.below(split.len());
                        split.remove(i);
                    }
                    2 if !split.is_empty() => {
                        let i = r.below(split.len());
                        split[i].1 = pick_u32(r, split[i].1).clamp(1, 1_000_000_000);
                    }
                    _ if !split.is_empty() => {
                        let i = r.below(split.len());
                        split[i].0 = pick_addr(r, &addrs);
                    }
                    _ => {}
                }
                split.sort();
                split.dedup_by(|a, b| a.0 == b.0);
            }
            1 => hd.miner = pick_addr(r, &addrs),
            2..=6 => {
                if snaps.is_empty() {
                    snaps.push(Snapshot {
                        ver: 1,
                        kind: 1,
                        project: 1,
                        export_time: s.sci.proj(1).last_export + 1,
                        base_height: h - 1,
                        file_hash: [0; 32],
                        confirms: vec![],
                        entries: vec![],
                        signers: 0,
                        sigs: vec![],
                    });
                }
                let sn = &mut snaps[0];
                match r.below(8) {
                    0 => sn.export_time = pick_u64(r, hdr.time, p, sn.export_time),
                    1 => sn.base_height = pick_u64(r, h, p, sn.base_height),
                    2 | 3 => {
                        let uid = if !uids.is_empty() && r.coin() { uids[r.below(uids.len())] } else { 1 + r.below(5000) as u32 };
                        sn.confirms.push((uid, pick_addr(r, &addrs), r.below(3) as u8));
                    }
                    4 if !sn.confirms.is_empty() => {
                        let i = r.below(sn.confirms.len());
                        sn.confirms[i].2 = r.below(3) as u8;
                        if r.coin() {
                            sn.confirms[i].1 = pick_addr(r, &addrs);
                        }
                    }
                    5 | 6 => {
                        let uid = if !uids.is_empty() && r.coin() { uids[r.below(uids.len())] } else { 1 + r.below(5000) as u32 };
                        let milli = pick_u64(r, h, p, 1_000_000) & ((1 << 63) - 1);
                        let team = if r.below(4) > 0 { 79 } else { pick_u32(r, 79) };
                        sn.entries.push((uid, milli, team));
                    }
                    _ if !sn.entries.is_empty() => {
                        let i = r.below(sn.entries.len());
                        sn.entries[i].1 = pick_u64(r, h, p, sn.entries[i].1) & ((1 << 63) - 1);
                    }
                    _ => {}
                }
                sn.confirms.sort_by_key(|c| c.0);
                sn.confirms.dedup_by(|a, b| a.0 == b.0);
                sn.entries.sort_by_key(|c| c.0);
                sn.entries.dedup_by(|a, b| a.0 == b.0);
            }
            7..=10 if !txs.is_empty() => {
                let i = r.below(txs.len());
                match &mut txs[i] {
                    Tx::Send(t) => match r.below(5) {
                        0 => t.amount = pick_u64(r, h, p, t.amount),
                        1 => t.fee = pick_u64(r, h, p, t.fee),
                        2 => t.to = pick_addr(r, &addrs),
                        3 => {
                            let dup = txs[i].clone();
                            txs.insert(i, dup);
                        }
                        _ => {
                            txs.remove(i);
                        }
                    },
                    Tx::OracleSet(o) => {
                        if r.coin() {
                            o.k = r.below(10) as u8;
                        } else {
                            o.n = pick_u64(r, h, p, o.n);
                        }
                    }
                }
            }
            _ => hd.time = pick_u64(r, hdr.time, p, hdr.time).max(1),
        }
    }
    let nb = Body::new(split, snaps, txs);
    hd.body_root = body_root(p, &nb);
    (hd, nb)
}

#[test]
#[ignore = "long: the nightly fuzz workflow runs it"]
fn stateful_fuzz() {
    let secs: u64 = std::env::var("AUDIT_SECONDS").ok().and_then(|s| s.parse().ok()).unwrap_or(60);
    let seed: u64 = std::env::var("AUDIT_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(20261203);
    eprintln!("stateful fuzz: seed {seed}, {secs} s");
    let deadline = Instant::now() + Duration::from_secs(secs);
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../spec/vectors");
    let mut files: Vec<_> = std::fs::read_dir(root.join("chains")).unwrap().flatten().map(|e| e.path()).collect();
    files.sort();
    let mut r = Rng(0x9E37_79B9_7F4A_7C15 ^ seed);
    let mut outcomes: BTreeMap<String, u64> = BTreeMap::new();
    let mut findings: Vec<String> = Vec::new();
    let (mut blocks, mut tries) = (0u64, 0u64);
    // round-robin over chains until the time is up
    let mut chains = Vec::new();
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap();
        let mut lines = text.lines();
        let head: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        let net = head["net"].as_str().unwrap().to_string();
        let nj: Value = serde_json::from_str(&std::fs::read_to_string(root.join("nets").join(format!("{net}.json"))).unwrap()).unwrap();
        let Ok(p) = params_from_net(&nj) else { continue };
        let blks: Vec<Vec<u8>> = lines
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter_map(|v| v.get("block").and_then(|b| b.as_str()).map(|b| unhex(b).unwrap()))
            .collect();
        if p.pow_algo != 2 {
            continue;
        }
        chains.push((f.file_name().unwrap().to_string_lossy().to_string(), p, blks));
    }
    assert!(!chains.is_empty(), "no RandomX-test chain with blocks in spec/vectors/chains");
    'outer: for pass in 0.. {
        for (name, p, blks) in &chains {
            let mut st = p.first_state();
            let mut hc = HeaderChain::new(p);
            for blk in blks {
                if Instant::now() > deadline {
                    break 'outer;
                }
                let hdr = Header::decode(&blk[..HEADER_LEN]).unwrap();
                let body = frame_body(hdr.version, &blk[HEADER_LEN..]).unwrap();
                let n = if pass == 0 { 6 } else { 12 };
                for _ in 0..n {
                    tries += 1;
                    let (mh, mb) = mutate(&mut r, p, &st, &hdr, &body);
                    // mode A
                    let mut bytes = mh.encode().to_vec();
                    bytes.extend_from_slice(&mb.encode());
                    let a = catch_unwind(AssertUnwindSafe(|| apply_block_ex(p, &st, &hc, &bytes, ParentIs::Known, true, None)));
                    let tag = match &a {
                        Err(_) => {
                            findings.push(format!("PANIC mode A {name} h={} block={}", mh.height, goose_rules::codec::to_hex(&bytes)));
                            "panic".to_string()
                        }
                        Ok(Ok(_)) => "A:accept".into(),
                        Ok(Err(ApplyError::Block(e))) => format!("A:{}", e.code),
                        Ok(Err(ApplyError::NodeFault(f))) => {
                            findings.push(format!("NODEFAULT mode A {name} h={}: {f}", mh.height));
                            "A:nodefault".into()
                        }
                        Ok(Err(e)) => format!("A:{e}"),
                    };
                    *outcomes.entry(tag).or_default() += 1;
                    // mode B: signatures not checked; header checks are skipped too (only 02 §5 to 03),
                    // so a reserved miner (refused by 2.3 in mode A) is left out here
                    if goose_rules::hash::is_reserved(&mh.miner) {
                        continue;
                    }
                    let b = catch_unwind(AssertUnwindSafe(|| compute_next_state(p, &st, &mh, &mb, false)));
                    let tag = match b {
                        Err(_) => {
                            findings.push(format!("PANIC mode B {name} h={} block={}", mh.height, goose_rules::codec::to_hex(&bytes)));
                            "panic".to_string()
                        }
                        Ok(Ok((ns, trace))) => {
                            let inv = catch_unwind(AssertUnwindSafe(|| {
                                invariants::check_state(p, &ns, mh.height, true).and_then(|_| invariants::check_block(&trace))
                            }));
                            match inv {
                                Ok(Ok(())) => "B:accept".into(),
                                Ok(Err(e)) => {
                                    findings.push(format!("INVARIANT mode B {name} h={}: {} block={}", mh.height, e.0, goose_rules::codec::to_hex(&bytes)));
                                    "B:invariant".into()
                                }
                                Err(_) => {
                                    findings.push(format!("PANIC in invariants mode B {name} h={}", mh.height));
                                    "panic".into()
                                }
                            }
                        }
                        Ok(Err(ApplyError::Block(e))) => format!("B:{}", e.code),
                        Ok(Err(ApplyError::NodeFault(f))) => {
                            findings.push(format!("NODEFAULT mode B {name} h={}: {f}", mh.height));
                            "B:nodefault".into()
                        }
                        Ok(Err(e)) => format!("B:{e}"),
                    };
                    *outcomes.entry(tag).or_default() += 1;
                }
                // the real block, to move on
                let a = apply_block_ex(p, &st, &hc, blk, ParentIs::Known, false, None).expect("chain block applies");
                hc.append(a.block_id, a.header.time, a.header.target);
                st = a.state;
                blocks += 1;
            }
        }
    }
    println!("chains {} blocks visited {blocks} mutated tries {tries}", chains.len());
    for (k, v) in &outcomes {
        println!("  {k:<22} {v}");
    }
    findings.sort();
    findings.dedup_by(|a, b| a.split(" block=").next() == b.split(" block=").next());
    for f in findings.iter().take(40) {
        println!("FINDING {}", &f[..f.len().min(400)]);
    }
    // a panic, a NodeFault, or an accepted state that breaks an invariant: every one is a finding
    assert!(findings.is_empty(), "{} findings (see FINDING lines above)", findings.len());
}
