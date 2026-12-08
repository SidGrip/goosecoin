//! The vectors of spec 08a §11 (a second science project), written by the Rust rules library.
//!
//!     cargo run --release -p goose-vectors --bin gen-two-projects -- <out folder> [--report <file>]
//!
//! The Python reference has no 08a, so these vectors live in their own folder (spec/vectors-2proj)
//! and the vectors of spec/vectors stay as the reference wrote them. The generator states the
//! verdict it expects for every block it writes and stops if the rules give another one. `--report`
//! writes what a hand check needs (the states before the payout days and what step A planned), for
//! node/tools/check_two_projects.py, which works the parameter hash, the first block and the payouts
//! out again from the spec text alone.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use goose_rules::bigint::U512;
use goose_rules::block::{apply_block_ex, step_a, template_state, ParentIs};
use goose_rules::codec::{body_root, Body, Header, Snapshot, Tx};
use goose_rules::crypto;
use goose_rules::difficulty::HeaderChain;
use goose_rules::errors::ApplyError;
use goose_rules::hash::{address_of, sha3, Addr};
use goose_rules::params::{Params, Values, HASHED_U64, ORACLE_SECRETS};
use goose_rules::pow::{meets_target, pow_hash};
use goose_rules::state::{state_root, state_root_fresh, State};
use goose_rules::statefile;
use goose_vectors::{hx, n};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const KESSLER: u8 = 1;
const ASTEROIDS: u8 = 2;
const T0: u64 = 1_800_000_000;
const ASKED: u8 = 0;
const AGREED: u8 = 1;

fn addr(i: u8) -> Addr {
    let mut s = [0u8; 32];
    s[0] = 0x2a;
    s[31] = i;
    address_of(&crypto::wallet_keys(&s).0)
}

/// The values of a short test network: 4-block payout days, an 8-block window, 6-block rebinds,
/// one payout spread over 1 day (so a payout pays the whole goose pool and science vault).
fn values(projects: &[(u64, u64)], min_accounts: u64, spread_days: u64) -> Values {
    let mut v = Values::network("goosecoin-3-test").unwrap();
    v.day_blocks = 4;
    v.window_days = 2;
    v.rebind_blocks = 6;
    v.snap_age_blocks = 12;
    v.spread_days = spread_days;
    v.min_accounts = min_accounts;
    v.hold_blocks = 30;
    v.vault_drip_blocks = 20;
    v.retarget_window = 6;
    v.oracle_delay_blocks = 20;
    let lim = U512::pow2(252).sub(&U512::from_u64(1));
    v.start_target = lim;
    v.pow_limit = lim;
    v.sci_projects = projects.to_vec();
    v
}

struct Net {
    name: &'static str,
    note: &'static str,
    p: Params,
}

fn net_json(net: &Net) -> Value {
    let p = &net.p;
    let v = &p.values;
    let mut q = Map::new();
    for name in HASHED_U64.iter().chain(["POW_ALGO"].iter()) {
        q.insert(name.to_string(), n(v.get(name).unwrap()));
    }
    q.insert("START_TARGET".into(), hx(&p.start_target));
    q.insert("POW_LIMIT".into(), hx(&p.pow_limit));
    q.insert("ADMIN_PK".into(), hx(&p.admin_pk));
    q.insert("DEV_ADDR".into(), hx(&p.dev_addr));
    q.insert(
        "SCI_PROJECTS".into(),
        json!(p.sci_projects.iter().map(|&(id, team)| json!({"id": n(id), "team": n(team)})).collect::<Vec<_>>()),
    );
    let fs = statefile::write_state(p, &p.first_state(), p.genesis_height).unwrap();
    json!({
        "name": net.name, "note": net.note, "net_id": p.net_id, "params": q,
        "genesis_height": n(p.genesis_height), "genesis_time": n(p.genesis_time),
        "version_schedule": p.version_schedule.iter().map(|&(a, b)| json!([n(a), n(b)])).collect::<Vec<_>>(),
        "first_state": hx(&fs),
        "out": {"params_hash": hx(&p.params_hash), "first_state_root": hx(&p.genesis_state_root()),
                "first_block": hx(&p.genesis_header()), "chain_id": hx(&p.chain_id())},
    })
}

/// A snapshot signed by the first two public oracle keys (positions 0 and 1 of the set).
fn snap(
    p: &Params,
    project: u8,
    export_time: u64,
    base_height: u64,
    confirms: Vec<(u32, Addr, u8)>,
    entries: Vec<(u32, u64, u32)>,
) -> Snapshot {
    let mut sn = Snapshot {
        ver: 1,
        kind: 1,
        project,
        export_time,
        base_height,
        file_hash: sha3(format!("user.gz of project {project} at {export_time}").as_bytes()),
        confirms,
        entries,
        signers: 0b011,
        sigs: Vec::new(),
    };
    let keys = &p.oracle_keys;
    let mut msg = p.chain_id().to_vec();
    msg.extend_from_slice(&sn.core());
    for pos in [0usize, 1] {
        let sk = ORACLE_SECRETS
            .iter()
            .map(crypto::wallet_keys)
            .find(|(pk, _)| pk[..] == keys[pos][..])
            .expect("a public oracle key")
            .1;
        sn.sigs.push(crypto::sign(&sk, &msg, &p.ctx_snap, &[0; 32]));
    }
    sn
}

/// A block on (state, chain) with every member in the split, mined. The state root is the one
/// the rules give when the block applies, and zero when it does not.
fn make_block(p: &Params, st: &State, hc: &HeaderChain, miner: Addr, split: &[Addr], snaps: Vec<Snapshot>) -> Vec<u8> {
    let h = hc.tip_height() + 1;
    let mut split: Vec<(Addr, u32)> = split.iter().map(|a| (*a, 1)).collect();
    split.sort();
    let body = Body::new(split, snaps, Vec::<Tx>::new());
    let mut hdr = Header {
        version: p.version_at(h).unwrap() as u16,
        height: h,
        prev: hc.tip_id(),
        time: T0 + 30 * (h - p.genesis_height),
        target: hc.next_target(p),
        miner,
        body_root: body_root(p, &body),
        state_root: [0; 32],
        extranonce: 0,
        nonce: 0,
    };
    if let Ok(ns) = template_state(p, st, hc, &hdr, &body) {
        hdr.state_root = state_root(p, &ns);
    }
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

/// What the rules say of a block offered on (state, chain), in the form of a `block` vector's out.
fn verdict(p: &Params, st: &State, hc: &HeaderChain, blk: &[u8]) -> (Value, Option<(State, Header, [u8; 32])>) {
    let bid = hx(&p.h("block", &blk[..194]));
    match apply_block_ex(p, st, hc, blk, ParentIs::Known, false, None) {
        Ok(a) => {
            let sf = statefile::write_state(p, &a.state, a.header.height).unwrap();
            let out = json!({"verdict": "accept", "block_id": bid, "state_root": hx(&state_root_fresh(p, &a.state)),
                             "state_sha3": hx(&sha3(&sf))});
            (out, Some((a.state, a.header, a.block_id)))
        }
        Err(ApplyError::Block(e)) => (
            json!({"verdict": "reject", "code": e.code.as_str(), "outcome": e.outcome().as_str(), "block_id": bid}),
            None,
        ),
        Err(e) => panic!("unexpected outcome: {e}"),
    }
}

struct Walk {
    p: Params,
    states: Vec<State>,
    hc: HeaderChain,
    blocks: Vec<Vec<u8>>,
    report: Vec<Value>,
}

impl Walk {
    fn new(p: &Params) -> Walk {
        Walk {
            p: p.clone(),
            states: vec![p.first_state()],
            hc: HeaderChain::new(p),
            blocks: Vec::new(),
            report: Vec::new(),
        }
    }
    fn tip(&self) -> u64 {
        self.hc.tip_height()
    }
    fn state(&self) -> &State {
        self.states.last().unwrap()
    }
    /// Add a block that must be accepted.
    fn push(&mut self, miner: Addr, split: &[Addr], snaps: Vec<Snapshot>, what: &str) {
        let p = &self.p;
        let h = self.tip() + 1;
        if h.is_multiple_of(p.day_blocks) {
            self.report.push(payout_report(p, self.state(), h, what));
        }
        let blk = make_block(p, self.state(), &self.hc, miner, split, snaps);
        let (v, a) = verdict(p, self.state(), &self.hc, &blk);
        let (st, hdr, bid) = a.unwrap_or_else(|| panic!("block {h} ({what}) is refused: {v}"));
        goose_rules::invariants::check_state(p, &st, h, true).unwrap();
        self.hc.append(bid, hdr.time, hdr.target);
        self.states.push(st);
        self.blocks.push(blk);
    }
    /// A block case offered on the tip, with the verdict it must get.
    fn case(&self, chain: &str, id: &str, note: &str, blk: Vec<u8>, want: &str) -> Value {
        let (out, _) = verdict(&self.p, self.state(), &self.hc, &blk);
        let got = out["code"].as_str().unwrap_or(out["verdict"].as_str().unwrap());
        assert_eq!(got, want, "case {id}: {out}");
        json!({"id": id, "op": "block", "note": note, "out": out,
               "in": {"net": net_name(&self.p), "chain": chain, "height": n(self.tip()), "block": hx(&blk), "parent": "known"}})
    }
    fn chain_lines(&self, name: &str, note: &str) -> Vec<Value> {
        let p = &self.p;
        let mut v = vec![json!({"chain": name, "net": net_name(p), "blocks": n(self.blocks.len()), "note": note})];
        for (i, b) in self.blocks.iter().enumerate() {
            v.push(json!({"h": n(p.genesis_height + 1 + i as u64), "block": hx(b)}));
        }
        let st = self.state();
        let sf = statefile::write_state(p, st, self.tip()).unwrap();
        v.push(json!({"end": {"height": n(self.tip()), "tip": hx(&self.hc.tip_id()),
            "state_root": hx(&state_root_fresh(p, st)), "state_sha3": hx(&sha3(&sf)), "work": n(self.hc.work.to_decimal())}}));
        v
    }
}

fn net_name(p: &Params) -> &'static str {
    match (p.sci_projects.len(), p.min_accounts) {
        (1, _) => "one-project",
        (_, 1) => "two-projects",
        _ => "two-spread",
    }
}

/// For the hand check: the users of each project and the balances in S, and what step A plans.
fn payout_report(p: &Params, s: &State, h: u64, what: &str) -> Value {
    let plan = step_a(p, s, h);
    let projects: Vec<Value> = s
        .sci
        .projs
        .iter()
        .map(|(&id, pr)| {
            let users: Vec<Value> = pr
                .users()
                .map(|(_, u)| json!({"user_id": n(u.uid), "addr": hx(&u.addr), "booked": u.booked.iter().map(|&(a, b)| json!([n(a), n(b)])).collect::<Vec<_>>()}))
                .collect();
            json!({"project": n(id), "users": users})
        })
        .collect();
    let list = |l: &[(Addr, u64)]| l.iter().map(|(a, x)| json!([hx(a), n(x)])).collect::<Vec<_>>();
    json!({"h": n(h), "what": what, "pool": n(s.balance(&goose_rules::hash::POOL)),
           "vault": n(s.balance(&goose_rules::hash::VAULT)), "pile": [n(s.sci.pile.0), n(s.sci.pile.1), n(s.sci.pile.2)],
           "projects": projects, "plan": {"pool_budget": n(plan.pool_budget), "vault_budget": n(plan.vault_budget),
           "pool_list": list(&plan.pool_list), "vault_list": list(&plan.vault_list)}})
}

fn line(v: &Value) -> String {
    serde_json::to_string(v).unwrap()
}

fn write(out: &Path, rel: &str, text: &str, files: &mut BTreeMap<String, (String, u64)>, count: u64) {
    let path = out.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, text).unwrap();
    let sha = Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    files.insert(rel.to_string(), (sha, count));
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let out = PathBuf::from(args.first().expect("usage: gen-two-projects <out folder> [--report <file>]"));
    let report_path = args.iter().position(|a| a == "--report").map(|i| PathBuf::from(&args[i + 1]));

    let two = Net {
        name: "two-projects",
        note: "08a: Kessler@Home (1, 79) first and Asteroids@home (2, 5248) as the fallback; short days for the payout cases",
        p: Params::new(values(&[(1, 79), (2, 5248)], 1, 1)).unwrap(),
    };
    let one = Net {
        name: "one-project",
        note: "08a: the same short network with one project, (1, 79): a project 2 snapshot is E_CANON",
        p: Params::new(values(&[(1, 79)], 1, 1)).unwrap(),
    };
    let spread = Net {
        name: "two-spread",
        note: "08a: the two projects with MIN_ACCOUNTS 2 and the first payout spread over 3 payout days (08 §6.1)",
        p: Params::new(values(&[(1, 79), (2, 5248)], 2, 3)).unwrap(),
    };
    let p = two.p.clone();
    let (a, b, c, d) = (addr(1), addr(2), addr(3), addr(4));
    let all = [a, b, c, d];
    let mut cases = Vec::new();
    let mut w = Walk::new(&p);
    let mut payouts = Vec::new();

    // §11 item 2: a project 3 snapshot on a two-project network, at the first block
    cases.push(w.case(
        "two-main",
        "block/two/E_CANON/project-3",
        "08a §3: a snapshot whose project is not in SCI_PROJECTS fails its content (E_CANON)",
        make_block(&p, w.state(), &w.hc, a, &all, vec![snap(&p, 3, T0 + 1, 0, vec![(301, a, ASKED)], vec![])]),
        "E_CANON",
    ));
    // h1: Kessler links users 101 (address A) and 102 (B)
    w.push(a, &all, vec![snap(&p, KESSLER, T0 + 20, 0, vec![(101, a, ASKED), (102, b, ASKED)],
        vec![(101, 1_000, 79), (102, 1_000, 79)])], "Kessler links 101 to A and 102 to B");
    // §11 item 4: a second Kessler user for address A
    cases.push(w.case(
        "two-main",
        "block/two/E_SNAP_CONFIRM/second-user-same-project",
        "08a §4, §5 e: an address is paid by at most one user of each project: a confirm that gives A a second Kessler user fails",
        make_block(&p, w.state(), &w.hc, a, &all, vec![snap(&p, KESSLER, T0 + 40, 1, vec![(103, a, ASKED)], vec![])]),
        "E_SNAP_CONFIRM",
    ));
    // §11 items 3 and 4: an Asteroids snapshot whose export_time is below Kessler's last_export passes,
    // and links A, already a Kessler address, to an Asteroids user
    let ast1 = snap(&p, ASTEROIDS, T0 + 10, 1, vec![(201, a, ASKED), (202, c, ASKED)],
        vec![(201, 1_000, 5248), (202, 1_000, 5248)]);
    cases.push(w.case(
        "two-main",
        "block/two/accept/asteroids-export-below-kessler",
        "08a §5 c: export_time rises per project: a project 2 snapshot below project 1's last_export passes; it links A (a Kessler address) to Asteroids user 201",
        make_block(&p, w.state(), &w.hc, b, &all, vec![ast1.clone()]),
        "accept",
    ));
    // h2: that snapshot
    w.push(b, &all, vec![ast1], "Asteroids links 201 to A and 202 to C, export_time below Kessler's");
    cases.push(w.case(
        "two-main",
        "block/two/E_SNAP_TIME/asteroids-export-not-above-its-own",
        "08a §5 c: a project 2 snapshot at project 2's own last_export fails (E_SNAP_TIME)",
        make_block(&p, w.state(), &w.hc, c, &all, vec![snap(&p, ASTEROIDS, T0 + 10, 2, vec![], vec![(202, 5_000, 5248)])]),
        "E_SNAP_TIME",
    ));
    cases.push(w.case(
        "two-main",
        "block/two/E_SNAP_USER/kessler-entry-for-asteroids-user",
        "08a §5 f: an entry names a user of the snapshot's project: Asteroids user 202 is no Kessler user",
        make_block(&p, w.state(), &w.hc, c, &all, vec![snap(&p, KESSLER, T0 + 60, 2, vec![], vec![(202, 5_000, 79)])]),
        "E_SNAP_USER",
    ));
    // h3: Kessler credit rises (A: +500,000, B: +300,000); A is booked for user 101
    w.push(c, &all, vec![snap(&p, KESSLER, T0 + 80, 2, vec![], vec![(101, 501_000, 79), (102, 301_000, 79)])],
        "Kessler credit rises");
    // h4: payout day, only Kessler has gains
    w.push(d, &all, vec![], "payout day: Kessler has gains, Asteroids none");
    payouts.push(4);
    // h5: Asteroids credit rises (A: +400,000, C: +200,000); A, a member, is booked for user 201 too
    w.push(a, &all, vec![snap(&p, ASTEROIDS, T0 + 100, 4, vec![], vec![(201, 401_000, 5248), (202, 201_000, 5248)])],
        "Asteroids credit rises; member A books Asteroids user 201");
    let s5 = w.state();
    let u101 = s5.sci.proj(KESSLER).user(101).unwrap();
    let u201 = s5.sci.proj(ASTEROIDS).user(201).unwrap();
    assert_eq!((u101.addr, u201.addr), (a, a));
    assert_eq!(u201.booked.last().unwrap(), &(5, 400_000), "§11 item 5: A books its Asteroids user");
    w.push(b, &all, vec![], "an empty block");
    w.push(c, &all, vec![], "an empty block");
    // h8: payout day: both projects have gains: all to Kessler; A is paid only its Kessler gain
    w.push(d, &all, vec![], "payout day: both projects have gains, Kessler is paid");
    payouts.push(8);
    // h9: §11 item 7: Asteroids user 201 moves from A to D (agreed); A stays Kessler user 101's address
    w.push(a, &all, vec![snap(&p, ASTEROIDS, T0 + 200, 8, vec![(201, d, AGREED)], vec![])],
        "Asteroids user 201 moves from A to D; A stays linked to Kessler user 101");
    let s9 = w.state();
    assert_eq!(s9.sci.proj(ASTEROIDS).user(201).unwrap().addr, d);
    assert_eq!(s9.sci.proj(KESSLER).user(101).unwrap().addr, a);
    w.push(b, &all, vec![], "an empty block");
    w.push(c, &all, vec![], "an empty block");
    // h12: §11 item 8: Kessler's last rise (h3) is out of the window: Asteroids is paid, 201's share to D
    w.push(d, &all, vec![], "payout day: Kessler is dry, Asteroids is paid");
    payouts.push(12);
    for _ in 13..16 {
        w.push(b, &all, vec![], "an empty block");
    }
    // h16: no project has gains: nothing is paid, the pile waits
    w.push(d, &all, vec![], "payout day: no project has gains");
    payouts.push(16);
    // h17: new Kessler credit for user 101 (+300,000)
    w.push(a, &all, vec![snap(&p, KESSLER, T0 + 500, 16, vec![], vec![(101, 801_000, 79)])], "new Kessler credit");
    for _ in 18..20 {
        w.push(b, &all, vec![], "an empty block");
    }
    // h20: Kessler has gains again and is paid first again
    w.push(d, &all, vec![], "payout day: Kessler has gains again and is paid");
    payouts.push(20);
    cases.push(w.case(
        "two-main",
        "block/two/E_SNAP_TIME/kessler-export-not-above-its-own",
        "08a §5 c: a project 1 snapshot at project 1's own last_export fails, though project 2's is lower",
        make_block(&p, w.state(), &w.hc, a, &all, vec![snap(&p, KESSLER, T0 + 500, 20, vec![], vec![])]),
        "E_SNAP_TIME",
    ));

    // the one-project network: a project 2 snapshot is E_CANON
    let w1 = Walk::new(&one.p);
    let one_case = w1.case(
        "one-empty",
        "block/one/E_CANON/project-2",
        "08a §3: on a network whose SCI_PROJECTS holds only project 1, a project 2 snapshot is E_CANON",
        make_block(&one.p, w1.state(), &w1.hc, a, &all, vec![snap(&one.p, ASTEROIDS, T0 + 1, 0, vec![], vec![])]),
        "E_CANON",
    );
    cases.insert(0, one_case);

    // two-spread: MIN_ACCOUNTS 2 decides which project is dry, and the 08 §6.1 spread runs across a
    // switch from Asteroids to Kessler
    let ps = spread.p.clone();
    let mut ws = Walk::new(&ps);
    let mut spread_payouts = Vec::new();
    // h1, h2: Kessler links 101 (A) and 102 (B); Asteroids links 201 (C) and 202 (D)
    ws.push(a, &all, vec![snap(&ps, KESSLER, T0 + 20, 0, vec![(101, a, ASKED), (102, b, ASKED)],
        vec![(101, 1_000, 79), (102, 1_000, 79)])], "Kessler links 101 to A and 102 to B");
    ws.push(b, &all, vec![snap(&ps, ASTEROIDS, T0 + 30, 1, vec![(201, c, ASKED), (202, d, ASKED)],
        vec![(201, 1_000, 5248), (202, 1_000, 5248)])], "Asteroids links 201 to C and 202 to D");
    // h3: only Kessler user 101 earns: one gain, below MIN_ACCOUNTS 2
    ws.push(c, &all, vec![snap(&ps, KESSLER, T0 + 80, 2, vec![], vec![(101, 501_000, 79)])], "only Kessler user 101 earns");
    // h4: payout day: Kessler has 1 gain (dry with MIN_ACCOUNTS 2), Asteroids none: nothing, the pile waits
    ws.push(d, &all, vec![], "payout day: Kessler has 1 gain, below MIN_ACCOUNTS: nothing is paid");
    spread_payouts.push(4);
    // h5: both Asteroids users earn
    ws.push(a, &all, vec![snap(&ps, ASTEROIDS, T0 + 100, 4, vec![], vec![(201, 401_000, 5248), (202, 201_000, 5248)])],
        "both Asteroids users earn");
    ws.push(b, &all, vec![], "an empty block");
    ws.push(c, &all, vec![], "an empty block");
    // h8: Kessler still 1 gain, Asteroids 2: Asteroids is paid; the first payout with gains starts the spread
    ws.push(d, &all, vec![], "payout day: Kessler dry (1 gain), Asteroids paid, the spread starts (3 days)");
    spread_payouts.push(8);
    // h9: both Kessler users earn
    ws.push(a, &all, vec![snap(&ps, KESSLER, T0 + 200, 8, vec![], vec![(101, 801_000, 79), (102, 301_000, 79)])],
        "both Kessler users earn");
    ws.push(b, &all, vec![], "an empty block");
    ws.push(c, &all, vec![], "an empty block");
    // h12, h16: Kessler has 2 gains and is paid; the spread goes on (2 then 1 days left), not started again
    ws.push(d, &all, vec![], "payout day: Kessler paid, second day of the spread");
    spread_payouts.push(12);
    for _ in 13..16 {
        ws.push(b, &all, vec![], "an empty block");
    }
    ws.push(d, &all, vec![], "payout day: Kessler paid, last day of the spread");
    spread_payouts.push(16);
    for _ in 17..20 {
        ws.push(b, &all, vec![], "an empty block");
    }
    // h20: no project has gains
    ws.push(d, &all, vec![], "payout day: no project has gains");
    spread_payouts.push(20);
    assert_eq!(ws.state().sci.pile.0, 0, "the spread is over");

    // the files
    // everything but README.md, which the generator does not write
    for sub in ["nets", "chains", "cases"] {
        let _ = fs::remove_dir_all(out.join(sub));
    }
    let mut files = BTreeMap::new();
    for net in [&one, &two, &spread] {
        let text = serde_json::to_string_pretty(&net_json(net)).unwrap() + "\n";
        write(&out, &format!("nets/{}.json", net.name), &text, &mut files, 0);
    }
    let chain_text = |lines: Vec<Value>| lines.iter().map(line).collect::<Vec<_>>().join("\n") + "\n";
    write(&out, "chains/two-main.jsonl", &chain_text(w.chain_lines("two-main",
        "08a §11 items 3 to 8: links on both projects, bookings of both, a move on project 2, and the payout days 4 (Kessler only), 8 (both, Kessler paid), 12 (Kessler dry, Asteroids paid), 16 (none), 20 (Kessler again)")),
        &mut files, 1);
    write(&out, "chains/two-spread.jsonl", &chain_text(ws.chain_lines("two-spread",
        "08a §7 with MIN_ACCOUNTS 2 and SPREAD_DAYS 3: payout days 4 (Kessler has 1 gain: nothing), 8 (Asteroids paid, the spread starts), 12 and 16 (Kessler paid, the spread goes on), 20 (none)")),
        &mut files, 1);
    write(&out, "chains/one-empty.jsonl", &chain_text(w1.chain_lines("one-empty", "the first state of one-project")), &mut files, 1);
    let case_text = cases.iter().map(line).collect::<Vec<_>>().join("\n") + "\n";
    write(&out, "cases/two-projects.jsonl", &case_text, &mut files, cases.len() as u64);
    let mut codes: BTreeMap<String, u64> = BTreeMap::new();
    for c in &cases {
        if let Some(code) = c["out"]["code"].as_str() {
            *codes.entry(code.to_string()).or_default() += 1;
        }
    }
    let total: u64 = files.values().map(|f| f.1).sum();
    let manifest = json!({
        "format": "1", "seeds": [],
        "files": files.iter().map(|(k, (sha, c))| (k.clone(), json!({"sha256": sha, "vectors": n(c)}))).collect::<Map<_, _>>(),
        "reason_codes": codes.iter().map(|(k, c)| (k.clone(), n(c))).collect::<Map<_, _>>(),
        "total": n(total),
    });
    fs::write(out.join("MANIFEST.json"), serde_json::to_string_pretty(&manifest).unwrap() + "\n").unwrap();
    if let Some(rp) = report_path {
        let rep = json!({"addrs": {"A": hx(&a), "B": hx(&b), "C": hx(&c), "D": hx(&d)},
            "chains": {"two-main": {"net": "two-projects", "payout_heights": payouts, "payouts": w.report},
                       "two-spread": {"net": "two-spread", "payout_heights": spread_payouts, "payouts": ws.report}}});
        fs::write(rp, serde_json::to_string_pretty(&rep).unwrap() + "\n").unwrap();
    }
    println!("{} vectors, {} cases, chains of {} and {} blocks", total, cases.len(), w.blocks.len(), ws.blocks.len());
}
