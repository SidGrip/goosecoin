//! Drives the vectors of spec/vectors through the node's core (goose-node), not through the bare
//! rules: the chain files block by block with `offer_block`, every block case on its chain, every
//! `offer_tx` and `offer_snapshot` case. Ported from chain3/tests/node/vector_runner.py, with its
//! four differences from a bare-library runner (clock, sibling, invalid parent, pending parent),
//! and one more: the pending-parent cases are driven to the end here, where the Python runner still
//! lists the four at the first block as cases it cannot drive.
//!
//! A pending parent at the first block: a node always holds the first block's state, so the first
//! block is never "not fully checked" there. A case that says its block waits for such a parent
//! (`pending_parent`) is driven with the first block known instead.
//!
//! Every other block that waits for its parent is judged again once the parent arrives (the
//! parent's whole block is offered after it).
//!
//! In both, the node's verdict once the parent is known must be exactly the rules library's
//! (`apply_block_ex` with the parent known, on the parent's state: the same verdict, code and state
//! root), and that verdict must be one the waiting allows: accepted, or refused by a check that
//! needs the state (02 §6 or §7.1), never by one of 2.1 to 5.7. The verdicts are listed in the
//! summary. A case that cannot be driven at all fails.
//!
//!     cargo run --release -p goose-vectors --bin core-vectors -- ../spec/vectors

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use goose_node::core::Core;
use goose_node::limits::Limits;
use goose_node::waiting::Waiting;
use goose_rules::bigint::U512;
use goose_rules::block::{apply_block_ex, ParentIs};
use goose_rules::codec::to_hex;
use goose_rules::difficulty::HeaderChain;
use goose_rules::errors::{ApplyError, Code};
use goose_rules::hash::sha3;
use goose_rules::params::Params;
use goose_rules::state::state_root_fresh;
use goose_rules::statefile;
use goose_vectors::*;
use serde_json::{json, Map, Value};

fn read_lines(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn sorted(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == ext))
        .collect();
    v.sort();
    v
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.ends_with("-wal") || n.ends_with("-shm") {
            continue;
        }
        fs::copy(e.path(), to.join(&n)).unwrap();
    }
}

struct Runner {
    work: PathBuf,
    nets: HashMap<String, Value>,
    params: HashMap<String, (Arc<Params>, Vec<u8>)>,
    chains: HashMap<String, (Value, Vec<Vec<u8>>, Value)>,
    snaps: HashMap<(Option<String>, u64), PathBuf>,
    live: HashMap<Option<String>, (Core, PathBuf, u64)>,
    n: usize,
    counts: Map<String, Value>,
    /// The `pending_parent` cases at the first block, with the node's verdict on each.
    first_pending: Map<String, Value>,
    /// The other `pending_parent` cases, with the node's verdict once the parent arrived.
    after_parent: Map<String, Value>,
}

const FAR: u64 = u64::MAX;

/// The codes of the checks that need the state (02 §6 and §7.1): the only ones that a block whose
/// parent is not fully checked can still fail once it is.
const STATE_CODES: &[Code] = &[
    Code::ENewMembers,
    Code::ETxNonce,
    Code::ETxFunds,
    Code::ETxSig,
    Code::EAdminNonce,
    Code::EAdminSig,
    Code::ESnapTime,
    Code::ESnapSigners,
    Code::ESnapConfirm,
    Code::ESnapUser,
    Code::ESnapSig,
    Code::EStateRoot,
];

/// What the node now says of a block it holds: accepted (fully valid, with the state root after
/// it), or refused with its code.
fn node_verdict(p: &Params, core: &mut Core, bid: &[u8; 32]) -> Value {
    match core.status(bid) {
        Ok("best") | Ok("valid") => {
            let st = if core.tip.id == *bid {
                Some(core.tip.state.clone())
            } else {
                core.states.mem(bid)
            };
            match st {
                Some(st) => json!({"verdict": "accept", "state_root": to_hex(&state_root_fresh(p, &st))}),
                None => json!({"error": "no state for an accepted block"}),
            }
        }
        Ok("invalid") => {
            let rec = core.tree.get(&core.store, bid).ok().flatten();
            let c = rec.and_then(|r| r.code.clone()).unwrap_or_default();
            let outcome = Code::ALL.iter().find(|x| x.as_str() == c).map(|x| x.outcome().as_str());
            json!({"verdict": "reject", "code": c, "outcome": outcome})
        }
        Ok(s) => json!({"verdict": s}),
        Err(e) => json!({"error": e.to_string()}),
    }
}

/// The verdict, code, outcome and (when accepted) state root of a block case's answer, and
/// `not_fully_valid` when the node says so: what is compared with the rules library.
fn essentials(v: &Value) -> Value {
    let mut m = Map::new();
    for k in ["verdict", "code", "outcome", "state_root", "not_fully_valid", "error"] {
        if let Some(x) = v.get(k) {
            m.insert(k.into(), x.clone());
        }
    }
    Value::Object(m)
}

/// The rules library's verdict on `blk` with its parent known: the chain's blocks up to `height`
/// applied to the first state, then `blk` on the state after them.
fn reference(p: &Params, blocks: &[Vec<u8>], height: u64, blk: &[u8]) -> Value {
    let mut st = p.first_state();
    let mut hc = HeaderChain::new(p);
    for b in &blocks[..(height - p.genesis_height) as usize] {
        match apply_block_ex(p, &st, &hc, b, ParentIs::Known, false, None) {
            Ok(a) => {
                hc.append(a.block_id, a.header.time, a.header.target);
                st = a.state;
            }
            Err(e) => return json!({"error": format!("a block of the chain is refused: {e}")}),
        }
    }
    match apply_block_ex(p, &st, &hc, blk, ParentIs::Known, false, None) {
        Ok(a) => json!({"verdict": "accept", "state_root": to_hex(&state_root_fresh(p, &a.state))}),
        Err(ApplyError::Block(e)) => {
            json!({"verdict": "reject", "code": e.code.as_str(), "outcome": e.outcome().as_str()})
        }
        Err(e) => json!({"error": e.to_string()}),
    }
}

/// Whether a verdict on a block offered with its parent known is one that "the block waits for its
/// parent" allows: accepted, or refused by a check of 02 §6 or §7.1.
fn after_waiting(got: &Value) -> bool {
    match got["verdict"].as_str() {
        Some("accept") => got.get("not_fully_valid").is_none(),
        Some("reject") => {
            got["outcome"] == "invalid block"
                && STATE_CODES.iter().any(|c| got["code"].as_str() == Some(c.as_str()))
        }
        _ => false,
    }
}

fn bump(c: &mut Map<String, Value>, k: &str) {
    let v = c.get(k).and_then(|x| x.as_u64()).unwrap_or(0) + 1;
    c.insert(k.into(), json!(v));
}

impl Runner {
    fn new(folder: &Path, work: PathBuf) -> Runner {
        let mut nets = HashMap::new();
        for p in sorted(&folder.join("nets"), "json") {
            let o: Value = serde_json::from_str(&fs::read_to_string(p).unwrap()).unwrap();
            nets.insert(o["name"].as_str().unwrap().to_string(), o);
        }
        let mut chains = HashMap::new();
        for p in sorted(&folder.join("chains"), "jsonl") {
            let rows = read_lines(&p);
            let blocks = rows[1..rows.len() - 1]
                .iter()
                .map(|r| unhex(r["block"].as_str().unwrap()).unwrap())
                .collect();
            chains.insert(
                rows[0]["chain"].as_str().unwrap().to_string(),
                (rows[0].clone(), blocks, rows[rows.len() - 1]["end"].clone()),
            );
        }
        Runner {
            work,
            nets,
            params: HashMap::new(),
            chains,
            snaps: HashMap::new(),
            live: HashMap::new(),
            n: 0,
            counts: Map::new(),
            first_pending: Map::new(),
            after_parent: Map::new(),
        }
    }

    fn params(&mut self, net: &str) -> (Arc<Params>, Vec<u8>) {
        if !self.params.contains_key(net) {
            let o = &self.nets[net];
            let p = Arc::new(params_from_net(o).unwrap());
            let fs = unhex(o["first_state"].as_str().unwrap()).unwrap();
            self.params.insert(net.into(), (p, fs));
        }
        self.params[net].clone()
    }

    fn open(&mut self, net: &str, d: &Path) -> Core {
        let (p, fs) = self.params(net);
        Core::open(p, d, Some(&fs), &[], U512::ZERO, Limits::default()).unwrap()
    }

    fn tmpdir(&mut self, tag: &str) -> PathBuf {
        self.n += 1;
        self.work.join(format!("{tag}{}", self.n))
    }

    fn run_chain(&mut self, name: &str) -> Result<(Value, Value), String> {
        let (head, blocks, end) = self.chains[name].clone();
        let net = head["net"].as_str().unwrap();
        let (p, _) = self.params(net);
        let d = self.tmpdir("chain");
        let mut core = self.open(net, &d);
        for (i, b) in blocks.iter().enumerate() {
            let r = core.offer_block(&None, b, FAR).map_err(|e| e.to_string())?;
            if r.status != "accepted" {
                return Err(format!("block {} of {name}: {} {:?}", i + 1, r.status, r.code));
            }
        }
        let t = core.tip.clone();
        let got = json!({"height": t.height.to_string(), "tip": to_hex(&t.id),
            "state_root": to_hex(&state_root_fresh(&p, &t.state)),
            "state_sha3": to_hex(&sha3(&statefile::write_state(&p, &t.state, t.height).unwrap())),
            "work": t.work.to_decimal()});
        drop(core);
        let _ = fs::remove_dir_all(&d);
        bump(&mut self.counts, "chains");
        Ok((got, end))
    }

    fn snapshot(&mut self, net: &str, chain: Option<String>, height: u64) -> PathBuf {
        let key = (chain.clone(), height);
        if let Some(s) = self.snaps.get(&key) {
            return s.clone();
        }
        let (p, _) = self.params(net);
        let blocks = chain.as_ref().map(|c| self.chains[c].1.clone()).unwrap_or_default();
        let want = height - p.genesis_height;
        let reuse = self.live.get(&chain).is_some_and(|l| l.2 <= want);
        if !reuse {
            self.live.remove(&chain);
            let d = self.tmpdir("live");
            let c = self.open(net, &d);
            self.live.insert(chain.clone(), (c, d, 0));
        }
        let (core, d, have) = self.live.get_mut(&chain).unwrap();
        while *have < want {
            let r = core.offer_block(&None, &blocks[*have as usize], FAR).unwrap();
            assert_eq!(r.status, "accepted", "{chain:?} {have}");
            *have += 1;
        }
        core.store.checkpoint().unwrap();
        let d = d.clone();
        let sd = self.tmpdir("snap");
        copy_dir(&d, &sd);
        self.snaps.insert(key, sd.clone());
        sd
    }

    fn copy_open(&mut self, net: &str, snap: &Path) -> (Core, PathBuf) {
        let d = self.tmpdir("case");
        copy_dir(snap, &d);
        (self.open(net, &d), d)
    }

    fn block_case(&mut self, v: &Value, shared: &mut HashMap<PathBuf, (Core, PathBuf)>) -> Value {
        let (i, out) = (&v["in"], &v["out"]);
        let net = i["net"].as_str().unwrap().to_string();
        let chain = i.get("chain").and_then(|c| c.as_str()).map(String::from);
        let height: u64 = i["height"].as_str().unwrap().parse().unwrap();
        let (p, _) = self.params(&net);
        let blk = unhex(i["block"].as_str().unwrap()).unwrap();
        let mut parent = i.get("parent").and_then(|x| x.as_str()).unwrap_or("known").to_string();
        let blocks = chain.as_ref().map(|c| self.chains[c].1.clone()).unwrap_or_default();
        let mut ids: HashMap<[u8; 32], u64> = HashMap::new();
        ids.insert(p.chain_id(), p.genesis_height);
        for b in &blocks {
            ids.insert(
                p.h("block", &b[..194]),
                u64::from_le_bytes(b[2..10].try_into().unwrap()),
            );
        }
        let mut at = height;
        if blk.len() >= 74 {
            let prev: [u8; 32] = blk[42..74].try_into().unwrap();
            if parent == "known" && ids.get(&prev).is_some_and(|h| *h < height) {
                at = ids[&prev];
                bump(&mut self.counts, "sibling");
            }
        }
        // the first block is the one block a node always holds a state for: it cannot be pending
        let mut waits_for_first = false;
        if parent == "pending" && height == p.genesis_height {
            waits_for_first = out["verdict"] == "pending_parent";
            parent = "known".into();
            bump(
                &mut self.counts,
                "pending at the first block, driven with a known parent",
            );
        }
        if parent == "pending" {
            at = height - 1;
            bump(&mut self.counts, "pending parent");
        }
        let snap = self.snapshot(&net, chain.clone(), at);
        let needs_copy = out["verdict"] == "accept" || parent != "known" || waits_for_first;
        let mut own: Option<(Core, PathBuf)> = None;
        if needs_copy {
            own = Some(self.copy_open(&net, &snap));
        } else if !shared.contains_key(&snap) {
            let c = self.copy_open(&net, &snap);
            shared.insert(snap.clone(), c);
        }
        let core: &mut Core = match own.as_mut() {
            Some((c, _)) => c,
            None => &mut shared.get_mut(&snap).unwrap().0,
        };
        let tip_before = core.tip.id;
        let mut now = if blk.len() >= 50 {
            u64::from_le_bytes(blk[42..50].try_into().unwrap())
        } else {
            0
        };
        for b in &blocks {
            now = now.max(u64::from_le_bytes(b[42..50].try_into().unwrap()));
        }
        if parent == "pending" {
            let hb = blocks[(height - p.genesis_height - 1) as usize][..194].to_vec();
            let r = core.offer_headers(&None, &[hb], now).unwrap();
            assert_eq!(r.status, "accepted");
        } else if parent == "invalid" {
            bump(&mut self.counts, "invalid parent");
            let rec = core.tree.get(&core.store, &core.tip.id).unwrap().unwrap();
            core.mark_invalid(&rec, "E_STATE_ROOT", "E_PARENT").unwrap();
        }
        let r = match core.offer_block(&None, &blk, now) {
            Ok(r) => r,
            Err(e) => return json!({"error": e.to_string()}),
        };
        let mut got = Map::new();
        let bid = if blk.len() >= 194 {
            Some(p.h("block", &blk[..194]))
        } else {
            None
        };
        match r.status {
            "accepted" => {
                let bid = r.id.unwrap();
                got.insert("verdict".into(), json!("accept"));
                got.insert("block_id".into(), json!(to_hex(&bid)));
                let st = if core.tip.id == bid {
                    Some(core.tip.state.clone())
                } else {
                    core.states.mem(&bid)
                };
                let st = st.unwrap();
                got.insert("state_root".into(), json!(to_hex(&state_root_fresh(&p, &st))));
                let h = u64::from_le_bytes(blk[2..10].try_into().unwrap());
                got.insert(
                    "state_sha3".into(),
                    json!(to_hex(&sha3(&statefile::write_state(&p, &st, h).unwrap()))),
                );
                let s = core.status(&bid).unwrap();
                if s != "best" && s != "valid" {
                    got.insert("not_fully_valid".into(), json!(s));
                }
            }
            "unknown_parent" | "pending_parent" => {
                got.insert("verdict".into(), json!(r.status));
                got.insert("block_id".into(), json!(to_hex(&bid.unwrap())));
            }
            st => {
                got.insert("verdict".into(), json!("reject"));
                got.insert("code".into(), json!(r.code));
                let outcome = if st == "invalid_known" {
                    let c = r.code.clone().unwrap_or_default();
                    Code::ALL
                        .iter()
                        .find(|x| x.as_str() == c)
                        .map(|x| x.outcome().as_str())
                        .unwrap_or("?")
                        .to_string()
                } else {
                    match st {
                        "invalid_header" => "invalid header",
                        "wrong_body" => "wrong body",
                        "invalid_block" => "invalid block",
                        "not_a_block" => "not a block",
                        x => x,
                    }
                    .to_string()
                };
                got.insert("outcome".into(), json!(outcome));
                if st != "not_a_block" {
                    got.insert("block_id".into(), json!(to_hex(&bid.unwrap())));
                }
                if let Some(e) = out.get("expected_root") {
                    got.insert("expected_root".into(), e.clone());
                }
                if st == "invalid_block" && core.tip.id != tip_before {
                    got.insert("tip_moved".into(), json!(true));
                }
            }
        }
        if out["verdict"] != "accept" && core.tip.id != tip_before && parent == "known" && !waits_for_first {
            got.insert("tip_moved".into(), json!(true));
        }
        // a block that waits for its parent is judged again once the parent arrives
        let mut after: Option<(Value, Value)> = None;
        if parent == "pending" && r.status == "pending_parent" {
            let pblk = &blocks[(height - p.genesis_height - 1) as usize];
            let pr = core.offer_block(&None, pblk, now);
            let a = match pr {
                Ok(pr) if pr.status == "accepted" => node_verdict(&p, core, &bid.unwrap()),
                Ok(pr) => json!({"error": format!("the parent was not accepted: {} {:?}", pr.status, pr.code)}),
                Err(e) => json!({"error": e.to_string()}),
            };
            bump(&mut self.counts, "pending parent, judged again once the parent arrived");
            let want = reference(&p, &blocks, height, &blk);
            self.after_parent
                .insert(v["id"].as_str().unwrap().into(), json!({"node": a, "rules": want}));
            after = Some((a, want));
        }
        if let Some((c, d)) = own {
            drop(c);
            let _ = fs::remove_dir_all(d);
        }
        bump(&mut self.counts, "cases");
        let got = Value::Object(got);
        if let Some((a, want)) = after {
            if essentials(&a) != want || !after_waiting(&want) {
                return json!({"got": got, "after the parent arrived": a, "rules": want});
            }
        }
        if waits_for_first {
            // the block waits for a first block that a node always holds: what the node says with
            // the parent known must be the rules library's verdict, one that the waiting allows,
            // and the block id must match
            let want = reference(&p, &blocks, height, &blk);
            let id = v["id"].as_str().unwrap().to_string();
            self.first_pending.insert(id, json!({"node": got, "rules": want}));
            if essentials(&got) == want && after_waiting(&want) && got["block_id"] == out["block_id"] {
                return out.clone();
            }
            return json!({"driven with the first block known": got, "rules": want});
        }
        got
    }

    fn offer_case(&mut self, v: &Value, shared: &mut HashMap<PathBuf, Core>) -> Value {
        let i = &v["in"];
        let net = i["net"].as_str().unwrap().to_string();
        let chain = i.get("chain").and_then(|c| c.as_str()).map(String::from);
        let snap = self.snapshot(&net, chain, i["height"].as_str().unwrap().parse().unwrap());
        if !shared.contains_key(&snap) {
            let (c, _) = self.copy_open(&net, &snap);
            shared.insert(snap.clone(), c);
        }
        let core = shared.get_mut(&snap).unwrap();
        assert_eq!(to_hex(&core.tip.id), i["tip"].as_str().unwrap());
        core.waiting = Waiting::new();
        self.n += 1;
        let now = core.tip.time + if v["op"] == "offer_tx" { 1 } else { 0 };
        let raw = unhex(i["bytes"].as_str().unwrap()).unwrap();
        let peer = Some(format!("vector{}", self.n));
        let r = if v["op"] == "offer_tx" {
            core.offer_tx(&peer, &raw, now)
        } else {
            core.offer_snapshot(&peer, &raw, now)
        };
        let r = match r {
            Ok(r) => r,
            Err(e) => return json!({"error": e.to_string()}),
        };
        bump(&mut self.counts, "offer cases");
        match r.status {
            "accepted" => json!({"verdict": "accept"}),
            "malformed" => json!({"verdict": "not_an_entry"}),
            "rejected" => json!({"verdict": "reject", "code": r.code}),
            s => json!({"verdict": format!("{s} {}", r.code.unwrap_or_else(|| "None".into()))}),
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let folder = PathBuf::from(args.get(1).map(String::as_str).unwrap_or("../spec/vectors"));
    let work = std::env::temp_dir().join(format!("goose-core-vectors-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).unwrap();
    let t0 = Instant::now();
    let mut r = Runner::new(&folder, work.clone());
    let mut failed = 0usize;
    let mut total = 0usize;
    // chains
    let mut names: Vec<String> = r.chains.keys().cloned().collect();
    names.sort();
    for name in names {
        if r.chains[&name].0["net"] == "rehearsal" {
            continue;
        }
        total += 1;
        match r.run_chain(&name) {
            Ok((got, end)) if got == end => {}
            Ok((got, end)) => {
                failed += 1;
                println!("{}", json!({"chain": name, "ok": false, "got": got, "want": end}));
            }
            Err(e) => {
                failed += 1;
                println!("{}", json!({"chain": name, "ok": false, "error": e}));
            }
        }
    }
    // block cases, by chain and height
    let mut items = Vec::new();
    let mut offers = Vec::new();
    for p in sorted(&folder.join("cases"), "jsonl") {
        for v in read_lines(&p) {
            match v["op"].as_str() {
                Some("block") => items.push(v),
                Some("offer_tx") | Some("offer_snapshot") => offers.push(v),
                _ => {}
            }
        }
    }
    items.sort_by_key(|v| {
        (
            v["in"]
                .get("chain")
                .and_then(|c| c.as_str())
                .unwrap_or("None")
                .to_string(),
            v["in"]["height"].as_str().unwrap().parse::<u64>().unwrap(),
        )
    });
    let mut shared = HashMap::new();
    let mut nblock = 0;
    for v in &items {
        let got = r.block_case(v, &mut shared);
        total += 1;
        nblock += 1;
        if got != v["out"] {
            failed += 1;
            println!("{}", json!({"id": v["id"], "ok": false, "got": got, "want": v["out"]}));
        }
    }
    drop(shared);
    let mut shared2 = HashMap::new();
    let mut noffer = 0;
    for v in &offers {
        let got = r.offer_case(v, &mut shared2);
        total += 1;
        noffer += 1;
        if got != v["out"] {
            failed += 1;
            println!("{}", json!({"id": v["id"], "ok": false, "got": got, "want": v["out"]}));
        }
    }
    drop(shared2);
    r.live.clear();
    let _ = fs::remove_dir_all(&work);
    println!(
        "{}",
        json!({"summary": {"total": total, "failed": failed, "block_cases": nblock, "offer_cases": noffer,
            "pending_parent_at_the_first_block": r.first_pending,
            "pending_parent_after_the_parent_arrived": r.after_parent, "counts": r.counts, "seconds": t0.elapsed().as_secs()}})
    );
    std::process::exit(if failed == 0 { 0 } else { 1 });
}
