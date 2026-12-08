//! Runs the vectors of a folder (spec/vectors) against goose-rules.
//!
//!     cargo run --release -p goose-vectors --bin goose-vectors -- ../spec/vectors [--only <file>] [--results <file>] [--allow-skip]
//!
//! Prints one line for each vector that failed, `{"id","ok":false,"got"}`, then the summary line
//! `{"summary":{"failed","passed","seconds","skipped","total"}}`, exactly as chain3/vecgen/run.py does
//! (spec/vectors/README.md, "What a runner does first"). Exits 0 only if nothing failed.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use goose_rules::block::{apply_block_ex, ParentIs};
use goose_rules::codec::{self, body_root, check_content, frame_body, to_hex, Header, Tx};
use goose_rules::difficulty::{next_target_at, HeaderChain};
use goose_rules::errors::{ApplyError, Code};
use goose_rules::hash::{address_of, h as H, is_reserved, sha3};
use goose_rules::offer::{self, OfferError};
use goose_rules::params::Params;
use goose_rules::pow::{meets_target_for, pow_hash_at, work_of_target};
use goose_rules::state::{ext_root, held_hash, leaf_bytes, state_root_fresh, user_bytes, Account, State, User, View};
use goose_rules::{crypto, records, statefile};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use goose_vectors::*;

fn net_out(p: &Params) -> Value {
    json!({"params_hash": hx(&p.params_hash), "first_state_root": hx(&p.genesis_state_root()),
           "first_block": hx(&p.genesis_header()), "chain_id": hx(&p.chain_id())})
}

struct Ctx {
    objs: BTreeMap<String, Value>,
    params: HashMap<String, Params>,
}

impl Ctx {
    fn params(&mut self, name: &str) -> Result<Params, String> {
        if let Some(p) = self.params.get(name) {
            return Ok(p.clone());
        }
        let o = self.objs.get(name).ok_or_else(|| format!("no network {name}"))?;
        let p = params_from_net(o)?;
        self.params.insert(name.to_string(), p.clone());
        Ok(p)
    }
}

// ---------------------------------------------------------------- chains

struct Chain {
    net: String,
    blocks: Vec<Vec<u8>>,
    end: Value,
}

/// The chains of a folder, applied block by block with the full check, remembering every state.
struct Store {
    chains: BTreeMap<String, Chain>,
    mem: HashMap<(String, String), (Vec<State>, HeaderChain)>,
}

impl Store {
    fn at(
        &mut self,
        ctx: &mut Ctx,
        net: &str,
        chain: Option<&str>,
        height: u64,
    ) -> Result<(State, HeaderChain), String> {
        let p = ctx.params(net)?;
        let Some(chain) = chain else {
            return Ok((p.first_state(), HeaderChain::new(&p)));
        };
        let key = (net.to_string(), chain.to_string());
        let blocks = &self
            .chains
            .get(chain)
            .ok_or_else(|| format!("no chain {chain}"))?
            .blocks;
        let mem = self
            .mem
            .entry(key)
            .or_insert_with(|| (vec![p.first_state()], HeaderChain::new(&p)));
        let want = height
            .checked_sub(p.genesis_height)
            .ok_or("height below the first block")? as usize;
        while mem.0.len() <= want {
            let blk = blocks
                .get(mem.0.len() - 1)
                .ok_or("the chain has no block at that height")?;
            let st = mem.0.last().unwrap();
            let a = apply_block_ex(&p, st, &mem.1, blk, ParentIs::Known, false, None)
                .map_err(|e| format!("a block of the chain does not apply: {e}"))?;
            // 03 §5: the invariants after every block (the reference's generator checks them too)
            goose_rules::invariants::check_state(&p, &a.state, a.header.height, true)
                .and_then(|_| goose_rules::invariants::check_block(&a.trace))
                .map_err(|e| format!("an invariant of 03 §5 fails after block {}: {e}", a.header.height))?;
            mem.1.append(a.block_id, a.header.time, a.header.target);
            mem.0.push(a.state);
        }
        Ok((mem.0[want].clone(), mem.1.truncated(height)))
    }
}

// ---------------------------------------------------------------- operations

fn op_simple(ctx: &mut Ctx, op: &str, i: &Value) -> Res {
    Ok(match op {
        "hash" => json!({"hash": hx(&H(s(i, "net_id")?, s(i, "kind")?, &bytes(i, "data")?))}),
        "address" => json!({"addr": hx(&address_of(&bytes(i, "pk")?))}),
        "addr_class" => json!({"class": if is_reserved(&b32(i, "addr")?) {"reserved"} else {"plain"}}),
        "wallet_keys" => {
            let (pk, _) = crypto::wallet_keys(&b32(i, "secret")?);
            json!({"pk": hx(&pk), "addr": hx(&address_of(&pk))})
        }
        "mldsa_sign" => {
            let (_, sk) = crypto::wallet_keys(&b32(i, "secret")?);
            json!({"sig": hx(&crypto::sign(&sk, &bytes(i, "msg")?, &bytes(i, "ctx")?, &[0; 32]))})
        }
        "mldsa_verify" => {
            json!({"ok": crypto::verify(&bytes(i, "pk")?, &bytes(i, "msg")?, &bytes(i, "ctx")?, &bytes(i, "sig")?)})
        }
        "work" => json!({"work": n(work_of_target(&big_hex(s(i, "target")?)?).to_decimal())}),
        "pow" => {
            let p = ctx.params(s(i, "net")?)?;
            let hb = bytes(i, "header")?;
            let height = match i.get("height") {
                Some(_) => num(i, "height")?,
                None => u64::from_le_bytes(hb.get(2..10).ok_or("short header")?.try_into().unwrap()),
            };
            let hash = pow_hash_at(&p, &hb, height);
            json!({"pow_hash": hx(&hash), "meets": meets_target_for(&p, &hash, &b32(i, "target")?)})
        }
        "next_target" => {
            let p = ctx.params(s(i, "net")?)?;
            let mut t = HashMap::new();
            let mut tm = HashMap::new();
            for b in list(i, "blocks")? {
                let a = b.as_array().ok_or("block")?;
                let hh = num_s(a[0].as_str().ok_or("h")?)?;
                tm.insert(hh, num_s(a[1].as_str().ok_or("time")?)?);
                t.insert(hh, big_hex(a[2].as_str().ok_or("target")?)?);
            }
            let r = next_target_at(&p, num(i, "height")?, |x| t.get(&x).copied(), |x| tm.get(&x).copied())
                .ok_or("a block the rule reads is missing")?;
            json!({"target": target_hex(&r)})
        }
        "net" => net_out(&ctx.params(s(i, "net")?)?),
        "net_same_id" => {
            let a = ctx.params(s(i, "a")?)?;
            let b = ctx.params(s(i, "b")?)?;
            json!({"same_chain_id": a.chain_id() == b.chain_id(), "same_params_hash": a.params_hash == b.params_hash,
                   "same_first_state_root": a.genesis_state_root() == b.genesis_state_root(),
                   "same_version_schedule": a.version_schedule == b.version_schedule})
        }
        "net_bad" => json!({"ok": i.get("net").map(params_from_net).map(|r| r.is_ok()).unwrap_or(false)}),
        "header" => {
            let raw = bytes(i, "bytes")?;
            // spec/vectors-xmrig: `net` names a network whose format and NET_ID are used; `net_id` alone is format 1
            let (fmt, net_id) = match i.get("net") {
                Some(_) => {
                    let p = ctx.params(s(i, "net")?)?;
                    (p.header_format, p.net_id.clone())
                }
                None => (1, s(i, "net_id")?.to_string()),
            };
            match Header::decode_for(&raw, fmt) {
                Err(_) => json!({"ok": false}),
                Ok(h) => json!({"ok": true, "block_id": hx(&H(&net_id, "block", &raw)),
                    "version": n(h.version), "height": n(h.height), "prev": hx(&h.prev), "time": n(h.time),
                    "target": hx(&h.target), "miner": hx(&h.miner), "body_root": hx(&h.body_root),
                    "state_root": hx(&h.state_root), "extranonce": n(h.extranonce), "nonce": n(h.nonce)}),
            }
        }
        "tx" | "snapshot" => {
            let p = ctx.params(s(i, "net")?)?;
            let raw = bytes(i, "bytes")?;
            let mut data = 0u32.to_le_bytes().to_vec();
            data.push(1);
            if op == "tx" {
                data.extend_from_slice(&0u32.to_le_bytes());
                data.extend_from_slice(&1u32.to_le_bytes());
                data.extend_from_slice(&raw);
            } else {
                data.extend_from_slice(&1u32.to_le_bytes());
                data.extend_from_slice(&raw);
                data.extend_from_slice(&0u32.to_le_bytes());
            }
            let Ok(body) = frame_body(1, &data) else {
                return Ok(json!({"ok": false}));
            };
            if op == "tx" {
                if body.txs.len() != 1 || body.txs[0].encode() != raw {
                    return Ok(json!({"ok": false}));
                }
                let t = &body.txs[0];
                let mut out = json!({"ok": true, "tx_hash": hx(&t.tx_hash(&p)), "txid": hx(&t.txid(&p))});
                let m = out.as_object_mut().unwrap();
                match t {
                    Tx::Send(x) => {
                        m.insert("type".into(), n("send"));
                        m.insert("from".into(), hx(&x.from));
                        m.insert("to".into(), hx(&x.to));
                        m.insert("amount".into(), n(x.amount));
                        m.insert("fee".into(), n(x.fee));
                        m.insert("nonce".into(), n(x.nonce));
                        m.insert("sig".into(), hx(&x.sig));
                        if let Some(pk) = &x.pk {
                            m.insert("pk".into(), hx(pk));
                        }
                    }
                    Tx::OracleSet(x) => {
                        m.insert("type".into(), n("oracle_set"));
                        m.insert("n".into(), n(x.n));
                        m.insert("k".into(), n(x.k));
                        m.insert("keys".into(), Value::Array(x.keys.iter().map(|k| hx(k)).collect()));
                        m.insert("sig".into(), hx(&x.sig));
                    }
                }
                out
            } else {
                if body.snapshots.len() != 1 || body.snapshots[0].encode() != raw {
                    return Ok(json!({"ok": false}));
                }
                let x = &body.snapshots[0];
                json!({"ok": true, "ver": n(x.ver), "kind": n(x.kind), "project": n(x.project),
                    "export_time": n(x.export_time), "base_height": n(x.base_height), "file_hash": hx(&x.file_hash),
                    "confirms": x.confirms.iter().map(|(u, a, h)| json!({"user_id": n(u), "addr": hx(a), "how": n(h)})).collect::<Vec<_>>(),
                    "entries": x.entries.iter().map(|(u, m, t)| json!({"user_id": n(u), "milli": n(m), "team": n(t)})).collect::<Vec<_>>(),
                    "signers": n(x.signers), "sigs": x.sigs.iter().map(|g| hx(g)).collect::<Vec<_>>()})
            }
        }
        "body" => {
            let p = ctx.params(s(i, "net")?)?;
            let raw = bytes(i, "bytes")?;
            let Ok(body) = frame_body(num(i, "version")? as u16, &raw) else {
                return Ok(json!({"ok": false, "code": "E_BODY"}));
            };
            let root = hx(&body_root(&p, &body));
            match check_content(&p, &body) {
                Err(_) => json!({"ok": false, "code": "E_CANON", "body_root": root}),
                Ok(()) => json!({"ok": true, "body_root": root}),
            }
        }
        "request" => {
            let p = ctx.params(s(i, "net")?)?;
            let Ok(r) = records::decode_request(&bytes(i, "bytes")?) else {
                return Ok(json!({"layout_ok": false}));
            };
            let (ok, agree_ok) = records::verify_request(&p, &r);
            let mut out = json!({"layout_ok": true, "ver": n(r.ver), "project": n(r.project), "user_id": n(r.user_id),
                "addr": hx(&r.addr), "made": n(r.made), "agreed": n(r.agreed), "sig_ok": ok, "agreement_ok": agree_ok});
            if i.get("current_addr").is_some() {
                out["agreement_counts"] = json!(records::agreement_counts(&r, &b32(i, "current_addr")?));
            }
            out
        }
        "keep" => {
            let p = ctx.params(s(i, "net")?)?;
            let Ok(k) = records::decode_keep(&bytes(i, "bytes")?) else {
                return Ok(json!({"layout_ok": false}));
            };
            json!({"layout_ok": true, "ver": n(k.ver), "project": n(k.project), "user_id": n(k.user_id),
                "addr": hx(&k.addr), "made": n(k.made), "sig_ok": records::verify_keep(&p, &k)})
        }
        "state_file" => {
            let p = ctx.params(s(i, "net")?)?;
            let raw = bytes(i, "bytes")?;
            let expect = match i.get("expect_root") {
                Some(_) => Some(b32(i, "expect_root")?),
                None => None,
            };
            match statefile::read_state(&p, &raw, expect.as_ref()) {
                Err(_) => json!({"ok": false}),
                Ok((st, h)) => {
                    if statefile::write_state(&p, &st, h)? != raw {
                        return Err("the state file does not write back to the same bytes".into());
                    }
                    json!({"ok": true, "height": n(h), "root": hx(&state_root_fresh(&p, &st)), "ext_root": hx(&ext_root(&p, &st.sci)),
                        "leaves": st.accounts().map(|(a, acc)| hx(&p.h("leaf", &leaf_bytes(a, acc, &held_hash(&p, &acc.held))))).collect::<Vec<_>>()})
                }
            }
        }
        "leaf" => {
            let p = ctx.params(s(i, "net")?)?;
            let a = Account {
                balance: num(i, "balance")?,
                nonce: num(i, "nonce")?,
                vesting: pairs(i, "vesting")?,
                held: pairs(i, "held")?,
                presence: list(i, "presence")?
                    .iter()
                    .map(|x| num_s(x.as_str().unwrap_or("x")))
                    .collect::<Result<_, _>>()?,
                ..Account::default()
            };
            let hh = held_hash(&p, &a.held);
            let lb = leaf_bytes(&b32(i, "addr")?, &a, &hh);
            json!({"held_hash": hx(&hh), "leaf_bytes": hx(&lb), "leaf_hash": hx(&p.h("leaf", &lb))})
        }
        "user_hash" => {
            let p = ctx.params(s(i, "net")?)?;
            let u = i.get("user").ok_or("user")?;
            let user = User::new(
                num(u, "user_id")? as u32,
                b32(u, "addr")?,
                num(u, "since")?,
                b32(u, "move_to")?,
                num(u, "move_at")?,
                num(u, "milli")?,
                num(u, "team")? as u32,
                num(u, "at")?,
                num(u, "elig")?,
                pairs(u, "booked")?,
            );
            let ub = user_bytes(&user);
            json!({"bytes": hx(&ub), "hash": hx(&p.h("sci-user", &ub))})
        }
        "hex" => match codec::from_hex(s(i, "text")?) {
            Ok(b) => json!({"ok": true, "bytes": hx(&b)}),
            Err(_) => json!({"ok": false}),
        },
        _ => return Err(format!("unknown op {op}")),
    })
}

fn op_store(ctx: &mut Ctx, store: &mut Store, op: &str, i: &Value) -> Res {
    let net = s(i, "net")?;
    let p = ctx.params(net)?;
    let chain = i.get("chain").and_then(|c| c.as_str());
    let (st, hd) = store.at(ctx, net, chain, num(i, "height")?)?;
    if op == "block" {
        let blk = bytes(i, "block")?;
        let parent = match i.get("parent").and_then(|x| x.as_str()).unwrap_or("known") {
            "pending" => ParentIs::Pending,
            "invalid" => ParentIs::Invalid,
            _ => ParentIs::Known,
        };
        let n = p.header_len();
        let bid = (blk.len() >= n).then(|| hx(&p.h("block", &blk[..n])));
        let mut expected = None;
        let mut out = match apply_block_ex(&p, &st, &hd, &blk, parent, false, Some(&mut expected)) {
            Ok(a) => {
                let sf = statefile::write_state(&p, &a.state, a.header.height)?;
                return Ok(
                    json!({"verdict": "accept", "block_id": bid, "state_root": hx(&state_root_fresh(&p, &a.state)),
                    "state_sha3": hx(&sha3(&sf))}),
                );
            }
            Err(ApplyError::Block(e)) => {
                let mut o = json!({"verdict": "reject", "code": e.code.as_str(), "outcome": e.outcome().as_str()});
                if e.code == Code::EStateRoot {
                    o["expected_root"] = hx(&expected.ok_or("no expected root")?);
                }
                o
            }
            Err(ApplyError::UnknownParent) => json!({"verdict": "unknown_parent"}),
            Err(ApplyError::PendingParent) => json!({"verdict": "pending_parent"}),
            Err(ApplyError::NodeFault(f)) => return Err(format!("node fault: {f}")),
        };
        if let Some(b) = bid {
            out["block_id"] = b;
        }
        return Ok(out);
    }
    if to_hex(&hd.tip_id()) != s(i, "tip")? {
        return Err("the block of that height of the chain is not the tip named".into());
    }
    let raw = bytes(i, "bytes")?;
    let r = if op == "offer_tx" {
        // the view starts from the state the next block reads (S' of 01 §9 at a version change)
        let next = offer::next_state(&p, &st, hd.tip_height());
        let mut view = View::new(&next);
        offer::check_tx(&p, &mut view, hd.tip_height(), &raw, false).map(|_| ())
    } else {
        offer::check_snapshot(&p, &st, hd.tip_height(), hd.tip_time(), &raw).map(|_| ())
    };
    Ok(match r {
        Ok(()) => json!({"verdict": "accept"}),
        Err(OfferError::NotAnEntry(_)) => json!({"verdict": "not_an_entry"}),
        Err(OfferError::Rejected(ApplyError::Block(e))) => json!({"verdict": "reject", "code": e.code.as_str()}),
        Err(OfferError::Rejected(e)) => return Err(e.to_string()),
    })
}

// ---------------------------------------------------------------- the run

struct Stats {
    total: u64,
    passed: u64,
    failed: u64,
    skipped: u64,
}

fn line(v: &Value) -> String {
    serde_json::to_string(v).unwrap()
}

fn read_lines(path: &Path) -> Result<Vec<Value>, String> {
    let t = fs::read_to_string(path).map_err(|e| e.to_string())?;
    t.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).map_err(|e| e.to_string()))
        .collect()
}

fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) {
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, base, out);
            } else {
                out.push(p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/"));
            }
        }
    }
}

fn sorted_files(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.to_string_lossy().ends_with(ext))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut folder = None;
    let mut only: Option<String> = None;
    let mut results: Option<String> = None;
    let mut allow_skip = false;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--only" => only = it.next(),
            "--results" => results = it.next(),
            "--allow-skip" => allow_skip = true,
            _ => folder = Some(a),
        }
    }
    let _ = allow_skip; // RandomX is built into goose-ffi: there is nothing to skip
    let folder = PathBuf::from(folder.expect("usage: goose-vectors <folder> [--only <file>] [--results <file>]"));
    let t0 = Instant::now();
    let mut out_file = results.map(|r| fs::File::create(r).expect("cannot write the results file"));
    let mut st = Stats {
        total: 0,
        passed: 0,
        failed: 0,
        skipped: 0,
    };
    let mut result = |id: &str, ok: bool, got: Value| {
        st.total += 1;
        if ok {
            st.passed += 1;
        } else {
            st.failed += 1;
        }
        let l = line(&json!({"id": id, "ok": ok, "got": got}));
        if let Some(f) = out_file.as_mut() {
            let _ = writeln!(f, "{l}");
        }
        if !ok {
            println!("{l}");
        }
    };
    // MANIFEST.json first
    match fs::read(folder.join("MANIFEST.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
    {
        None => result(
            "manifest/MANIFEST.json",
            false,
            json!({"error": "MANIFEST.json cannot be read"}),
        ),
        Some(m) => {
            let files = m["files"].as_object().cloned().unwrap_or_default();
            let total: u64 = m["total"].as_str().and_then(|x| x.parse().ok()).unwrap_or(u64::MAX);
            let mut ok_all = true;
            let mut sum = 0u64;
            for (path, e) in &files {
                let full = folder.join(path);
                let Ok(data) = fs::read(&full) else {
                    result(
                        &format!("manifest/{path}"),
                        false,
                        json!({"error": format!("listed in MANIFEST.json but missing: {path}")}),
                    );
                    ok_all = false;
                    continue;
                };
                if to_hex(&Sha256::digest(&data)) != e["sha256"].as_str().unwrap_or("") {
                    result(
                        &format!("manifest/{path}"),
                        false,
                        json!({"error": format!("sha256 differs from MANIFEST.json: {path}")}),
                    );
                    ok_all = false;
                }
                let want: u64 = e["vectors"].as_str().and_then(|x| x.parse().ok()).unwrap_or(0);
                sum += want;
                let top = path.split('/').next().unwrap_or("");
                if (top == "prim" || top == "cases") && path.ends_with(".jsonl") {
                    let have = data
                        .split(|&c| c == b'\n')
                        .filter(|l| !l.iter().all(|c| c.is_ascii_whitespace()))
                        .count() as u64;
                    if have != want {
                        result(
                            &format!("manifest/{path}"),
                            false,
                            json!({"error": format!("{path} has {have} vectors, MANIFEST.json says {want}")}),
                        );
                        ok_all = false;
                    }
                }
            }
            let mut present = Vec::new();
            walk(&folder, &folder, &mut present);
            for rel in present {
                if rel != "MANIFEST.json" && rel != "README.md" && !files.contains_key(&rel) {
                    result(
                        &format!("manifest/{rel}"),
                        false,
                        json!({"error": format!("in the folder but not in MANIFEST.json: {rel}")}),
                    );
                    ok_all = false;
                }
            }
            if sum != total {
                result(
                    "manifest/total",
                    false,
                    json!({"error": format!("the files add up to {sum} vectors, MANIFEST.json says {total}")}),
                );
                ok_all = false;
            }
            if ok_all {
                result(
                    "manifest/MANIFEST.json",
                    true,
                    json!({"files": n(files.len()), "total": n(total)}),
                );
            }
        }
    }
    let selected = |rel: &str| match &only {
        None => true,
        Some(o) => {
            rel == o
                || Path::new(rel)
                    .file_name()
                    .map(|f| f.to_string_lossy() == *o)
                    .unwrap_or(false)
        }
    };
    // networks
    let mut objs = BTreeMap::new();
    let mut bad_nets = BTreeMap::new();
    for path in sorted_files(&folder.join("nets"), ".json") {
        let name = path.file_stem().unwrap().to_string_lossy().to_string();
        match fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        {
            Some(o) if o.get("name").and_then(|x| x.as_str()).is_some() => {
                objs.insert(o["name"].as_str().unwrap().to_string(), o);
            }
            _ => {
                bad_nets.insert(name, "the network file cannot be read");
            }
        }
    }
    let mut ctx = Ctx {
        objs: objs.clone(),
        params: HashMap::new(),
    };
    // chains
    let mut chains = BTreeMap::new();
    for path in sorted_files(&folder.join("chains"), ".jsonl") {
        let name = path.file_stem().unwrap().to_string_lossy().to_string();
        let parsed = read_lines(&path).and_then(|rows| {
            let head = rows.first().ok_or("empty")?;
            let end = rows.last().ok_or("empty")?["end"].clone();
            let blocks = rows[1..rows.len() - 1]
                .iter()
                .map(|r| bytes(r, "block"))
                .collect::<Result<Vec<_>, _>>()?;
            Ok((
                s(head, "chain")?.to_string(),
                Chain {
                    net: s(head, "net")?.to_string(),
                    blocks,
                    end,
                },
            ))
        });
        match parsed {
            Ok((cname, c)) => {
                chains.insert(cname, c);
            }
            Err(e) => result(
                &format!("chain/{name}"),
                false,
                json!({"error": format!("the chain file cannot be read: {e}")}),
            ),
        }
    }
    let chain_list: Vec<(String, String, usize, Value)> = chains
        .iter()
        .map(|(k, c)| (k.clone(), c.net.clone(), c.blocks.len(), c.end.clone()))
        .collect();
    let mut store = Store {
        chains,
        mem: HashMap::new(),
    };
    for (name, why) in &bad_nets {
        result(
            &format!("net/{name}"),
            false,
            json!({"error": format!("the network file cannot be read: {why}")}),
        );
    }
    for (name, o) in &objs {
        if selected(&format!("nets/{name}.json")) {
            match ctx.params(name) {
                Err(e) => result(
                    &format!("net/{name}"),
                    false,
                    json!({"error": format!("the network does not load: {e}")}),
                ),
                Ok(p) => {
                    let got = net_out(&p);
                    let ok = got == o["out"];
                    result(&format!("net/{name}"), ok, got);
                }
            }
        }
    }
    for (name, net, nblocks, end) in &chain_list {
        if !selected(&format!("chains/{name}.jsonl")) {
            continue;
        }
        let got = (|| -> Res {
            let p = ctx.params(net)?;
            let (st, hd) = store.at(&mut ctx, net, Some(name), p.genesis_height + *nblocks as u64)?;
            let sf = statefile::write_state(&p, &st, hd.tip_height())?;
            Ok(json!({"height": n(hd.tip_height()), "tip": hx(&hd.tip_id()), "state_root": hx(&state_root_fresh(&p, &st)),
                "state_sha3": hx(&sha3(&sf)), "work": n(hd.work.to_decimal())}))
        })()
        .unwrap_or_else(|e| json!({"error": e}));
        let ok = got == *end;
        result(&format!("chain/{name}"), ok, got);
    }
    for sub in ["prim", "cases"] {
        for path in sorted_files(&folder.join(sub), ".jsonl") {
            let rel = format!("{sub}/{}", path.file_name().unwrap().to_string_lossy());
            if !selected(&rel) {
                continue;
            }
            let rows = match read_lines(&path) {
                Ok(r) => r,
                Err(e) => {
                    result(&rel, false, json!({"error": e}));
                    continue;
                }
            };
            for v in rows {
                let id = v["id"].as_str().unwrap_or("?").to_string();
                let op = v["op"].as_str().unwrap_or("");
                let i = &v["in"];
                let got = if matches!(op, "block" | "offer_tx" | "offer_snapshot") {
                    op_store(&mut ctx, &mut store, op, i)
                } else {
                    op_simple(&mut ctx, op, i)
                };
                let mut got = got.unwrap_or_else(|e| json!({"error": e}));
                if let Some(m) = got.as_object_mut() {
                    m.remove("info");
                }
                let ok = got == v["out"];
                result(&id, ok, got);
            }
        }
    }
    let mut summary = Map::new();
    summary.insert("failed".into(), n(st.failed));
    summary.insert("passed".into(), n(st.passed));
    summary.insert("seconds".into(), n(t0.elapsed().as_secs()));
    summary.insert("skipped".into(), n(st.skipped));
    summary.insert("total".into(), n(st.total));
    println!("{}", line(&json!({"summary": summary})));
    std::process::exit(if st.failed == 0 && st.total > 0 { 0 } else { 1 });
}
