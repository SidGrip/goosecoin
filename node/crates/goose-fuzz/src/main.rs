//! goose-fuzz: mutated inputs to every decoder that takes bytes from outside (a peer, a pool, a
//! wallet's file, a person's typing). Stable Rust, no extra crates: a seeded generator, a corpus of
//! the real encodings in spec/vectors, and mutations (bit flips, byte swaps, cuts, splices, large
//! length bytes). A decoder must answer Err to bad input, never panic (release builds stop on an
//! arithmetic overflow, so an overflow is found here too).
//!
//!     goose-fuzz SPEC_VECTORS_DIR [--seconds N] [--seed N]
//!
//! Exit 0: no panic. Exit 1: the first panic, with the target and the input in hex.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::time::{Duration, Instant};

use goose_rules::params::{Params, Values};
use serde_json::Value;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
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
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || s.len() < 8 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
        .collect()
}

fn collect(v: &Value, out: &mut Vec<Vec<u8>>) {
    match v {
        Value::String(s) => {
            if let Some(b) = unhex(s) {
                out.push(b);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| collect(x, out)),
        Value::Object(o) => o.values().for_each(|x| collect(x, out)),
        _ => {}
    }
}

/// Every hex string of the vectors (transactions, blocks, headers, state files, records...).
fn corpus(dir: &Path) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut files = Vec::new();
    for sub in ["cases", "prim", "chains", "nets"] {
        if let Ok(rd) = std::fs::read_dir(dir.join(sub)) {
            files.extend(rd.flatten().map(|e| e.path()));
        }
    }
    files.sort();
    for f in files {
        let Ok(t) = std::fs::read_to_string(&f) else { continue };
        if f.extension().is_some_and(|e| e == "json") {
            if let Ok(v) = serde_json::from_str::<Value>(&t) {
                collect(&v, &mut out);
            }
        } else {
            for line in t.lines() {
                if let Ok(v) = serde_json::from_str::<Value>(line) {
                    collect(&v, &mut out);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn mutate(r: &mut Rng, corpus: &[Vec<u8>], b: &mut Vec<u8>) {
    for _ in 0..1 + r.below(4) {
        let n = b.len();
        match r.below(9) {
            0 if n > 0 => {
                let i = r.below(n);
                b[i] ^= 1 << r.below(8);
            }
            1 if n > 0 => {
                let i = r.below(n);
                b[i] = r.next() as u8;
            }
            2 if n > 0 => {
                let i = r.below(n);
                b[i] = [0, 1, 0x7f, 0x80, 0xfe, 0xff][r.below(6)];
            }
            3 if n > 0 => b.truncate(r.below(n)),
            4 if n > 0 => {
                let (i, k) = (r.below(n), 1 + r.below(16.min(n)));
                b.drain(i..(i + k).min(n));
            }
            5 => {
                let i = r.below(n + 1);
                let k = 1 + r.below(16);
                let extra: Vec<u8> = (0..k).map(|_| r.next() as u8).collect();
                b.splice(i..i, extra);
            }
            6 if !corpus.is_empty() => {
                // splice in a piece of another input
                let o = &corpus[r.below(corpus.len())];
                if !o.is_empty() {
                    let (s, k) = (r.below(o.len()), 1 + r.below(64));
                    let i = r.below(n + 1);
                    b.splice(i..i, o[s..(s + k).min(o.len())].iter().copied());
                }
            }
            7 if n >= 8 => {
                // a large little-endian number where a length or count may sit
                let i = r.below(n - 7);
                let v: u64 = [u64::MAX, u32::MAX as u64, 1 << 31, 1 << 20, 65_535][r.below(5)];
                b[i..i + 8].copy_from_slice(&v.to_le_bytes());
            }
            _ if n >= 2 => {
                let (i, j) = (r.below(n), r.below(n));
                b.swap(i, j);
            }
            _ => b.push(r.next() as u8),
        }
    }
    if b.len() > 1 << 20 {
        b.truncate(1 << 20);
    }
}

type Target = (&'static str, Box<dyn Fn(&[u8])>);

fn targets(p: &'static Params) -> Vec<Target> {
    use goose_node::net::{mining, wire};
    use goose_rules::{block, codec, offer, records, statefile};
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    vec![
        (
            "offer::decode_tx",
            Box::new(|b: &[u8]| drop(offer::decode_tx(p, 100, b))),
        ),
        (
            "offer::decode_snapshot",
            Box::new(|b: &[u8]| drop(offer::decode_snapshot(p, 100, b))),
        ),
        (
            "block::decode_block",
            Box::new(|b: &[u8]| drop(block::decode_block(p, b))),
        ),
        (
            "codec::Header::decode",
            Box::new(|b: &[u8]| drop(codec::Header::decode(b))),
        ),
        (
            "codec::decode_body",
            Box::new(|b: &[u8]| drop(codec::decode_body(p, 1, b))),
        ),
        (
            "records::decode_request",
            Box::new(|b: &[u8]| drop(records::decode_request(b))),
        ),
        (
            "records::decode_keep",
            Box::new(|b: &[u8]| drop(records::decode_keep(b))),
        ),
        (
            "statefile::read_state",
            Box::new(|b: &[u8]| drop(statefile::read_state(p, b, None))),
        ),
        (
            "wire::parse_object",
            Box::new(|b: &[u8]| drop(wire::parse_object(b, 4))),
        ),
        (
            "wire::parse_query",
            Box::new(move |b: &[u8]| drop(wire::parse_query(&text(b), 4096))),
        ),
        (
            "mining::read_hello",
            Box::new(|b: &[u8]| {
                if let Ok(o) = wire::parse_object(b, 4) {
                    drop(mining::read_hello(&o));
                }
            }),
        ),
        (
            "wallet addr::decode",
            Box::new(move |b: &[u8]| {
                let _ = goose_wallet::addr::decode(&text(b));
            }),
        ),
        (
            "wallet words::from_words",
            Box::new(move |b: &[u8]| drop(goose_wallet::words::from_words(&text(b)))),
        ),
        (
            "wallet keyfile::read_head",
            Box::new(move |b: &[u8]| drop(goose_wallet::keyfile::read_head(&text(b)))),
        ),
        (
            "wallet keyfile::open (no password)",
            Box::new(move |b: &[u8]| {
                // only files without a password: Argon2's 64 MiB per try would make the run crawl
                let t = text(b);
                if !t.contains("\"protected\": true") && !t.contains("\"protected\":true") {
                    drop(goose_wallet::keyfile::open(&t, None));
                }
            }),
        ),
        (
            "update Log::parse (the release log)",
            Box::new(|b: &[u8]| {
                // the TEST root key of goose-update's vectors: lines of good.log (a seed) pass, mutations must not panic
                let keys: serde_json::Value =
                    serde_json::from_str(include_str!("../../goose-update/tests/vectors/keys.json")).unwrap();
                let root: goose_update::Key = goose_update::unhex(keys["root"].as_str().unwrap()).unwrap();
                drop(goose_update::Log::parse(b, &root, None, "goosecoin-wallet"));
            }),
        ),
        (
            "update Seen::from_json (update.json)",
            Box::new(|b: &[u8]| {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(b) {
                    drop(goose_update::Seen::from_json(&v));
                }
            }),
        ),
        (
            "update Version::parse",
            Box::new(move |b: &[u8]| {
                let _ = goose_update::Version::parse(&text(b));
            }),
        ),
    ]
}

/// Inputs that are text for a person or a JSON answer: built here, then mutated like the rest.
fn text_seeds() -> Vec<Vec<u8>> {
    let k = goose_wallet::keys::Keys::from_secret(&[7u8; 32]);
    let file = goose_wallet::keyfile::seal(&k, "goosecoin-3-test", None).unwrap();
    let kp = goose_wallet::keys::Keys::from_words(&[9u8; 32], Some("pass phrase")).unwrap();
    let file2 = goose_wallet::keyfile::seal(&kp, "goosecoin-3-test", None).unwrap();
    vec![
        file.into_bytes(),
        file2.into_bytes(),
        k.address().into_bytes(),
        k.words().as_bytes().to_vec(),
        br#"{"addr":"00","pk":"00","expiry":"1","sig":"00"}"#.to_vec(),
        r#"{"ok":true,"session":"ab.cd","until":"123","a":[1,{"b":[null,2.5e300,"x"]}]}"#
            .as_bytes()
            .to_vec(),
        b"addr=0011&amount=100&fee=1&height=5".to_vec(),
        include_bytes!("../../goose-update/tests/vectors/good.log").to_vec(),
        br#"{"log_len":3,"log_head":"00","first_seen":{"1.0.1":5}}"#.to_vec(),
    ]
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut dir = None;
    let (mut seconds, mut seed) = (60u64, 1u64);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seconds" => {
                i += 1;
                seconds = args[i].parse().expect("--seconds N");
            }
            "--seed" => {
                i += 1;
                seed = args[i].parse().expect("--seed N");
            }
            d => dir = Some(d.to_string()),
        }
        i += 1;
    }
    let dir = dir.expect("usage: goose-fuzz SPEC_VECTORS_DIR [--seconds N] [--seed N]");
    let p: &'static Params = Box::leak(Box::new(
        Params::new(Values::network("goosecoin-3-test").unwrap()).unwrap(),
    ));
    let mut corpus = corpus(Path::new(&dir));
    corpus.extend(text_seeds());
    assert!(corpus.len() > 100, "the corpus is too small: is {dir} spec/vectors?");
    std::panic::set_hook(Box::new(|_| {})); // panics are reported below, with their input
    let ts = targets(p);
    let mut r = Rng(seed.max(1).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let end = Instant::now() + Duration::from_secs(seconds);
    let mut runs = vec![0u64; ts.len()];
    let mut slowest = (Duration::ZERO, "");
    // every input of the corpus once as it is, to every target, then mutated ones until the time is up
    let mut n = 0u64;
    loop {
        let input = if (n as usize) < corpus.len() {
            corpus[n as usize].clone()
        } else {
            let mut b = corpus[r.below(corpus.len())].clone();
            mutate(&mut r, &corpus, &mut b);
            b
        };
        for (k, (name, f)) in ts.iter().enumerate() {
            let t0 = Instant::now();
            if catch_unwind(AssertUnwindSafe(|| f(&input))).is_err() {
                println!(
                    "{{\"ok\":false,\"target\":{:?},\"input\":\"{}\"}}",
                    name,
                    goose_rules::codec::to_hex(&input)
                );
                std::process::exit(1);
            }
            let d = t0.elapsed();
            if d > slowest.0 {
                slowest = (d, name);
            }
            runs[k] += 1;
        }
        n += 1;
        if n.is_multiple_of(64) && Instant::now() >= end && n as usize >= corpus.len() {
            break;
        }
    }
    let per: Vec<String> = ts
        .iter()
        .zip(&runs)
        .map(|((name, _), c)| format!("{name:?}: {c}"))
        .collect();
    println!(
        "{{\"ok\":true,\"inputs\":{n},\"corpus\":{},\"slowest_ms\":{:.1},\"slowest\":{:?},\"runs\":{{{}}}}}",
        corpus.len(),
        slowest.0.as_secs_f64() * 1000.0,
        slowest.1,
        per.join(",")
    );
}
