//! A long run of headers is checked in small jobs: the core thread is never held for the whole
//! proof-of-work check of a batch, and the answer is the one a single job would have given.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use goose_node::core::{Core, HeaderOffer, Part, POW_SLICE};
use goose_node::limits::Limits;
use goose_node::net::jobs::Class;
use goose_node::net::limits::NetLimits;
use goose_node::net::node::{Node, Options};
use goose_node::testnet::test_values;
use goose_node::{Peer, Res};
use goose_rules::bigint::U512;
use goose_rules::codec::{self, Header};
use goose_rules::difficulty::HeaderChain;
use goose_rules::params::Params;
use goose_rules::pow;

const START_TARGET: &str = "904625697166532776746648320380374280103671755200316906558262375061821325311";
const POW_LIMIT: &str = "7237005577332262213973186563042994240829374041602535252466099000494570602495";

/// Not long before the real clock, so that the running node's own clock agrees with the headers' times.
fn genesis() -> u64 {
    static G: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *G.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 200_000
    })
}
const N: usize = 3000;

fn params() -> Arc<Params> {
    let tp = vec![format!("START_TARGET={START_TARGET}"), format!("POW_LIMIT={POW_LIMIT}")];
    Arc::new(Params::new(test_values("goosecoin-3-test", &tp, Some(genesis() as i128)).unwrap()).unwrap())
}

/// The test network with RandomX and a target every hash meets, so that a batch of real RandomX
/// headers can be made in minutes. For timing only.
fn params_randomx() -> Arc<Params> {
    let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    let tp = vec![format!("START_TARGET={max}"), format!("POW_LIMIT={max}")];
    let mut v = test_values("goosecoin-3-test", &tp, Some(genesis() as i128)).unwrap();
    v.pow_algo = goose_rules::params::POW_RANDOMX;
    Arc::new(Params::new(v).unwrap())
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("goose-hostile-headers-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open(dir: &Path) -> Core {
    open_with(params(), dir)
}

fn open_with(p: Arc<Params>, dir: &Path) -> Core {
    Core::open(p, dir, None, &[], U512::ZERO, Limits::default()).unwrap()
}

/// One header with a real proof of work.
fn mined(p: &Params, version: u16, prev: [u8; 32], height: u64, time: u64, target: [u8; 32], miner: u8) -> Vec<u8> {
    let mut h = Header {
        version,
        height,
        prev,
        time,
        target,
        miner: [miner; 32],
        body_root: [0x33; 32],
        state_root: [0x44; 32],
        extranonce: 0,
        nonce: 0,
    };
    while !pow::meets_target(&pow::pow_hash(p, &h.encode()), &target) {
        h.nonce += 1;
    }
    h.encode().to_vec()
}

/// `n` headers that extend the first block, each with a real proof of work. `version` gives the
/// version of each (None: the one the rules ask for).
fn headers_v(p: &Params, n: usize, version: Option<u16>) -> Vec<Vec<u8>> {
    let mut view = HeaderChain::new(p);
    let mut prev = p.chain_id();
    let mut out = Vec::new();
    for k in 0..n {
        let target = view.next_target(p);
        let time = genesis() + 30 * (k as u64 + 1);
        let height = p.genesis_height + 1 + k as u64;
        let v = version.unwrap_or(p.version_at(height).unwrap_or(0) as u16);
        let bytes = mined(p, v, prev, height, time, target, 0x22);
        let bid = codec::block_id(p, &bytes);
        view = goose_node::tree::extended(p, &view, bid, time, target);
        prev = bid;
        out.push(bytes);
    }
    out
}

fn headers(p: &Params, n: usize) -> Vec<Vec<u8>> {
    headers_v(p, n, None)
}

/// The same header with a nonce that fails its proof of work.
fn spoil(p: &Params, hb: &[u8]) -> Vec<u8> {
    let mut h = Header::decode(hb).unwrap();
    loop {
        h.nonce = h.nonce.wrapping_add(1);
        if !pow::meets_target(&pow::pow_hash(p, &h.encode()), &h.target) {
            return h.encode().to_vec();
        }
    }
}

fn shape(r: &Res) -> String {
    format!(
        "{} {:?} {:?} pen={} relay={} want={:?} items=[{}]",
        r.status,
        r.code,
        r.id,
        r.penalty,
        r.relay,
        r.want,
        r.items.iter().map(shape).collect::<Vec<_>>().join("; ")
    )
}

/// The offer in jobs of POW_SLICE: the answer, the jobs, and the most hashes one job made.
fn in_jobs(core: &mut Core, peer: &Peer, hbs: &[Vec<u8>], now: u64) -> (Res, usize, u64) {
    let (mut jobs, mut most) = (0, 0);
    let mut st = HeaderOffer::default();
    loop {
        let before = core.pow_checks();
        let part = core.offer_headers_part(peer, hbs, now, st, POW_SLICE).unwrap();
        jobs += 1;
        most = most.max(core.pow_checks() - before);
        match part {
            Part::Done(r) => return (r, jobs, most),
            Part::More(s) => st = s,
        }
    }
}

#[test]
fn a_long_offer_is_checked_in_jobs_of_at_most_32_headers() {
    let p = params();
    let hbs = headers(&p, N);
    let now = genesis() + 30 * N as u64 + 1000;
    let peer: Peer = Some("203.0.113.7".into());
    let (da, db) = (Dir::new("a1"), Dir::new("a2"));
    let (mut a, mut b) = (open(&da.0), open(&db.0));
    let (res, jobs, most) = in_jobs(&mut a, &peer, &hbs, now);
    assert_eq!(res.status, "accepted");
    assert!(most <= 32, "one job hashed {most} headers");
    assert!(jobs >= N / 32, "{jobs} jobs for {N} headers");
    assert_eq!(a.pow_checks(), N as u64, "every header is hashed once, and no more");
    // the same offer in one call: the same answer, and the same headers held
    let one = b.offer_headers(&peer, &hbs, now).unwrap();
    assert_eq!(shape(&res), shape(&one));
    assert_eq!(
        a.missing.keys().collect::<Vec<_>>(),
        b.missing.keys().collect::<Vec<_>>()
    );
    assert_eq!(a.missing.len(), N);
}

#[test]
fn a_bad_proof_in_a_long_offer_is_answered_as_before() {
    let p = params();
    let mut hbs = headers(&p, N);
    hbs[1500] = spoil(&p, &hbs[1500]);
    let now = genesis() + 30 * N as u64 + 1000;
    let peer: Peer = Some("203.0.113.7".into());
    let (da, db) = (Dir::new("b1"), Dir::new("b2"));
    let (mut a, mut b) = (open(&da.0), open(&db.0));
    let (res, jobs, most) = in_jobs(&mut a, &peer, &hbs, now);
    assert_eq!(res.status, "invalid_header");
    assert_eq!(res.code.as_deref(), Some("E_POW"));
    assert!(res.penalty > 0);
    assert!(most <= 32, "one job hashed {most} headers");
    assert!(jobs > 1500 / 32);
    let one = b.offer_headers(&peer, &hbs, now).unwrap();
    assert_eq!(shape(&res), shape(&one));
    assert_eq!(a.missing.len(), b.missing.len());
    // asked again, the same answer
    let (again, _, _) = in_jobs(&mut a, &peer, &hbs, now);
    assert_eq!(shape(&again), shape(&b.offer_headers(&peer, &hbs, now).unwrap()));
}

fn options() -> Options {
    Options {
        host: "127.0.0.1".into(),
        port: 0,
        public: false,
        peers: vec![],
        proxies: vec![],
        allow_private: true,
        origins: vec![],
        alone: true,
        discovery: false,
        start_sync: false,
        clock_offset: 0,
    }
}

#[test]
fn a_wallet_call_is_answered_while_a_long_offer_is_checked() {
    let p = params();
    let hbs = headers(&p, N);
    let dir = Dir::new("c");
    // a call that waits behind a queue of block jobs gets its turn at once (the default is 2 s, which
    // a batch of cheap test hashes never reaches)
    let lim = NetLimits {
        starve_seconds: 0.0,
        ..NetLimits::default()
    };
    let node = Node::new(open(&dir.0), lim, options(), None).unwrap();
    node.start();
    let seen = Arc::new(Mutex::new(Vec::<u64>::new()));
    let done = Arc::new(AtomicBool::new(false));
    let wallet = {
        let (node, seen, done) = (node.clone(), seen.clone(), done.clone());
        std::thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                if let Ok(v) = node.job(Class::Reads, 10.0, |c| Ok(c.pow_checks())) {
                    seen.lock().unwrap().push(v);
                }
            }
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(100));
    let now = node.clock.now();
    let peer: Peer = Some("203.0.113.7".into());
    let res = node.offer_headers(&peer, hbs, now, 30.0, None, &|| false).unwrap();
    done.store(true, Ordering::SeqCst);
    wallet.join().unwrap();
    node.stop();
    assert_eq!(res.status, "accepted");
    let seen = seen.lock().unwrap().clone();
    // the wallet's call was answered in the middle of the offer, more than once
    let middle = seen.iter().filter(|&&v| v > 0 && v < N as u64).count();
    assert!(
        middle >= 3,
        "answered {middle} times between the jobs of the offer ({} answers in all)",
        seen.len()
    );
}

/// Mines one block on the tip at clock `now` and gives it to the core.
fn mine(core: &mut Core, now: u64) {
    let p = core.params.clone();
    let t = core.template([0x11; 32], &[], now, 0).unwrap();
    let (h, b) = (t.header.unwrap(), t.body.unwrap());
    let mut hdr = h.clone();
    hdr.extend_from_slice(&[0u8; 8]);
    let mut target = [0u8; 32];
    target.copy_from_slice(&hdr[50..82]);
    let mut nonce = 0u64;
    loop {
        hdr[186..194].copy_from_slice(&nonce.to_le_bytes());
        if pow::meets_target(&pow::pow_hash(&p, &hdr), &target) {
            break;
        }
        nonce += 1;
    }
    let mut blk = hdr;
    blk.extend_from_slice(&b);
    assert_eq!(core.offer_block(&None, &blk, now).unwrap().status, "accepted");
}

#[test]
fn a_version_check_split_over_jobs_answers_as_in_one_job() {
    let p = params();
    // every header has a version the rules do not ask for: the first fails on that alone
    let hbs = headers_v(&p, 100, Some(777));
    let now = genesis() + 30 * 100 + 1000;
    let peer: Peer = Some("203.0.113.7".into());
    let (da, db) = (Dir::new("d1"), Dir::new("d2"));
    let (mut a, mut b) = (open(&da.0), open(&db.0));
    let (res, jobs, most) = in_jobs(&mut a, &peer, &hbs, now);
    assert_eq!(res.status, "invalid_header");
    assert_eq!(res.code.as_deref(), Some("E_VERSION"));
    assert!(most <= 32, "one job hashed {most} headers");
    assert!(jobs >= 3, "{jobs} jobs");
    let one = b.offer_headers(&peer, &hbs, now).unwrap();
    assert_eq!(shape(&res), shape(&one));
    assert_eq!(a.pow_checks(), b.pow_checks());
    let alarms = |c: &Core| c.alarms().iter().map(|x| x.to_json().to_string()).collect::<Vec<_>>();
    assert_eq!(alarms(&a), alarms(&b));
}

#[test]
fn the_tip_moving_between_jobs_does_not_upset_an_offer() {
    let p = params();
    let hbs = headers(&p, 200);
    let now = genesis() + 30 * 200 + 1000;
    let peer: Peer = Some("203.0.113.7".into());
    let dir = Dir::new("e");
    let mut core = open(&dir.0);
    let mut st = HeaderOffer::default();
    let mut moved = false;
    let res = loop {
        match core.offer_headers_part(&peer, &hbs, now, st, POW_SLICE).unwrap() {
            Part::Done(r) => break r,
            Part::More(s) => st = s,
        }
        if !moved {
            // a block of our own takes the tip between two jobs of the offer
            mine(&mut core, genesis() + 30);
            moved = true;
        }
    };
    assert!(moved);
    assert_eq!(res.status, "accepted");
    assert_eq!(core.tip.height, core.params.genesis_height + 1);
    assert!(
        core.pow_checks() <= 201,
        "no header was hashed twice (200 and the block)"
    );
    assert!(core.missing.len() >= 199);
}

#[test]
fn an_abandoned_offer_made_again_does_not_hash_again() {
    let p = params();
    let hbs = headers(&p, N);
    let dir = Dir::new("f");
    let lim = NetLimits {
        starve_seconds: 0.0,
        ..NetLimits::default()
    };
    let node = Node::new(open(&dir.0), lim, options(), None).unwrap();
    node.start();
    let now = node.clock.now();
    let peer: Peer = Some("203.0.113.7".into());
    // given up after the third job: no more jobs are queued
    let asked = std::sync::atomic::AtomicUsize::new(0);
    let r = node.offer_headers(&peer, hbs.clone(), now, 30.0, None, &|| {
        asked.fetch_add(1, Ordering::SeqCst) + 1 >= 3
    });
    assert!(r.is_err());
    let hashed = node.job(Class::Reads, 10.0, |c| Ok(c.pow_checks())).unwrap();
    assert!(hashed > 0 && hashed <= 3 * POW_SLICE as u64, "hashed {hashed}");
    // the same offer again finishes, and every header has been hashed once in all
    let r = node.offer_headers(&peer, hbs, now, 30.0, None, &|| false).unwrap();
    assert_eq!(r.status, "accepted");
    let hashed = node.job(Class::Reads, 10.0, |c| Ok(c.pow_checks())).unwrap();
    node.stop();
    assert_eq!(hashed, N as u64);
}

#[test]
fn what_an_offer_releases_is_hashed_within_the_same_limit() {
    let p = params();
    let first = headers(&p, 1).remove(0);
    let h0 = Header::decode(&first).unwrap();
    let id0 = codec::block_id(&p, &first);
    let view = goose_node::tree::extended(&p, &HeaderChain::new(&p), id0, h0.time, h0.target);
    let target = view.next_target(&p);
    let kids: Vec<Vec<u8>> = (0..40u8)
        .map(|i| mined(&p, h0.version, id0, h0.height + 1, h0.time + 30, target, 0x40 + i))
        .collect();
    let now = genesis() + 5000;
    let prepare = |name: &str| {
        let d = Dir::new(name);
        let mut c = open(&d.0);
        for (i, k) in kids.iter().enumerate() {
            let peer: Peer = Some(format!("198.51.100.{i}"));
            assert_eq!(
                c.offer_headers(&peer, std::slice::from_ref(k), now).unwrap().status,
                "unknown_parent"
            );
        }
        assert_eq!(c.orphans.len(), 40);
        (d, c)
    };
    let (_da, mut a) = prepare("g1");
    let (_db, mut b) = prepare("g2");
    let peer: Peer = Some("203.0.113.7".into());
    let (res, jobs, most) = in_jobs(&mut a, &peer, std::slice::from_ref(&first), now);
    assert!(most <= 32, "one job hashed {most} headers");
    assert!(jobs >= 2, "{jobs} jobs");
    assert_eq!(a.orphans.len(), 0);
    let one = b.offer_headers(&peer, std::slice::from_ref(&first), now).unwrap();
    assert_eq!(shape(&res), shape(&one));
    assert_eq!(
        a.missing.keys().collect::<Vec<_>>(),
        b.missing.keys().collect::<Vec<_>>()
    );
    assert_eq!(a.missing.len(), 41);
    assert_eq!(a.pow_checks(), 41);
    // the same headers are stored, in the order they were released, and nothing waits any more
    let ids: Vec<_> = a.missing.keys().copied().collect();
    assert_eq!(ids[0], id0);
    for id in &ids {
        let (ra, rb) = (a.tree.get(&a.store, id).unwrap(), b.tree.get(&b.store, id).unwrap());
        let (ra, rb) = (ra.expect("stored in the jobs"), rb.expect("stored in one job"));
        assert_eq!((ra.height, ra.status, ra.work), (rb.height, rb.status, rb.work));
    }
    assert_eq!(a.orphans.len(), b.orphans.len());
    assert_eq!(a.tip.id, b.tip.id);
}

#[test]
fn an_offer_whose_release_runs_out_of_time_still_gives_its_answer() {
    let p = params();
    let first = headers(&p, 2);
    let h0 = Header::decode(&first[0]).unwrap();
    let id0 = codec::block_id(&p, &first[0]);
    let view = goose_node::tree::extended(&p, &HeaderChain::new(&p), id0, h0.time, h0.target);
    let target = view.next_target(&p);
    let kids: Vec<Vec<u8>> = (0..40u8)
        .map(|i| mined(&p, h0.version, id0, h0.height + 1, h0.time + 30, target, 0x40 + i))
        .collect();
    let dir = Dir::new("late");
    let node = Node::new(open(&dir.0), NetLimits::default(), options(), None).unwrap();
    node.start();
    let now = node.clock.now();
    for (i, k) in kids.iter().enumerate() {
        let peer: Peer = Some(format!("198.51.100.{i}"));
        let r = node
            .offer_headers(&peer, vec![k.clone()], now, 30.0, None, &|| false)
            .unwrap();
        assert_eq!(r.status, "unknown_parent");
    }
    // the first header is stored, the second has a bad proof of work: the offer is answered and
    // penalised, while 40 waiting headers still have to be released (more than one job of hashing)
    let addr = "203.0.113.7";
    let peer: Peer = Some(addr.into());
    let bad = vec![first[0].clone(), spoil(&p, &first[1])];
    let res = node.offer_headers(&peer, bad, now, 30.0, None, &|| true).unwrap();
    assert_eq!(res.status, "invalid_header");
    assert!(res.penalty > 0);
    node.after(addr, &res, "headers", &[]);
    assert!(node.guard.points(addr) > 0, "the penalty was added");
    let waiting = node.job(Class::Reads, 10.0, |c| Ok(c.orphans.len())).unwrap();
    assert!(waiting > 0 && waiting < 40, "{waiting} still wait");
    // the next offer's drain releases the rest
    let other: Peer = Some("203.0.113.8".into());
    node.offer_headers(&other, vec![first[0].clone()], now, 30.0, None, &|| false)
        .unwrap();
    let waiting = node.job(Class::Reads, 10.0, |c| Ok(c.orphans.len())).unwrap();
    node.stop();
    assert_eq!(waiting, 0);
}

#[test]
fn an_offer_whose_release_job_times_out_still_gives_its_answer() {
    let p = params();
    let first = headers(&p, 2);
    let h0 = Header::decode(&first[0]).unwrap();
    let id0 = codec::block_id(&p, &first[0]);
    let view = goose_node::tree::extended(&p, &HeaderChain::new(&p), id0, h0.time, h0.target);
    let target = view.next_target(&p);
    let kids: Vec<Vec<u8>> = (0..40u8)
        .map(|i| mined(&p, h0.version, id0, h0.height + 1, h0.time + 30, target, 0x40 + i))
        .collect();
    let dir = Dir::new("late-job");
    let node = Node::new(open(&dir.0), NetLimits::default(), options(), None).unwrap();
    node.start();
    let now = node.clock.now();
    for (i, k) in kids.iter().enumerate() {
        let peer: Peer = Some(format!("198.51.100.{i}"));
        let r = node
            .offer_headers(&peer, vec![k.clone()], now, 30.0, None, &|| false)
            .unwrap();
        assert_eq!(r.status, "unknown_parent");
    }
    // as before, the headers are all checked in the first job and 40 releases are left; the caller
    // still waits, but the core thread is held by another job until the next job's time is over
    let blocker = Mutex::new(None);
    let give_up = || {
        let mut b = blocker.lock().unwrap();
        if b.is_none() {
            let started = Arc::new(AtomicBool::new(false));
            let (n2, s2) = (node.clone(), started.clone());
            *b = Some(std::thread::spawn(move || {
                n2.job(Class::Reads, 10.0, move |_| {
                    s2.store(true, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_secs(3));
                    Ok(())
                })
                .is_ok()
            }));
            while !started.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
        }
        false
    };
    let addr = "203.0.113.7";
    let peer: Peer = Some(addr.into());
    let bad = vec![first[0].clone(), spoil(&p, &first[1])];
    let res = node.offer_headers(&peer, bad, now, 1.0, None, &give_up);
    let blocked = blocker
        .lock()
        .unwrap()
        .take()
        .expect("the offer went on after its first job");
    assert!(blocked.join().unwrap());
    let waiting = node.job(Class::Reads, 10.0, |c| Ok(c.orphans.len())).unwrap();
    node.stop();
    let res = res.unwrap_or_else(|_| panic!("the answer of the checked headers is lost"));
    assert_eq!(res.status, "invalid_header");
    assert_eq!(res.code.as_deref(), Some("E_POW"));
    assert!(res.penalty > 0);
    assert!(waiting > 0 && waiting < 40, "{waiting} still wait");
}

/// `n` headers in a chain on the first block's height, made by `miner`.
fn branch(p: &Params, n: usize, miner: u8) -> Vec<Vec<u8>> {
    let mut view = HeaderChain::new(p);
    let mut prev = p.chain_id();
    let mut out = Vec::new();
    for k in 0..n {
        let target = view.next_target(p);
        let time = genesis() + 30 * (k as u64 + 1);
        let height = p.genesis_height + 1 + k as u64;
        let v = p.version_at(height).unwrap_or(0) as u16;
        let bytes = mined(p, v, prev, height, time, target, miner);
        let bid = codec::block_id(p, &bytes);
        view = goose_node::tree::extended(p, &view, bid, time, target);
        prev = bid;
        out.push(bytes);
    }
    out
}

#[test]
fn a_header_forgotten_before_its_release_does_not_hold_back_later_releases() {
    let p = params();
    let now = genesis() + 5000;
    let d = Dir::new("forgot");
    let limits = Limits {
        max_missing: 2,
        ..Limits::default()
    };
    let mut c = Core::open(p.clone(), &d.0, None, &[], U512::ZERO, limits).unwrap();
    // x and a child of it that waits for it; w and a child of it that waits for it; y, a branch of
    // two headers that makes its room by cutting x
    let xs = branch(&p, 1, 0x22);
    let ws = branch(&p, 2, 0x55);
    let ys = branch(&p, 2, 0x66);
    let x = xs[0].clone();
    let hx = Header::decode(&x).unwrap();
    let view = goose_node::tree::extended(&p, &HeaderChain::new(&p), codec::block_id(&p, &x), hx.time, hx.target);
    let o = mined(
        &p,
        hx.version,
        codec::block_id(&p, &x),
        hx.height + 1,
        hx.time + 30,
        view.next_target(&p),
        0x40,
    );
    let (oid, wcid) = (codec::block_id(&p, &o), codec::block_id(&p, &ws[1]));
    for (i, h) in [o, ws[1].clone()].iter().enumerate() {
        let peer: Peer = Some(format!("198.51.100.{i}"));
        let r = c.offer_headers(&peer, std::slice::from_ref(h), now).unwrap();
        assert_eq!(r.status, "unknown_parent");
    }
    // x is stored, and the offer ends (its sender stopped waiting) before what waited for x is
    // released: x stays queued for the next drain. A header an offer took is never cut to make room
    // in that offer, so x can only be forgotten by a later one.
    let peer: Peer = Some("203.0.113.7".into());
    let xid = codec::block_id(&p, &x);
    let part = c
        .offer_headers_part(&peer, std::slice::from_ref(&x), now, HeaderOffer::default(), 1)
        .unwrap();
    match part {
        Part::More(mut s) => assert_eq!(s.answer_if_checked().unwrap().status, "accepted"),
        Part::Done(_) => panic!("the release of o needs a second proof of work"),
    }
    assert!(c.side.contains(&xid));
    assert!(c.orphans.contains(&oid), "what waited for x waits on");
    // y has more work than x and no room: x, a far end with less work, is cut to make it
    let r = c.offer_headers(&Some("203.0.113.9".into()), &ys, now).unwrap();
    assert_eq!(r.status, "accepted");
    assert!(!c.side.contains(&xid), "x is forgotten before its release");
    assert!(c.orphans.contains(&oid), "what waited for x waits on");
    // a later header releases what waited for it, whatever happened to x
    let r = c.offer_headers(&peer, &ws[..1], now).unwrap();
    assert_eq!(r.status, "accepted");
    assert!(!c.orphans.contains(&wcid), "w's child was released");
    assert!(c.orphans.contains(&oid));
}

#[test]
fn an_offer_cut_to_fit_the_bound_answers_in_jobs_as_in_one() {
    let p = params();
    let now = genesis() + 30 * 100 + 1000;
    let side = branch(&p, 40, 0x66);
    let heavy = branch(&p, 100, 0x77);
    let limits = Limits {
        max_missing: 50,
        ..Limits::default()
    };
    let prepare = |name: &str| {
        let d = Dir::new(name);
        let mut c = Core::open(p.clone(), &d.0, None, &[], U512::ZERO, limits.clone()).unwrap();
        let r = c.offer_headers(&Some("198.51.100.1".into()), &side, now).unwrap();
        assert_eq!(r.status, "accepted");
        assert_eq!(c.missing.len(), 40);
        (d, c)
    };
    let (_da, mut a) = prepare("cut1");
    let (_db, mut b) = prepare("cut2");
    let peer: Peer = Some("203.0.113.7".into());
    // 100 heavier headers into room for 10: the side branch, with less work, makes room for 50 of
    // them (the sequence after the first header is cut to 49 and judged again; its proofs of work
    // take two jobs), and the rest waits for bodies
    let (before_a, before_b) = (a.pow_checks(), b.pow_checks());
    let (res, jobs, most) = in_jobs(&mut a, &peer, &heavy, now);
    let one = b.offer_headers(&peer, &heavy, now).unwrap();
    assert_eq!(shape(&res), shape(&one));
    assert_eq!(res.status, "limited");
    assert_eq!(res.code.as_deref(), Some("MISSING_FULL"));
    let st: Vec<_> = res.items.iter().map(|i| i.status).collect();
    // the first header on its own, then the 49 of the rest that fit, then the rest is limited
    assert_eq!(st, ["accepted", "accepted", "limited"]);
    assert_eq!(res.items[1].id, Some(codec::block_id(&p, &heavy[49])));
    assert_eq!(res.id, Some(codec::block_id(&p, &heavy[50])));
    assert!(most <= 32, "one job hashed {most} headers");
    assert!(jobs >= 2, "{jobs} jobs");
    assert_eq!(
        a.pow_checks() - before_a,
        50,
        "the 50 kept headers are hashed once each"
    );
    assert_eq!(b.pow_checks() - before_b, 50);
    let kept: Vec<_> = heavy[..50].iter().map(|h| codec::block_id(&p, h)).collect();
    assert_eq!(a.missing.keys().copied().collect::<Vec<_>>(), kept);
    assert_eq!(
        a.missing.keys().collect::<Vec<_>>(),
        b.missing.keys().collect::<Vec<_>>()
    );
    for h in &side {
        let id = codec::block_id(&p, h);
        assert!(
            !a.side.contains(&id) && !b.side.contains(&id),
            "the side branch made the room"
        );
    }
}

/// How long the core thread is held by the longest job of a 3000-header offer with RandomX, the
/// real proof of work. Slow (a few minutes: it first makes the 3000 headers), so it only runs when
/// asked for:
///
///   cargo test --release -p goose-node --test hostile_headers timing_of_a_long_header_offer_on_randomx -- --ignored --nocapture
#[test]
#[ignore]
fn timing_of_a_long_header_offer_on_randomx() {
    use std::time::{Duration, Instant};
    let p = params_randomx();
    // the first hash of a key builds its cache: not counted
    let probe = headers(&p, 1).remove(0);
    let t = Instant::now();
    for _ in 0..20 {
        pow::pow_hash(&p, &probe);
    }
    let per_hash = t.elapsed() / 20;
    println!(
        "making {N} headers (about {:.0} s) ...",
        per_hash.as_secs_f64() * N as f64
    );
    let hbs = headers(&p, N);
    let now = genesis() + 30 * N as u64 + 1000;
    let peer: Peer = Some("203.0.113.7".into());
    let dir = Dir::new("timing");
    let mut core = open_with(p, &dir.0);
    let (mut longest, mut total, mut jobs) = (Duration::ZERO, Duration::ZERO, 0);
    let mut st = HeaderOffer::default();
    loop {
        let t = Instant::now();
        let part = core.offer_headers_part(&peer, &hbs, now, st, POW_SLICE).unwrap();
        let d = t.elapsed();
        longest = longest.max(d);
        total += d;
        jobs += 1;
        match part {
            Part::Done(r) => {
                assert_eq!(r.status, "accepted");
                break;
            }
            Part::More(s) => st = s,
        }
    }
    println!();
    println!("RandomX, {N} headers offered in jobs of at most {POW_SLICE} hashes");
    println!("  one hash        {:>9.1} ms", per_hash.as_secs_f64() * 1000.0);
    println!("  jobs            {jobs:>9}");
    println!("  longest job     {:>9.1} ms", longest.as_secs_f64() * 1000.0);
    println!("  all jobs        {:>9.1} s", total.as_secs_f64());
    println!(
        "  in one job it would be about {:.0} s",
        per_hash.as_secs_f64() * N as f64
    );
    assert!(longest < Duration::from_secs(2), "the longest job took {longest:?}");
}
