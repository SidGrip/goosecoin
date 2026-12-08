//! The core thread and the pool member under hostile conditions: a hook that panics ends in
//! `on_fault` (the node stops cleanly), and a member does not mine for ever on a parent that its
//! node has not learned.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use goose_node::core::Core;
use goose_node::limits::Limits;
use goose_node::mine::member::{Action, Reply, Signin, WorkReply, AHEAD_SECONDS};
use goose_node::mine::{Miner, PoolMember};
use goose_node::net::jobs::{Class, CoreHooks, Jobs};
use goose_node::net::limits::NetLimits;
use goose_node::testnet::test_values;
use goose_node::Fault;
use goose_rules::bigint::U512;
use goose_rules::params::Params;

const START_TARGET: &str = "904625697166532776746648320380374280103671755200316906558262375061821325311";
const POW_LIMIT: &str = "7237005577332262213973186563042994240829374041602535252466099000494570602495";
const GENESIS: u64 = 1_800_000_000;

fn params() -> Arc<Params> {
    let tp = vec![format!("START_TARGET={START_TARGET}"), format!("POW_LIMIT={POW_LIMIT}")];
    Arc::new(Params::new(test_values("goosecoin-3-test", &tp, Some(GENESIS as i128)).unwrap()).unwrap())
}

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("goose-hostile-ticks-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Hooks {
    panic_in: &'static str,
    faults: Mutex<Vec<String>>,
    after_jobs: AtomicUsize,
}

impl CoreHooks for Hooks {
    fn on_tick(&self, _core: &mut Core) -> Result<(), Fault> {
        Ok(())
    }
    fn on_refresh(&self, _core: &mut Core) {
        if self.panic_in == "refresh" {
            panic!("refresh hook");
        }
    }
    fn after_job(&self, _core: &mut Core) {
        self.after_jobs.fetch_add(1, Ordering::SeqCst);
        if self.panic_in == "after_job" {
            panic!("after_job hook");
        }
    }
    fn on_fault(&self, f: &Fault) {
        self.faults.lock().unwrap().push(f.0.clone());
    }
}

/// Runs a core thread whose hook `panic_in` panics: the panic is reported through `on_fault` and
/// the thread goes on serving jobs.
fn hook_panic(panic_in: &'static str) {
    let d = dir(panic_in);
    let core = Core::open(params(), &d.join("node"), None, &[], U512::ZERO, Limits::default()).unwrap();
    let jobs = Arc::new(Jobs::new(NetLimits::default()));
    let hooks = Arc::new(Hooks {
        panic_in,
        faults: Mutex::new(vec![]),
        after_jobs: AtomicUsize::new(0),
    });
    let (j, h) = (jobs.clone(), hooks.clone());
    let t = std::thread::spawn(move || j.run(core, h));
    // the first tick runs the hooks at once
    let end = Instant::now() + Duration::from_secs(20);
    while hooks.faults.lock().unwrap().is_empty() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        hooks.faults.lock().unwrap().iter().any(|f| f.contains("hook")),
        "{:?}",
        hooks.faults.lock().unwrap()
    );
    // the core thread is still there and answers a job
    let tip = jobs.call(Class::Reads, 10.0, |c| Ok(c.tip.height)).unwrap();
    assert_eq!(tip, 0);
    jobs.stop();
    t.join().expect("the core thread did not end in a panic");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_panic_in_the_after_job_hook_is_a_fault_and_the_core_thread_lives() {
    hook_panic("after_job");
}

#[test]
fn a_panic_in_the_refresh_hook_is_a_fault_and_the_core_thread_lives() {
    hook_panic("refresh");
}

fn signed_in(m: &mut PoolMember, core: &Core, now: u64) {
    let signin = Signin {
        addr: [1; 32],
        pk: vec![2; 32],
        expiry: now + 7200,
        sig: vec![3; 64],
    };
    m.set_signin(signin.clone());
    let reply = Reply::Hello {
        session: "s".into(),
        until: now + 36000,
    };
    m.answer(core, &Action::Hello(signin), Some(reply), now).unwrap();
}

/// Work one block above the tip on a parent the node has no header of.
fn unknown_work(core: &Core, parent: u8, job: &str) -> WorkReply {
    // the parent is unknown, so only the form of the target is checked
    let target = params().pow_limit;
    let mut h = vec![0u8; 194];
    h[0] = 1;
    h[2..10].copy_from_slice(&(core.tip.height + 1).to_le_bytes());
    h[10..42].copy_from_slice(&[parent; 32]);
    h[50..82].copy_from_slice(&target);
    WorkReply {
        job: Some(job.into()),
        header: Some(h),
        target: Some(target),
        share_target: Some(target),
        height: Some(core.tip.height + 1),
    }
}

#[test]
fn a_member_stops_mining_a_parent_its_node_never_learns_until_the_work_changes() {
    let d = dir("ahead");
    let p = params();
    let core = Core::open(p.clone(), &d.join("node"), None, &[], U512::ZERO, Limits::default()).unwrap();
    let mut m = PoolMember::new(p.clone(), Arc::new(Miner::new(p)), false);
    let now = GENESIS + 30;
    signed_in(&mut m, &core, now);
    let work = |m: &mut PoolMember, parent: u8, job: &str, t: u64| {
        let w = Action::Work("s".into());
        m.answer(&core, &w, Some(Reply::Work(unknown_work(&core, parent, job))), t)
            .unwrap();
    };

    work(&mut m, 9, "a", now);
    assert!(m.status(now).working, "work on an unknown parent is mined for a while");
    m.actions(&core, now + AHEAD_SECONDS - 1, true).unwrap();
    assert!(m.status(now).working);
    m.actions(&core, now + AHEAD_SECONDS, true).unwrap();
    assert!(!m.status(now).working);
    assert!(m.status(now).alarms.contains(&"pool_ahead"));

    // the pool sends the same parent again, with a new job: it is not mined
    let t = now + AHEAD_SECONDS + 5;
    work(&mut m, 9, "b", t);
    assert!(!m.status(t).working, "the same parent gets no fresh timer");
    work(&mut m, 9, "c", t + AHEAD_SECONDS * 3);
    assert!(!m.status(t).working);

    // other work is looked at again, and the member goes on by itself
    work(&mut m, 8, "d", t + AHEAD_SECONDS * 3 + 1);
    assert!(m.status(t).working, "work on another parent is mined again");
    let _ = std::fs::remove_dir_all(&d);
}
