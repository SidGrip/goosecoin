//! RandomX for mining and for the pool's share checks: one VM for each thread over a cache that is
//! built once (mine/rx.py).
//!
//! A miner hashes in fast mode (a 2 GiB dataset, built once for the key and shared by all its
//! threads) and falls back to light mode (256 MiB cache) when the memory is not there or when the
//! environment variable GOOSE_RANDOMX is `light`. Both give the same hashes. The pool's share checks
//! stay in light mode. The core's own checks use `goose_rules::pow`, which keeps caches of its own, as
//! the Python reference does (two caches of 256 MiB for the tip's key while the node mines).

use std::sync::{Arc, Condvar, Mutex};

use goose_ffi::randomx::{self, Cache, Dataset, Vm};
use goose_rules::hash::Hash;
use goose_rules::params::{Params, POW_TEST};
use goose_rules::pow;

use crate::net::guard::log;

/// 07 §5: the data of epochs e - 1, e and e + 1.
pub const KEEP_KEYS: usize = 3;

/// The cache of one key, or why it could not be built; `None` while it is being built.
struct KeyData {
    key: Hash,
    got: Mutex<Option<Result<Cache, String>>>,
    cv: Condvar,
}

/// The caches of a process: at most KEEP_KEYS keys, each built once, in the background on request.
/// A key that falls out is freed when the last VM made from it is dropped (the cache is counted).
pub struct KeyStore {
    items: Mutex<Vec<Arc<KeyData>>>, // least recently used first
}

impl KeyStore {
    const fn new() -> KeyStore {
        KeyStore {
            items: Mutex::new(Vec::new()),
        }
    }

    fn entry(&self, key: &Hash) -> Arc<KeyData> {
        let mut g = self.items.lock().unwrap();
        if let Some(i) = g.iter().position(|d| &d.key == key) {
            let d = g.remove(i);
            g.push(d.clone());
            return d;
        }
        let d = Arc::new(KeyData {
            key: *key,
            got: Mutex::new(None),
            cv: Condvar::new(),
        });
        g.push(d.clone());
        while g.len() > KEEP_KEYS {
            g.remove(0);
        }
        drop(g);
        let b = d.clone();
        let spawned = std::thread::Builder::new().name("rx-build".into()).spawn(move || {
            // a panic in the build is an error too: whoever waits always wakes
            let r = std::panic::catch_unwind(|| Cache::new(randomx::recommended_flags(), &b.key))
                .unwrap_or(Err(randomx::Error::Cache))
                .map_err(|e| format!("{e:?}"));
            if let Err(e) = &r {
                log::error(&format!("RandomX data could not be built: {e}"));
            }
            *b.got.lock().unwrap() = Some(r);
            b.cv.notify_all();
        });
        if spawned.is_err() {
            *d.got.lock().unwrap() = Some(Err("no thread to build the RandomX data".into()));
        }
        d
    }

    /// Start building the cache of `key` in the background (nothing when it exists).
    pub fn prepare(&self, key: &Hash) {
        self.entry(key);
    }

    pub fn is_ready(&self, key: &Hash) -> bool {
        let g = self.items.lock().unwrap();
        g.iter()
            .find(|d| &d.key == key)
            .is_some_and(|d| matches!(*d.got.lock().unwrap(), Some(Ok(_))))
    }

    /// The cache of `key` (waits for the build). `None` when it could not be built.
    pub fn cache(&self, key: &Hash) -> Option<Cache> {
        let d = self.entry(key);
        let mut g = d.got.lock().unwrap();
        while g.is_none() {
            g = d.cv.wait(g).unwrap();
        }
        match g.as_ref().unwrap() {
            Ok(c) => Some(c.clone()),
            Err(_) => None,
        }
    }

    /// A VM over the cache of `key`. A VM is never shared between threads.
    pub fn vm(&self, key: &Hash) -> Result<Vm, String> {
        let c = self
            .cache(key)
            .ok_or_else(|| "RandomX data is not available".to_string())?;
        Vm::from_cache(&c).map_err(|e| format!("RandomX: could not create a VM ({e:?})"))
    }
}

pub static STORE: KeyStore = KeyStore::new();

/// The dataset of one key (fast mode), or why there is none; `None` while it is being built.
struct FastData {
    key: Hash,
    got: Mutex<Option<Option<Dataset>>>, // Some(None): could not be built, use light mode
    cv: Condvar,
}

/// One dataset at a time: a new key replaces the old one (freed when its last VM is dropped).
struct FastStore {
    cur: Mutex<Option<Arc<FastData>>>,
}

static FAST: FastStore = FastStore { cur: Mutex::new(None) };

/// Fast mode is off when GOOSE_RANDOMX=light (low memory, tests).
fn fast_wanted() -> bool {
    std::env::var("GOOSE_RANDOMX").map_or(true, |v| v != "light")
}

impl FastStore {
    /// The dataset of `key`: the first caller builds it (every core, a few seconds) while the others
    /// wait; `None` when it cannot be had.
    fn dataset(&self, key: &Hash) -> Option<Dataset> {
        let (d, builder) = {
            let mut g = self.cur.lock().unwrap();
            match g.as_ref() {
                Some(d) if &d.key == key => (d.clone(), false),
                _ => {
                    let d = Arc::new(FastData {
                        key: *key,
                        got: Mutex::new(None),
                        cv: Condvar::new(),
                    });
                    *g = Some(d.clone());
                    (d, true)
                }
            }
        };
        if builder {
            let built = STORE.cache(key).and_then(|c| {
                let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
                let t = std::time::Instant::now();
                match std::panic::catch_unwind(|| Dataset::new(&c, randomx::recommended_flags(), threads)) {
                    Ok(Ok(ds)) => {
                        log::info(&format!(
                            "RandomX fast mode: dataset built in {:.1} s",
                            t.elapsed().as_secs_f64()
                        ));
                        Some(ds)
                    }
                    other => {
                        log::error(&format!(
                            "RandomX fast mode is not available ({}): mining in light mode",
                            match other {
                                Ok(Err(e)) => format!("{e:?}"),
                                _ => "panic".to_string(),
                            }
                        ));
                        None
                    }
                }
            });
            *d.got.lock().unwrap() = Some(built);
            d.cv.notify_all();
        }
        let mut g = d.got.lock().unwrap();
        while g.is_none() {
            g = d.cv.wait(g).unwrap();
        }
        g.as_ref().unwrap().clone()
    }
}

impl KeyStore {
    /// A VM for mining over the data of `key`: fast mode when there is a dataset, else light mode.
    /// A VM is never shared between threads.
    pub fn mining_vm(&self, key: &Hash) -> Result<Vm, String> {
        if fast_wanted() {
            if let Some(ds) = FAST.dataset(key) {
                if let Ok(vm) = Vm::new_fast(&ds) {
                    return Ok(vm);
                }
            }
        }
        self.vm(key)
    }
}

/// A fixed number of VMs for checking hashes (07 §5, INTERFACE §6): the pool owns this many,
/// whatever the number of sessions. With the cheap test hash there is no VM.
pub struct Checker {
    params: Arc<Params>,
    n: usize,
    vms: Vec<(Hash, Vec<Vm>)>, // the oldest key first
    rr: usize,
    pub count: u64,
}

impl Checker {
    pub fn new(params: Arc<Params>, vms: usize) -> Checker {
        Checker {
            params,
            n: vms.max(1),
            vms: Vec::new(),
            rr: 0,
            count: 0,
        }
    }

    pub fn hash(&mut self, header: &[u8], height: u64) -> Result<Hash, String> {
        self.count += 1;
        let p = &self.params;
        if p.pow_algo == POW_TEST {
            return Ok(pow::pow_hash_at(p, header, height));
        }
        let key = pow::epoch_key(p, height);
        let i = match self.vms.iter().position(|(k, _)| *k == key) {
            Some(i) => i,
            None => {
                while self.vms.len() >= KEEP_KEYS {
                    self.vms.remove(0); // the oldest key's VMs go first
                }
                self.vms.push((key, Vec::new()));
                self.vms.len() - 1
            }
        };
        let row = &mut self.vms[i].1;
        if row.len() < self.n {
            row.push(STORE.vm(&key)?);
        }
        self.rr = (self.rr + 1) % row.len();
        Ok(row[self.rr].hash(header))
    }

    pub fn vm_count(&self) -> usize {
        self.vms.iter().map(|(_, r)| r.len()).sum()
    }
}
