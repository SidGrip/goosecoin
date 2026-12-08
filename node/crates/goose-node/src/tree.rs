//! Known headers, their verdicts and the best chain (07 §2), from chain3/goosenode/tree.py.
//! Headers live in the store; this keeps a bounded cache of them and the small views of a chain's
//! last headers that the rules need (04 §2). Nothing here grows with the height of the chain.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use goose_rules::bigint::U512;
use goose_rules::difficulty::HeaderChain;
use goose_rules::params::Params;

use crate::limits::unit_work;
use crate::store::{Id, Row, Store};
use crate::Fault;

/// Headers a view keeps below its tip: RETARGET_WINDOW + 1 is all 04 §2 reads; a few more for margin.
pub fn window_keep(p: &Params) -> usize {
    p.retarget_window as usize + 4
}

/// One known header. A plain value; the node replaces it, it never edits a published one.
#[derive(Clone, Debug)]
pub struct Hdr {
    pub id: Id,
    pub height: u64,
    pub parent: Id,
    pub raw: Vec<u8>,
    pub work: U512,
    pub status: i64,
    pub code: Option<String>,
    pub seen: u64,
    pub seq: i64,
    pub time: u64,
    pub target: [u8; 32],
}

impl Hdr {
    pub fn from_row(r: Row) -> Hdr {
        let mut t = [0u8; 8];
        t.copy_from_slice(&r.raw[42..50]);
        let mut target = [0u8; 32];
        target.copy_from_slice(&r.raw[50..82]);
        Hdr {
            id: r.id,
            height: r.height,
            parent: r.parent,
            work: r.work,
            status: r.status,
            code: r.code,
            seen: r.seen,
            seq: r.seq,
            time: u64::from_le_bytes(t),
            target,
            raw: r.raw,
        }
    }

    pub fn unit_work(&self) -> U512 {
        unit_work(&self.target)
    }
}

/// The view of the chain that ends in one block, kept to `window_keep` headers: a HeaderChain whose
/// first height (`g0`) is the lowest it holds.
pub fn extended(p: &Params, v: &HeaderChain, bid: Id, time: u64, target: [u8; 32]) -> HeaderChain {
    let mut n = v.clone();
    n.ids.push(bid);
    n.times.push(time);
    n.targets.push(target);
    if n.ids.len() > window_keep(p) {
        n.ids.remove(0);
        n.times.remove(0);
        n.targets.remove(0);
        n.g0 += 1;
    }
    n
}

struct Lru {
    map: HashMap<Id, (Arc<Hdr>, u64)>,
    order: BTreeMap<u64, Id>,
    tick: u64,
    cap: usize,
}

impl Lru {
    fn touch(&mut self, bid: &Id) -> Option<Arc<Hdr>> {
        let tick = self.tick + 1;
        let e = self.map.get_mut(bid)?;
        self.order.remove(&e.1);
        e.1 = tick;
        self.order.insert(tick, *bid);
        self.tick = tick;
        Some(e.0.clone())
    }

    fn put(&mut self, h: Arc<Hdr>) {
        self.remove(&h.id);
        self.tick += 1;
        self.order.insert(self.tick, h.id);
        self.map.insert(h.id, (h, self.tick));
        while self.map.len() > self.cap {
            let (&t, &id) = self.order.iter().next().unwrap();
            self.order.remove(&t);
            self.map.remove(&id);
        }
    }

    fn remove(&mut self, bid: &Id) {
        if let Some((_, t)) = self.map.remove(bid) {
            self.order.remove(&t);
        }
    }
}

pub struct Tree {
    cache: RefCell<Lru>,
    pub g0: u64,
}

impl Tree {
    pub fn new(p: &Params, cache_size: usize) -> Tree {
        Tree {
            cache: RefCell::new(Lru {
                map: HashMap::new(),
                order: BTreeMap::new(),
                tick: 0,
                cap: cache_size,
            }),
            g0: p.genesis_height,
        }
    }

    fn make(&self, row: Row) -> Arc<Hdr> {
        let h = Arc::new(Hdr::from_row(row));
        self.cache.borrow_mut().put(h.clone());
        h
    }

    pub fn get(&self, st: &Store, bid: &Id) -> Result<Option<Arc<Hdr>>, Fault> {
        if let Some(h) = self.cache.borrow_mut().touch(bid) {
            return Ok(Some(h));
        }
        Ok(st.header(bid)?.map(|r| self.make(r)))
    }

    /// A header that must be there (a fault of the node if not).
    pub fn must(&self, st: &Store, bid: &Id) -> Result<Arc<Hdr>, Fault> {
        self.get(st, bid)?
            .ok_or_else(|| Fault("a block of the chain is missing from the store".into()))
    }

    pub fn children(&self, st: &Store, bid: &Id) -> Result<Vec<Arc<Hdr>>, Fault> {
        let rows = st.children(bid)?;
        Ok(rows
            .into_iter()
            .map(|r| match self.cache.borrow_mut().touch(&r.id) {
                Some(h) => h,
                None => Arc::new(Hdr::from_row(r)),
            })
            .collect())
    }

    pub fn drop_id(&self, bid: &Id) {
        self.cache.borrow_mut().remove(bid);
    }

    pub fn refresh(&self, st: &Store, bid: &Id) -> Result<Option<Arc<Hdr>>, Fault> {
        self.drop_id(bid);
        self.get(st, bid)
    }

    pub fn on_best(&self, st: &Store, rec: &Hdr) -> Result<bool, Fault> {
        Ok(st.best_id(rec.height)? == Some(rec.id))
    }

    /// The view of the chain that ends in `rec`: at most window_keep(params) headers are read.
    pub fn view_of(&self, p: &Params, st: &Store, rec: &Arc<Hdr>) -> Result<HeaderChain, Fault> {
        let keep = window_keep(p);
        let mut ents: Vec<(Id, u64, [u8; 32])> = Vec::with_capacity(keep);
        let mut cur = Some(rec.clone());
        while let Some(c) = cur {
            if ents.len() >= keep {
                break;
            }
            ents.push((c.id, c.time, c.target));
            if c.height <= self.g0 {
                break;
            }
            cur = self.get(st, &c.parent)?;
        }
        ents.reverse();
        let low = rec.height + 1 - ents.len() as u64;
        Ok(HeaderChain {
            g0: low,
            ids: ents.iter().map(|e| e.0).collect(),
            times: ents.iter().map(|e| e.1).collect(),
            targets: ents.iter().map(|e| e.2).collect(),
            work: U512::ZERO,
        })
    }

    /// (fork, path): `fork` is the last block of the best chain that `rec` descends from (or is),
    /// `path` the records above it up to `rec`, lowest first.
    pub fn fork_of(&self, st: &Store, rec: &Arc<Hdr>) -> Result<(Option<Arc<Hdr>>, Vec<Arc<Hdr>>), Fault> {
        let mut path = Vec::new();
        let mut cur = Some(rec.clone());
        while let Some(c) = cur.clone() {
            if self.on_best(st, &c)? {
                break;
            }
            path.push(c.clone());
            cur = self.get(st, &c.parent)?;
        }
        path.reverse();
        Ok((cur, path))
    }
}
