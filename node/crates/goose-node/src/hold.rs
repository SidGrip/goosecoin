//! Lists that hold what cannot be used yet, each with a bound (chain3/goosenode/hold.py).
//!
//! `Orphans`: headers with an unknown parent (07 §5). At most `per_peer` for one peer and `total`
//! in all; when full, the entry that has been in it longest goes first. No body is kept.
//!
//! `Held`: blocks from the future (07 §1): at most `max` ids; when full, the one furthest ahead goes.

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;

use crate::store::Id;
use crate::Peer;

pub struct Orphan {
    pub peer: Peer,
    pub hb: Vec<u8>,
    pub parent: Id,
}

pub struct Orphans {
    pub per_peer: usize,
    pub total: usize,
    pub entries: IndexMap<Id, Orphan>,
    count: HashMap<Peer, usize>,
    by_parent: HashMap<Id, HashSet<Id>>,
}

impl Orphans {
    pub fn new(per_peer: usize, total: usize) -> Orphans {
        Orphans {
            per_peer,
            total,
            entries: IndexMap::new(),
            count: HashMap::new(),
            by_parent: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains(&self, bid: &Id) -> bool {
        self.entries.contains_key(bid)
    }

    fn remove(&mut self, bid: &Id) -> Option<Orphan> {
        let o = self.entries.shift_remove(bid)?;
        if let Some(c) = self.count.get_mut(&o.peer) {
            *c -= 1;
            if *c == 0 {
                self.count.remove(&o.peer);
            }
        }
        if let Some(s) = self.by_parent.get_mut(&o.parent) {
            s.remove(bid);
            if s.is_empty() {
                self.by_parent.remove(&o.parent);
            }
        }
        Some(o)
    }

    /// True if the entry is kept (it always is when new: an older one makes room).
    pub fn add(&mut self, bid: Id, peer: Peer, hb: Vec<u8>, parent: Id) -> bool {
        if self.entries.contains_key(&bid) {
            return false;
        }
        if self.count.get(&peer).copied().unwrap_or(0) >= self.per_peer {
            let oldest = self.entries.iter().find(|(_, e)| e.peer == peer).map(|(b, _)| *b);
            if let Some(o) = oldest {
                self.remove(&o);
            }
        }
        while self.entries.len() >= self.total {
            let first = *self.entries.keys().next().unwrap();
            self.remove(&first);
        }
        *self.count.entry(peer.clone()).or_insert(0) += 1;
        self.by_parent.entry(parent).or_default().insert(bid);
        self.entries.insert(bid, Orphan { peer, hb, parent });
        true
    }

    /// The oldest entry waiting for `parent`, left in the list.
    pub fn first_child(&self, parent: &Id) -> Option<(Id, Orphan)> {
        let ids = self.by_parent.get(parent)?;
        let (b, o) = self.entries.iter().find(|(b, _)| ids.contains(*b))?;
        Some((
            *b,
            Orphan {
                peer: o.peer.clone(),
                hb: o.hb.clone(),
                parent: o.parent,
            },
        ))
    }

    pub fn drop_entry(&mut self, bid: &Id) {
        self.remove(bid);
    }

    /// The entries waiting for `parent`, removed, oldest first.
    pub fn take_children(&mut self, parent: &Id) -> Vec<(Id, Orphan)> {
        let Some(ids) = self.by_parent.get(parent) else {
            return Vec::new();
        };
        let order: Vec<Id> = self.entries.keys().filter(|b| ids.contains(*b)).copied().collect();
        order
            .into_iter()
            .filter_map(|b| self.remove(&b).map(|o| (b, o)))
            .collect()
    }
}

pub struct Held {
    pub max: usize,
    pub times: HashMap<Id, u64>,
}

impl Held {
    pub fn new(max: usize) -> Held {
        Held {
            max,
            times: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.times.len()
    }

    pub fn is_empty(&self) -> bool {
        self.times.is_empty()
    }

    pub fn contains(&self, bid: &Id) -> bool {
        self.times.contains_key(bid)
    }

    /// The id that is dropped to make room (possibly `bid` itself), or None.
    pub fn add(&mut self, bid: Id, time: u64) -> Option<Id> {
        if self.times.contains_key(&bid) {
            return None;
        }
        self.times.insert(bid, time);
        if self.times.len() > self.max {
            let far = *self.times.iter().max_by_key(|(b, t)| (**t, **b)).unwrap().0;
            self.times.remove(&far);
            return Some(far);
        }
        None
    }

    pub fn remove(&mut self, bid: &Id) {
        self.times.remove(bid);
    }

    /// Ids whose time is at most `horizon`, earliest first.
    pub fn due(&self, horizon: u64) -> Vec<Id> {
        let mut v: Vec<(u64, Id)> = self
            .times
            .iter()
            .filter(|(_, t)| **t <= horizon)
            .map(|(b, t)| (*t, *b))
            .collect();
        v.sort();
        v.into_iter().map(|x| x.1).collect()
    }
}
