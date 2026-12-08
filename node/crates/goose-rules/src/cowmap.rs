//! An ordered map whose copies share their storage.
//!
//! The entries are kept in key order in short sorted runs ("chunks"), each behind an [`Arc`]. A copy
//! of the map copies only the list of chunks; a change copies the one chunk it touches if another
//! map still shares it. A block that touches t entries of a map of n therefore costs about n / 64
//! pointer copies and t chunk copies, not a copy of all n entries. Iteration is always in key order,
//! exactly as a `BTreeMap` iterates; how the entries are cut into chunks is never visible.

use std::sync::Arc;

/// A chunk is split in two when it grows past this many entries.
const MAX_CHUNK: usize = 128;
/// Chunks made in one go (from a list of entries) hold this many.
const FILL: usize = 64;

#[derive(Clone)]
pub struct CowMap<K, V> {
    /// Each chunk is non-empty and sorted; every key of a chunk is below every key of the next.
    chunks: Vec<Arc<Vec<(K, V)>>>,
    len: usize,
}

impl<K, V> Default for CowMap<K, V> {
    fn default() -> Self {
        CowMap {
            chunks: Vec::new(),
            len: 0,
        }
    }
}

impl<K: Ord + Copy, V: Clone> CowMap<K, V> {
    pub fn new() -> Self {
        CowMap::default()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The chunk that holds `k` if any chunk does: the first whose last key is >= k.
    fn chunk_of(&self, k: &K) -> usize {
        self.chunks
            .partition_point(|c| c.last().expect("a chunk is never empty").0 < *k)
    }

    pub fn get(&self, k: &K) -> Option<&V> {
        let c = self.chunks.get(self.chunk_of(k))?;
        c.binary_search_by(|e| e.0.cmp(k)).ok().map(|j| &c[j].1)
    }

    pub fn contains_key(&self, k: &K) -> bool {
        self.get(k).is_some()
    }

    /// Sets the value of `k`; returns the value it replaces.
    pub fn insert(&mut self, k: K, v: V) -> Option<V> {
        if self.chunks.is_empty() {
            self.chunks.push(Arc::new(vec![(k, v)]));
            self.len = 1;
            return None;
        }
        // a key above every key goes at the end of the last chunk
        let i = std::cmp::min(self.chunk_of(&k), self.chunks.len() - 1);
        let c = Arc::make_mut(&mut self.chunks[i]);
        match c.binary_search_by(|e| e.0.cmp(&k)) {
            Ok(j) => Some(std::mem::replace(&mut c[j].1, v)),
            Err(j) => {
                c.insert(j, (k, v));
                self.len += 1;
                if c.len() > MAX_CHUNK {
                    let tail = c.split_off(c.len() / 2);
                    self.chunks.insert(i + 1, Arc::new(tail));
                }
                None
            }
        }
    }

    /// Removes `k`; returns its value. A run left empty is dropped, but runs are never merged after
    /// removals: many removals can leave short runs, and a copy then still costs at most one pointer
    /// per entry, no worse than a full copy of a BTreeMap.
    pub fn remove(&mut self, k: &K) -> Option<V> {
        let i = self.chunk_of(k);
        let j = self.chunks.get(i)?.binary_search_by(|e| e.0.cmp(k)).ok()?;
        let c = Arc::make_mut(&mut self.chunks[i]);
        let (_, v) = c.remove(j);
        if c.is_empty() {
            self.chunks.remove(i);
        }
        self.len -= 1;
        Some(v)
    }

    /// Every entry, in key order.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> + '_ {
        self.chunks.iter().flat_map(|c| c.iter().map(|e| (&e.0, &e.1)))
    }

    pub fn keys(&self) -> impl Iterator<Item = &K> + '_ {
        self.iter().map(|e| e.0)
    }

    pub fn values(&self) -> impl Iterator<Item = &V> + '_ {
        self.iter().map(|e| e.1)
    }
}

impl<K: Ord + Copy, V: Clone> FromIterator<(K, V)> for CowMap<K, V> {
    /// As `BTreeMap` collects: in key order, and a later entry for a key replaces an earlier one.
    fn from_iter<I: IntoIterator<Item = (K, V)>>(it: I) -> Self {
        let sorted: std::collections::BTreeMap<K, V> = it.into_iter().collect();
        let len = sorted.len();
        let mut chunks = Vec::with_capacity(len.div_ceil(FILL));
        let mut cur = Vec::with_capacity(FILL);
        for e in sorted {
            cur.push(e);
            if cur.len() == FILL {
                chunks.push(Arc::new(std::mem::replace(&mut cur, Vec::with_capacity(FILL))));
            }
        }
        if !cur.is_empty() {
            chunks.push(Arc::new(cur));
        }
        CowMap { chunks, len }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// A small deterministic generator (xorshift64*), so the test needs no dependency.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
    }

    fn same(m: &CowMap<u32, u64>, b: &BTreeMap<u32, u64>) {
        assert_eq!(m.len(), b.len());
        assert_eq!(m.is_empty(), b.is_empty());
        assert!(m.iter().map(|(k, v)| (*k, *v)).eq(b.iter().map(|(k, v)| (*k, *v))));
        for c in &m.chunks {
            assert!(!c.is_empty() && c.len() <= MAX_CHUNK);
        }
    }

    #[test]
    fn behaves_as_a_btreemap_and_copies_stay_apart() {
        for (seed, span) in [(1u64, 50u64), (7, 1_000), (99, 100_000)] {
            let mut r = Rng(seed);
            let start: Vec<(u32, u64)> = (0..3_000).map(|_| ((r.next() % span) as u32, r.next())).collect();
            let mut b: BTreeMap<u32, u64> = start.iter().copied().collect();
            let mut m: CowMap<u32, u64> = start.into_iter().collect();
            same(&m, &b);
            let mut copies = Vec::new();
            for step in 0..20_000 {
                let k = (r.next() % span) as u32;
                match r.next() % 4 {
                    0 | 1 => {
                        let v = r.next();
                        assert_eq!(m.insert(k, v), b.insert(k, v));
                    }
                    2 => assert_eq!(m.remove(&k), b.remove(&k)),
                    _ => {
                        assert_eq!(m.get(&k), b.get(&k));
                        assert_eq!(m.contains_key(&k), b.contains_key(&k));
                    }
                }
                if step % 2_000 == 0 {
                    copies.push((m.clone(), b.clone()));
                }
            }
            same(&m, &b);
            // every copy still holds what it held when it was made
            for (cm, cb) in &copies {
                same(cm, cb);
            }
            // emptied out and filled again
            for k in b.keys().copied().collect::<Vec<_>>() {
                assert_eq!(m.remove(&k), b.remove(&k));
            }
            same(&m, &b);
            assert_eq!(m.remove(&3), None);
            assert_eq!(m.insert(3, 4), None);
            assert_eq!(m.insert(3, 5), Some(4));
            b.insert(3, 5);
            same(&m, &b);
        }
    }

    #[test]
    fn a_later_entry_replaces_an_earlier_one_when_collected() {
        let m: CowMap<u32, u64> = vec![(5, 1), (2, 2), (5, 3)].into_iter().collect();
        assert!(m.iter().map(|(k, v)| (*k, *v)).eq([(2, 2), (5, 3)]));
    }

    #[test]
    fn ordered_reversed_and_interleaved_inserts_and_chunk_edges() {
        // ascending, descending, interleaved inserts; boundaries; copies on both sides
        for pattern in 0..4u32 {
            let mut m: CowMap<u32, u64> = CowMap::new();
            let mut b: BTreeMap<u32, u64> = BTreeMap::new();
            same(&m, &b);
            assert_eq!(m.get(&0), None);
            assert_eq!(m.remove(&0), None);
            let n = 2000u32;
            for i in 0..n {
                let k = match pattern {
                    0 => i,
                    1 => n - i,
                    2 => {
                        if i % 2 == 0 {
                            i
                        } else {
                            10_000 - i
                        }
                    }
                    _ => (i * 7919) % 2003,
                };
                assert_eq!(m.insert(k, i as u64), b.insert(k, i as u64));
                if i % 97 == 0 {
                    same(&m, &b);
                }
            }
            same(&m, &b);
            let snap_m = m.clone();
            let snap_b = b.clone();
            // remove first and last key of every chunk, through a copy, and check the copy-source is untouched
            let mut m2 = m.clone();
            let mut b2 = b.clone();
            let bounds: Vec<u32> = m2
                .chunks
                .iter()
                .flat_map(|c| [c.first().unwrap().0, c.last().unwrap().0])
                .collect();
            for k in bounds {
                assert_eq!(m2.remove(&k), b2.remove(&k));
            }
            same(&m2, &b2);
            // insert keys just between chunks
            let gaps: Vec<u32> = m2.chunks.windows(2).map(|w| w[0].last().unwrap().0 + 1).collect();
            for k in gaps {
                assert_eq!(m2.insert(k, 1), b2.insert(k, 1));
            }
            same(&m2, &b2);
            same(&m, &b);
            same(&snap_m, &snap_b);
            // mutate the original; the copy holds
            for k in 0..3000u32 {
                if k % 3 == 0 {
                    assert_eq!(m.remove(&k), b.remove(&k));
                } else {
                    assert_eq!(m.insert(k, 9), b.insert(k, 9));
                }
            }
            same(&m, &b);
            same(&snap_m, &snap_b);
            same(&m2, &b2);
            // drain to empty, check it
            for k in b2.keys().copied().collect::<Vec<_>>() {
                assert_eq!(m2.remove(&k), b2.remove(&k));
                assert!(m2.chunks.iter().all(|c| !c.is_empty()));
            }
            same(&m2, &b2);
            assert!(m2.chunks.is_empty());
            assert_eq!(m2.insert(u32::MAX, 1), None);
            assert_eq!(m2.insert(0, 1), None);
            b2.insert(u32::MAX, 1);
            b2.insert(0, 1);
            same(&m2, &b2);
        }
    }

    #[test]
    fn every_short_sequence_of_changes_on_a_small_map() {
        // every op sequence over keys 0..4 up to length 6, with a copy taken at every step
        fn go(m: &CowMap<u8, u8>, b: &BTreeMap<u8, u8>, depth: u32) {
            let mm: Vec<_> = m.iter().map(|(k, v)| (*k, *v)).collect();
            let bb: Vec<_> = b.iter().map(|(k, v)| (*k, *v)).collect();
            assert_eq!(mm, bb);
            assert_eq!(m.len(), b.len());
            if depth == 0 {
                return;
            }
            for k in 0..4u8 {
                let (mut m1, mut b1) = (m.clone(), b.clone());
                assert_eq!(m1.insert(k, depth as u8), b1.insert(k, depth as u8));
                go(&m1, &b1, depth - 1);
                let (mut m2, mut b2) = (m.clone(), b.clone());
                assert_eq!(m2.remove(&k), b2.remove(&k));
                go(&m2, &b2, depth - 1);
            }
            let mm2: Vec<_> = m.iter().map(|(k, v)| (*k, *v)).collect();
            assert_eq!(mm, mm2, "a copy's change reached the original");
        }
        go(&CowMap::new(), &BTreeMap::new(), 6);
    }
}
