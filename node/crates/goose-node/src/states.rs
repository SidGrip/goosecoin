//! States of recent blocks, state files, replay (chain3/goosenode/states.py).
//!
//! In memory: the first state for ever, the tip's state and the states of the KEEP_STATES blocks
//! below it on the best chain (`window`), and a few states of side-branch blocks (`side`). Any other
//! state of a fully valid block is found from the nearest state file at or below it on its own
//! chain, plus a full apply of the blocks between.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use goose_rules::block::{apply_block_ex, ParentIs};
use goose_rules::difficulty::HeaderChain;
use goose_rules::errors::ApplyError;
use goose_rules::params::Params;
use goose_rules::state::State;
use goose_rules::statefile;
use indexmap::IndexMap;

use crate::limits::Limits;
use crate::store::{Id, Store};
use crate::tree::{extended, Hdr, Tree};
use crate::Fault;

pub const SIDE_STATES: usize = 4;

pub struct States {
    pub first: Arc<State>,
    pub first_id: Id,
    /// block id -> state, best chain, newest last
    pub window: IndexMap<Id, Arc<State>>,
    /// block id -> state, least recently used first
    pub side: IndexMap<Id, Arc<State>>,
    /// block id -> (height, name): the listed state files
    pub files: HashMap<Id, (u64, String)>,
    pub bad_files: HashSet<Id>,
    pub warnings: Vec<String>,
}

/// The state after `rec`, from the state after its parent and the parent's view. Full checks.
pub fn apply_rec(
    p: &Params,
    st: &Store,
    state: &State,
    view: &HeaderChain,
    rec: &Hdr,
) -> Result<(Arc<State>, HeaderChain), Fault> {
    let body = st
        .body(&rec.id)?
        .ok_or_else(|| Fault("the body of a fully valid block is missing from the store".into()))?;
    let mut block = rec.raw.clone();
    block.extend_from_slice(&body);
    match apply_block_ex(p, state, view, &block, ParentIs::Known, true, None) {
        Ok(a) => Ok((Arc::new(a.state), extended(p, view, rec.id, rec.time, rec.target))),
        Err(ApplyError::NodeFault(s)) => Err(Fault(s)),
        Err(e) => Err(Fault(format!("a stored block no longer applies: {e}"))),
    }
}

impl States {
    pub fn new(p: &Params, first: Arc<State>) -> States {
        States {
            first,
            first_id: p.chain_id(),
            window: IndexMap::new(),
            side: IndexMap::new(),
            files: HashMap::new(),
            bad_files: HashSet::new(),
            warnings: Vec::new(),
        }
    }

    pub fn warn(&mut self, text: String) {
        eprintln!("WARNING {text}");
        self.warnings.push(text);
        if self.warnings.len() > 64 {
            let n = self.warnings.len() - 64;
            self.warnings.drain(..n);
        }
    }

    pub fn mem(&mut self, bid: &Id) -> Option<Arc<State>> {
        if *bid == self.first_id {
            return Some(self.first.clone());
        }
        if let Some(s) = self.window.get(bid) {
            return Some(s.clone());
        }
        let s = self.side.shift_remove(bid)?;
        self.side.insert(*bid, s.clone());
        Some(s)
    }

    pub fn remember_side(&mut self, bid: Id, state: Arc<State>) {
        self.side.shift_remove(&bid);
        self.side.insert(bid, state);
        while self.side.len() > SIDE_STATES {
            self.side.shift_remove_index(0);
        }
    }

    /// The state after the fully valid block `rec` (ST-2).
    pub fn get(&mut self, p: &Params, st: &Store, tree: &Tree, rec: &Arc<Hdr>) -> Result<Arc<State>, Fault> {
        if let Some(s) = self.mem(&rec.id) {
            return Ok(s);
        }
        let mut chain = Vec::new();
        let mut cur = rec.clone();
        let base = loop {
            let mut base = self.mem(&cur.id);
            if base.is_none() && self.files.contains_key(&cur.id) && !self.bad_files.contains(&cur.id) {
                base = self.load_file(p, st, &cur);
            }
            if let Some(b) = base {
                break b;
            }
            chain.push(cur.clone());
            if cur.height <= p.genesis_height {
                return Err(Fault("no state to start from".into()));
            }
            cur = tree.must(st, &cur.parent)?;
        };
        if chain.is_empty() {
            return Ok(base);
        }
        let mut view = tree.view_of(p, st, &cur)?;
        let mut state = base;
        for r in chain.iter().rev() {
            let (ns, nv) = apply_rec(p, st, &state, &view, r)?;
            state = ns;
            view = nv;
        }
        Ok(state)
    }

    pub fn load_file(&mut self, p: &Params, st: &Store, rec: &Hdr) -> Option<Arc<State>> {
        let (height, name) = self.files.get(&rec.id)?.clone();
        let _ = height;
        let mut root = [0u8; 32];
        root.copy_from_slice(&rec.raw[146..178]);
        let res = std::fs::read(st.state_path(&name))
            .map_err(|e| e.to_string())
            .and_then(|data| statefile::read_state(p, &data, Some(&root)).map_err(|e| e.to_string()))
            .and_then(|(s, h)| {
                if h != rec.height {
                    Err("item 6: height".to_string())
                } else {
                    Ok(s)
                }
            });
        match res {
            Ok(s) => Some(Arc::new(s)),
            Err(e) => {
                self.bad_files.insert(rec.id);
                self.warn(format!("state file {name} is damaged and skipped: {e}"));
                None
            }
        }
    }

    // ------------------------------------------------------------ the window of the best chain

    pub fn set_tip(&mut self, keep: usize, rec: &Hdr, state: Arc<State>) {
        self.window.shift_remove(&rec.id);
        self.window.insert(rec.id, state);
        while self.window.len() > keep + 1 {
            self.window.shift_remove_index(0);
        }
    }

    /// After a switch: the states of the tip and of the KEEP_STATES blocks below it (ST-1).
    pub fn rebuild_window(
        &mut self,
        p: &Params,
        st: &Store,
        tree: &Tree,
        lim: &Limits,
        tip_rec: &Arc<Hdr>,
        tip_state: Arc<State>,
    ) -> Result<(), Fault> {
        let mut recs = vec![tip_rec.clone()];
        while recs.len() < lim.keep_states + 1 && recs.last().unwrap().height > p.genesis_height {
            let par = recs.last().unwrap().parent;
            recs.push(tree.must(st, &par)?);
        }
        let mut have: Vec<Option<Arc<State>>> = recs.iter().map(|r| self.mem(&r.id)).collect();
        have[0] = Some(tip_state);
        let start = match (0..recs.len()).rev().find(|&i| have[i].is_some()) {
            Some(s) => s,
            None => {
                let s = recs.len() - 1;
                have[s] = Some(self.get(p, st, tree, &recs[s])?);
                s
            }
        };
        let mut new = IndexMap::new();
        let mut state = have[start].clone().unwrap();
        let mut view = if start > 0 {
            Some(tree.view_of(p, st, &recs[start])?)
        } else {
            None
        };
        new.insert(recs[start].id, state.clone());
        for i in (0..start).rev() {
            let r = &recs[i];
            if let Some(s) = &have[i] {
                state = s.clone();
                view = view.map(|v| extended(p, &v, r.id, r.time, r.target));
            } else {
                let v = view.as_ref().expect("a view below a missing state");
                let (ns, nv) = apply_rec(p, st, &state, v, r)?;
                state = ns;
                view = Some(nv);
            }
            new.insert(r.id, state.clone());
        }
        self.window = new;
        Ok(())
    }

    // ------------------------------------------------------------ state files (S-4)

    pub fn file_name(rec: &Hdr) -> String {
        let hex: String = rec.id[..8].iter().map(|b| format!("{b:02x}")).collect();
        format!("state-{}-{}", rec.height, hex)
    }

    /// Written, synced and renamed here; the caller lists it in the same transaction that makes the
    /// block part of the best chain, then calls `listed`. The name, or None.
    pub fn write_file(
        &self,
        p: &Params,
        st: &Store,
        lim: &Limits,
        rec: &Hdr,
        state: &State,
    ) -> Result<Option<String>, Fault> {
        if self.files.contains_key(&rec.id)
            || !rec.height.is_multiple_of(lim.state_every)
            || rec.height <= p.genesis_height
        {
            return Ok(None);
        }
        let name = Self::file_name(rec);
        let data = statefile::write_state(p, state, rec.height).map_err(Fault)?;
        st.write_file_durably(&name, &data)?;
        Ok(Some(name))
    }

    pub fn listed(&mut self, rec: &Hdr, name: String) {
        self.files.insert(rec.id, (rec.height, name));
        self.bad_files.remove(&rec.id);
    }

    pub fn load_listed(&mut self, st: &Store) -> Result<(), Fault> {
        for (bid, h, name) in st.statefiles()? {
            self.files.insert(bid, (h, name));
        }
        Ok(())
    }
}
