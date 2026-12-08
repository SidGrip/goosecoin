//! Building a block (07 §3), from chain3/goosenode/template.py.
//!
//! [`build_template`] returns the 186 bytes of a header that lacks only its nonce, and the body
//! bytes. It reads the tip and the waiting list; it does not change the chain. An entry that no
//! longer passes when it is tried is taken out of the waiting list (P-5). A template that the rules
//! refuse is a fault of the node: it is never handed out. A split that the rules refuse is not a
//! fault: the template carries the reason code and no bytes (P-4).

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

use goose_rules::block::template_state;
use goose_rules::codec::{body_root, Body, Header};
use goose_rules::errors::ApplyError;
use goose_rules::hash::Addr;
use goose_rules::state::{state_root, View};

use crate::core::Core;
use crate::waiting::{Kind, Waiting};
use crate::Fault;

pub const HEADER_NO_NONCE: usize = 186;

#[derive(Clone, Debug, Default)]
pub struct Template {
    pub header: Option<Vec<u8>>,
    pub body: Option<Vec<u8>>,
    pub code: Option<String>,
    pub error: Option<String>,
}

impl Template {
    pub fn ok(&self) -> bool {
        self.code.is_none()
    }

    fn refused(code: &str, error: impl Into<String>) -> Template {
        Template {
            code: Some(code.into()),
            error: Some(error.into()),
            ..Default::default()
        }
    }
}

pub fn build_template(
    core: &mut Core,
    miner: Addr,
    split: &[(Addr, u32)],
    now: u64,
    extranonce: u64,
) -> Result<Template, Fault> {
    let p = core.params.clone();
    let tip = core.tip.clone();
    if !core.ready() {
        return Ok(Template::refused(
            "NOT_READY",
            "the node is catching up or under a version alarm",
        ));
    }
    if tip.time == u64::MAX {
        return Ok(Template::refused("E_TIME", "the parent has time 2^64 - 1"));
    }
    let time = now.max(tip.time + 1);
    let rec = core.tree.must(&core.store, &tip.id)?;
    let parent = core.tree.view_of(&p, &core.store, &rec)?;
    let h = tip.height + 1;
    let mut split: Vec<(Addr, u32)> = split.to_vec();
    split.sort();
    let mut hdr = Header {
        version: p.version_at(h).unwrap_or(0) as u16,
        height: h,
        prev: tip.id,
        time,
        target: parent.next_target(&p),
        miner,
        body_root: [0; 32],
        state_root: [0; 32],
        extranonce,
        nonce: 0,
    };
    // P-4: the split and the header on their own, so that a refusal is told apart from a fault
    let empty = Body::new(split.clone(), vec![], vec![]);
    let mut h0 = hdr.clone();
    h0.body_root = body_root(&p, &empty);
    match template_state(&p, &tip.state, &parent, &h0, &empty) {
        Ok(_) => {}
        Err(ApplyError::Block(e)) => {
            let c = e.code.as_str();
            return Ok(Template::refused(c, format!("the split or the miner is refused: {c}")));
        }
        Err(ApplyError::NodeFault(s)) => return Err(Fault(s)),
        Err(e) => return Err(Fault(e.to_string())),
    }
    let waiting: &mut Waiting = &mut core.waiting;
    // 01 §9: the view starts from the state the next block reads (S' at a version change)
    let next = goose_rules::offer::next_state(&p, &tip.state, tip.height);
    let mut view = View::new(&next);
    let mut size = empty.encode().len() as u64;
    let mut snaps = Vec::new();
    // P-2: the waiting snapshot and the one kept aside, with the block's own time
    let mut best: Option<crate::waiting::Slot> = None;
    for slot in [waiting.snap.clone(), waiting.aside.clone()].into_iter().flatten() {
        if goose_rules::offer::check_snapshot(&p, &tip.state, tip.height, time, &slot.raw).is_err() {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|b| Waiting::rank_of(&slot) > Waiting::rank_of(b))
        {
            best = Some(slot);
        }
    }
    if let Some(b) = best {
        snaps.push(b.snap);
        size = Body::new(split.clone(), snaps.clone(), vec![]).encode().len() as u64;
    }
    let mut txs = Vec::new();
    // what is tried: (seq, raw, kind) copied out, so that a failed entry can be dropped meanwhile
    let mut put = |seq: u64,
                   raw: &[u8],
                   txs: &mut Vec<goose_rules::codec::Tx>,
                   size: &mut u64,
                   w: &mut Waiting|
     -> Result<bool, Fault> {
        if txs.len() as u64 >= p.max_txs || *size + raw.len() as u64 > p.max_body_bytes {
            return Ok(false);
        }
        match goose_rules::offer::check_tx(&p, &mut view, tip.height, raw, true) {
            Ok(tx) => {
                txs.push(tx);
                *size += raw.len() as u64;
                Ok(true)
            }
            Err(goose_rules::offer::OfferError::Rejected(ApplyError::NodeFault(s))) => Err(Fault(s)),
            Err(_) => {
                w.drop_failed(seq); // P-5: with the same sender's later nonces
                Ok(false)
            }
        }
    };
    let admin: Vec<(u64, Vec<u8>)> = waiting.admin_entries().iter().map(|e| (e.seq, e.raw.clone())).collect();
    for (seq, raw) in admin {
        put(seq, &raw, &mut txs, &mut size, waiting)?;
    }
    // P-3: sends by fee, a sender's nonces in order
    let mut queues: HashMap<Addr, Vec<(u64, u64, u64, Vec<u8>)>> = HashMap::new(); // (nonce, fee, seq, raw)
    for e in waiting.send_entries() {
        debug_assert!(e.kind == Kind::Send);
        queues
            .entry(e.key)
            .or_default()
            .push((e.nonce, e.fee, e.seq, e.raw.clone()));
    }
    let mut heap = BinaryHeap::new();
    for (s, q) in queues.iter_mut() {
        q.sort_by_key(|x| x.0);
        heap.push(Reverse((Reverse(q[0].1), q[0].2, *s, 0usize)));
    }
    while let Some(Reverse((_, _, s, i))) = heap.pop() {
        if txs.len() as u64 >= p.max_txs {
            break;
        }
        let q = &queues[&s];
        let (_, _, seq, raw) = &q[i];
        if !put(*seq, raw, &mut txs, &mut size, waiting)? {
            continue;
        }
        if i + 1 < q.len() {
            let nx = &q[i + 1];
            heap.push(Reverse((Reverse(nx.1), nx.2, s, i + 1)));
        }
    }
    let body = Body::new(split, snaps, txs);
    hdr.body_root = body_root(&p, &body);
    let ns = match template_state(&p, &tip.state, &parent, &hdr, &body) {
        Ok(s) => s,
        Err(e) => {
            // a refused template is a refused template, not a fault of the store: the caller drops it
            // and the node goes on (the pool already builds again without its split)
            return Ok(Template::refused(
                "template_refused",
                format!("the rules refused a template that was built from judged entries: {e}"),
            ));
        }
    };
    hdr.state_root = state_root(&p, &ns);
    Ok(Template {
        header: Some(hdr.encode()[..HEADER_NO_NONCE].to_vec()),
        body: Some(body.encode()),
        code: None,
        error: None,
    })
}
