//! 02 §9, last two paragraphs: one transaction or one snapshot offered to a node on its own (the
//! waiting list of 07 §4). This adds no rule: it runs the checks a block's entries go through, with
//! h = tip height + 1 and the tip's time in the place of header.time. Mirrors `chain3/goose3/offer.py`.

use std::borrow::Cow;

use crate::block::{check_and_apply_tx, check_tx_stateless};
use crate::codec::{check_content, frame_body, Snapshot, Tx};
use crate::errors::{ApplyError, CodecError};
use crate::params::Params;
use crate::science;
use crate::state::{State, View};

/// Why an offered entry is refused.
#[derive(Debug)]
pub enum OfferError {
    /// The bytes are not exactly one entry (01 §8): not a reason code.
    NotAnEntry(CodecError),
    /// The entry breaks a rule (the block's reason code), or a node fault.
    Rejected(ApplyError),
}

fn framed(p: &Params, tip_height: u64, raw: &[u8], tx: bool) -> Result<crate::codec::Body, CodecError> {
    let mut data = Vec::with_capacity(raw.len() + 13);
    data.extend_from_slice(&0u32.to_le_bytes());
    data.push(1);
    if tx {
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(raw);
    } else {
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(raw);
        data.extend_from_slice(&0u32.to_le_bytes());
    }
    if data.len() as u64 > p.max_body_bytes {
        return Err(CodecError("not an entry: the body would be longer than MAX_BODY_BYTES"));
    }
    let v = p.version_at(tip_height + 1).unwrap_or(0) as u16;
    let body = frame_body(v, &data)?;
    check_content(p, &body)?;
    let one = if tx {
        body.txs.len() == 1 && body.txs[0].encode() == raw
    } else {
        body.snapshots.len() == 1 && body.snapshots[0].encode() == raw
    };
    if !one {
        return Err(CodecError("not exactly one entry"));
    }
    Ok(body)
}

/// The transaction these bytes are, as the one entry of the next block's body.
pub fn decode_tx(p: &Params, tip_height: u64, raw: &[u8]) -> Result<Tx, CodecError> {
    Ok(framed(p, tip_height, raw, true)?.txs.remove(0))
}

pub fn decode_snapshot(p: &Params, tip_height: u64, raw: &[u8]) -> Result<Snapshot, CodecError> {
    Ok(framed(p, tip_height, raw, false)?.snapshots.remove(0))
}

/// The state that the next block reads: S' of 01 §9 when that block is the first of a version with
/// a one-time change, and `state` itself otherwise. A view that judges entries for the next block
/// (a waiting list, 07 §4, or a template, 07 §3) starts here.
pub fn next_state<'a>(p: &Params, state: &'a State, tip_height: u64) -> Cow<'a, State> {
    p.state_for_block(state, tip_height + 1)
}

/// One transaction, judged by 02 §5 and §6 for its type with h = tip_height + 1. `view` is the
/// running view to judge against (the waiting list's); on success the entry is applied to it.
/// The caller answers for where the view started: from [`next_state`], the state the next block
/// reads (S' of 01 §9 at a version with a one-time change).
/// `sig_checked` leaves out the signature check of an entry this node has checked already.
pub fn check_tx(p: &Params, view: &mut View, tip_height: u64, raw: &[u8], sig_checked: bool) -> Result<Tx, OfferError> {
    let tx = decode_tx(p, tip_height, raw).map_err(OfferError::NotAnEntry)?;
    check_tx_stateless(p, &tx).map_err(OfferError::Rejected)?;
    check_and_apply_tx(p, &tx, tip_height + 1, view, !sig_checked).map_err(OfferError::Rejected)?;
    Ok(tx)
}

/// One snapshot, judged by 08 §4 with h = tip_height + 1 and tip_time for header.time. Nothing is applied.
/// `s` is the tip's own state: the state the next block reads (01 §9) is made from it here.
pub fn check_snapshot(
    p: &Params,
    s: &State,
    tip_height: u64,
    tip_time: u64,
    raw: &[u8],
) -> Result<Snapshot, OfferError> {
    let snap = decode_snapshot(p, tip_height, raw).map_err(OfferError::NotAnEntry)?;
    let rej = |e| OfferError::Rejected(ApplyError::Block(e));
    science::check_snapshot_addrs(&snap).map_err(rej)?;
    let s = next_state(p, s, tip_height);
    science::check_snapshot(p, &s, &snap, tip_height + 1, tip_time, true).map_err(rej)?;
    Ok(snap)
}
