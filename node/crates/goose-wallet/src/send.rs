//! Building and signing a send (01 §7.1): the wallet makes the bytes and the node only passes them on.

use goose_rules::codec::{Send, Tx};
use goose_rules::hash::{Addr, Hash};
use goose_rules::params::Params;

use crate::keys::Keys;

/// The signed send and its id. The public key goes in only with nonce 0 (the account's first send).
pub fn build_send(
    p: &Params,
    keys: &Keys,
    to: Addr,
    amount: u64,
    fee: u64,
    nonce: u64,
) -> Result<(Hash, Vec<u8>), String> {
    let mut s = Send {
        from: keys.addr,
        to,
        amount,
        fee,
        nonce,
        pk: (nonce == 0).then(|| keys.pk.clone()),
        sig: Vec::new(),
    };
    let mut msg = p.chain_id().to_vec();
    msg.extend_from_slice(&s.core());
    s.sig = keys.sign(&msg, &p.ctx_tx)?;
    let tx = Tx::Send(s);
    Ok((tx.txid(p), tx.encode()))
}

/// "1.5" GOOSE -> base units (at most 8 decimals, no sign, no exponent).
pub fn parse_amount(text: &str, coin: u64) -> Result<u64, String> {
    let bad = || format!("{text:?} is not an amount of GOOSE");
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    let places = coin.checked_ilog10().unwrap_or(0) as usize;
    if whole.is_empty() && frac.is_empty()
        || !whole.bytes().all(|c| c.is_ascii_digit())
        || !frac.bytes().all(|c| c.is_ascii_digit())
        || frac.len() > places
    {
        return Err(bad());
    }
    let w: u64 = if whole.is_empty() {
        0
    } else {
        whole.parse().map_err(|_| bad())?
    };
    let f: u64 = if frac.is_empty() {
        0
    } else {
        format!("{frac:0<places$}").parse().map_err(|_| bad())?
    };
    w.checked_mul(coin).and_then(|x| x.checked_add(f)).ok_or_else(bad)
}

/// Base units -> "1.5" GOOSE.
pub fn show_amount(units: u64, coin: u64) -> String {
    let places = coin.checked_ilog10().unwrap_or(0) as usize;
    let (w, f) = (units / coin, units % coin);
    if f == 0 {
        return w.to_string();
    }
    let fs = format!("{f:0places$}");
    format!("{w}.{}", fs.trim_end_matches('0'))
}
