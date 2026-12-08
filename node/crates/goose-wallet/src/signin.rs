//! A pool sign-in (INTERFACE §4): the wallet signs it, the node only carries it to the pool. It names
//! the pool, so it is good for that pool alone, and runs out at `expiry` (at most 24 hours ahead).

use goose_node::mine::pool::{pool_name_ok, signin_context, signin_message};
use goose_rules::params::Params;
use serde_json::{json, Value};

use crate::keys::Keys;

pub const MAX_HOURS: u64 = 24;

pub fn sign_in(p: &Params, keys: &Keys, pool_name: &str, expiry: u64) -> Result<Value, String> {
    if !pool_name_ok(pool_name) {
        return Err("a pool name is lowercase, with no scheme, port, path or blank".into());
    }
    let sig = keys.sign(&signin_message(p, pool_name, expiry), &signin_context(p))?;
    Ok(
        json!({"addr": goose_rules::codec::to_hex(&keys.addr), "pk": goose_rules::codec::to_hex(&keys.pk),
              "expiry": expiry.to_string(), "sig": goose_rules::codec::to_hex(&sig)}),
    )
}
