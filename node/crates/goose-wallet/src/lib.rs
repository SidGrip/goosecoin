//! goose-wallet: the goosecoin-3 wallet core, with no screens. Keys (01 §4), `goose1` addresses
//! (01 §3), recovery words, the key file, sends (01 §7.1), pool sign-ins (INTERFACE §4) and the
//! node's wallet calls (INTERFACE §3), and signed messages (proof that a wallet holds an address). A UI layer (the `goosewallet` command line now, the wallet's
//! screens later) calls these and nothing else; nothing here opens a port or talks to anything but
//! the node it is given.

pub mod addr;
pub mod keyfile;
pub mod keys;
pub mod link;
pub mod message;
pub mod node;
pub mod send;
pub mod signin;
pub mod words;

use goose_rules::params::Params;

/// The parameters of a network this wallet knows. goosecoin-3 opens only in a build that has its constants
/// pinned (06 §2); a build without them opens only the test and rehearsal networks.
pub fn params(net: &str) -> Result<Params, String> {
    params_for(net, &[], None)
}

/// [`params`] with a test node's changes (`--test-param NAME=N`, `--genesis-time`, goosecoin-3-test
/// only), so that the wallet signs for the chain that node runs.
pub fn params_for(net: &str, test_params: &[String], genesis_time: Option<i128>) -> Result<Params, String> {
    if net == "goosecoin-3" && goose_rules::pinned::pin_of(net) == Some(goose_rules::pinned::Pinned::NotYet) {
        return Err("this build does not have the goosecoin-3 values pinned: use goosecoin-3-test or goosecoin-3-rehearsal".into());
    }
    let v = goose_node::testnet::test_values(net, test_params, genesis_time)?;
    Params::new(v).map_err(|e| e.to_string())
}
