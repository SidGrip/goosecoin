//! The mining part (chain3/goosenode/mine): the miner's threads, mining alone, the goose pool and a
//! node that mines for a pool. Nothing here has sockets: the network glue is `net::mining`.

pub mod member;
pub mod miner;
pub mod pool;
pub mod poolstore;
pub mod rx;
pub mod science;
pub mod solo;
pub mod team;

pub use member::PoolMember;
pub use miner::Miner;
pub use pool::{Pool, PoolLimits};
pub use solo::SoloMining;
