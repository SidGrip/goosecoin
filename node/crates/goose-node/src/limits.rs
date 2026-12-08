//! Every number of 07, each with its section, in one place (chain3/goosenode/limits.py). A test can
//! give the core a `Limits` with other values; nothing else in the node holds a policy number.

use goose_rules::bigint::U512;
use goose_rules::params::REORG_LIMIT as RULES_REORG_LIMIT;
use goose_rules::pow::work_of_target;

#[derive(Clone, Debug)]
pub struct Limits {
    // 07 §1 blocks from the future
    pub future_limit: u64,
    pub future_keep: u64,
    pub hold_max: usize,
    pub clock_min_peers: usize,
    pub clock_off: i64,
    // 07 §2 best chain
    pub reorg_limit: u64,
    pub max_headers_per_offer: usize,
    pub side_blocks: usize,
    pub side_bytes: u64,
    pub keep_states: usize,
    pub state_every: u64,
    // 05 §4 the tip's state root worked out again from nothing, every this many blocks (and after
    // every switch of branch); 0 counts as 1, every block
    pub fresh_root_every: u64,
    // 07 §4 waiting transactions
    pub wait_txs: usize,
    pub wait_bytes: usize,
    pub wait_per_sender: usize,
    pub wait_seconds: u64,
    pub wait_admin: usize,
    // 07 §5 talking to peers
    pub bad_headers: usize,
    pub orphans_per_peer: usize,
    pub orphans_total: usize,
    pub want_peers: usize,
    pub missing_seconds: u64,
    pub ask_timeout: u64,
    pub ask_retry: u64,
    pub ask_retry_max: u64,
    pub max_missing: usize,
    pub wanted_batch: usize,
    pub wanted_scan: usize,
    pub max_peers: usize,
    pub far_seen: usize,
    pub alarms: usize,
    pub version_lead: u64,
    // penalties (points against the peer); 07 says only "may penalise"
    pub pen_not_a_block: u32,
    pub pen_malformed: u32,
    pub pen_wrong_body: u32,
    pub pen_invalid_header: u32,
    pub pen_invalid_block: u32,
    pub pen_bad_tx: u32,
    pub pen_bad_snapshot: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            future_limit: 120,
            future_keep: 7200,
            hold_max: 64,
            clock_min_peers: 8,
            clock_off: 60,
            reorg_limit: RULES_REORG_LIMIT,
            max_headers_per_offer: 3000,
            side_blocks: 4096,
            side_bytes: 256 * 1024 * 1024,
            keep_states: 8,
            state_every: 100,
            fresh_root_every: 1000,
            wait_txs: 5000,
            wait_bytes: 16 * 1024 * 1024,
            wait_per_sender: 16,
            wait_seconds: 24 * 3600,
            wait_admin: 8,
            bad_headers: 10000,
            orphans_per_peer: 8,
            orphans_total: 64,
            want_peers: 3,
            missing_seconds: 24 * 3600,
            ask_timeout: 120,
            ask_retry: 10,
            ask_retry_max: 120,
            max_missing: 50000,
            wanted_batch: 128,
            wanted_scan: 1000,
            max_peers: 4096,
            far_seen: 1024,
            alarms: 64,
            version_lead: 6,
            pen_not_a_block: 10,
            pen_malformed: 20,
            pen_wrong_body: 20,
            pen_invalid_header: 100,
            pen_invalid_block: 100,
            pen_bad_tx: 10,
            pen_bad_snapshot: 10,
        }
    }
}

impl Limits {
    /// 07 §2, the one place that says how far back a reorg can reach: the other chain is refused if
    /// `own > REORG_LIMIT * work(fork)`, with `own` the chain work of the node's blocks above the fork
    /// and `work(fork)` the work of the fork block itself (04 §4).
    pub fn reorg_refused(&self, own: &U512, fork_unit_work: &U512) -> bool {
        *own > fork_unit_work.mul_u64(self.reorg_limit)
    }
}

/// work(block) of 04 §4 for a target.
pub fn unit_work(target: &[u8; 32]) -> U512 {
    work_of_target(&U512::from_be32(target))
}
