//! The pool's peer key: an IPv6 /64 counts as one peer (review of 2026-12-02).

use goose_node::net::mining::peer_key;

#[test]
fn ipv6_counts_by_its_64() {
    assert_eq!(peer_key("2001:db8:1:2:aaaa::1"), peer_key("2001:db8:1:2:bbbb::9"));
    assert_ne!(peer_key("2001:db8:1:2::1"), peer_key("2001:db8:1:3::1"));
    assert_eq!(peer_key("203.0.113.7"), "203.0.113.7");
    assert_eq!(peer_key("::ffff:203.0.113.7"), "203.0.113.7");
}
