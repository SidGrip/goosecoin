//! A body or an answer made of millions of tiny items must not cost memory out of proportion to its
//! text: a long list of anything but hex texts is refused early, and lists of hex texts are read
//! straight into bytes. One test, because the peak is measured process-wide.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};

use goose_node::net::client::{fetch, fetch_lists};
use goose_node::net::json::ListSpec;
use goose_node::net::limits::NetLimits;
use goose_node::net::wire;

struct Counting;
static NOW: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        if !p.is_null() {
            let now = NOW.fetch_add(l.size(), Ordering::Relaxed) + l.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l);
        NOW.fetch_sub(l.size(), Ordering::Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = System.realloc(p, l, new);
        if !q.is_null() {
            let now = if new >= l.size() {
                NOW.fetch_add(new - l.size(), Ordering::Relaxed) + (new - l.size())
            } else {
                NOW.fetch_sub(l.size() - new, Ordering::Relaxed) - (l.size() - new)
            };
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        q
    }
}

#[global_allocator]
static A: Counting = Counting;

/// What `f` allocated at its most, over what was held before it began.
fn peak_of<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = NOW.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let r = f();
    (r, PEAK.load(Ordering::Relaxed).saturating_sub(base))
}

fn zeros(prefix: &str, len: usize, suffix: &str) -> Vec<u8> {
    let mut b = prefix.as_bytes().to_vec();
    while b.len() + suffix.len() + 2 <= len {
        b.extend_from_slice(b"0,");
    }
    b.extend_from_slice(b"0");
    b.extend_from_slice(suffix.as_bytes());
    b
}

/// A peer that answers one request with this body (kept for good, so that it is never freed while a
/// measurement runs).
fn peer(body: &'static [u8]) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let Ok((mut s, _)) = l.accept() else { return };
        let mut buf = [0u8; 4096];
        let _ = s.read(&mut buf);
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let _ = s.write_all(head.as_bytes());
        let _ = s.write_all(body);
    });
    port
}

const MIB: usize = 1 << 20;

#[test]
fn many_tiny_items_stay_cheap() {
    // a post of the biggest size a call may have: a list of zeros
    let post = zeros("{\"headers\":[", 1_200_000, "]}");
    let (r, peak) = peak_of(|| wire::parse_object(&post, 4));
    assert!(r.is_err(), "a list of zeros is not an object of few values");
    assert!(peak < 2 * MIB, "inbound parse peaked at {peak} bytes");

    // the same for a call whose key is a list of hex texts
    let mut spec = ListSpec::new("headers", 3000);
    spec.exact = Some(194);
    spec.min_items = 1;
    let (r, peak) = peak_of(|| wire::parse_object_lists(&post, 4, &[spec.clone()]));
    let mut p = r.unwrap();
    assert!(peak < 2 * MIB, "inbound list parse peaked at {peak} bytes");
    assert_eq!(p.take("headers").unwrap_err().error, "too_large");

    // 3000 real-sized headers come out as bytes, and cost about their size
    let item = "ab".repeat(194);
    let ok = format!("{{\"headers\":[{}]}}", vec![format!("\"{item}\""); 3000].join(",")).into_bytes();
    let (r, peak) = peak_of(|| wire::parse_object_lists(&ok, 4, &[spec.clone()]));
    let got = r.unwrap().take("headers").unwrap();
    assert_eq!(got.len(), 3000);
    assert!(got.iter().all(|h| h.len() == 194 && h[0] == 0xab));
    assert!(peak < 2 * MIB, "3000 headers peaked at {peak} bytes");

    // a peer's answer of the biggest size a call accepts, in the shape of the block list
    let answer: &'static [u8] = Box::leak(zeros("{\"ok\":true,\"blocks\":[", 8_065_536, "]}").into_boxed_slice());
    let lim = NetLimits::default();
    let port = peer(answer);
    let (r, peak) = peak_of(|| {
        fetch(
            "http",
            "127.0.0.1",
            port,
            "GET",
            "/p2p/blocks?from=1&bytes=4000000",
            None,
            8_065_536,
            false,
            &lim,
        )
    });
    assert_eq!(r.unwrap_err().kind, "bad_answer");
    assert!(peak < 40 * MIB, "outbound fetch peaked at {peak} bytes");

    let mut spec = ListSpec::new("blocks", 4096);
    spec.item_min = 194;
    let port = peer(answer);
    let (r, peak) = peak_of(|| {
        fetch_lists(
            "http",
            "127.0.0.1",
            port,
            "GET",
            "/p2p/blocks?from=1&bytes=4000000",
            None,
            8_065_536,
            false,
            &lim,
            &[spec],
        )
    });
    let (st, mut p, _) = r.unwrap();
    assert_eq!(st, 200);
    assert!(p.take("blocks").is_err());
    assert!(peak < 40 * MIB, "outbound list fetch peaked at {peak} bytes");
}
