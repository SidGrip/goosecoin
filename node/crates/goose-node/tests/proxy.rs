//! The proxy setting (net::client::set_proxy): a request goes through a SOCKS5 proxy (which gets the
//! name, not an address resolved here) and through an HTTP proxy's CONNECT. One test: the proxy is
//! process-wide.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use goose_node::net::client::{fetch, set_proxy, Proxy};
use goose_node::net::limits::NetLimits;

/// A peer that answers one JSON object to every request.
fn peer() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let body = b"{\"ok\":true,\"via\":\"peer\"}";
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            );
            let _ = s.write_all(body);
        }
    });
    port
}

fn pipe(a: TcpStream, b: TcpStream) {
    let (mut a2, mut b2) = (a.try_clone().unwrap(), b.try_clone().unwrap());
    let (mut a, mut b) = (a, b);
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut a2, &mut b2);
    });
    let _ = std::io::copy(&mut b, &mut a);
}

/// A SOCKS5 proxy (no login) that records the names it was asked for, and connects them to `to`.
fn socks(to: u16, names: Arc<Mutex<Vec<String>>>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let names = names.clone();
            std::thread::spawn(move || {
                let mut g = [0u8; 3];
                s.read_exact(&mut g).unwrap();
                assert_eq!(g, [5, 1, 0]);
                s.write_all(&[5, 0]).unwrap();
                let mut h = [0u8; 5];
                s.read_exact(&mut h).unwrap();
                assert_eq!(&h[..4], &[5, 1, 0, 3]); // a name, not an address
                let mut name = vec![0u8; h[4] as usize];
                s.read_exact(&mut name).unwrap();
                let mut p = [0u8; 2];
                s.read_exact(&mut p).unwrap();
                names.lock().unwrap().push(format!(
                    "{}:{}",
                    String::from_utf8(name).unwrap(),
                    u16::from_be_bytes(p)
                ));
                let up = TcpStream::connect(("127.0.0.1", to)).unwrap();
                s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
                pipe(s, up);
            });
        }
    });
    port
}

/// An HTTP proxy that answers CONNECT and connects to `to`.
fn http_proxy(to: u16, asked: Arc<Mutex<Vec<String>>>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let asked = asked.clone();
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    s.read_exact(&mut b).unwrap();
                    head.push(b[0]);
                }
                asked.lock().unwrap().push(
                    String::from_utf8(head.clone())
                        .unwrap()
                        .lines()
                        .next()
                        .unwrap()
                        .to_string(),
                );
                let up = TcpStream::connect(("127.0.0.1", to)).unwrap();
                s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").unwrap();
                pipe(s, up);
            });
        }
    });
    port
}

#[test]
fn requests_go_through_the_proxy_that_is_set() {
    assert!(Proxy::parse("ftp://x:1").is_err());
    assert!(Proxy::parse("socks5://host").is_err());
    assert!(Proxy::parse("socks5://user@host:9050").is_err());
    assert_eq!(
        Proxy::parse("socks5h://127.0.0.1:9050/").unwrap(),
        Proxy::Socks5 {
            host: "127.0.0.1".into(),
            port: 9050
        }
    );
    let lim = NetLimits::default();
    let target = peer();
    let names = Arc::new(Mutex::new(vec![]));
    let sp = socks(target, names.clone());
    // the name "goose.invalid" does not resolve here: only the proxy could reach it
    assert!(fetch(
        "http",
        "goose.invalid",
        80,
        "GET",
        "/api/status",
        None,
        4096,
        false,
        &lim
    )
    .is_err());
    set_proxy(Some(Proxy::Socks5 {
        host: "127.0.0.1".into(),
        port: sp,
    }));
    let (st, obj, _) = fetch(
        "http",
        "goose.invalid",
        80,
        "GET",
        "/api/status",
        None,
        4096,
        false,
        &lim,
    )
    .unwrap();
    assert_eq!(st, 200);
    assert_eq!(obj["via"], "peer");
    assert_eq!(names.lock().unwrap().as_slice(), ["goose.invalid:80"]);
    // this machine itself never goes through the proxy (the Full wallet's own node)
    let (st, _, ip) = fetch("http", "127.0.0.1", target, "GET", "/api/status", None, 4096, false, &lim).unwrap();
    assert_eq!((st, ip.map(|i| i.is_loopback())), (200, Some(true)));
    assert_eq!(names.lock().unwrap().len(), 1);
    // a learned peer's name is refused through the proxy (it could resolve to a private address
    // there); an onion name goes to the proxy
    assert_eq!(
        fetch("http", "goose.invalid", 80, "GET", "/", None, 4096, true, &lim).unwrap_err().kind,
        "private"
    );
    let (st, _, ip) = fetch("http", "goose.onion", 80, "GET", "/api/status", None, 4096, true, &lim).unwrap();
    assert_eq!((st, ip), (200, None));
    assert_eq!(names.lock().unwrap().as_slice(), ["goose.invalid:80", "goose.onion:80"]);
    // a private address is still refused when only public peers are allowed
    assert_eq!(
        fetch("http", "10.1.2.3", 80, "GET", "/", None, 4096, true, &lim)
            .unwrap_err()
            .kind,
        "private"
    );

    let asked = Arc::new(Mutex::new(vec![]));
    let hp = http_proxy(target, asked.clone());
    set_proxy(Some(Proxy::Http {
        host: "127.0.0.1".into(),
        port: hp,
    }));
    let (st, obj, _) = fetch(
        "http",
        "goose.invalid",
        8470,
        "GET",
        "/api/status",
        None,
        4096,
        false,
        &lim,
    )
    .unwrap();
    assert_eq!((st, obj["via"].as_str()), (200, Some("peer")));
    assert_eq!(
        asked.lock().unwrap().as_slice(),
        ["CONNECT goose.invalid:8470 HTTP/1.1"]
    );

    set_proxy(None);
    assert!(fetch(
        "http",
        "goose.invalid",
        80,
        "GET",
        "/api/status",
        None,
        4096,
        false,
        &lim
    )
    .is_err());
}
