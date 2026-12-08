//! `goose_node::net::client::fetch_page` (the wallet's Kessler@Home requests), against a local stand-in server:
//! what goes out (headers, a form body), what is refused before anything goes out, and that a redirect is handed back.

use std::io::{Read, Write};
use std::net::TcpListener;

use goose_node::net::client::fetch_page;
use goose_node::net::limits::NetLimits;

/// A server that answers one request with `reply` and gives back what it was sent.
fn once(reply: &'static str) -> (u16, std::thread::JoinHandle<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = s.read(&mut buf).unwrap();
            got.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&got).to_string();
            if let Some(i) = text.find("\r\n\r\n") {
                let want = text[..i]
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                if got.len() >= i + 4 + want {
                    break;
                }
            }
        }
        s.write_all(reply.as_bytes()).unwrap();
        String::from_utf8_lossy(&got).to_string()
    });
    (port, h)
}

#[test]
fn a_cookie_and_a_form_go_out_and_a_redirect_comes_back() {
    let lim = NetLimits::default();
    let (port, h) = once("HTTP/1.1 302 Found\r\nLocation: home.php\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let (status, body, loc) = fetch_page(
        "http",
        "127.0.0.1",
        port,
        "POST",
        "/team_join_action.php",
        &[("Cookie", "auth=abc")],
        Some(b"teamid=79&submit=Yes"),
        4096,
        &lim,
    )
    .unwrap();
    let sent = h.join().unwrap();
    assert_eq!((status, body.len(), loc.as_deref()), (302, 0, Some("home.php")));
    assert!(sent.starts_with("POST /team_join_action.php HTTP/1.1\r\n"), "{sent}");
    assert!(sent.contains("\r\nCookie: auth=abc\r\n"), "{sent}");
    assert!(
        sent.contains(
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 20\r\n\r\nteamid=79&submit=Yes"
        ),
        "{sent}"
    );
    // a GET carries the cookie and no body
    let (port, h) = once("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
    let (status, body, _) = fetch_page(
        "http",
        "127.0.0.1",
        port,
        "GET",
        "/home.php",
        &[("Cookie", "auth=abc")],
        None,
        4096,
        &lim,
    )
    .unwrap();
    let sent = h.join().unwrap();
    assert_eq!((status, body.as_slice()), (200, &b"hello"[..]));
    assert!(
        sent.starts_with("GET /home.php HTTP/1.1\r\n") && !sent.contains("Content-Length"),
        "{sent}"
    );
}

#[test]
fn a_request_that_could_smuggle_a_line_is_refused_before_anything_is_sent() {
    let lim = NetLimits::default();
    let go = |m: &str, t: &str, h: &[(&str, &str)], f: Option<&[u8]>| {
        fetch_page("http", "127.0.0.1", 9, m, t, h, f, 4096, &lim)
    };
    for e in [
        go("GET", "/a b", &[], None),
        go("GET", "/a\r\nX: y", &[], None),
        go("GET", "home.php", &[], None),
        go("GET", "/x", &[("Cookie", "a\r\nX: y")], None),
        go("GET", "/x", &[("Bad Name", "v")], None),
        go("GET", "/x", &[("", "v")], None),
        go("GET", "/x", &[], Some(b"form")),
        go("POST", "/x", &[], None),
        go("DELETE", "/x", &[], None),
    ] {
        assert_eq!(e.unwrap_err().kind, "bad_request");
    }
}
