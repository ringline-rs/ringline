//! HTTP/2 tests against the self-hosted nginx the per-PR CI job starts
//! (`.github/nginx/`).
//!
//! These tests are `#[ignore]` because they need that server. Start it with
//! `.github/nginx/run.sh`, then run:
//!
//!   RINGLINE_TEST_NGINX_ADDR=127.0.0.1:8443 RINGLINE_TEST_NGINX_HOST=localhost \
//!   RINGLINE_TEST_NGINX_CA=<dir printed by run.sh>/cert.pem \
//!   cargo test -p ringline-h2 --test nginx_servers -- --ignored --nocapture

mod support;

use support::{H2Client, Nginx};

#[test]
#[ignore]
fn h2_nginx_get() {
    let n = Nginx::from_env();
    let mut client = H2Client::connect(n.addr, &n.host, n.roots.clone());
    let stream = client.send_get(&n.host, "/");
    let (status, _headers, body) = client.recv_response(stream);
    assert_eq!(status, 200);
    assert_eq!(body, b"ringline nginx test body\n");
}

#[test]
#[ignore]
fn h2_nginx_multiple_requests_on_one_connection() {
    let n = Nginx::from_env();
    let mut client = H2Client::connect(n.addr, &n.host, n.roots.clone());
    for path in ["/", "/large", "/"] {
        let stream = client.send_get(&n.host, path);
        let (status, _headers, body) = client.recv_response(stream);
        assert_eq!(status, 200, "GET {path}");
        let want = if path == "/large" { 1 << 20 } else { 25 };
        assert_eq!(body.len(), want, "GET {path}");
    }
}

#[test]
#[ignore]
fn h2_nginx_not_found() {
    let n = Nginx::from_env();
    let mut client = H2Client::connect(n.addr, &n.host, n.roots.clone());
    let stream = client.send_get(&n.host, "/missing");
    let (status, _headers, _body) = client.recv_response(stream);
    assert_eq!(status, 404);
}

/// A client that does not trust the certificate must fail the handshake, so a
/// pass above means the CA was used.
#[test]
#[ignore]
fn h2_nginx_rejects_untrusted_certificate() {
    let n = Nginx::from_env();
    let r = std::panic::catch_unwind(|| {
        H2Client::connect(n.addr, &n.host, support::public_roots());
    });
    assert!(r.is_err(), "handshake succeeded without trusting the CA");
}
