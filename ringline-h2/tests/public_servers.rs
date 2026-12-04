//! Integration tests against public HTTP/2 servers.
//!
//! These tests are `#[ignore]` by default because they require network access.
//! They run on a schedule (`.github/workflows/public-servers.yml`), not on pull
//! requests; the per-PR suite is `nginx_servers.rs`. Run them manually with:
//!
//!   cargo test -p ringline-h2 --test public_servers -- --ignored --nocapture

mod support;

use std::net::{SocketAddr, ToSocketAddrs};

use support::{H2Client, public_roots};

// -- Helpers --

fn resolve(host: &str, port: u16) -> SocketAddr {
    format!("{host}:{port}")
        .to_socket_addrs()
        .expect("DNS resolution failed")
        .next()
        .expect("no addresses found")
}

// -- Tests --

#[test]
#[ignore]
fn h2_google() {
    let addr = resolve("www.google.com", 443);
    println!("Connecting to www.google.com ({addr}) ...");

    let mut client = H2Client::connect(addr, "www.google.com", public_roots());
    println!("TLS + HTTP/2 handshake complete");

    let stream = client.send_get("www.google.com", "/");
    println!("Sent GET / request");

    let (status, headers, body) = client.recv_response(stream);
    println!("Response: HTTP/2 {status}");
    for h in &headers {
        println!(
            "  {}: {}",
            std::str::from_utf8(&h.name).unwrap_or("?"),
            std::str::from_utf8(&h.value).unwrap_or("?"),
        );
    }
    println!("Body: {} bytes", body.len());

    assert!(
        status == 200 || status == 301 || status == 302,
        "unexpected status {status}"
    );
    assert!(!body.is_empty(), "empty body");
}

#[test]
#[ignore]
fn h2_cloudflare() {
    let addr = resolve("cloudflare.com", 443);
    println!("Connecting to cloudflare.com ({addr}) ...");

    let mut client = H2Client::connect(addr, "cloudflare.com", public_roots());
    println!("TLS + HTTP/2 handshake complete");

    let stream = client.send_get("cloudflare.com", "/");
    println!("Sent GET / request");

    let (status, headers, body) = client.recv_response(stream);
    println!("Response: HTTP/2 {status}");
    for h in &headers {
        println!(
            "  {}: {}",
            std::str::from_utf8(&h.name).unwrap_or("?"),
            std::str::from_utf8(&h.value).unwrap_or("?"),
        );
    }
    println!("Body: {} bytes", body.len());

    assert!(
        status == 200 || status == 301 || status == 302 || status == 403,
        "unexpected status {status}"
    );
}
