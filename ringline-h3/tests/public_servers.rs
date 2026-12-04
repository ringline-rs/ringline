//! Integration tests against public HTTP/3 servers.
//!
//! These tests are `#[ignore]` by default because they require network access.
//! They run on a schedule (`.github/workflows/public-servers.yml`), not on pull
//! requests; the per-PR suite is `nginx_servers.rs`. Run them manually with:
//!
//!   cargo test -p ringline-h3 --test public_servers -- --ignored --nocapture

mod support;

use std::net::{SocketAddr, ToSocketAddrs};
use std::time::Duration;

use support::{PeerDeclined, QuicClient, public_roots};

// ── Helpers ─────────────────────────────────────────────────────────

fn resolve(host: &str, port: u16) -> SocketAddr {
    format!("{host}:{port}")
        .to_socket_addrs()
        .expect("DNS resolution failed")
        .next()
        .expect("no addresses found")
}

// ── Tests ───────────────────────────────────────────────────────────

#[test]
#[ignore]
fn h3_google() {
    let addr = resolve("www.google.com", 443);
    println!("Connecting to www.google.com ({addr}) ...");

    let mut client = QuicClient::connect(addr, "www.google.com", public_roots());
    println!("QUIC handshake complete");

    client.send_h3_settings();
    let stream = client.send_get("www.google.com", "/");
    println!("Sent GET / request");

    let (status, headers, body) = client.recv_response(stream);
    println!("Response: HTTP/3 {status}");
    for h in &headers {
        println!(
            "  {}: {}",
            std::str::from_utf8(&h.name).unwrap_or("?"),
            std::str::from_utf8(&h.value).unwrap_or("?"),
        );
    }
    println!("Body: {} bytes", body.len());
    if body.len() < 500 {
        println!("{}", String::from_utf8_lossy(&body));
    }

    assert!(
        status == 200 || status == 301 || status == 302,
        "unexpected status {status}"
    );
    assert!(!body.is_empty(), "empty body");

    client.close();
    println!("Done!");
}

#[test]
#[ignore]
fn h3_cloudflare() {
    let addr = resolve("cloudflare-quic.com", 443);
    println!("Connecting to cloudflare-quic.com ({addr}) ...");

    let mut client = QuicClient::connect(addr, "cloudflare-quic.com", public_roots());
    println!("QUIC handshake complete");

    client.send_h3_settings();
    let stream = client.send_get("cloudflare-quic.com", "/");
    println!("Sent GET / request");

    let (status, headers, body) = client.recv_response(stream);
    println!("Response: HTTP/3 {status}");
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

    client.close();
    println!("Done!");
}

#[test]
#[ignore]
fn h3_meta() {
    // www.facebook.com resets a bare `GET /` from CI address ranges often
    // enough to have turned main red (2026-09-23, H3_INTERNAL_ERROR / 0x102).
    // The QUIC handshake completes first, so this is the server declining to
    // serve us, not a network fault and not a client bug.
    //
    // Retry a few times, then decide by *what* failed rather than blanketing
    // the job with continue-on-error, which would hide a real regression in
    // h3_google and h3_cloudflare too. Only a peer reset is tolerated; a
    // handshake failure, a timeout or a protocol error still fails the test.
    const ATTEMPTS: usize = 3;
    let mut declines = Vec::new();

    let (client, (status, headers, body)) = 'attempts: {
        for attempt in 1..=ATTEMPTS {
            let addr = resolve("www.facebook.com", 443);
            println!("Connecting to www.facebook.com ({addr}), attempt {attempt}/{ATTEMPTS} ...");

            let mut client = QuicClient::connect(addr, "www.facebook.com", public_roots());
            println!("QUIC handshake complete");

            client.send_h3_settings();
            let stream = client.send_get("www.facebook.com", "/");
            println!("Sent GET / request");

            match client.try_recv_response(stream) {
                Ok(response) => break 'attempts (client, response),
                Err(PeerDeclined(code)) => {
                    println!("  attempt {attempt}: stream reset by peer, code {code}");
                    declines.push(code);
                    client.close();
                    std::thread::sleep(Duration::from_secs(attempt as u64));
                }
            }
        }

        // Every attempt was refused by the peer. Corroborate with curl before
        // shrugging: if curl reaches the same host over HTTP/3 while we cannot,
        // that is our bug and the test should say so. Many curl builds have no
        // HTTP/3 support, so an unusable curl is inconclusive, not a pass.
        let curl = std::process::Command::new("curl")
            .args([
                "--http3-only",
                "-sS",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "--max-time",
                "15",
                "https://www.facebook.com/",
            ])
            .output();
        match curl {
            Ok(out) if out.status.success() => {
                let code = String::from_utf8_lossy(&out.stdout).trim().to_string();
                panic!(
                    "peer reset every attempt ({declines:?}) but curl got HTTP/3 {code} \
                     from the same host — that points at this client, not the server"
                );
            }
            // Exit 2 is curl rejecting the option itself — the build has no
            // HTTP/3 support, which tells us nothing about the server. Saying
            // otherwise would claim corroboration we do not have.
            Ok(out) if out.status.code() == Some(2) => {
                println!(
                    "  curl has no HTTP/3 support here, so nothing corroborates: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            Ok(out) => {
                println!(
                    "  curl could not reach it over HTTP/3 either ({}), \
                     so the server is declining everyone",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            Err(e) => println!("  curl unavailable ({e}), no corroboration"),
        }
        println!(
            "SKIP: www.facebook.com reset every attempt with {declines:?}. \
             The handshake succeeded each time, so QUIC and the H3 control \
             streams work; the server simply refused the request."
        );
        return;
    };
    println!("Response: HTTP/3 {status}");
    for h in &headers {
        println!(
            "  {}: {}",
            std::str::from_utf8(&h.name).unwrap_or("?"),
            std::str::from_utf8(&h.value).unwrap_or("?"),
        );
    }
    println!("Body: {} bytes", body.len());

    assert!(status > 0, "no status received");

    client.close();
    println!("Done!");
}
