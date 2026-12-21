//! Each kernel's close path, end to end on whatever kernel runs the tests.
//!
//! `CloseLead` is chosen from the running kernel, so a host runs one close
//! path. These tests force each lead through `Config::close_lead_override`
//! and check that a connection whose task ends sends its FIN. They use one
//! connection: with two, a pre-6.13 kernel keeps the closed socket open
//! through the other connection's recv, so a close led by a cancel sends no
//! FIN there (#581).

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use super::ring::CloseLead;
use crate::{AsyncEventHandler, ConfigBuilder, Connection, ParseResult, RinglineBuilder};

/// Reads until it has seen `bye`, then returns, which closes the
/// connection.
struct EndsOnBye;

impl AsyncEventHandler for EndsOnBye {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let mut seen = Vec::new();
            while !seen.ends_with(b"bye") {
                let n = conn
                    .with_data(|d| {
                        seen.extend_from_slice(d);
                        ParseResult::Consumed(d.len())
                    })
                    .await;
                if n == 0 {
                    return;
                }
            }
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        EndsOnBye
    }
}

/// Whether a connection closed by its task, with `lead` ahead of the
/// `Close`, reaches the peer as EOF within 3 s.
fn fin_arrives(lead: CloseLead) -> bool {
    let mut config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(16)
        .send_pool(16, 16384)
        .blocking_threads(0)
        .resolver_threads(0)
        .spawner_threads(0)
        .build()
        .expect("valid config");
    config.close_lead_override = Some(lead);
    // Up to 50 retries, about 12.7 s with the ones setup makes itself, for
    // earlier rings' memlock charge to be released (#589).
    let mut attempts = 0;
    let (runtime, handles) = loop {
        match RinglineBuilder::new(config.clone())
            .bind("127.0.0.1:0".parse().unwrap())
            .launch::<EndsOnBye>()
        {
            Err(e) if attempts < 50 && super::ring::is_memlock_enomem(&e) => {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            result => break result.expect("launch"),
        }
    };
    let mut conn = TcpStream::connect(runtime.bound_addr().unwrap()).expect("connect");
    conn.write_all(b"bye").unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let closed = matches!(conn.read(&mut [0u8; 16]), Ok(0));
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
    closed
}

#[test]
fn a_close_led_by_a_shutdown_sends_its_fin() {
    assert!(fin_arrives(CloseLead::Shutdown));
}

/// Without a lead no FIN arrives: the connection's hangup poll holds the
/// socket. `a_forced_close_led_by_a_cancel_releases_a_stuck_send` and its
/// control in `event_loop.rs` also guard the cancel.
#[test]
fn a_close_led_by_a_cancel_sends_its_fin() {
    assert!(fin_arrives(CloseLead::CancelAll));
}
