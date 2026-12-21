//! `set_max_pacing_rate` end to end on io_uring, through a descriptor
//! `IORING_OP_FIXED_FD_INSTALL` makes for the call on both the io_uring
//! driver and the `ringline_uring_backend` build, on whatever kernel runs the
//! tests.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::{AsyncEventHandler, ConfigBuilder, Connection, ParseResult, RinglineBuilder};

/// The rates the handler sets, in order: one above `u32::MAX`, and
/// `u64::MAX`, which removes the cap.
const RATES: [u64; 4] = [1_000_000, 5_000_000_000, 125_000_000, u64::MAX];

#[cfg(has_io_uring)]
async fn read_max_pacing_rate(ctx: &crate::runtime::io::ConnCtx) -> std::io::Result<u64> {
    ctx.max_pacing_rate().await
}

#[cfg(uring_engine_only)]
async fn read_max_pacing_rate(ctx: &crate::runtime::io::ConnCtx) -> std::io::Result<u64> {
    let fd = crate::runtime::io::with_state(|driver, _| driver.stream_fd(ctx.conn_index as usize))
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "missing stream fd")
        })?;
    let mut value: u64 = 0;
    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
    // SAFETY: `fd` is the live socket owned by the worker, and `value` and
    // `len` outlive the call.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MAX_PACING_RATE,
            (&raw mut value).cast(),
            &mut len,
        )
    };
    if rc == 0 {
        Ok(value)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Waits for one byte, then for each of `RATES` sets it, reads
/// `SO_MAX_PACING_RATE` back and replies with a line: the value read, or
/// `err <kind>`. The first line is the value before any rate is set.
struct SetsPacing;

impl AsyncEventHandler for SetsPacing {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let n = conn.with_data(|d| ParseResult::Consumed(d.len())).await;
            if n == 0 {
                return;
            }
            let ctx = conn.ctx();
            let mut out = String::new();
            let line = |r: std::io::Result<u64>| match r {
                Ok(v) => format!("{v}\n"),
                Err(e) => format!("err {:?}\n", e.kind()),
            };
            out.push_str(&line(read_max_pacing_rate(&ctx).await));
            for rate in RATES {
                match conn.set_max_pacing_rate(rate).await {
                    Ok(()) => out.push_str(&line(read_max_pacing_rate(&ctx).await)),
                    Err(e) => out.push_str(&format!("err {:?}\n", e.kind())),
                }
            }
            let _ = conn.send(out.as_bytes());
            let _ = conn.with_data(|d| ParseResult::Consumed(d.len())).await;
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        SetsPacing
    }
}

/// Each rate set reads back unchanged through `getsockopt`, and the socket
/// reports `u64::MAX` before any rate is set.
#[test]
fn set_max_pacing_rate_sets_the_option_on_an_accepted_socket() {
    let config = ConfigBuilder::new()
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
    // Up to 50 retries, about 12.7 s with the ones setup makes itself, for
    // earlier rings' memlock charge to be released (#589).
    let mut attempts = 0;
    let (runtime, handles) = loop {
        match RinglineBuilder::new(config.clone())
            .bind("127.0.0.1:0".parse().unwrap())
            .launch::<SetsPacing>()
        {
            Err(e) if attempts < 50 && super::ring::is_memlock_enomem(&e) => {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            result => break result.expect("launch"),
        }
    };
    let mut conn = TcpStream::connect(runtime.bound_addr().unwrap()).expect("connect");
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    conn.write_all(b"x").unwrap();
    let mut reader = BufReader::new(conn.try_clone().unwrap());
    let mut lines = Vec::new();
    for _ in 0..=RATES.len() {
        let mut line = String::new();
        reader.read_line(&mut line).expect("a reply line");
        lines.push(line.trim_end().to_string());
    }
    drop(conn);
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
    let want: Vec<String> = std::iter::once(u64::MAX)
        .chain(RATES)
        .map(|v| v.to_string())
        .collect();
    assert_eq!(lines, want);
}
