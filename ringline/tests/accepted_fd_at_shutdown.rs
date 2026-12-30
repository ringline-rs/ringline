//! A connection the acceptor has handed to a worker that has not taken it
//! yet is closed when the runtime stops, not leaked.
//!
//! The acceptor used to send raw descriptor numbers to the workers. A worker
//! that exited with numbers still in its channel dropped them without
//! closing them: the process kept the descriptors, and their clients never
//! saw the connection end.
//!
//! This test is alone in its binary because it counts the process's open
//! descriptors.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, RinglineBuilder};

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            let _ = conn.send_nowait(b"ok");
            std::future::pending::<()>().await;
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

fn open_fds() -> usize {
    #[cfg(target_os = "linux")]
    let dir = "/proc/self/fd";
    #[cfg(not(target_os = "linux"))]
    let dir = "/dev/fd";
    std::fs::read_dir(dir).expect("list descriptors").count()
}

/// Send a byte, then read until the connection ends or is reset. Panics if
/// it does neither within the deadline.
///
/// The byte matters: a connection the kernel had not finished setting up
/// when the listening socket closed is dropped on the server side without a
/// word, so its client sees nothing until it sends. A leaked server socket
/// takes the byte and still never ends.
fn wait_for_end(round: usize, mut client: TcpStream, deadline: Instant) {
    let ends = |e: &std::io::Error| {
        matches!(
            e.kind(),
            ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe
        )
    };
    match client.write(b"x") {
        Ok(_) => {}
        Err(e) if ends(&e) => return,
        Err(e) => panic!("round {round}: write: {e}"),
    }
    let mut buf = [0u8; 64];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "round {round}: a client never saw its connection end"
        );
        match client.set_read_timeout(Some(left)) {
            Ok(()) => {}
            // macOS refuses the option on a connection that has ended.
            Err(e) if cfg!(target_os = "macos") && e.kind() == ErrorKind::InvalidInput => return,
            Err(e) => panic!("round {round}: read timeout: {e}"),
        }
        match client.read(&mut buf) {
            Ok(0) => return,
            Ok(_) => continue,
            Err(e) if ends(&e) => return,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => panic!("round {round}: read: {e}"),
        }
    }
}

fn round(round: usize) {
    let config = ConfigBuilder::new()
        .workers(2)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(16, 1024)
        .max_connections(256)
        .send_pool(16, 16384)
        .timer_slots(8)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Handler>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    // Stop the runtime while the acceptor is handing a burst to the workers.
    let burst = std::thread::spawn(move || {
        let mut clients = Vec::new();
        for _ in 0..32 {
            match TcpStream::connect(addr) {
                Ok(c) => clients.push(c),
                Err(_) => break,
            }
        }
        clients
    });
    std::thread::sleep(Duration::from_micros(300 + (round as u64 % 7) * 100));
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
    drop(runtime);

    let clients = burst.join().expect("burst thread");
    let deadline = Instant::now() + Duration::from_secs(10);
    for client in clients {
        wait_for_end(round, client, deadline);
    }
}

#[test]
fn shutdown_during_a_connect_burst_closes_every_accepted_connection() {
    // Settle one-time allocations (resolver and blocking pools, and the like).
    for r in 0..3 {
        round(r);
    }
    let before = open_fds();
    for r in 3..103 {
        round(r);
    }
    let after = open_fds();
    assert_eq!(
        after, before,
        "descriptors open before 100 shutdowns: {before}, after: {after}"
    );
}
