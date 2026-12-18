//! The portable driver on io_uring (`ringline_uring_backend`) holds a
//! connection only in its worker's fixed file table, and reads or sets a
//! socket option on a process descriptor `IORING_OP_FIXED_FD_INSTALL` makes
//! for the call. A worker keeps at most a fixed number of those open at
//! once, which launch counts. This test gives the process room for only a
//! few more descriptors than that, then asks every connection on one worker
//! for its send buffer size in the same poll: each call succeeds.
//!
//! In its own test binary: it lowers the soft `RLIMIT_NOFILE`, and counts
//! the process's descriptors.
#![cfg(uring_engine_only)]
#![allow(clippy::manual_async_fn)]

mod common;

use std::future::Future;
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, RinglineBuilder};

/// More connections than the worker's cap on temporary descriptors.
const CONNECTIONS: usize = 64;
/// The cap (`UringBackend`'s `MAX_TEMP_FDS`).
const MAX_TEMP_FDS: u64 = 8;

static ADDR: Mutex<Option<SocketAddr>> = Mutex::new(None);
static CONNECTED: AtomicBool = AtomicBool::new(false);
static GO: AtomicBool = AtomicBool::new(false);
static RESULTS: Mutex<Option<Result<Vec<io::Result<usize>>, String>>> = Mutex::new(None);

struct Prober;

impl AsyncEventHandler for Prober {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let addr = ADDR.lock().unwrap().expect("address set before launch");
        Some(Box::pin(async move {
            let mut conns = Vec::with_capacity(CONNECTIONS);
            for i in 0..CONNECTIONS {
                match ringline::connect(addr).await {
                    Ok(c) => conns.push(c),
                    Err(e) => {
                        *RESULTS.lock().unwrap() = Some(Err(format!("connect {i}: {e}")));
                        let _ = ringline::request_shutdown();
                        return;
                    }
                }
            }
            CONNECTED.store(true, Ordering::SeqCst);
            while !GO.load(Ordering::SeqCst) {
                ringline::sleep(Duration::from_millis(1)).await;
            }
            // Every call is submitted in this one poll.
            let results =
                futures_util::future::join_all(conns.iter_mut().map(|c| c.send_buffer_size()))
                    .await;
            *RESULTS.lock().unwrap() = Some(Ok(results));
            let _ = ringline::request_shutdown();
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        Prober
    }
}

fn open_fds() -> u64 {
    std::fs::read_dir("/proc/self/fd")
        .expect("read /proc/self/fd")
        .count() as u64
}

fn set_soft_nofile(soft: u64) {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `rl` outlives the calls.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) }, 0);
    rl.rlim_cur = soft;
    // SAFETY: as above.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) };
    assert_eq!(rc, 0, "setrlimit: {}", io::Error::last_os_error());
}

#[test]
fn socket_options_on_many_connections_stay_within_the_descriptor_cap() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    *ADDR.lock().unwrap() = Some(listener.local_addr().unwrap());
    // Hold the accepted sockets so every connection stays open.
    let acceptor = std::thread::spawn(move || {
        (0..CONNECTIONS)
            .map(|_| listener.accept().expect("accept").0)
            .collect::<Vec<TcpStream>>()
    });
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(256)
        .max_connections(CONNECTIONS as u32 * 2)
        .no_fs()
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .launch::<Prober>()
        .expect("launch");
    let start = Instant::now();
    while !CONNECTED.load(Ordering::SeqCst) && RESULTS.lock().unwrap().is_none() {
        assert!(start.elapsed() < Duration::from_secs(10), "not connected");
        std::thread::sleep(Duration::from_millis(5));
    }
    let accepted = acceptor.join().expect("acceptor");
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `rl` outlives the call.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) }, 0);
    // Room for the cap and a few descriptors besides, far fewer than the
    // connections.
    set_soft_nofile(open_fds() + MAX_TEMP_FDS + 4);
    GO.store(true, Ordering::SeqCst);
    common::join_workers(&runtime, handles);
    set_soft_nofile(rl.rlim_cur);
    drop(accepted);

    let results = RESULTS
        .lock()
        .unwrap()
        .take()
        .expect("results")
        .expect("connected");
    assert_eq!(results.len(), CONNECTIONS);
    let failed: Vec<_> = results
        .iter()
        .enumerate()
        .filter_map(|(i, r)| r.as_ref().err().map(|e| (i, e.to_string())))
        .collect();
    assert!(failed.is_empty(), "send_buffer_size failed: {failed:?}");
}
