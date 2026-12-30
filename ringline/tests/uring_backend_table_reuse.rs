//! The portable driver on io_uring (`ringline_uring_backend`) holds a
//! connection only in its worker's fixed file table, which is no larger
//! than the soft `RLIMIT_NOFILE`. This test starts with a low soft limit, so
//! launch raises it only to what it requires, opens `max_connections`
//! connections, drops them all, waits until the table holds none of them,
//! and connects as many again: every connect succeeds.
//!
//! The driver frees a closed connection's slot when it submits the `Close`,
//! and the table entry is free once that `Close` completes. Until then a
//! connect can be refused with `EMFILE` (the "File table" section of
//! `ringline::connect`'s docs), so the test waits for the condition it needs,
//! with a bound, rather than for a fixed time: a 1 ms sleep was not
//! enough on a loaded host, where 88 of the 128 entries were still held when
//! it ended (RINGLINE-173). The table's entries are read from the ring's
//! `/proc/self/fdinfo`.
//!
//! In its own test binary: it lowers the soft `RLIMIT_NOFILE`.
#![cfg(uring_engine_only)]
#![allow(clippy::manual_async_fn)]

mod common;

use std::future::Future;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, RinglineBuilder};

const MAX_CONNECTIONS: usize = 128;
/// Below what launch requires, so launch raises it.
const SOFT: u64 = 100;

/// How many 1 ms sleeps the dropped connections' `Close`s may take. The worker
/// handles completions in each, so host load does not use them up.
const MAX_CLOSE_WAITS: u32 = 100;

static ADDR: Mutex<Option<SocketAddr>> = Mutex::new(None);
static DONE: AtomicBool = AtomicBool::new(false);
/// A failure before the second round (a first-round connect, or closes that
/// did not free the table), or the second round's connect errors.
static OUTCOME: Mutex<Option<Result<Vec<String>, String>>> = Mutex::new(None);

struct Reconnector;

impl AsyncEventHandler for Reconnector {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let addr = ADDR.lock().unwrap().expect("address set before launch");
        Some(Box::pin(async move {
            let mut conns = Vec::with_capacity(MAX_CONNECTIONS);
            for i in 0..MAX_CONNECTIONS {
                match ringline::connect(addr).await {
                    Ok(c) => conns.push(c),
                    Err(e) => {
                        *OUTCOME.lock().unwrap() = Some(Err(format!("connect {i}: {e}")));
                        DONE.store(true, Ordering::SeqCst);
                        let _ = ringline::request_shutdown();
                        return;
                    }
                }
            }
            // Let the worker wait with every connection idle, so each has a
            // receive-side operation in the ring that its `Close` must end.
            ringline::sleep(Duration::from_millis(50)).await;
            let listed = table_files();
            if listed != MAX_CONNECTIONS {
                *OUTCOME.lock().unwrap() = Some(Err(format!(
                    "fdinfo lists {listed} files with {MAX_CONNECTIONS} connections open"
                )));
                DONE.store(true, Ordering::SeqCst);
                let _ = ringline::request_shutdown();
                return;
            }
            drop(conns);
            // Wait until every dropped connection's `Close` has removed its
            // socket from the table.
            let mut waits = 0;
            loop {
                let held = table_files();
                if held == 0 {
                    break;
                }
                if waits == MAX_CLOSE_WAITS {
                    *OUTCOME.lock().unwrap() = Some(Err(format!(
                        "the table still holds {held} files {waits} waits after the drop"
                    )));
                    DONE.store(true, Ordering::SeqCst);
                    let _ = ringline::request_shutdown();
                    return;
                }
                ringline::sleep(Duration::from_millis(1)).await;
                waits += 1;
            }
            // Every connect is submitted in this one poll.
            let results = futures_util::future::join_all(
                (0..MAX_CONNECTIONS).map(|_| async move { ringline::connect(addr).await }),
            )
            .await;
            let errors = results
                .iter()
                .enumerate()
                .filter_map(|(i, r)| r.as_ref().err().map(|e| format!("{i}: {e}")))
                .collect();
            drop(results);
            *OUTCOME.lock().unwrap() = Some(Ok(errors));
            DONE.store(true, Ordering::SeqCst);
            let _ = ringline::request_shutdown();
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        Reconnector
    }
}

/// The files in the fixed file tables of this process's rings, read from
/// each ring's `/proc/self/fdinfo`: the lines between `UserFiles:` and
/// `UserBufs:`. Linux 6.17 and 7.2 print a line for each entry that holds a
/// file; 6.8 and 6.12 print one for every entry, `<none>` for a free one.
/// The listing is missing while another thread is changing the ring's table,
/// so the worker's own task reads it.
fn table_files() -> usize {
    let mut held = 0;
    let mut rings = 0;
    for entry in std::fs::read_dir("/proc/self/fd").expect("read /proc/self/fd") {
        let entry = entry.expect("a /proc/self/fd entry");
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        if !target.to_string_lossy().contains("io_uring") {
            continue;
        }
        let path = format!("/proc/self/fdinfo/{}", entry.file_name().to_string_lossy());
        // The descriptor can close after `read_dir` listed it.
        let Ok(info) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut lines = info.lines().skip_while(|l| !l.starts_with("UserFiles:"));
        assert!(
            lines.next().is_some(),
            "no UserFiles: line in {path}:\n{info}"
        );
        rings += 1;
        held += lines
            .take_while(|l| !l.starts_with("UserBufs:"))
            .filter(|l| !l.ends_with("<none>"))
            .count();
    }
    assert!(rings > 0, "no io_uring descriptor in /proc/self/fd");
    held
}

#[test]
fn connections_that_replace_closing_ones_all_register() {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `rl` outlives the call.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) }, 0);
    assert!(
        rl.rlim_max >= 4096,
        "the hard limit {} leaves launch no room to raise the soft limit",
        rl.rlim_max
    );
    rl.rlim_cur = SOFT;
    // SAFETY: as above.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) }, 0);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    *ADDR.lock().unwrap() = Some(listener.local_addr().unwrap());
    // Hold the first round's sockets, so those connections stay open until
    // the task drops them; close the second round's as they arrive.
    std::thread::spawn(move || {
        let mut held: Vec<TcpStream> = Vec::new();
        for s in listener.incoming() {
            let Ok(s) = s else { continue };
            if held.len() < MAX_CONNECTIONS {
                held.push(s);
            }
            if DONE.load(Ordering::SeqCst) {
                break;
            }
        }
    });
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(256)
        .max_connections(MAX_CONNECTIONS as u32)
        .no_fs()
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .launch::<Reconnector>()
        .expect("launch");
    let start = Instant::now();
    while !DONE.load(Ordering::SeqCst) {
        assert!(start.elapsed() < Duration::from_secs(20), "not finished");
        std::thread::sleep(Duration::from_millis(5));
    }
    common::join_workers(&runtime, handles);
    let errors = OUTCOME
        .lock()
        .unwrap()
        .take()
        .expect("an outcome")
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(errors.is_empty(), "connects refused: {errors:?}");
}
