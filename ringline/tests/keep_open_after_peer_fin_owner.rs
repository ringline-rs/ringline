//! io_uring, `ConfigBuilder::keep_open_after_peer_fin`: which task owns a
//! connection from `connect` once the task that connected it has ended.
//!
//! - A task that takes the connection over with `enable_recv_forward`
//!   owns it, even when the ended task's id has gone to another task and
//!   the ended task gave up a wait on it: the bytes held at the peer's end
//!   are forwarded (flag on or off), and with the flag on and nothing held,
//!   the peer's end leaves it open and a later send is delivered (with the
//!   flag off the end closes it, as before).
//! - A standalone task that cancels itself and then sends on the connection
//!   in the same poll does not make the next task with its id the owner: the
//!   connection closes at the peer's end of stream.
//!
//! Each case runs with the flag on and off.

#![cfg(has_io_uring)]
#![allow(clippy::manual_async_fn)]

use std::cell::Cell;
use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder, TaskId};

/// The tests share the handler's statics, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());
static MODE: AtomicU8 = AtomicU8::new(0);
/// Hand over, then forward the bytes held at the peer's end.
const MODE_FORWARD: u8 = 0;
/// Hand over, then send `LATE` after the peer's end. The peer sends nothing.
const MODE_SEND: u8 = 1;
/// A standalone task connects, cancels itself and sends `X` in that poll.
const MODE_SELF_CANCEL: u8 = 2;
static TARGET: Mutex<Option<SocketAddr>> = Mutex::new(None);

const HELD: &[u8] = b"held";
const LATE: &[u8] = b"late";
const X: &[u8] = b"x";
/// How long the task that takes the ended task's id runs.
const HOLD: Duration = Duration::from_millis(2500);

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// Takes the id the ended task freed (the slab reuses the last one freed).
fn hold() {
    ringline::spawn(async { ringline::sleep(HOLD).await }).unwrap();
}

/// A task connects, gives up a wait on the connection (its wait flag stays
/// set), leaves the connection in the returned cell and ends. Returns once
/// another task has taken its id.
async fn hand_over(target: SocketAddr) -> ConnCtx {
    let slot = Rc::new(Cell::new(None::<ConnCtx>));
    let s = slot.clone();
    ringline::spawn(async move {
        let conn = ringline::connect(target).unwrap().await.unwrap();
        let _ = ringline::timeout(ms(20), conn.with_data(|d| ParseResult::Consumed(d.len()))).await;
        s.set(Some(conn));
    })
    .unwrap();
    ringline::sleep(ms(80)).await;
    hold();
    ringline::sleep(ms(10)).await;
    slot.get().expect("the first task connected")
}

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, _conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let target = TARGET.lock().unwrap().unwrap();
        Some(Box::pin(async move {
            match MODE.load(Ordering::SeqCst) {
                MODE_FORWARD => {
                    let conn = hand_over(target).await;
                    conn.enable_recv_forward();
                    ringline::sleep(ms(400)).await;
                    if let Ok(f) = conn.forward_held() {
                        let _ = f.await;
                    }
                    conn.close();
                }
                MODE_SEND => {
                    let conn = hand_over(target).await;
                    conn.enable_recv_forward();
                    ringline::sleep(ms(400)).await;
                    if let Ok(f) = conn.send(LATE) {
                        let _ = f.await;
                    }
                    conn.close();
                }
                MODE_SELF_CANCEL => {
                    let me = Rc::new(Cell::new(None::<TaskId>));
                    let m = me.clone();
                    let id = ringline::spawn(async move {
                        let conn = ringline::connect(target).unwrap().await.unwrap();
                        m.get().unwrap().cancel();
                        if let Ok(f) = conn.send(X) {
                            let _ = f.await;
                        }
                    })
                    .unwrap();
                    me.set(Some(id));
                    ringline::sleep(ms(80)).await;
                    hold();
                    ringline::sleep(HOLD).await;
                }
                _ => unreachable!(),
            }
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

/// Run `mode` and return what the peer read before the end of stream, and
/// how long after its own end that took.
fn run(mode: u8, keep_open: bool) -> (std::io::Result<usize>, Vec<u8>, Duration) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    MODE.store(mode, Ordering::SeqCst);
    *TARGET.lock().unwrap() = Some(listener.local_addr().unwrap());
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(8)
        .keep_open_after_peer_fin(keep_open)
        .build()
        .unwrap();
    let (shutdown, handles) = RinglineBuilder::new(config)
        .launch::<Handler>()
        .expect("launch");
    let (mut peer, _) = listener.accept().unwrap();
    std::thread::sleep(ms(200));
    if mode == MODE_FORWARD {
        peer.write_all(HELD).unwrap();
        std::thread::sleep(ms(60));
    }
    peer.set_read_timeout(Some(ms(3500))).unwrap();
    peer.shutdown(Shutdown::Write).unwrap();
    let start = Instant::now();
    let mut got = Vec::new();
    let r = peer.read_to_end(&mut got);
    let elapsed = start.elapsed();
    shutdown.shutdown();
    for h in handles {
        let _ = h.join();
    }
    (r, got, elapsed)
}

/// `expect` is what the peer reads with the flag on, then off.
fn handed_over(mode: u8, expect: [&[u8]; 2]) {
    for (keep_open, expect) in [true, false].into_iter().zip(expect) {
        let (r, got, elapsed) = run(mode, keep_open);
        assert!(
            r.is_ok() && got == expect,
            "keep_open={keep_open}: got {r:?} {:?} after {elapsed:?}, want {:?}",
            String::from_utf8_lossy(&got),
            String::from_utf8_lossy(expect),
        );
    }
}

#[test]
fn handed_over_after_id_reuse_forwards_the_bytes_held_at_the_peer_end() {
    handed_over(MODE_FORWARD, [HELD, HELD]);
}

#[test]
fn handed_over_after_id_reuse_delivers_a_send_after_the_peer_end() {
    handed_over(MODE_SEND, [LATE, b""]);
}

#[test]
fn self_cancelled_sender_does_not_pass_its_id_on_as_the_owner() {
    for keep_open in [true, false] {
        let (r, got, elapsed) = run(MODE_SELF_CANCEL, keep_open);
        assert!(
            r.is_ok() && elapsed < Duration::from_secs(1),
            "keep_open={keep_open}: the connection stayed open: {r:?} {:?} after {elapsed:?}",
            String::from_utf8_lossy(&got),
        );
    }
}
