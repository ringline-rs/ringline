//! The peer's FIN and the completion of the connection's last outstanding
//! send land in one completion batch: the task the FIN woke still gets its
//! reply delivered. The worker is held in `on_tick` while the client takes
//! what the kernel holds and sends its FIN, so the rest of a large first
//! send and the FIN complete together. On io_uring the send's completion
//! used to commit the Close inside the completion drain, before the task
//! was polled, so its reply was refused (#771).

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use ringline::{
    AsyncEventHandler, ConfigBuilder, ConnCtx, DriverCtx, ParseResult, RinglineBuilder,
};

/// 0: run; 1: the test asks the worker to stop; 2: the worker is held;
/// 3: the test releases it.
static HOLD: AtomicUsize = AtomicUsize::new(0);
static REFUSED: AtomicUsize = AtomicUsize::new(0);
const BIG: usize = 6 * 1024 * 1024;
const REPLY: &[u8] = b"bye";
const RUNS: usize = 100;

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            let mut first = true;
            loop {
                let n = conn.with_data(|d| ParseResult::Consumed(d.len())).await;
                if n == 0 {
                    break;
                }
                if first {
                    first = false;
                    conn.send_nowait(&vec![1u8; BIG]).unwrap();
                }
            }
            if conn.send_nowait(REPLY).is_err() {
                REFUSED.fetch_add(1, SeqCst);
            }
        }
    }

    fn on_tick(&mut self, _ctx: &mut DriverCtx<'_>) {
        if HOLD.load(SeqCst) == 1 {
            HOLD.store(2, SeqCst);
            while HOLD.load(SeqCst) != 3 {
                std::thread::sleep(Duration::from_millis(1));
            }
            HOLD.store(0, SeqCst);
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

#[test]
fn a_reply_after_a_fin_batched_with_the_last_send_completion_is_delivered() {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(8)
        .tick_timeout_us(1000)
        .send_pool(4, BIG as u32 + 64)
        .build()
        .unwrap();
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Handler>()
        .unwrap();
    let addr = runtime.bound_addr().unwrap();
    let mut lost = Vec::new();
    let mut buf = vec![0u8; 65536];
    for i in 0..RUNS {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.write_all(b"x").unwrap();
        let mut received = Vec::with_capacity(BIG + REPLY.len());
        while received.len() < 65536 {
            let k = s.read(&mut buf).unwrap();
            assert!(k > 0, "run {i}: early end of stream");
            received.extend_from_slice(&buf[..k]);
        }
        std::thread::sleep(Duration::from_millis(20));
        HOLD.store(1, SeqCst);
        while HOLD.load(SeqCst) != 2 {
            std::thread::sleep(Duration::from_millis(1));
        }
        s.shutdown(Shutdown::Write).unwrap();
        // Take what the kernel holds while the worker is held, so the rest
        // of the send completes in the batch that carries the FIN.
        s.set_read_timeout(Some(Duration::from_millis(30))).unwrap();
        while let Ok(k) = s.read(&mut buf) {
            if k == 0 {
                break;
            }
            received.extend_from_slice(&buf[..k]);
        }
        HOLD.store(3, SeqCst);
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        loop {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(k) => received.extend_from_slice(&buf[..k]),
                Err(e) => {
                    lost.push(format!("run {i}: {e}"));
                    break;
                }
            }
        }
        if received.len() != BIG + REPLY.len() || !received.ends_with(REPLY) {
            lost.push(format!(
                "run {i}: {} of {} bytes",
                received.len(),
                BIG + REPLY.len()
            ));
        }
    }
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    assert!(
        lost.is_empty(),
        "{} of {RUNS} replies lost, {} refused: {:?}",
        lost.len(),
        REFUSED.load(SeqCst),
        &lost[..lost.len().min(5)]
    );
    assert_eq!(REFUSED.load(SeqCst), 0);
}
