//! `ringline::supports` must describe the build it runs in. Tests that need a
//! capability skip with an early return when `supports` says it is absent,
//! and nextest hides the skip line of a passing test, so a wrong `false`
//! would turn them into silent passes. This test checks each UDP capability
//! against what the runtime does, on every backend.

use std::future::Future;
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::Duration;

use ringline::{AsyncEventHandler, Capability, ConfigBuilder, Connection, RinglineBuilder};

/// The send pool's slot size; the handler sends one byte more.
const SLOT_SIZE: usize = 4096;
/// The receive ring's buffer size. A datagram longer than this minus 144
/// bytes is dropped where receives land in the ring.
const RECV_BUFFER: usize = 2048;
/// Longer than a ring buffer holds, shorter than the 64 KiB receive buffer
/// of a backend without the ring.
const BIG_DATAGRAM: usize = 4000;

static STARTED: AtomicUsize = AtomicUsize::new(0);
/// 1 when the oversized send failed with `InvalidInput`, 2 when it did not.
static SEND_RESULT: AtomicU8 = AtomicU8::new(0);
/// 1 when the big datagram arrived, 2 when the trigger arrived first.
static BIG_ARRIVED: AtomicU8 = AtomicU8::new(0);

struct Probe;

impl AsyncEventHandler for Probe {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }

    fn create_for_worker(_id: usize) -> Self {
        Probe
    }

    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async move {
            STARTED.fetch_add(1, Ordering::SeqCst);
            let (data, mut peer) = udp.recv_from().await;
            if data.len() == BIG_DATAGRAM {
                BIG_ARRIVED.store(1, Ordering::SeqCst);
                let (_trigger, from) = udp.recv_from().await;
                peer = from;
            } else {
                BIG_ARRIVED.store(2, Ordering::SeqCst);
            }
            let over = vec![0x55u8; SLOT_SIZE + 1];
            let invalid_input = matches!(
                udp.send_to(peer, &over),
                Err(ringline::UdpSendError::Io(ref e)) if e.kind() == std::io::ErrorKind::InvalidInput
            );
            SEND_RESULT.store(if invalid_input { 1 } else { 2 }, Ordering::SeqCst);
            let _ = udp.send_to(peer, b"done");
        }))
    }
}

#[test]
fn supports_matches_the_udp_paths_behaviour() {
    let cfg = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(16)
        .send_pool(64, SLOT_SIZE as u32)
        .udp_recv_buffer(128, RECV_BUFFER as u32)
        .standalone_task_capacity(16)
        .tick_timeout_us(5_000)
        .build()
        .expect("valid config");
    let (shutdown, handles) = RinglineBuilder::new(cfg)
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<Probe>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    for _ in 0..400 {
        if STARTED.load(Ordering::SeqCst) > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        STARTED.load(Ordering::SeqCst) > 0,
        "the UDP handler started"
    );

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    client.send_to(&[0xAAu8; BIG_DATAGRAM], addr).unwrap();
    client.send_to(b"trigger", addr).unwrap();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let (n, _) = client.recv_from(&mut buf).expect("the handler's reply");
        if &buf[..n] == b"done" {
            break;
        }
    }
    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }

    let send_slots = SEND_RESULT.load(Ordering::SeqCst) == 1;
    let recv_ring = BIG_ARRIVED.load(Ordering::SeqCst) == 2;
    eprintln!(
        "backend {}: oversized send refused with InvalidInput: {send_slots}; \
         {BIG_DATAGRAM}-byte datagram dropped: {recv_ring}",
        ringline::backend()
    );
    assert_eq!(
        ringline::supports(Capability::UdpSendSlots),
        send_slots,
        "supports(UdpSendSlots) disagrees with a send one byte over the slot size"
    );
    assert_eq!(
        ringline::supports(Capability::UdpRecvBufferRing),
        recv_ring,
        "supports(UdpRecvBufferRing) disagrees with a datagram longer than a ring buffer"
    );
}
