#![allow(clippy::manual_async_fn)]
//! Integration tests focused on the UDP path.
//!
//! These tests exercise the UDP API end-to-end on whichever backend is
//! compiled in. The io_uring backend uses multishot recvmsg + a send slot
//! ring; the mio backend uses synchronous `recv_from` / `send_to`. Both
//! paths funnel through the same `ringline::UdpSocket` API so the tests are
//! backend-agnostic except where noted.

use ringline::ConfigBuilder;
use std::collections::HashSet;
use std::future::Future;
use std::net::{Ipv6Addr, SocketAddr, UdpSocket};
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use futures_util::FutureExt;
use ringline::{
    AsyncEventHandler, Capability, Config, Connection, ParseResult, RinglineBuilder, UdpSendError,
};

// ── Helpers ────────────────────────────────────────────────────────────

fn base_config_builder() -> ConfigBuilder {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(64)
        .send_pool(64, 16384)
        .standalone_task_capacity(64)
        .tick_timeout_us(5_000)
}

fn base_config() -> Config {
    base_config_builder().build().expect("valid config")
}

fn await_handler_started(flag: &AtomicUsize) {
    for _ in 0..400 {
        if flag.load(Ordering::SeqCst) > 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("UDP handler did not start within timeout");
}

// Many tests share static slots since `on_udp_bind` is called once per worker
// per bound address and we want to plug per-test handler state into the
// running worker. Tests that use the same slot must run serially — gate
// them with this mutex.
static UDP_SLOT_LOCK: Mutex<()> = Mutex::new(());

// ── Echo handler used by most tests ────────────────────────────────────

struct UdpEcho {
    started: Arc<AtomicUsize>,
}

impl AsyncEventHandler for UdpEcho {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }

    fn create_for_worker(_id: usize) -> Self {
        UdpEcho {
            started: ECHO_STARTED.get_or_init(Default::default).clone(),
        }
    }

    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let started = self.started.clone();
        Some(Box::pin(async move {
            started.fetch_add(1, Ordering::SeqCst);
            loop {
                let (data, peer) = udp.recv_from().await;
                // Loop until the send pool has room.
                loop {
                    match udp.send_to(peer, &data) {
                        Ok(()) => break,
                        Err(UdpSendError::PoolExhausted)
                        | Err(UdpSendError::SubmissionQueueFull) => {
                            udp.send_ready().await;
                        }
                        Err(_) => break,
                    }
                }
            }
        }))
    }
}

static ECHO_STARTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();

fn reset_echo_started() {
    let started = ECHO_STARTED.get_or_init(Default::default);
    started.store(0, Ordering::SeqCst);
}

// ── Tests: basic round-trip ────────────────────────────────────────────

#[test]
fn udp_basic_round_trip() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_echo_started();

    let (shutdown, handles) = RinglineBuilder::new(base_config())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<UdpEcho>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");

    await_handler_started(ECHO_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let payload = b"hello udp";
    client.send_to(payload, addr).unwrap();

    let mut buf = [0u8; 64];
    let (n, src) = client.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], payload);
    assert_eq!(src, addr, "echo source mismatch");

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

/// A port-0 UDP bind reports a nonzero port, and each worker binds its own
/// `SO_REUSEPORT` socket to that port. One worker's socket is the one `launch`
/// reserved the port with. On Linux the test checks that the IPv4 UDP table
/// lists exactly one socket per worker on the port. That catches a kept
/// reservation or a worker that resolves port 0 itself, but not a reservation
/// closed and replaced by a fresh bind.
#[test]
fn udp_port_zero_resolves_once_for_every_worker() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_echo_started();

    const WORKERS: usize = 3;
    let (runtime, handles) = RinglineBuilder::new(
        base_config_builder()
            .workers(WORKERS)
            .build()
            .expect("valid config"),
    )
    .bind_udp("127.0.0.1:0".parse().unwrap())
    .launch::<UdpEcho>()
    .expect("launch");

    let addr = runtime
        .bound_udp_addr()
        .expect("a UDP bind reports its address");
    assert_ne!(addr.port(), 0, "the zero port must be resolved");
    assert_eq!(runtime.bound_udp_addrs(), vec![Some(addr)]);

    #[cfg(target_os = "linux")]
    {
        // /proc/net/udp lists each socket's local address as hex `ip:port`
        // and its inode. The kernel produces the file in chunks and resumes
        // each by position. If sockets in this network namespace open or
        // close during a read, the read can skip an entry or list it twice
        // (#597). Under nextest, other tests' processes open and close
        // sockets. Under `cargo test`, `run_udp_client`'s echo server does, up
        // to 5 s after its test returns.
        //
        // Counting distinct inodes removes duplicates. A socket is missed only
        // if every one of the ten reads skips it.
        //
        // The kernel prints the address as the raw network-order `u32` with
        // `%08X`, so the octets are read as a native-endian `u32`.
        let std::net::IpAddr::V4(ip) = addr.ip() else {
            panic!("the test binds an IPv4 address");
        };
        let local = format!(
            "{:08X}:{:04X}",
            u32::from_ne_bytes(ip.octets()),
            addr.port()
        );
        let mut inodes = HashSet::new();
        for _ in 0..10 {
            let table = std::fs::read_to_string("/proc/net/udp").unwrap();
            for line in table.lines().skip(1) {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.get(1).is_some_and(|l| *l == local)
                    && let Some(inode) = fields.get(9)
                {
                    inodes.insert(inode.to_string());
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            inodes.len(),
            WORKERS,
            "the reported port must be bound by exactly one socket per worker"
        );
    }

    // The kernel picks a worker per datagram, so every handler must be up.
    let started = ECHO_STARTED.get().unwrap();
    for _ in 0..400 {
        if started.load(Ordering::SeqCst) >= WORKERS {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        started.load(Ordering::SeqCst) >= WORKERS,
        "handlers did not start"
    );
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client.send_to(b"zero port", addr).unwrap();
    let mut buf = [0u8; 64];
    let (n, src) = client.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"zero port");
    assert_eq!(src, addr);

    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

const CLIENT_MAX_WORKERS: usize = 3;
const CLIENT_REQUESTS: usize = 10;
static CLIENT_SERVER: Mutex<Option<SocketAddr>> = Mutex::new(None);
static CLIENT_REPLIES: [AtomicUsize; CLIENT_MAX_WORKERS] = [
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
];

/// Sends `CLIENT_REQUESTS` datagrams to `CLIENT_SERVER` from its UDP socket
/// as soon as the socket is up, and counts the replies it receives, per
/// worker.
struct UdpClient {
    worker: usize,
}

impl AsyncEventHandler for UdpClient {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(id: usize) -> Self {
        UdpClient { worker: id }
    }
    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let worker = self.worker;
        Some(Box::pin(async move {
            let server = CLIENT_SERVER
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .expect("server address");
            for _ in 0..CLIENT_REQUESTS {
                let _ = udp.send_to(server, b"q");
                ringline::sleep(Duration::from_millis(2)).await;
            }
            loop {
                let _ = udp.recv_from().await;
                CLIENT_REPLIES[worker].fetch_add(1, Ordering::SeqCst);
            }
        }))
    }
}

/// Launch `workers` [`UdpClient`]s against a std echo server, with the UDP
/// bind `bind` adds, and return what `bound_udp_addrs` reports and the
/// replies each worker received. Waits up to 5 s for every worker to receive
/// `CLIENT_REQUESTS` replies. The caller holds `UDP_SLOT_LOCK`.
fn run_udp_client(
    workers: usize,
    bind: impl FnOnce(RinglineBuilder, SocketAddr) -> RinglineBuilder,
) -> (Vec<Option<SocketAddr>>, Vec<usize>) {
    for r in &CLIENT_REPLIES {
        r.store(0, Ordering::SeqCst);
    }

    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server_addr = server.local_addr().unwrap();
    *CLIENT_SERVER.lock().unwrap_or_else(|e| e.into_inner()) = Some(server_addr);
    server
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 64];
        while let Ok((n, src)) = server.recv_from(&mut buf) {
            let _ = server.send_to(&buf[..n], src);
        }
    });

    let builder = RinglineBuilder::new(
        base_config_builder()
            .workers(workers)
            .build()
            .expect("valid config"),
    );
    let (runtime, handles) = bind(builder, server_addr)
        .launch::<UdpClient>()
        .expect("launch");
    let bound = runtime.bound_udp_addrs();

    let replies = || -> Vec<usize> {
        CLIENT_REPLIES[..workers]
            .iter()
            .map(|r| r.load(Ordering::SeqCst))
            .collect()
    };
    for _ in 0..500 {
        if replies() == vec![CLIENT_REQUESTS; workers] {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let got = replies();

    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    (bound, got)
}

/// A connected zero-port bind on more than one worker gives each worker its
/// own port, so each worker receives the replies to what it sent, and
/// `bound_udp_addrs` has no single address to report.
///
/// Sharing one port here would deliver every reply to a single worker's
/// socket.
#[test]
fn udp_connected_port_zero_keeps_a_port_per_worker() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (bound, replies) = run_udp_client(CLIENT_MAX_WORKERS, |b, server| {
        b.bind_udp_connected("127.0.0.1:0".parse().unwrap(), server)
    });
    assert_eq!(bound, vec![None]);
    assert_eq!(
        replies,
        vec![CLIENT_REQUESTS; CLIENT_MAX_WORKERS],
        "each worker must receive exactly the replies to its own requests"
    );
}

/// A connected zero-port bind reports `None` on one worker too, so what it
/// reports does not depend on the worker count.
#[test]
fn udp_connected_port_zero_reports_none_on_one_worker() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (bound, replies) = run_udp_client(1, |b, server| {
        b.bind_udp_connected("127.0.0.1:0".parse().unwrap(), server)
    });
    assert_eq!(bound, vec![None]);
    assert_eq!(replies, vec![CLIENT_REQUESTS]);
}

/// A one-worker client on an unconnected port-0 bind that sends as soon as
/// its socket is up receives every reply. The socket `launch` reserves the
/// port with is the worker's own socket, so no reply can land on a socket
/// that nothing reads.
#[test]
fn udp_port_zero_client_receives_every_reply() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (bound, replies) = run_udp_client(1, |b, _| b.bind_udp("127.0.0.1:0".parse().unwrap()));
    assert!(bound[0].is_some_and(|a| a.port() != 0), "{bound:?}");
    assert_eq!(replies, vec![CLIENT_REQUESTS]);
}

#[test]
fn udp_echo_many_datagrams_in_sequence() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_echo_started();

    let (shutdown, handles) = RinglineBuilder::new(base_config())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<UdpEcho>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(ECHO_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let mut buf = [0u8; 1024];
    for i in 0..200u32 {
        let msg = format!("seq-{i}");
        client.send_to(msg.as_bytes(), addr).unwrap();
        let (n, _src) = client.recv_from(&mut buf).unwrap();
        assert_eq!(
            std::str::from_utf8(&buf[..n]).unwrap(),
            msg,
            "echoed payload mismatch on iteration {i}"
        );
    }

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

/// With `udp_gro`, a socket keeps receiving after its first drain: each
/// datagram here arrives after the previous one was read and echoed. On mio's
/// poll selector the socket is re-armed only by a receive through mio that
/// returns `WouldBlock`.
#[test]
fn udp_gro_echo_many_datagrams_in_sequence() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_echo_started();

    let config = base_config_builder()
        .udp_gro(true)
        // A coalesced GRO datagram can be ~64 KiB plus recvmsg metadata.
        .udp_recv_buffer(8, 66_048)
        .build()
        .expect("valid config");
    let (shutdown, handles) = RinglineBuilder::new(config)
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<UdpEcho>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(ECHO_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let mut buf = [0u8; 1024];
    for i in 0..20u32 {
        let msg = format!("gro-{i}");
        client.send_to(msg.as_bytes(), addr).unwrap();
        let (n, _src) = client
            .recv_from(&mut buf)
            .unwrap_or_else(|e| panic!("no echo for datagram {i}: {e}"));
        assert_eq!(std::str::from_utf8(&buf[..n]).unwrap(), msg);
    }

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

// ── Multiple distinct clients (peer addr round-trip) ────────────────────

#[test]
fn udp_echo_distinguishes_peers() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_echo_started();

    let (shutdown, handles) = RinglineBuilder::new(base_config())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<UdpEcho>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(ECHO_STARTED.get().unwrap());

    // Three clients, each gets its own message echoed to its own port.
    let clients: Vec<UdpSocket> = (0..3)
        .map(|_| {
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s
        })
        .collect();

    for (i, c) in clients.iter().enumerate() {
        let m = format!("payload-{i}");
        c.send_to(m.as_bytes(), addr).unwrap();
    }

    let mut buf = [0u8; 64];
    for (i, c) in clients.iter().enumerate() {
        let (n, _) = c.recv_from(&mut buf).unwrap();
        let s = std::str::from_utf8(&buf[..n]).unwrap();
        assert_eq!(s, format!("payload-{i}"), "client {i} got wrong echo");
    }

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

// ── Burst send: clients send many packets back-to-back ──────────────────

#[test]
fn udp_echo_burst_unique_payloads() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_echo_started();

    let cfg = base_config_builder()
        // Make sure send slot ring is comfortably larger than the burst so the
        // server doesn't have to wait on send_ready for the common case.
        .udp_send_slots(64)
        .build()
        .expect("valid config");
    let (shutdown, handles) = RinglineBuilder::new(cfg)
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<UdpEcho>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(ECHO_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    let count = 100u32;
    for i in 0..count {
        let payload = format!("burst-{i:04}");
        client.send_to(payload.as_bytes(), addr).unwrap();
    }

    // Recv everything; the kernel may reorder but loopback usually preserves
    // order. We tolerate either by comparing as a multiset.
    let mut got = HashSet::new();
    let mut buf = [0u8; 128];
    while got.len() < count as usize {
        match client.recv_from(&mut buf) {
            Ok((n, _src)) => {
                let s = std::str::from_utf8(&buf[..n]).unwrap().to_string();
                got.insert(s);
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(e) => panic!("recv error: {e}"),
        }
    }

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }

    let lost = count as usize - got.len();
    // Tolerate small loss on saturated loopback, but not catastrophic.
    assert!(
        lost <= 5,
        "lost {lost} of {count} echoes — too many; received={}",
        got.len()
    );
}

// ── Larger payloads near MTU ───────────────────────────────────────────

#[test]
fn udp_large_datagram_within_mtu() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_echo_started();

    // Bump the recv buffer to comfortably cover ~1400 bytes + header.
    let cfg = base_config_builder()
        .udp_recv_buffer(128, 4096)
        .build()
        .expect("valid config");
    let (shutdown, handles) = RinglineBuilder::new(cfg)
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<UdpEcho>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(ECHO_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let payload: Vec<u8> = (0u8..=255).cycle().take(1400).collect();
    client.send_to(&payload, addr).unwrap();

    let mut buf = vec![0u8; 4096];
    let (n, _src) = client.recv_from(&mut buf).unwrap();
    assert_eq!(n, payload.len(), "echoed length mismatch");
    assert_eq!(&buf[..n], payload.as_slice(), "echoed payload mismatch");

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

// ── Multiple bound UDP addresses ────────────────────────────────────────

#[test]
fn udp_multiple_bound_sockets() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_echo_started();

    let (shutdown, handles) = RinglineBuilder::new(base_config())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<UdpEcho>()
        .expect("launch");
    let bound = shutdown.bound_udp_addrs();
    let (a1, a2) = (bound[0].expect("bind 0"), bound[1].expect("bind 1"));
    assert_ne!(a1.port(), a2.port(), "two binds must get two ports");

    // Wait for both UDP handlers to start.
    let started = ECHO_STARTED.get_or_init(Default::default);
    for _ in 0..400 {
        if started.load(Ordering::SeqCst) >= 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        started.load(Ordering::SeqCst) >= 2,
        "both UDP handlers should have started"
    );

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    for (addr, msg) in [(a1, b"to-port-1".as_ref()), (a2, b"to-port-2")] {
        client.send_to(msg, addr).unwrap();
        let mut buf = [0u8; 64];
        let (n, src) = client.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], msg);
        assert_eq!(src, addr, "echo came from wrong socket");
    }

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

// ── IPv6 ───────────────────────────────────────────────────────────────

#[test]
fn udp_ipv6_round_trip() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_echo_started();

    // Skip if loopback IPv6 is unavailable in the test environment.
    let probe = match UdpSocket::bind("[::1]:0") {
        Ok(s) => s,
        Err(_) => return,
    };
    drop(probe);

    let (shutdown, handles) = RinglineBuilder::new(base_config())
        .bind_udp(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 0))
        .launch::<UdpEcho>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(ECHO_STARTED.get().unwrap());

    let client = UdpSocket::bind("[::1]:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let payload = b"v6 echo";
    client.send_to(payload, addr).unwrap();

    let mut buf = [0u8; 64];
    let (n, src) = client.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], payload);
    assert_eq!(src.port(), addr.port(), "echo source port mismatch");
    assert!(src.is_ipv6(), "echo source not IPv6: {src}");

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

// ── Send pool exhaustion / send_ready ──────────────────────────────────

/// Handler that never responds to incoming datagrams but spams `send_to` until
/// it sees `PoolExhausted`, awaits `send_ready`, then continues. We use this
/// to verify the ring-based send slot accounting.
struct SendStress {
    started: Arc<AtomicUsize>,
    saw_exhausted: Arc<AtomicUsize>,
    sent_ok: Arc<AtomicUsize>,
}

static SEND_STRESS_STARTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
static SEND_STRESS_EXHAUSTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
static SEND_STRESS_SENT: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
static SEND_STRESS_PEER: OnceLock<Mutex<Option<SocketAddr>>> = OnceLock::new();

impl AsyncEventHandler for SendStress {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(_id: usize) -> Self {
        SendStress {
            started: SEND_STRESS_STARTED.get_or_init(Default::default).clone(),
            saw_exhausted: SEND_STRESS_EXHAUSTED.get_or_init(Default::default).clone(),
            sent_ok: SEND_STRESS_SENT.get_or_init(Default::default).clone(),
        }
    }
    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let started = self.started.clone();
        let saw_exhausted = self.saw_exhausted.clone();
        let sent_ok = self.sent_ok.clone();
        Some(Box::pin(async move {
            started.fetch_add(1, Ordering::SeqCst);
            // Wait for the test to learn our peer address from a probe message.
            let (_data, peer) = udp.recv_from().await;
            let _ = SEND_STRESS_PEER
                .get_or_init(|| Mutex::new(None))
                .lock()
                .unwrap()
                .replace(peer);
            // Now blast send_to and verify exhaustion paths work.
            let payload = b"x".repeat(64);
            // Send up to a fixed total; the slot ring is small so we expect
            // to hit PoolExhausted multiple times.
            for _ in 0..2_000u32 {
                loop {
                    match udp.send_to(peer, &payload) {
                        Ok(()) => {
                            sent_ok.fetch_add(1, Ordering::SeqCst);
                            break;
                        }
                        Err(UdpSendError::PoolExhausted) => {
                            saw_exhausted.fetch_add(1, Ordering::SeqCst);
                            udp.send_ready().await;
                        }
                        Err(UdpSendError::SubmissionQueueFull) => {
                            udp.send_ready().await;
                        }
                        Err(UdpSendError::Io(_)) => {
                            return;
                        }
                        Err(_) => {
                            return;
                        }
                    }
                }
            }
        }))
    }
}

#[test]
fn udp_send_ready_unblocks_after_exhaustion() {
    // Without send slots the send is synchronous and PoolExhausted means
    // WouldBlock from the kernel, which only triggers under very different
    // conditions and isn't a meaningful exercise of `send_ready`.
    if !ringline::supports(Capability::UdpSendSlots) {
        eprintln!("skipped: needs Capability::UdpSendSlots");
        return;
    }
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    SEND_STRESS_STARTED
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);
    SEND_STRESS_EXHAUSTED
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);
    SEND_STRESS_SENT
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);
    let _ = SEND_STRESS_PEER
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap()
        .take();

    let cfg = base_config_builder()
        .udp_send_slots(4)
        .build()
        .expect("valid config");
    let (shutdown, handles) = RinglineBuilder::new(cfg)
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<SendStress>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(SEND_STRESS_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    // Probe so the server learns our address.
    client.send_to(b"hello", addr).unwrap();

    // Drain incoming traffic for a bit.
    let mut buf = vec![0u8; 4096];
    let mut received = 0u64;
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        match client.recv_from(&mut buf) {
            Ok(_) => received += 1,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                // Stop draining when the server quiesces or the cap is hit.
                let sent = SEND_STRESS_SENT
                    .get()
                    .map(|c| c.load(Ordering::SeqCst))
                    .unwrap_or(0);
                if sent >= 2_000 {
                    break;
                }
            }
            Err(e) => panic!("recv: {e}"),
        }
    }

    let exhausted = SEND_STRESS_EXHAUSTED.get().unwrap().load(Ordering::SeqCst);
    let sent = SEND_STRESS_SENT.get().unwrap().load(Ordering::SeqCst);
    assert!(
        sent >= 1_000,
        "server should have sent many datagrams; sent={sent}"
    );
    assert!(
        exhausted >= 5,
        "server should have observed PoolExhausted multiple times; \
         exhausted={exhausted}"
    );
    assert!(
        received >= 100,
        "client should have received many datagrams; received={received}"
    );

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

// ── Datagram larger than copy slot returns a recoverable error ─────────

/// Verifies that `send_to` with data larger than `send_copy_slot_size`
/// returns a *non-retryable* error (not `PoolExhausted` — that's a transient
/// condition that callers may wait out via `send_ready()`, and the
/// oversized case will never become retryable on its own). Also asserts
/// the socket remains usable for follow-up sends of normal size.
struct OversizedSend {
    started: Arc<AtomicUsize>,
    oversized_err: Arc<AtomicUsize>,
    follow_up_ok: Arc<AtomicUsize>,
}

static OVER_STARTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
static OVER_ERR: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
static OVER_OK: OnceLock<Arc<AtomicUsize>> = OnceLock::new();

impl AsyncEventHandler for OversizedSend {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(_id: usize) -> Self {
        OversizedSend {
            started: OVER_STARTED.get_or_init(Default::default).clone(),
            oversized_err: OVER_ERR.get_or_init(Default::default).clone(),
            follow_up_ok: OVER_OK.get_or_init(Default::default).clone(),
        }
    }
    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let started = self.started.clone();
        let oversized_err = self.oversized_err.clone();
        let follow_up_ok = self.follow_up_ok.clone();
        Some(Box::pin(async move {
            started.fetch_add(1, Ordering::SeqCst);
            let (_data, peer) = udp.recv_from().await;
            // Try to send something far bigger than send_copy_slot_size.
            let big = vec![0xAAu8; 32 * 1024];
            match udp.send_to(peer, &big) {
                Ok(()) => {} // would be wrong but let's not abort
                Err(UdpSendError::PoolExhausted) | Err(UdpSendError::SubmissionQueueFull) => {
                    // Wrong: oversize is a permanent condition, not a
                    // transient one. The handler intentionally does NOT
                    // count this case so the test fails loudly.
                }
                Err(UdpSendError::Io(_)) => {
                    oversized_err.fetch_add(1, Ordering::SeqCst);
                }
                Err(_) => {}
            }
            // Now send a normal payload; this must succeed.
            if udp.send_to(peer, b"after-oversized").is_ok() {
                follow_up_ok.fetch_add(1, Ordering::SeqCst);
            }
        }))
    }
}

#[test]
fn udp_oversized_send_does_not_corrupt_state() {
    // Only a backend with send slots funnels sends through
    // `send_copy_pool`, where oversize datagrams hit the slot-size limit
    // and need an explicit rejection. Without them the buffer goes straight
    // to the kernel, which accepts datagrams up to ~65 KiB on loopback, so
    // this scenario doesn't apply there.
    if !ringline::supports(Capability::UdpSendSlots) {
        eprintln!("skipped: needs Capability::UdpSendSlots");
        return;
    }
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    OVER_STARTED
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);
    OVER_ERR
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);
    OVER_OK
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);

    let cfg = base_config_builder()
        .send_pool(64, 4096)
        .udp_recv_buffer(128, 4096)
        .build()
        .expect("valid config");
    let (shutdown, handles) = RinglineBuilder::new(cfg)
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<OversizedSend>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(OVER_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    client.send_to(b"trigger", addr).unwrap();

    let mut buf = [0u8; 64];
    let (n, _src) = client.recv_from(&mut buf).unwrap();
    assert_eq!(
        &buf[..n],
        b"after-oversized",
        "follow-up datagram must arrive after the oversized send is rejected"
    );

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    // Read after the join. On io_uring the follow-up send's SQE reaches the
    // kernel only after this poll returns, so the counters are already
    // updated when the datagram arrives, unless a full SQ forced an inline
    // submit. The join orders the handler's `fetch_add` before these reads
    // either way, because the handler does not await between `send_to` and
    // `fetch_add`.
    let oversized_err = OVER_ERR.get().unwrap().load(Ordering::SeqCst);
    let follow_up_ok = OVER_OK.get().unwrap().load(Ordering::SeqCst);
    assert_eq!(oversized_err, 1, "oversized send must return Err");
    assert_eq!(follow_up_ok, 1, "follow-up send must succeed");
}

// ── Recv buffer truncation: payload larger than UDP recv buffer ────────

/// When a peer sends a datagram bigger than the UDP recv buffer can hold,
/// the multishot recvmsg sets the `payload_truncated` flag. The handler
/// silently drops the datagram (parser sees truncated msg). We verify that
/// the socket *remains live* — the next non-truncated datagram still gets
/// echoed.
struct CountingEcho {
    started: Arc<AtomicUsize>,
    received: Arc<AtomicU64>,
}

static COUNT_STARTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
static COUNT_RECV: OnceLock<Arc<AtomicU64>> = OnceLock::new();

impl AsyncEventHandler for CountingEcho {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(_id: usize) -> Self {
        CountingEcho {
            started: COUNT_STARTED.get_or_init(Default::default).clone(),
            received: COUNT_RECV.get_or_init(Default::default).clone(),
        }
    }
    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let started = self.started.clone();
        let received = self.received.clone();
        Some(Box::pin(async move {
            started.fetch_add(1, Ordering::SeqCst);
            loop {
                let (data, peer) = udp.recv_from().await;
                received.fetch_add(1, Ordering::SeqCst);
                let _ = udp.send_to(peer, &data);
            }
        }))
    }
}

#[test]
fn udp_truncated_datagram_recoverable() {
    if !ringline::supports(Capability::UdpRecvBufferRing) {
        // Without a buffer ring each receive reads into a 64 KiB buffer
        // that always fits the payload, so there's nothing to truncate.
        eprintln!("skipped: needs Capability::UdpRecvBufferRing");
        return;
    }
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    COUNT_STARTED
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);
    COUNT_RECV
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);

    // Tight recv buffer: 256 bytes total → ~70 bytes for payload after the
    // io_uring header + sockaddr.
    let cfg = base_config_builder()
        .udp_recv_buffer(16, 256)
        .build()
        .expect("valid config");
    let (shutdown, handles) = RinglineBuilder::new(cfg)
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<CountingEcho>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(COUNT_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();

    // Send an oversized datagram that *will* be truncated server-side.
    let big = vec![0xCDu8; 1500];
    client.send_to(&big, addr).unwrap();
    // Server must drop it; client should receive nothing.
    let mut buf = vec![0u8; 4096];
    match client.recv_from(&mut buf) {
        Err(e)
            if e.kind() == std::io::ErrorKind::WouldBlock
                || e.kind() == std::io::ErrorKind::TimedOut => {}
        Ok((n, _)) => panic!("did not expect echo of truncated datagram, got {n} bytes"),
        Err(e) => panic!("unexpected recv error: {e}"),
    }

    // Now send a small one; it must round-trip — i.e. the multishot was
    // rearmed properly after the truncated datagram fed back through the
    // ring.
    let small = b"small";
    client.send_to(small, addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let (n, _src) = client.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], small);

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

// ── Multi-worker UDP via SO_REUSEPORT ──────────────────────────────────

/// Each worker gets its own UDP socket bound to the same address with
/// SO_REUSEPORT. The kernel hashes incoming datagrams across workers.
/// Our echo handler reports its worker_id in the response so we can verify
/// that more than one worker actually got traffic.
struct ReuseportEcho {
    worker_id: usize,
    started: Arc<AtomicUsize>,
}

static REUSE_STARTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();

impl AsyncEventHandler for ReuseportEcho {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(id: usize) -> Self {
        ReuseportEcho {
            worker_id: id,
            started: REUSE_STARTED.get_or_init(Default::default).clone(),
        }
    }
    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let worker_id = self.worker_id;
        let started = self.started.clone();
        Some(Box::pin(async move {
            started.fetch_add(1, Ordering::SeqCst);
            loop {
                let (mut data, peer) = udp.recv_from().await;
                data.push(b':');
                data.extend_from_slice(format!("{worker_id}").as_bytes());
                loop {
                    match udp.send_to(peer, &data) {
                        Ok(()) => break,
                        Err(UdpSendError::PoolExhausted)
                        | Err(UdpSendError::SubmissionQueueFull) => {
                            udp.send_ready().await;
                        }
                        Err(_) => break,
                    }
                }
            }
        }))
    }
}

#[test]
fn udp_reuseport_balances_across_workers() {
    // SO_REUSEPORT load-balances datagrams across bound sockets only on
    // Linux 3.9+. On macOS/BSD it just permits the multi-bind without
    // hashing, so every datagram lands on a single worker and this
    // assertion can never hold. Skip there.
    if !cfg!(target_os = "linux") {
        return;
    }
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    REUSE_STARTED
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);

    let workers = 4;
    let cfg = base_config_builder()
        .workers(workers)
        .build()
        .expect("valid config");
    let (shutdown, handles) = RinglineBuilder::new(cfg)
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<ReuseportEcho>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");

    let started = REUSE_STARTED.get().unwrap();
    for _ in 0..400 {
        if started.load(Ordering::SeqCst) >= workers {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        started.load(Ordering::SeqCst),
        workers,
        "all workers should have started UDP handlers"
    );

    // Give each worker many distinct source ports so the kernel hash spreads
    // datagrams. A single source/dest tuple usually sticks to one worker.
    let mut clients: Vec<UdpSocket> = Vec::new();
    for _ in 0..32 {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        clients.push(s);
    }

    for c in &clients {
        c.send_to(b"x", addr).unwrap();
    }

    let mut workers_seen: HashSet<usize> = HashSet::new();
    let mut buf = [0u8; 64];
    for c in &clients {
        if let Ok((n, _src)) = c.recv_from(&mut buf) {
            // payload is "x:<worker_id>"
            let s = std::str::from_utf8(&buf[..n]).unwrap();
            let id: usize = s
                .strip_prefix("x:")
                .and_then(|t| t.parse().ok())
                .unwrap_or(usize::MAX);
            workers_seen.insert(id);
        }
    }

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }

    assert!(
        workers_seen.len() >= 2,
        "REUSEPORT failed to spread across workers; only {workers_seen:?} echoed"
    );
}

// ── Empty (zero-byte) datagram ─────────────────────────────────────────

/// Verifies that a UDP socket can echo zero-length datagrams (a legal
/// thing on the wire) without dropping them. Some recvmsg implementations
/// confuse `result == 0` with EOF; the io_uring multishot path uses a
/// composite header so the CQE result is always non-zero on success — but
/// we want a regression test in case future refactors break that.
#[test]
fn udp_echo_zero_byte_datagram() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_echo_started();

    let (shutdown, handles) = RinglineBuilder::new(base_config())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<UdpEcho>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(ECHO_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client.send_to(&[], addr).unwrap();

    let mut buf = [0u8; 16];
    let (n, src) = client.recv_from(&mut buf).unwrap();
    assert_eq!(n, 0, "echoed datagram should be empty");
    assert_eq!(src, addr);

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

// ── TCP + UDP coexistence ──────────────────────────────────────────────

struct TcpUdpHandler {
    started: Arc<AtomicUsize>,
}

static TCP_UDP_STARTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();

impl AsyncEventHandler for TcpUdpHandler {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let (mut tx, mut rx) = conn.split();
            loop {
                let n = rx
                    .with_data(|data| {
                        let _ = tx.send(data);
                        ParseResult::Consumed(data.len())
                    })
                    .await;
                if n == 0 {
                    break;
                }
            }
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        TcpUdpHandler {
            started: TCP_UDP_STARTED.get_or_init(Default::default).clone(),
        }
    }
    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let started = self.started.clone();
        Some(Box::pin(async move {
            started.fetch_add(1, Ordering::SeqCst);
            loop {
                let (data, peer) = udp.recv_from().await;
                let _ = udp.send_to(peer, &data);
            }
        }))
    }
}

#[test]
fn udp_and_tcp_coexist() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    TCP_UDP_STARTED
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);

    let (shutdown, handles) = RinglineBuilder::new(base_config())
        .bind("127.0.0.1:0".parse().unwrap())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<TcpUdpHandler>()
        .expect("launch");
    let tcp_addr: SocketAddr = shutdown.bound_addr().expect("bound address");
    let udp_addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");

    // Wait for both TCP listener and UDP handler.
    await_handler_started(TCP_UDP_STARTED.get().unwrap());
    for _ in 0..200 {
        if std::net::TcpStream::connect(tcp_addr).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    // TCP echo.
    {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(tcp_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(b"tcp-msg").unwrap();
        let mut buf = [0u8; 32];
        let n = s.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"tcp-msg");
    }

    // UDP echo.
    {
        let c = UdpSocket::bind("127.0.0.1:0").unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        c.send_to(b"udp-msg", udp_addr).unwrap();
        let mut buf = [0u8; 32];
        let (n, _) = c.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"udp-msg");
    }

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

// ── Handler future exits early ─────────────────────────────────────────

/// Handler whose UDP future returns immediately after recording it
/// started — emulates a buggy app that drops out of the recv loop.
/// Datagrams arriving after the future returns must not crash the worker.
struct ExitingUdpHandler {
    started: Arc<AtomicUsize>,
}

static EXITING_STARTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();

impl AsyncEventHandler for ExitingUdpHandler {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(_id: usize) -> Self {
        ExitingUdpHandler {
            started: EXITING_STARTED.get_or_init(Default::default).clone(),
        }
    }
    fn on_udp_bind(
        &self,
        _udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let started = self.started.clone();
        Some(Box::pin(async move {
            started.fetch_add(1, Ordering::SeqCst);
            // Future returns immediately; no recv loop runs.
        }))
    }
}

#[test]
fn udp_handler_exit_does_not_crash_worker() {
    // The on_udp_bind future returns straight away. We then send a flood
    // of datagrams and verify the worker stays alive: the shutdown
    // sequence completes, no panics, no thread join errors. This proves
    // there's no crash on the read side, and is the minimum bar before
    // we worry about the secondary concern (queue growth — see the
    // comment at the bottom of this test).
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    EXITING_STARTED
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);

    let (shutdown, handles) = RinglineBuilder::new(base_config())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<ExitingUdpHandler>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(EXITING_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    // Fire many datagrams; the server has no recv loop so it accepts and
    // ignores them.
    for i in 0..200u32 {
        let payload = format!("orphan-{i}");
        let _ = client.send_to(payload.as_bytes(), addr);
    }

    // Give the runtime time to chew through the kernel queue.
    std::thread::sleep(Duration::from_millis(200));

    shutdown.shutdown();
    for h in handles {
        h.join()
            .expect("worker thread panicked")
            .expect("worker exited with error");
    }

    // The unbounded-queue-growth concern is covered by
    // `udp_recv_queue_capacity_drops_excess_datagrams` below.
}

#[test]
fn udp_recv_queue_capacity_drops_excess_datagrams() {
    // Verify the per-socket recv queue cap actually fires when a handler
    // stops draining. With no cap, a handler that exits leaks memory at
    // line rate; this test pins the behavior down.
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    EXITING_STARTED
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);

    let cfg = base_config_builder()
        .udp_recv_queue_capacity(8)
        .build()
        .expect("valid config");
    let (shutdown, handles) = RinglineBuilder::new(cfg)
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<ExitingUdpHandler>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(EXITING_STARTED.get().unwrap());

    // Snapshot the dropped counter before the burst.
    let before = ringline::metrics::UDP
        .value(ringline::metrics::udp::DATAGRAMS_DROPPED)
        .unwrap_or(0);

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    for _ in 0..256u32 {
        let _ = client.send_to(b"x", addr);
    }
    std::thread::sleep(Duration::from_millis(300));

    let after = ringline::metrics::UDP
        .value(ringline::metrics::udp::DATAGRAMS_DROPPED)
        .unwrap_or(0);
    let dropped = after - before;
    assert!(
        dropped >= 200,
        "cap should have dropped most of 256 datagrams (cap=8); \
         dropped={dropped}, before={before}, after={after}"
    );

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

// ── Handler future panic ───────────────────────────────────────────────

/// Handler whose UDP future panics on the first received datagram.
/// We want the worker to keep running — at minimum, a separate UDP
/// socket must continue to function, and shutdown must complete.
struct PanickingUdpHandler {
    started: Arc<AtomicUsize>,
}

static PANIC_STARTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();

impl AsyncEventHandler for PanickingUdpHandler {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(_id: usize) -> Self {
        PanickingUdpHandler {
            started: PANIC_STARTED.get_or_init(Default::default).clone(),
        }
    }
    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let started = self.started.clone();
        // Only the FIRST socket panics; the second is a normal echo so we
        // can verify the worker stayed alive.
        if udp.index() == 0 {
            Some(Box::pin(async move {
                started.fetch_add(1, Ordering::SeqCst);
                let (_data, _peer) = udp.recv_from().await;
                panic!("intentional panic from UDP handler");
            }))
        } else {
            Some(Box::pin(async move {
                started.fetch_add(1, Ordering::SeqCst);
                loop {
                    let (data, peer) = udp.recv_from().await;
                    let _ = udp.send_to(peer, &data);
                }
            }))
        }
    }
}

#[test]
fn udp_handler_panic_keeps_worker_alive() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    PANIC_STARTED
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);

    let (shutdown, handles) = RinglineBuilder::new(base_config())
        .bind_udp("127.0.0.1:0".parse().unwrap()) // index 0 — the panicking one
        .bind_udp("127.0.0.1:0".parse().unwrap()) // index 1 — normal echo
        .launch::<PanickingUdpHandler>()
        .expect("launch");
    let bound = shutdown.bound_udp_addrs();
    let (panicking_addr, echo_addr) = (bound[0].expect("bind 0"), bound[1].expect("bind 1"));

    let started = PANIC_STARTED.get().unwrap();
    for _ in 0..400 {
        if started.load(Ordering::SeqCst) >= 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        started.load(Ordering::SeqCst) >= 2,
        "both UDP handlers should have started"
    );

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    // Trigger the panic.
    client.send_to(b"boom", panicking_addr).unwrap();
    // Give the panic a moment to propagate (or be caught).
    std::thread::sleep(Duration::from_millis(100));

    // The other UDP socket on the *same worker* must still echo. If the
    // panic took down the worker, this recv times out and the test fails.
    client.send_to(b"still-alive", echo_addr).unwrap();
    let mut buf = [0u8; 32];
    match client.recv_from(&mut buf) {
        Ok((n, _src)) => assert_eq!(&buf[..n], b"still-alive"),
        Err(e) => panic!("worker appears dead after handler panic: {e}"),
    }

    shutdown.shutdown();
    for h in handles {
        // We tolerate the worker thread surfacing the panic as a join
        // error, but we *don't* tolerate it deadlocking shutdown.
        let _ = h.join();
    }
}

// ── Shutdown with in-flight UDP sends ─────────────────────────────────

struct InFlightSendHandler {
    started: Arc<AtomicUsize>,
}

static INFLIGHT_STARTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();

impl AsyncEventHandler for InFlightSendHandler {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(_id: usize) -> Self {
        InFlightSendHandler {
            started: INFLIGHT_STARTED.get_or_init(Default::default).clone(),
        }
    }
    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let started = self.started.clone();
        Some(Box::pin(async move {
            started.fetch_add(1, Ordering::SeqCst);
            let (_data, peer) = udp.recv_from().await;
            // Saturate the slot ring as fast as possible; some sends will
            // succeed, some will hit PoolExhausted. We don't await
            // completions — the test wants in-flight sends pending when
            // shutdown fires.
            let payload = vec![0xCDu8; 256];
            for _ in 0..1_000u32 {
                let _ = udp.send_to(peer, &payload);
            }
            // Sleep forever to keep the future alive past shutdown.
            loop {
                let _ = udp.recv_from().await;
            }
        }))
    }
}

#[test]
fn udp_shutdown_with_inflight_sends_completes() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    INFLIGHT_STARTED
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);

    let (shutdown, handles) = RinglineBuilder::new(base_config())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<InFlightSendHandler>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(INFLIGHT_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let client_addr = client.local_addr().unwrap();
    client.send_to(b"trigger", addr).unwrap();

    // Wait briefly so the handler kicks off its 1k send burst.
    std::thread::sleep(Duration::from_millis(50));

    let start = std::time::Instant::now();
    shutdown.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker errored");
    }
    let elapsed = start.elapsed();

    // Shutdown should not hang: the worker drains its CQEs (or just exits)
    // and the join returns within seconds even though sends were in flight.
    assert!(
        elapsed < Duration::from_secs(5),
        "shutdown hung waiting on in-flight UDP sends: took {elapsed:?}"
    );
    // Sanity: client may or may not have received some echoes; we just
    // care that the kernel address still works (worker is gone).
    let _ = client_addr;
}

// ── Concurrent in-flight send_to (slot-ring accounting) ────────────────

struct ConcurrentSenders {
    started: Arc<AtomicUsize>,
    sent_total: Arc<AtomicU64>,
}

static CONC_STARTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
static CONC_SENT: OnceLock<Arc<AtomicU64>> = OnceLock::new();

impl AsyncEventHandler for ConcurrentSenders {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(_id: usize) -> Self {
        ConcurrentSenders {
            started: CONC_STARTED.get_or_init(Default::default).clone(),
            sent_total: CONC_SENT.get_or_init(Default::default).clone(),
        }
    }
    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let started = self.started.clone();
        let sent_total = self.sent_total.clone();
        Some(Box::pin(async move {
            started.fetch_add(1, Ordering::SeqCst);
            let (_data, peer) = udp.recv_from().await;
            // 8 send slots, 64 sends → must observe slot recycle multiple
            // times to complete. Tests that the freelist correctly
            // returns slots on CQE.
            let mut sent = 0u64;
            let payload = b"slot-test".to_vec();
            for i in 0..64u32 {
                loop {
                    match udp.send_to(peer, &payload) {
                        Ok(()) => {
                            sent += 1;
                            break;
                        }
                        Err(UdpSendError::PoolExhausted)
                        | Err(UdpSendError::SubmissionQueueFull) => {
                            udp.send_ready().await;
                        }
                        Err(_) => break,
                    }
                }
                let _ = i;
            }
            sent_total.store(sent, Ordering::SeqCst);
        }))
    }
}

#[test]
fn udp_concurrent_inflight_sends_recycle_slots() {
    if !ringline::supports(Capability::UdpSendSlots) {
        // The send is synchronous; there's no slot ring to recycle.
        eprintln!("skipped: needs Capability::UdpSendSlots");
        return;
    }
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    CONC_STARTED
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);
    CONC_SENT
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);

    let cfg = base_config_builder()
        .udp_send_slots(8)
        .build()
        .expect("valid config");
    let (shutdown, handles) = RinglineBuilder::new(cfg)
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<ConcurrentSenders>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(CONC_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    client.send_to(b"go", addr).unwrap();

    // Drain everything the server sends.
    let mut received = 0u64;
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut buf = [0u8; 64];
    while std::time::Instant::now() < deadline {
        match client.recv_from(&mut buf) {
            Ok(_) => received += 1,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if CONC_SENT.get().unwrap().load(Ordering::SeqCst) == 64 {
                    break;
                }
            }
            Err(e) => panic!("recv: {e}"),
        }
    }

    let sent = CONC_SENT.get().unwrap().load(Ordering::SeqCst);
    assert_eq!(
        sent, 64,
        "handler should have completed all 64 sends; sent={sent}"
    );
    assert!(
        received >= 60,
        "client should have received almost all datagrams; received={received}"
    );

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

// ── Max-size loopback datagram ─────────────────────────────────────────

#[test]
#[cfg(target_os = "linux")]
fn udp_max_size_loopback_datagram() {
    // UDP's theoretical max payload is 65507 bytes (65535 IP MTU - 20
    // IPv4 header - 8 UDP header). We pick a payload that's clearly
    // beyond the standard MTU but still fits comfortably under that
    // cap, and verify it round-trips on loopback. The recv buffer
    // must hold the io_uring_recvmsg_out header (16) + sockaddr_storage
    // (128) + payload, and the send slot must be at least the payload
    // size.
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_echo_started();

    // The recv buffer is capped at 65535 by config validation; that
    // leaves ~65535 - 16 (recvmsg_out) - 128 (sockaddr_storage) =
    // 65391 bytes for payload. Pick a size well under that but
    // larger than any standard MTU so we exercise loopback's
    // happy-with-jumbo path.
    let payload_len = 65000;
    let cfg = base_config_builder()
        .send_pool(64, 65535)
        .udp_recv_buffer(16, 65535)
        .build()
        .expect("valid config");
    let (shutdown, handles) = RinglineBuilder::new(cfg)
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<UdpEcho>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(ECHO_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();

    let payload: Vec<u8> = (0..payload_len).map(|i| (i & 0xFF) as u8).collect();
    client.send_to(&payload, addr).unwrap();

    let mut buf = vec![0u8; 128 * 1024];
    let (n, src) = client.recv_from(&mut buf).unwrap();
    assert_eq!(n, payload_len, "echoed datagram length should match");
    assert_eq!(&buf[..n], payload.as_slice(), "echoed payload mismatch");
    assert_eq!(src, addr);

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

// ── Recv buffer ring exhaustion under burst ────────────────────────────

/// Handler that *blocks* on an atomic flag before calling `recv_from`,
/// then drains and echoes everything in a tight loop. With a tiny
/// `udp_recv_buffer.ring_size`, a burst makes the kernel's multishot
/// recvmsg hit `ENOBUFS` while the handler is blocked — then unblock and
/// verify the worker recovers and processes
/// the surviving datagrams. Using a flag (not a sleep-per-recv) makes
/// the test robust to debug-vs-release-mode timing.
struct BlockedThenEcho {
    started: Arc<AtomicUsize>,
    unblock: Arc<AtomicBool>,
}

static BLOCKED_STARTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
static BLOCKED_UNBLOCK: OnceLock<Arc<AtomicBool>> = OnceLock::new();

impl AsyncEventHandler for BlockedThenEcho {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(_id: usize) -> Self {
        BlockedThenEcho {
            started: BLOCKED_STARTED.get_or_init(Default::default).clone(),
            unblock: BLOCKED_UNBLOCK.get_or_init(Default::default).clone(),
        }
    }
    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let started = self.started.clone();
        let unblock = self.unblock.clone();
        Some(Box::pin(async move {
            started.fetch_add(1, Ordering::SeqCst);
            // Yield the executor until the test signals us to start
            // draining. While we're here, datagrams take the 4-slot ring, and
            // later ones wait in the kernel receive buffer.
            while !unblock.load(Ordering::SeqCst) {
                let _ = ringline::sleep(Duration::from_millis(2)).await;
            }
            // Drain whatever survived into the recv queue.
            loop {
                let (data, peer) = udp.recv_from().await;
                let _ = udp.send_to(peer, &data);
            }
        }))
    }
}

#[test]
fn udp_recv_ring_exhaustion_under_burst() {
    if !ringline::supports(Capability::UdpRecvBufferRing) {
        // Each receive reads into a 64 KiB buffer; there's no buffer ring
        // to exhaust.
        eprintln!("skipped: needs Capability::UdpRecvBufferRing");
        return;
    }
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    BLOCKED_STARTED
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);
    BLOCKED_UNBLOCK
        .get_or_init(Default::default)
        .store(false, Ordering::SeqCst);

    let cfg = base_config_builder()
        .udp_recv_buffer(4, 256)
        .build()
        .expect("valid config");
    let buf_empty_before = ringline::metrics::POOL
        .value(ringline::metrics::pool::BUFFER_RING_EMPTY)
        .unwrap_or(0);

    let (shutdown, handles) = RinglineBuilder::new(cfg)
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<BlockedThenEcho>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(BLOCKED_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();

    // While the handler is blocked, fire a flood. It empties the 4-slot
    // ring, which ends the multishot with ENOBUFS.
    for i in 0..200u32 {
        let payload = format!("burst-{i:04}");
        let _ = client.send_to(payload.as_bytes(), addr);
    }
    // Give the kernel a moment to deliver as many as it can.
    std::thread::sleep(Duration::from_millis(100));

    // Now release the handler. It should recover and echo whatever is
    // still queued.
    BLOCKED_UNBLOCK.get().unwrap().store(true, Ordering::SeqCst);

    let mut received = 0;
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut buf = [0u8; 64];
    while std::time::Instant::now() < deadline {
        match client.recv_from(&mut buf) {
            Ok(_) => received += 1,
            Err(_) => break,
        }
    }

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }

    let buf_empty_after = ringline::metrics::POOL
        .value(ringline::metrics::pool::BUFFER_RING_EMPTY)
        .unwrap_or(0);
    assert!(
        buf_empty_after > buf_empty_before,
        "the flood should have emptied the ring"
    );

    assert!(
        received >= 1,
        "expected the worker to recover after the burst and \
         echo at least one of the surviving datagrams (received={received})"
    );
}

// ── Send to unreachable peer ───────────────────────────────────────────

/// Handler that, on first recv, sends to a peer that has no listener
/// (loopback :1), then replies to the original peer. Linux drops ICMP
/// errors for an unconnected UDP socket without `IP_RECVERR`, so the sends
/// to the dead peer cannot fail through ICMP; the worker must keep running
/// so later traffic still flows.
struct UnreachableProbe {
    started: Arc<AtomicUsize>,
    follow_up_ok: Arc<AtomicUsize>,
}

static UNREACH_STARTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
static UNREACH_FOLLOWUP: OnceLock<Arc<AtomicUsize>> = OnceLock::new();

impl AsyncEventHandler for UnreachableProbe {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(_id: usize) -> Self {
        UnreachableProbe {
            started: UNREACH_STARTED.get_or_init(Default::default).clone(),
            follow_up_ok: UNREACH_FOLLOWUP.get_or_init(Default::default).clone(),
        }
    }
    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let started = self.started.clone();
        let follow_up_ok = self.follow_up_ok.clone();
        Some(Box::pin(async move {
            started.fetch_add(1, Ordering::SeqCst);
            // First recv: unblock the test by reading the trigger
            // datagram. Then send to an unreachable peer.
            let (_data, peer) = udp.recv_from().await;
            let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
            for _ in 0..5 {
                let _ = udp.send_to(dead, b"to-the-void");
            }
            // Give any ICMP replies time to arrive before the follow-up.
            let _ = ringline::sleep(Duration::from_millis(100)).await;
            // Now reply to the original peer; this must succeed. No await
            // between the send and the increment: the test reads the
            // counter after shutdown, which drops a parked task.
            if udp.send_to(peer, b"alive").is_ok() {
                follow_up_ok.fetch_add(1, Ordering::SeqCst);
            }
        }))
    }
}

#[test]
fn udp_send_to_unreachable_peer_does_not_kill_worker() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    UNREACH_STARTED
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);
    UNREACH_FOLLOWUP
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);

    let (shutdown, handles) = RinglineBuilder::new(base_config())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<UnreachableProbe>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(UNREACH_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client.send_to(b"trigger", addr).unwrap();

    let mut buf = [0u8; 16];
    let (n, _src) = client.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"alive", "live peer must still receive its echo");

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    // Read after the join: on mio the client can receive "alive" before the
    // handler's increment runs (#394). The join orders that increment before
    // this read because the handler does not await between `send_to` and
    // `fetch_add`.
    let follow_up_ok = UNREACH_FOLLOWUP.get().unwrap().load(Ordering::SeqCst);
    assert_eq!(
        follow_up_ok, 1,
        "follow-up send to live peer must succeed after spamming a dead peer"
    );
}

// ── Invalid bind address propagates an error ───────────────────────────

#[test]
fn udp_invalid_bind_address_returns_error() {
    // 192.0.2.0/24 is RFC-5737 documentation space — guaranteed not to
    // be assigned to any local interface, so bind() with a non-zero
    // address there fails with EADDRNOTAVAIL.
    let bogus: SocketAddr = "192.0.2.1:9".parse().unwrap();

    let result = RinglineBuilder::new(base_config())
        .bind_udp(bogus)
        .launch::<UdpEcho>();

    assert!(
        result.is_err(),
        "binding UDP to an unassigned address must surface the failure to launch()"
    );
}

// ── UDP_SEGMENT (GSO) round-trip ───────────────────────────────────────

/// Handler that, on the first received datagram, replies once with a
/// `segment_size`-segmented buffer big enough that the kernel splits
/// it into N datagrams. Lets the test verify the peer sees N
/// distinct receives — proving the GSO cmsg actually took effect.
struct GsoSendHandler {
    started: Arc<AtomicUsize>,
    sent: Arc<AtomicUsize>,
    segment_size: u16,
    segments: u16,
}

static GSO_STARTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
static GSO_SENT: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
static GSO_SEG_SIZE: AtomicU64 = AtomicU64::new(0);
static GSO_SEG_COUNT: AtomicU64 = AtomicU64::new(0);

impl AsyncEventHandler for GsoSendHandler {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(_id: usize) -> Self {
        GsoSendHandler {
            started: GSO_STARTED.get_or_init(Default::default).clone(),
            sent: GSO_SENT.get_or_init(Default::default).clone(),
            segment_size: GSO_SEG_SIZE.load(Ordering::SeqCst) as u16,
            segments: GSO_SEG_COUNT.load(Ordering::SeqCst) as u16,
        }
    }
    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let started = self.started.clone();
        let sent = self.sent.clone();
        let seg_size = self.segment_size;
        let seg_count = self.segments;
        Some(Box::pin(async move {
            started.fetch_add(1, Ordering::SeqCst);
            // Drain the trigger datagram so we know the test peer's
            // address; reply with `seg_count` datagrams of `seg_size`
            // bytes each, packed into one buffer with the GSO
            // segment_size cmsg.
            let (_data, peer) = udp.recv_from().await;
            let total = seg_size as usize * seg_count as usize;
            let mut buf = vec![0u8; total];
            // Tag each segment with its index so the receiver can
            // verify ordering.
            for i in 0..seg_count {
                let off = (i as usize) * (seg_size as usize);
                buf[off..off + 2].copy_from_slice(&i.to_le_bytes());
            }
            loop {
                match udp.send_to_gso(peer, &buf, seg_size) {
                    Ok(()) => {
                        sent.fetch_add(1, Ordering::SeqCst);
                        break;
                    }
                    Err(UdpSendError::PoolExhausted) | Err(UdpSendError::SubmissionQueueFull) => {
                        udp.send_ready().await;
                    }
                    Err(_) => break,
                }
            }
        }))
    }
}

#[test]
fn udp_gso_segments_one_send_into_many_datagrams() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    GSO_STARTED
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);
    GSO_SENT
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);

    let segment_size: u16 = 1000;
    let segments: u16 = 5;
    GSO_SEG_SIZE.store(segment_size as u64, Ordering::SeqCst);
    GSO_SEG_COUNT.store(segments as u64, Ordering::SeqCst);

    let cfg = base_config_builder()
        .send_pool(64, 16384)
        .build()
        .expect("valid config");
    let (shutdown, handles) = RinglineBuilder::new(cfg)
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<GsoSendHandler>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(GSO_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client.send_to(b"trigger", addr).unwrap();

    // Recv exactly `segments` datagrams of `segment_size` bytes each.
    let mut buf = vec![0u8; segment_size as usize + 64];
    let mut received = Vec::with_capacity(segments as usize);
    for _ in 0..segments {
        let (n, src) = client
            .recv_from(&mut buf)
            .expect("expected one datagram per segment");
        assert_eq!(
            n as u16, segment_size,
            "each GSO segment should land as a single {segment_size}-byte UDP datagram"
        );
        assert_eq!(src, addr, "datagram should come from the bound port");
        let idx = u16::from_le_bytes([buf[0], buf[1]]);
        received.push(idx);
    }
    // The kernel may interleave a tiny bit on loopback but in
    // practice GSO segments arrive in order. We just check that all
    // expected indices are present (multiset equality), not strict
    // ordering, to keep the test robust to any kernel variability.
    received.sort_unstable();
    let expected: Vec<u16> = (0..segments).collect();
    assert_eq!(
        received, expected,
        "kernel should have produced exactly the {segments} segments"
    );

    // Confirm only one logical send was issued by the handler. The mio
    // fallback sends synchronously inside `send_to_gso`, so the client can
    // observe all segments before the handler thread has run the counter
    // increment that follows the call — wait for it instead of sampling.
    let sent = GSO_SENT.get().unwrap();
    for _ in 0..400 {
        if sent.load(Ordering::SeqCst) > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        sent.load(Ordering::SeqCst),
        1,
        "send_to_gso should issue a single logical send"
    );

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

#[test]
fn udp_gso_invalid_segment_size_returns_error() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_echo_started();

    // Use the standard echo handler — the test focuses on the API
    // contract for invalid arguments.
    struct GsoArgCheck {
        started: Arc<AtomicUsize>,
        sane_send_ok: Arc<AtomicUsize>,
    }
    static SANE_OK: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
    impl AsyncEventHandler for GsoArgCheck {
        fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
            async move {}
        }
        fn create_for_worker(_id: usize) -> Self {
            GsoArgCheck {
                started: ECHO_STARTED.get_or_init(Default::default).clone(),
                sane_send_ok: SANE_OK.get_or_init(Default::default).clone(),
            }
        }
        fn on_udp_bind(
            &self,
            mut udp: ringline::UdpSocket,
        ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
            let started = self.started.clone();
            let ok_count = self.sane_send_ok.clone();
            Some(Box::pin(async move {
                started.fetch_add(1, Ordering::SeqCst);
                let (_data, peer) = udp.recv_from().await;
                // segment_size = 0 must error.
                assert!(udp.send_to_gso(peer, &[1, 2, 3], 0).is_err());
                // segment_size larger than data must error.
                assert!(udp.send_to_gso(peer, &[1, 2, 3], 100).is_err());
                // A sane send should still succeed afterward — the
                // earlier errors must not have leaked a slot.
                if udp.send_to_gso(peer, &[0u8; 600], 200).is_ok() {
                    ok_count.fetch_add(1, Ordering::SeqCst);
                }
            }))
        }
    }
    SANE_OK
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);

    let (shutdown, handles) = RinglineBuilder::new(base_config())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<GsoArgCheck>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(ECHO_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client.send_to(b"trigger", addr).unwrap();

    // Drain the 3-segment GSO send (3 × 200 = 600 bytes total).
    let mut buf = [0u8; 256];
    for _ in 0..3 {
        let (n, _) = client.recv_from(&mut buf).unwrap();
        assert_eq!(n, 200);
    }
    // Receiving the segments does not mean the handler has finished.
    //
    // The mio `send_to_gso` emits one `send_to` per segment, so all three
    // datagrams are on the wire from inside that loop — before `send_to_gso`
    // returns, and well before the `fetch_add` that follows it. A client that
    // reads the counter the instant the last datagram lands is racing the
    // handler's next statement, and loses whenever the handler thread is
    // descheduled in that window. That is the flake behind the CI failure of
    // 2026-09-24 (`Test (mio)`): reproduced here at 3/60, always with the
    // datagrams arriving from the server's own address and the handler simply
    // not there yet.
    //
    // So wait for the counter the same way the test waits for the handler to
    // start, rather than assuming the send and the bookkeeping are atomic.
    let sane_ok = SANE_OK.get().unwrap();
    for _ in 0..400 {
        if sane_ok.load(Ordering::SeqCst) == 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        sane_ok.load(Ordering::SeqCst),
        1,
        "follow-up send_to_gso must succeed after the invalid-arg errors"
    );

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

// ── recv_batch: drain multiple queued datagrams in one poll ─────────────

/// Largest batch a single `recv_batch` call will drain here. The test asserts
/// the first call returns exactly this, so the two must agree.
const BATCH_MAX: usize = 16;

/// Datagrams the test fires before the handler's first drain. Must exceed
/// `BATCH_MAX` (so a full batch is provably a batch and not "everything that
/// existed") and stay well under `udp_recv_queue_capacity` (1024) so nothing
/// is dropped while the handler waits.
const BATCH_BURST: usize = 32;

struct BatchEcho {
    started: Arc<AtomicUsize>,
    /// How many datagrams each `recv_batch` call drained, in order.
    poll_drains: Arc<Mutex<Vec<usize>>>,
}

impl AsyncEventHandler for BatchEcho {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }

    fn create_for_worker(_id: usize) -> Self {
        BatchEcho {
            started: BATCH_ECHO_STARTED.get_or_init(Default::default).clone(),
            poll_drains: BATCH_POLL_DRAINS
                .get_or_init(|| Arc::new(Mutex::new(Vec::new())))
                .clone(),
        }
    }

    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let started = self.started.clone();
        let poll_drains = self.poll_drains.clone();
        Some(Box::pin(async move {
            started.fetch_add(1, Ordering::SeqCst);
            // Per-iteration scratch: collected `(peer, payload)` pairs
            // captured by the recv_batch callback, replayed after the
            // future returns so we test the drain semantics, not
            // send-from-inside-callback.
            let mut to_send: Vec<(SocketAddr, Vec<u8>)> = Vec::new();

            // Hold off the first drain so the whole burst is queued before it.
            // The driver enqueues into the per-socket recv queue whether or not
            // a task is polling — that is what `udp_recv_queue_capacity_drops_
            // excess_datagrams` pins down — so after this the queue holds the
            // burst and the first `recv_batch` has a full batch to take.
            //
            // Without this the test raced the sender: if the poll loop kept up,
            // every drain was 1 and the assertion failed on a machine that was
            // behaving correctly, just quickly (#446).
            let _ = ringline::sleep(Duration::from_millis(250)).await;

            loop {
                to_send.clear();
                let drained = udp
                    .recv_batch(BATCH_MAX, |data, peer| {
                        to_send.push((peer, data.to_vec()));
                    })
                    .await;
                poll_drains.lock().unwrap().push(drained);
                for (peer, payload) in to_send.drain(..) {
                    loop {
                        match udp.send_to(peer, &payload) {
                            Ok(()) => break,
                            Err(UdpSendError::PoolExhausted)
                            | Err(UdpSendError::SubmissionQueueFull) => {
                                udp.send_ready().await;
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        }))
    }
}

static BATCH_ECHO_STARTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
static BATCH_POLL_DRAINS: OnceLock<Arc<Mutex<Vec<usize>>>> = OnceLock::new();

// ── recv_batch_timed: per-datagram arrival timestamp ────────────────────

/// Handler that uses `recv_batch_timed` and records the
/// `recv_at -> callback` latency for each datagram. We assert that
/// the captured timestamp is monotonically not-in-the-future and
/// always precedes the moment our user-space callback runs — i.e.
/// the driver captured it earlier than `Instant::now()` at the
/// callback site.
struct TimedBatchEcho {
    started: Arc<AtomicUsize>,
    deltas: Arc<Mutex<Vec<std::time::Duration>>>,
}

impl AsyncEventHandler for TimedBatchEcho {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }

    fn create_for_worker(_id: usize) -> Self {
        TimedBatchEcho {
            started: TIMED_BATCH_STARTED.get_or_init(Default::default).clone(),
            deltas: TIMED_BATCH_DELTAS
                .get_or_init(|| Arc::new(Mutex::new(Vec::new())))
                .clone(),
        }
    }

    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let started = self.started.clone();
        let deltas = self.deltas.clone();
        Some(Box::pin(async move {
            started.fetch_add(1, Ordering::SeqCst);
            let mut to_send: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
            loop {
                to_send.clear();
                udp.recv_batch_timed(16, |data, peer, recv_at| {
                    let cb_now = std::time::Instant::now();
                    let delta = cb_now.saturating_duration_since(recv_at);
                    deltas.lock().unwrap().push(delta);
                    to_send.push((peer, data.to_vec()));
                })
                .await;
                for (peer, payload) in to_send.drain(..) {
                    loop {
                        match udp.send_to(peer, &payload) {
                            Ok(()) => break,
                            Err(UdpSendError::PoolExhausted)
                            | Err(UdpSendError::SubmissionQueueFull) => {
                                udp.send_ready().await;
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        }))
    }
}

static TIMED_BATCH_STARTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
static TIMED_BATCH_DELTAS: OnceLock<Arc<Mutex<Vec<std::time::Duration>>>> = OnceLock::new();

#[test]
fn udp_recv_batch_timed_captures_arrival_before_callback() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let started = TIMED_BATCH_STARTED.get_or_init(Default::default).clone();
    started.store(0, Ordering::SeqCst);
    if let Some(d) = TIMED_BATCH_DELTAS.get() {
        d.lock().unwrap().clear();
    }

    let (shutdown, handles) = RinglineBuilder::new(base_config())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<TimedBatchEcho>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(&started);

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    // Burst so the handler accumulates queued entries; that's when
    // the `recv_at -> callback` gap is meaningfully > 0.
    const BURST: usize = 16;
    for i in 0..BURST {
        let payload = format!("ts-{i:03}");
        client.send_to(payload.as_bytes(), addr).unwrap();
    }
    let mut buf = [0u8; 64];
    for _ in 0..BURST {
        let (_n, _src) = client.recv_from(&mut buf).unwrap();
    }

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }

    let deltas = TIMED_BATCH_DELTAS.get().unwrap().lock().unwrap().clone();
    assert!(
        deltas.len() >= BURST,
        "expected at least {BURST} delta samples, got {}",
        deltas.len()
    );
    // Every recv_at must be at or before the callback firing — that's
    // the contract that makes recv_batch_timed useful for tighter
    // RTT estimation. saturating_duration_since returns Duration::ZERO
    // if recv_at were somehow in the future; that would still pass
    // this check but the next assertion catches it: we expect at
    // least one non-zero delta on the io_uring backend, because its
    // `drain_completions` stamps every UDP receive completion of a batch
    // with one `Instant`, taken before the batch is reaped, strictly
    // earlier than we observe it in user code. (The mio backend stamps each
    // datagram as it completes and the delta is generally near-zero; accept
    // that path too.) This checks one driver's event loop rather than a
    // capability, so it compares `backend()`.
    let nonzero = deltas.iter().filter(|d| !d.is_zero()).count();
    #[cfg(uring_engine_only)]
    let strict = ringline::backend() == ringline::Backend::PortableIoUring;
    #[cfg(not(uring_engine_only))]
    let strict = ringline::backend() == ringline::Backend::IoUring;
    eprintln!("strict recv_at check: {strict}");
    if strict {
        assert!(
            nonzero > 0,
            "io_uring backend should produce at least one strictly positive recv_at→callback delta; deltas={deltas:?}"
        );
    }
}

#[test]
fn udp_recv_batch_drains_a_full_batch_in_one_call() {
    // `recv_batch`'s contract is that ONE call drains up to `max` datagrams
    // that are already queued — that is what makes it different from
    // `with_datagram`. The handler waits before its first drain so the burst is
    // provably queued when that call happens, and the first return value is
    // then a direct measurement of the contract.
    //
    // The previous form asserted `max_drain > 1 || drains.len() < BURST` with
    // no wait, which only held if the sender outran the poll loop. On a loaded
    // runner the receiver kept up, every drain was 1, and a correct runtime
    // failed the test (#446).
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let started = BATCH_ECHO_STARTED.get_or_init(Default::default).clone();
    started.store(0, Ordering::SeqCst);
    if let Some(d) = BATCH_POLL_DRAINS.get() {
        d.lock().unwrap().clear();
    }

    let (shutdown, handles) = RinglineBuilder::new(base_config())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<BatchEcho>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(&started);

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    for i in 0..BATCH_BURST {
        let payload = format!("batch-{i:04}");
        client.send_to(payload.as_bytes(), addr).unwrap();
    }

    let mut got = HashSet::new();
    let mut buf = [0u8; 64];
    for _ in 0..BATCH_BURST {
        let (n, _src) = client.recv_from(&mut buf).unwrap();
        got.insert(std::str::from_utf8(&buf[..n]).unwrap().to_string());
    }
    assert_eq!(got.len(), BATCH_BURST, "every datagram must be echoed back");

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }

    let drains = BATCH_POLL_DRAINS.get().unwrap().lock().unwrap().clone();
    let total: usize = drains.iter().sum();
    assert!(
        total >= BATCH_BURST,
        "handler must have observed every datagram (got {total} of {BATCH_BURST}); drains={drains:?}"
    );

    // The measurement: the first call, made with the burst already queued,
    // drained a full batch rather than one datagram.
    assert_eq!(
        drains.first().copied(),
        Some(BATCH_MAX),
        "first recv_batch should drain a full batch of {BATCH_MAX} from the \
         queued burst of {BATCH_BURST}; drains={drains:?}"
    );

    // And it took ceil(BURST / MAX) calls, not one per datagram.
    let expected_calls = BATCH_BURST.div_ceil(BATCH_MAX);
    assert!(
        drains.len() <= expected_calls,
        "draining {BATCH_BURST} datagrams {BATCH_MAX} at a time should take at \
         most {expected_calls} calls, took {}; drains={drains:?}",
        drains.len()
    );
}

// ── Connected binds filter by peer (#549) ──────────────────────────────

static FILTER_PEER: Mutex<Option<SocketAddr>> = Mutex::new(None);
static FILTER_RECEIVED: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

/// Greets its connected peer, so the peer learns this socket's address, then
/// records every datagram it receives.
struct ConnectedRecorder;

impl AsyncEventHandler for ConnectedRecorder {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }

    fn create_for_worker(_id: usize) -> Self {
        ConnectedRecorder
    }

    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let peer = FILTER_PEER.lock().unwrap().expect("peer set");
        Some(Box::pin(async move {
            while udp.send_to(peer, b"hello").is_err() {
                udp.send_ready().await;
            }
            loop {
                let (data, _from) = udp.recv_from().await;
                FILTER_RECEIVED.lock().unwrap().push(data);
            }
        }))
    }
}

/// A connected bind receives datagrams from its peer only.
#[test]
fn udp_connected_bind_drops_datagrams_from_other_sources() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    FILTER_RECEIVED.lock().unwrap().clear();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let peer_addr = peer.local_addr().unwrap();
    *FILTER_PEER.lock().unwrap() = Some(peer_addr);

    let (runtime, handles) = RinglineBuilder::new(base_config())
        .bind_udp_connected("127.0.0.1:0".parse().unwrap(), peer_addr)
        .launch::<ConnectedRecorder>()
        .expect("launch");

    // The greeting carries the worker socket's address.
    let mut buf = [0u8; 64];
    let (n, server) = peer.recv_from(&mut buf).expect("greeting");
    assert_eq!(&buf[..n], b"hello");

    // An intruder first, so a missing filter delivers it before the peer's.
    let intruder = UdpSocket::bind("127.0.0.1:0").unwrap();
    intruder.send_to(b"intruder", server).unwrap();
    peer.send_to(b"from peer", server).unwrap();

    let mut received = Vec::new();
    for _ in 0..500 {
        received = FILTER_RECEIVED.lock().unwrap().clone();
        if !received.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    assert_eq!(
        received,
        vec![b"from peer".to_vec()],
        "a connected bind received a datagram from a source other than its peer"
    );
}

/// Send `data` from `sock` to `to` in one `sendmsg` with `UDP_SEGMENT`
/// (GSO), so the kernel splits it into `seg`-byte datagrams.
#[cfg(target_os = "linux")]
fn send_gso(sock: &UdpSocket, to: SocketAddr, data: &[u8], seg: u16) {
    use std::os::fd::AsRawFd;
    let SocketAddr::V4(to) = to else {
        panic!("IPv4 only")
    };
    // SAFETY: plain data.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_port = to.port().to_be();
    addr.sin_addr.s_addr = u32::from_ne_bytes(to.ip().octets());
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    // A cmsg carrying one u16: header plus padded payload.
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as u32) } as usize;
    let mut control = vec![0u8; space];
    // SAFETY: plain data, filled below.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&raw mut addr).cast();
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = space as _;
    // SAFETY: `msg` names `control`, which holds one cmsg of `space` bytes.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_UDP;
        (*cmsg).cmsg_type = libc::UDP_SEGMENT;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>(), seg);
    }
    // SAFETY: every pointer in `msg` is valid for the call.
    let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, 0) };
    assert_eq!(
        n,
        data.len() as isize,
        "sendmsg: {}",
        std::io::Error::last_os_error()
    );
}

/// With `udp_gro`, a GSO send of three segments to the worker's socket
/// reaches its receiver as three datagrams, whether or not the kernel
/// delivered them coalesced. On loopback Linux delivers a GSO send to a
/// socket with `UDP_GRO` as one coalesced datagram with its segment size,
/// so a receive path that drops the segment size hands the receiver one
/// 300-byte datagram instead.
#[cfg(target_os = "linux")]
#[test]
fn udp_gro_splits_a_coalesced_datagram() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    FILTER_RECEIVED.lock().unwrap().clear();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let peer_addr = peer.local_addr().unwrap();
    *FILTER_PEER.lock().unwrap() = Some(peer_addr);

    let config = base_config_builder()
        .udp_gro(true)
        .udp_recv_buffer(8, 66_048)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind_udp_connected("127.0.0.1:0".parse().unwrap(), peer_addr)
        .launch::<ConnectedRecorder>()
        .expect("launch");
    let mut buf = [0u8; 64];
    let (_, server) = peer.recv_from(&mut buf).expect("greeting");

    let data: Vec<u8> = (0..300u32).map(|i| (i / 100) as u8 + b'a').collect();
    send_gso(&peer, server, &data, 100);

    let mut received = Vec::new();
    for _ in 0..500 {
        received = FILTER_RECEIVED.lock().unwrap().clone();
        if received.len() >= 3 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    assert_eq!(
        received,
        vec![vec![b'a'; 100], vec![b'b'; 100], vec![b'c'; 100]],
        "the GSO send did not arrive as three 100-byte datagrams"
    );
}

/// A connected bind whose peer is the unspecified address greets that
/// peer: the kernel connects the socket to a local address (127.0.0.1 here)
/// and macOS refuses `sendto` with an address on a connected socket, so a
/// send to the configured peer goes out without an address.
#[test]
fn udp_connected_bind_to_the_unspecified_address_greets_its_peer() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    FILTER_RECEIVED.lock().unwrap().clear();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let configured: SocketAddr = ([0, 0, 0, 0], peer.local_addr().unwrap().port()).into();
    *FILTER_PEER.lock().unwrap() = Some(configured);

    let (runtime, handles) = RinglineBuilder::new(base_config())
        .bind_udp_connected("127.0.0.1:0".parse().unwrap(), configured)
        .launch::<ConnectedRecorder>()
        .expect("launch");
    let mut buf = [0u8; 64];
    let greeting = peer.recv_from(&mut buf);
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    let (n, _) = greeting.expect("no greeting from the worker");
    assert_eq!(&buf[..n], b"hello");
}

// ── A connected bind after its peer was unreachable (#549) ─────────────

static UNREACH_PEER: Mutex<Option<SocketAddr>> = Mutex::new(None);
static UNREACH_PROBES: AtomicUsize = AtomicUsize::new(0);
static UNREACH_GO: AtomicBool = AtomicBool::new(false);
static UNREACH_PROBE_RESULTS: Mutex<Option<Vec<String>>> = Mutex::new(None);
static UNREACH_RECEIVED: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

/// Greets its peer, then on request sends `UNREACH_PROBES` probes to the
/// peer while its port is unreachable, then records every datagram it
/// receives.
struct ProbesClosedPeer;

impl AsyncEventHandler for ProbesClosedPeer {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }

    fn create_for_worker(_id: usize) -> Self {
        ProbesClosedPeer
    }

    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let peer = UNREACH_PEER.lock().unwrap().expect("peer set");
        Some(Box::pin(async move {
            while udp.send_to(peer, b"hello").is_err() {
                udp.send_ready().await;
            }
            while !UNREACH_GO.load(Ordering::SeqCst) {
                ringline::sleep(Duration::from_millis(5)).await;
            }
            // No socket accepts datagrams from this address at the peer's
            // port: the kernel answers each probe with ICMP port
            // unreachable, which a connected socket records.
            let mut results = Vec::new();
            // The probes go out in one poll, with no await between them, so
            // the worker's receive armed on this socket cannot take the ICMP
            // error the first probe provokes. On mio each probe is sent
            // inline, and the error arrives while the task blocks below. On
            // io_uring both probes are submitted in one `io_uring_enter`
            // after this poll returns. Either way the second send finds the
            // error pending.
            for _ in 0..UNREACH_PROBES.load(Ordering::SeqCst) {
                results.push(format!("{:?}", udp.send_to(peer, b"probe")));
                // Blocking on purpose: the worker cannot run its receive
                // meanwhile, and macOS delivers the ICMP error to the
                // socket after `send` returns.
                std::thread::sleep(Duration::from_millis(20));
            }
            ringline::sleep(Duration::from_millis(50)).await;
            *UNREACH_PROBE_RESULTS.lock().unwrap() = Some(results);
            loop {
                let (data, _from) = udp.recv_from().await;
                UNREACH_RECEIVED.lock().unwrap().push(data);
            }
        }))
    }
}

/// Launch a connected bind, make its peer's port unreachable (the peer
/// socket stays bound and is connected to a decoy), have the worker send
/// `probes` probes to it, then connect the peer back to the worker and
/// send one datagram. Returns the probes' results and what the worker
/// received.
fn probe_closed_peer(probes: usize, gro: bool) -> (Vec<String>, Vec<Vec<u8>>) {
    UNREACH_PROBES.store(probes, Ordering::SeqCst);
    UNREACH_GO.store(false, Ordering::SeqCst);
    UNREACH_RECEIVED.lock().unwrap().clear();
    *UNREACH_PROBE_RESULTS.lock().unwrap() = None;
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let peer_addr = peer.local_addr().unwrap();
    *UNREACH_PEER.lock().unwrap() = Some(peer_addr);

    let config = if gro {
        base_config_builder()
            .udp_gro(true)
            // A coalesced GRO datagram can be ~64 KiB plus recvmsg metadata.
            .udp_recv_buffer(8, 66_048)
            .build()
            .expect("valid config")
    } else {
        base_config()
    };
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind_udp_connected("127.0.0.1:0".parse().unwrap(), peer_addr)
        .launch::<ProbesClosedPeer>()
        .expect("launch");
    let mut buf = [0u8; 64];
    let (_, server) = peer.recv_from(&mut buf).expect("greeting");

    // Make the peer's port unreachable without releasing it: connect the
    // peer socket to a decoy, so a datagram from the worker matches no
    // socket and the kernel answers with ICMP port unreachable. The port
    // stays bound, so no other test process can take it.
    let decoy = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.connect(decoy.local_addr().unwrap())
        .expect("connect the peer to a decoy");
    UNREACH_GO.store(true, Ordering::SeqCst);
    for _ in 0..500 {
        if UNREACH_PROBE_RESULTS.lock().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let results = UNREACH_PROBE_RESULTS
        .lock()
        .unwrap()
        .clone()
        .expect("probes ran");
    // Connect the peer back to the worker, so its port is reachable again.
    peer.connect(server)
        .expect("connect the peer to the worker");
    peer.send(b"one").unwrap();
    drop(decoy);

    let mut received = Vec::new();
    for _ in 0..200 {
        received = UNREACH_RECEIVED.lock().unwrap().clone();
        if !received.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    (results, received)
}

/// After its peer's port was unreachable, a connected bind still receives
/// the peer's next datagram, without waiting for another one to arrive.
#[test]
fn udp_connected_bind_receives_after_peer_was_unreachable() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_, received) = probe_closed_peer(1, false);
    assert_eq!(
        received,
        vec![b"one".to_vec()],
        "the peer's datagram was not delivered"
    );
}

/// The same with UDP GRO, which reads through `recvmsg`.
#[cfg(target_os = "linux")]
#[test]
fn udp_connected_bind_with_gro_receives_after_peer_was_unreachable() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_, received) = probe_closed_peer(1, true);
    assert_eq!(
        received,
        vec![b"one".to_vec()],
        "the peer's datagram was not delivered"
    );
}

/// Sending to a peer whose port was unreachable succeeds, as it does on an
/// unconnected socket. The worker sends the probes without yielding, so the
/// second finds the first's ICMP error still pending. On mio the inline
/// `send` fails with it and is retried, so the call returns `Ok`. On
/// io_uring `send_to` returns `Ok` at submission, so the result cannot show
/// the send's fate: the send completes with the pending errno and the worker
/// sends the datagram again from its slot. A resend that succeeds is not a
/// send error, so `SEND_ERRORS` stays 0 on both backends; without the resend
/// the failed completion is counted once.
///
/// The peer's port is unreachable for the whole run (it is connected to a
/// decoy), so the test cannot read the resent datagram at the peer.
#[test]
fn udp_connected_bind_sends_after_peer_was_unreachable() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let before = ringline::metrics::UDP
        .value(ringline::metrics::udp::SEND_ERRORS)
        .unwrap_or(0);
    let (results, _) = probe_closed_peer(2, false);
    let after = ringline::metrics::UDP
        .value(ringline::metrics::udp::SEND_ERRORS)
        .unwrap_or(0);
    assert_eq!(results, vec!["Ok(())", "Ok(())"]);
    assert_eq!(
        after - before,
        0,
        "no send should fail: the pending error belongs to the first probe"
    );
}

// ── Moving a half after an abandoned receive ───────────────────────────

struct MovedHalfEcho {
    started: Arc<AtomicUsize>,
}

static MOVED_STARTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();

impl AsyncEventHandler for MovedHalfEcho {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(_id: usize) -> Self {
        MovedHalfEcho {
            started: MOVED_STARTED.get_or_init(Default::default).clone(),
        }
    }
    /// A receive abandoned by `select` leaves this task in the waiter slot. The
    /// half then moves to another task, which is its only reader.
    fn on_udp_bind(
        &self,
        udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let started = self.started.clone();
        Some(Box::pin(async move {
            let (tx, mut rx) = udp.split();
            let timeout = ringline::sleep(Duration::from_millis(10));
            let _ = ringline::select(rx.recv_from(), timeout).await;
            let echo = ringline::spawn_with_handle(async move {
                started.fetch_add(1, Ordering::SeqCst);
                let (data, peer) = rx.recv_from().await;
                let _ = tx.send_to(peer, &data);
            })
            .expect("spawn");
            let _ = echo.await;
        }))
    }
}

#[test]
fn a_half_moved_after_an_abandoned_receive_still_receives() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (shutdown, handles) = RinglineBuilder::new(base_config())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<MovedHalfEcho>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(MOVED_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    // `fetch_add` and the receive's registration are one poll on the worker
    // thread, which queues the datagram only after that poll returns.
    client.send_to(b"moved", addr).unwrap();
    let mut buf = [0u8; 16];
    let (n, _) = client.recv_from(&mut buf).expect("echo");
    assert_eq!(&buf[..n], b"moved");

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

// ── One provided ring per socket ───────────────────────────────────────

/// Handler that leaves its first two UDP sockets unread and echoes on the third.
struct UnreadThenEcho {
    bound: Arc<AtomicUsize>,
    echo: UdpEcho,
}

static UNREAD_BOUND: OnceLock<Arc<AtomicUsize>> = OnceLock::new();

impl AsyncEventHandler for UnreadThenEcho {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(id: usize) -> Self {
        UnreadThenEcho {
            bound: UNREAD_BOUND.get_or_init(Default::default).clone(),
            echo: UdpEcho::create_for_worker(id),
        }
    }
    fn on_udp_bind(
        &self,
        udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        if self.bound.fetch_add(1, Ordering::SeqCst) < 2 {
            return None;
        }
        self.echo.on_udp_bind(udp)
    }
}

#[test]
fn undrained_udp_sockets_leave_their_sibling_receiving() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_echo_started();
    UNREAD_BOUND
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);

    let (shutdown, handles) = RinglineBuilder::new(base_config())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<UnreadThenEcho>()
        .expect("launch");
    let bound = shutdown.bound_udp_addrs();
    await_handler_started(ECHO_STARTED.get().unwrap());

    // Each flood is larger than the default ring of 128 buffers.
    let flooder = UdpSocket::bind("127.0.0.1:0").unwrap();
    for addr in &bound[..2] {
        for _ in 0..200 {
            flooder.send_to(b"x", addr.unwrap()).unwrap();
            std::thread::sleep(Duration::from_micros(50));
        }
    }
    std::thread::sleep(Duration::from_millis(200));

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    for _ in 0..4 {
        client.send_to(b"ping", bound[2].unwrap()).unwrap();
        let mut buf = [0u8; 16];
        let (n, _) = client
            .recv_from(&mut buf)
            .expect("the read socket should still receive");
        assert_eq!(&buf[..n], b"ping");
    }

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

/// Handler that catches a panic from the receive callback of the method
/// `PANIC_MODE` selects, and reads again, counting each panic.
struct PanicInCallback {
    panics: Arc<AtomicUsize>,
}

static CALLBACK_PANICS: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
static PANIC_MODE: AtomicUsize = AtomicUsize::new(0);

impl AsyncEventHandler for PanicInCallback {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(_id: usize) -> Self {
        PanicInCallback {
            panics: CALLBACK_PANICS.get_or_init(Default::default).clone(),
        }
    }
    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let panics = self.panics.clone();
        Some(Box::pin(async move {
            loop {
                let mode = PANIC_MODE.load(Ordering::SeqCst);
                let result = match mode {
                    0 => {
                        let read = udp.with_datagram(|_, _| -> () { panic!("callback") });
                        AssertUnwindSafe(read).catch_unwind().await
                    }
                    1 => {
                        let read = udp.recv_batch(8, |_, _| panic!("callback"));
                        AssertUnwindSafe(read).catch_unwind().await.map(drop)
                    }
                    _ => {
                        let read = udp.recv_batch_timed(8, |_, _, _| panic!("callback"));
                        AssertUnwindSafe(read).catch_unwind().await.map(drop)
                    }
                };
                assert!(result.is_err(), "the callback should have panicked");
                panics.fetch_add(1, Ordering::SeqCst);
            }
        }))
    }
}

/// A callback that panics returns its datagram's buffer: more panics than the
/// ring has buffers would otherwise leave the socket unable to receive.
#[test]
fn a_panicking_udp_callback_returns_its_buffer() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let panics = CALLBACK_PANICS.get_or_init(Default::default);
    for mode in 0..3 {
        PANIC_MODE.store(mode, Ordering::SeqCst);
        panics.store(0, Ordering::SeqCst);
        let cfg = base_config_builder()
            .udp_recv_buffer(4, 256)
            .build()
            .expect("valid config");
        let (shutdown, handles) = RinglineBuilder::new(cfg)
            .bind_udp("127.0.0.1:0".parse().unwrap())
            .launch::<PanicInCallback>()
            .expect("launch");
        let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        for sent in 1..=8 {
            client.send_to(b"x", addr).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while panics.load(Ordering::SeqCst) < sent {
                assert!(
                    Instant::now() < deadline,
                    "mode {mode}: datagram {sent} was never read"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        shutdown.shutdown();
        for h in handles {
            h.join().unwrap().unwrap();
        }
    }
}

/// Handler that reads nothing until `LAG_RELEASE` is set, then records payloads.
#[cfg(any(has_io_uring, uring_engine_only))]
struct LaggingReader {
    started: Arc<AtomicUsize>,
}

#[cfg(any(has_io_uring, uring_engine_only))]
static LAG_STARTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
#[cfg(any(has_io_uring, uring_engine_only))]
static LAG_RELEASE: AtomicBool = AtomicBool::new(false);
#[cfg(any(has_io_uring, uring_engine_only))]
static LAG_RECEIVED: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

#[cfg(any(has_io_uring, uring_engine_only))]
impl AsyncEventHandler for LaggingReader {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(_id: usize) -> Self {
        LaggingReader {
            started: LAG_STARTED.get_or_init(Default::default).clone(),
        }
    }
    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let started = self.started.clone();
        Some(Box::pin(async move {
            started.fetch_add(1, Ordering::SeqCst);
            while !LAG_RELEASE.load(Ordering::SeqCst) {
                ringline::sleep(Duration::from_millis(2)).await;
            }
            loop {
                let (data, _) = udp.recv_from().await;
                LAG_RECEIVED.lock().unwrap().push(data);
            }
        }))
    }
}

/// A socket out of buffers stops reading and does not spin. Datagrams past the
/// ring wait in the kernel receive buffer, and a late reader gets all of them.
/// The socket is not the first, so that a buffer drawn from another socket's
/// ring shows up as a wrong payload.
#[cfg(any(has_io_uring, uring_engine_only))]
#[test]
fn a_socket_out_of_buffers_waits_for_its_reader() {
    const BURST: usize = 200;
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    LAG_STARTED
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);
    LAG_RELEASE.store(false, Ordering::SeqCst);
    LAG_RECEIVED.lock().unwrap().clear();

    // No tick, so that nothing but the re-arm wakes the worker after the last
    // buffer returns.
    let cfg = base_config_builder()
        .tick_timeout_us(0)
        .build()
        .expect("valid config");
    let (shutdown, handles) = RinglineBuilder::new(cfg)
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<LaggingReader>()
        .expect("launch");
    let addr = shutdown.bound_udp_addrs()[1].expect("bound UDP address");
    let started = LAG_STARTED.get().unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    while started.load(Ordering::SeqCst) < 2 {
        assert!(Instant::now() < deadline, "UDP handlers did not start");
        std::thread::sleep(Duration::from_millis(1));
    }

    let ring_empty = || {
        ringline::metrics::POOL
            .value(ringline::metrics::pool::BUFFER_RING_EMPTY)
            .unwrap_or(0)
    };
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sent: Vec<Vec<u8>> = (0..BURST).map(|i| format!("{i:04}").into_bytes()).collect();
    for payload in &sent {
        client.send_to(payload, addr).unwrap();
        std::thread::sleep(Duration::from_micros(50));
    }
    std::thread::sleep(Duration::from_millis(200));

    let ring_empty_before = ring_empty();
    assert!(ring_empty_before > 0, "the burst should exhaust the ring");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        ring_empty(),
        ring_empty_before,
        "the worker should not re-arm until a buffer returns"
    );

    LAG_RELEASE.store(true, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(5);
    while LAG_RECEIVED.lock().unwrap().len() < BURST && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(*LAG_RECEIVED.lock().unwrap(), sent);

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

// ── Connected socket: zero-length datagram ─────────────────────────────

static EMPTY_PEER: Mutex<Option<SocketAddr>> = Mutex::new(None);
static EMPTY_RECEIVED: Mutex<Vec<(SocketAddr, usize)>> = Mutex::new(Vec::new());

/// Sends one datagram to `EMPTY_PEER` from its connected UDP socket, so the
/// peer learns the socket's address, then records the peer and length of
/// every datagram it receives.
struct EmptyDatagramRecorder;

impl AsyncEventHandler for EmptyDatagramRecorder {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(_id: usize) -> Self {
        EmptyDatagramRecorder
    }
    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async move {
            let peer = EMPTY_PEER
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .expect("peer address");
            let _ = udp.send_to(peer, b"hello");
            loop {
                let (data, from) = udp.recv_from().await;
                EMPTY_RECEIVED
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((from, data.len()));
            }
        }))
    }
}

/// A connected socket receives a zero-length datagram from its peer, and
/// the datagram after it.
#[test]
fn udp_connected_receives_a_zero_length_datagram() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    EMPTY_RECEIVED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer_addr = peer.local_addr().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    *EMPTY_PEER.lock().unwrap_or_else(|e| e.into_inner()) = Some(peer_addr);

    let (runtime, handles) = RinglineBuilder::new(base_config())
        .bind_udp_connected("127.0.0.1:0".parse().unwrap(), peer_addr)
        .launch::<EmptyDatagramRecorder>()
        .expect("launch");

    let mut buf = [0u8; 16];
    let (_, ringline_addr) = peer.recv_from(&mut buf).expect("the hello");
    peer.send_to(&[], ringline_addr).unwrap();
    peer.send_to(b"x", ringline_addr).unwrap();

    let want = vec![(peer_addr, 0), (peer_addr, 1)];
    for _ in 0..500 {
        if *EMPTY_RECEIVED.lock().unwrap_or_else(|e| e.into_inner()) == want {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let got = EMPTY_RECEIVED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    assert_eq!(got, want);
}

// ── Connected socket: truncated datagram (F9) ──────────────────────────

/// A connected socket drops a datagram too long for its receive buffer, as
/// an unconnected one does (`udp_truncated_datagram_recoverable`), and
/// receives the datagram after it, rather than delivering the first 256
/// bytes of the long one as a whole datagram (F9).
#[test]
fn udp_connected_drops_a_truncated_datagram() {
    if !ringline::supports(Capability::UdpRecvBufferRing) {
        eprintln!("skipped: needs Capability::UdpRecvBufferRing");
        return;
    }
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    FILTER_RECEIVED.lock().unwrap().clear();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let peer_addr = peer.local_addr().unwrap();
    *FILTER_PEER.lock().unwrap() = Some(peer_addr);

    let config = base_config_builder()
        .udp_recv_buffer(16, 256)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind_udp_connected("127.0.0.1:0".parse().unwrap(), peer_addr)
        .launch::<ConnectedRecorder>()
        .expect("launch");
    let mut buf = [0u8; 64];
    let (_, server) = peer.recv_from(&mut buf).expect("greeting");

    peer.send_to(&[0xCD; 1500], server).unwrap();
    peer.send_to(b"small", server).unwrap();

    let mut received = Vec::new();
    for _ in 0..500 {
        received = FILTER_RECEIVED.lock().unwrap().clone();
        if received.last().is_some_and(|d| d == b"small") {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    let lens: Vec<usize> = received.iter().map(Vec::len).collect();
    assert_eq!(
        received,
        vec![b"small".to_vec()],
        "datagram lengths {lens:?}: the truncated datagram was delivered"
    );
}

// ── recv_batch after recv_from on a GRO entry (F11, D21) ───────────────

#[cfg(target_os = "linux")]
/// What `GroBatchReader` saw: `("from", data)` for `recv_from`,
/// `("batch", data)` for each `recv_batch` callback and `("count", [n])`
/// for each `recv_batch` return.
static GRO_BATCH_EVENTS: Mutex<Vec<(&'static str, Vec<u8>)>> = Mutex::new(Vec::new());
#[cfg(target_os = "linux")]
static GRO_BATCH_STARTED: AtomicUsize = AtomicUsize::new(0);

#[cfg(target_os = "linux")]
/// Takes one datagram with `recv_from`, then calls `recv_batch(2, ..)`
/// twice, recording each.
struct GroBatchReader;

#[cfg(target_os = "linux")]
impl AsyncEventHandler for GroBatchReader {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(_id: usize) -> Self {
        GroBatchReader
    }
    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async move {
            GRO_BATCH_STARTED.fetch_add(1, Ordering::SeqCst);
            let (data, _) = udp.recv_from().await;
            GRO_BATCH_EVENTS.lock().unwrap().push(("from", data));
            for _ in 0..2 {
                let n = udp
                    .recv_batch(2, |d, _| {
                        GRO_BATCH_EVENTS.lock().unwrap().push(("batch", d.to_vec()));
                    })
                    .await;
                GRO_BATCH_EVENTS
                    .lock()
                    .unwrap()
                    .push(("count", vec![n as u8]));
            }
        }))
    }
}

/// With `udp_gro`, a GSO send of four segments arrives as one coalesced
/// queue entry. `recv_from` takes the first segment; `recv_batch` must not
/// hand it out again (F11), and `recv_batch(2, ..)` runs its callback at
/// most twice and returns the number of callbacks (D21), leaving the fourth
/// segment for the next call.
#[cfg(target_os = "linux")]
#[test]
fn udp_recv_batch_after_recv_from_hands_out_each_gro_segment_once() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    GRO_BATCH_EVENTS.lock().unwrap().clear();
    GRO_BATCH_STARTED.store(0, Ordering::SeqCst);

    let config = base_config_builder()
        .udp_gro(true)
        .udp_recv_buffer(8, 66_048)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<GroBatchReader>()
        .expect("launch");
    let server = runtime.bound_udp_addr().expect("bound UDP address");
    await_handler_started(&GRO_BATCH_STARTED);

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let data: Vec<u8> = (0..400u32).map(|i| (i / 100) as u8 + b'a').collect();
    send_gso(&peer, server, &data, 100);

    let seg = |c: u8| vec![c; 100];
    let want = vec![
        ("from", seg(b'a')),
        ("batch", seg(b'b')),
        ("batch", seg(b'c')),
        ("count", vec![2]),
        ("batch", seg(b'd')),
        ("count", vec![1]),
    ];
    let mut got = Vec::new();
    for _ in 0..500 {
        got = GRO_BATCH_EVENTS.lock().unwrap().clone();
        if got.iter().filter(|(k, _)| *k == "count").count() == 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    let summary: Vec<(&str, usize, u8)> = got
        .iter()
        .map(|(k, d)| (*k, d.len(), d.first().copied().unwrap_or(0)))
        .collect();
    assert!(got == want, "events (kind, len, first byte): {summary:?}");
}

// ── send_to inside with_datagram (audit L15) ───────────────────────────

static SEND_IN_CALLBACK_STARTED: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
/// Counts callbacks in which the datagram's bytes changed across a `send_to`
/// of those same bytes.
static SEND_IN_CALLBACK_ALIASED: AtomicUsize = AtomicUsize::new(0);

/// Echoes every datagram from inside its `with_datagram` closure, sending
/// the callback's own slice, and checks the slice is unchanged afterwards.
struct UdpSendInCallback;

impl AsyncEventHandler for UdpSendInCallback {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }

    fn create_for_worker(_id: usize) -> Self {
        UdpSendInCallback
    }

    fn on_udp_bind(
        &self,
        udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let started = SEND_IN_CALLBACK_STARTED
            .get_or_init(Default::default)
            .clone();
        Some(Box::pin(async move {
            let (tx, mut rx) = udp.split();
            started.fetch_add(1, Ordering::SeqCst);
            loop {
                rx.with_datagram(|data, peer| {
                    let before = data.to_vec();
                    // Send the receive buffer's own bytes, twice, so the
                    // second send reads them after the first has run.
                    let first = tx.send_to(peer, data);
                    let second = tx.send_to(peer, data);
                    if data != before.as_slice() || first.is_err() || second.is_err() {
                        SEND_IN_CALLBACK_ALIASED.fetch_add(1, Ordering::SeqCst);
                    }
                })
                .await;
            }
        }))
    }
}

#[test]
fn udp_send_to_inside_with_datagram_echoes_intact() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    SEND_IN_CALLBACK_STARTED
        .get_or_init(Default::default)
        .store(0, Ordering::SeqCst);
    SEND_IN_CALLBACK_ALIASED.store(0, Ordering::SeqCst);

    let (shutdown, handles) = RinglineBuilder::new(base_config())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<UdpSendInCallback>()
        .expect("launch");
    let addr: SocketAddr = shutdown.bound_udp_addr().expect("bound UDP address");
    await_handler_started(SEND_IN_CALLBACK_STARTED.get().unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    // Distinct, patterned payloads of varying sizes, one at a time so each
    // is checked byte for byte.
    for round in 0..200usize {
        let len = 1 + (round * 37) % 1400;
        let payload: Vec<u8> = (0..len).map(|i| (i * 7 + round) as u8).collect();
        client.send_to(&payload, addr).unwrap();
        for copy in 0..2 {
            let mut buf = vec![0u8; 2048];
            let (n, src) = client.recv_from(&mut buf).unwrap();
            assert_eq!(src, addr);
            assert_eq!(
                &buf[..n],
                payload.as_slice(),
                "round {round} copy {copy}: echoed bytes differ"
            );
        }
    }
    assert_eq!(
        SEND_IN_CALLBACK_ALIASED.load(Ordering::SeqCst),
        0,
        "a datagram changed across send_to inside its callback"
    );

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

#[cfg(target_os = "linux")]
static CONNECTED_GRO_PEER: Mutex<Option<SocketAddr>> = Mutex::new(None);
#[cfg(target_os = "linux")]
static CONNECTED_GRO_RECEIVED: Mutex<Vec<(Vec<u8>, SocketAddr)>> = Mutex::new(Vec::new());

#[cfg(target_os = "linux")]
struct ConnectedGroWithDatagramRecorder;

#[cfg(target_os = "linux")]
impl AsyncEventHandler for ConnectedGroWithDatagramRecorder {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(_id: usize) -> Self {
        ConnectedGroWithDatagramRecorder
    }
    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async move {
            let peer = CONNECTED_GRO_PEER
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .expect("peer address");
            let _ = udp.send_to(peer, b"ready");
            loop {
                udp.with_datagram(|data, from| {
                    CONNECTED_GRO_RECEIVED
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((data.to_vec(), from));
                })
                .await;
            }
        }))
    }
}

/// On a connected UDP socket with `udp_gro(true)`, a GSO send of three full
/// segments plus a shorter trailing segment arrives through `with_datagram` as
/// four distinct datagrams carrying the peer's address, preserving segment
/// boundaries instead of delivering one coalesced blob.
#[cfg(target_os = "linux")]
#[test]
fn udp_connected_gro_delivers_each_gso_segment_with_with_datagram() {
    let _guard = UDP_SLOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    CONNECTED_GRO_RECEIVED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let peer_addr = peer.local_addr().unwrap();
    *CONNECTED_GRO_PEER.lock().unwrap_or_else(|e| e.into_inner()) = Some(peer_addr);

    let config = base_config_builder()
        .udp_gro(true)
        .udp_recv_buffer(8, 66_048)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind_udp_connected("127.0.0.1:0".parse().unwrap(), peer_addr)
        .launch::<ConnectedGroWithDatagramRecorder>()
        .expect("launch");

    let mut buf = [0u8; 64];
    let (_, server) = peer.recv_from(&mut buf).expect("ready greeting");

    // 3 full 100-byte segments + 1 trailing 50-byte segment = 350 bytes.
    let mut data = Vec::with_capacity(350);
    data.extend_from_slice(&[b'a'; 100]);
    data.extend_from_slice(&[b'b'; 100]);
    data.extend_from_slice(&[b'c'; 100]);
    data.extend_from_slice(&[b'd'; 50]);
    send_gso(&peer, server, &data, 100);

    let mut received = Vec::new();
    for _ in 0..500 {
        received = CONNECTED_GRO_RECEIVED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if received.len() >= 4 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }

    assert_eq!(
        received,
        vec![
            (vec![b'a'; 100], peer_addr),
            (vec![b'b'; 100], peer_addr),
            (vec![b'c'; 100], peer_addr),
            (vec![b'd'; 50], peer_addr),
        ],
        "the GSO send did not arrive as four distinct datagrams on the connected GRO socket"
    );
}
