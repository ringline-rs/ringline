//! `DriverCtx::close` tears a connection down as `ConnCtx::close` does
//! (io_uring, RINGLINE-224).
//!
//! It gives the received buffers held for `forward_held` back to the ring,
//! so the next connection in the slot receives only its own bytes (it used
//! to receive the previous client's), and it stops a `forward_to` into a
//! sink that takes nothing, so the slot is freed (it used to stay held),
//! plaintext and TLS, with `keep_open_after_peer_fin` off and on.
#![cfg(has_io_uring)]
#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ringline::{
    AsyncEventHandler, ConfigBuilder, ConnCtx, ConnToken, DriverCtx, ParseResult, RinglineBuilder,
    SinkFd, TlsConfig,
};

/// The tests share the handler's statics, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

/// The task holds what it receives for `forward_held`, and asks `on_tick`
/// for a `DriverCtx::close`.
const ROLE_HOLD_THEN_DRIVER_CLOSE: u8 = 0;
/// The task echoes with `forward_held` until the end of stream.
const ROLE_ECHO: u8 = 1;
/// The task forwards the body to a sink that takes nothing; another task
/// asks `on_tick` for a `DriverCtx::close` 200 ms later.
const ROLE_STALLED_FORWARD: u8 = 2;

static ROLE: AtomicU8 = AtomicU8::new(0);
static SINK_ADDR: Mutex<Option<SocketAddr>> = Mutex::new(None);
static BODY_LEN: AtomicUsize = AtomicUsize::new(0);
static TICK_CLOSE: Mutex<Option<ConnToken>> = Mutex::new(None);
static TICK_CLOSED: AtomicBool = AtomicBool::new(false);
/// Connection tasks that have returned or been dropped.
static DONE: AtomicUsize = AtomicUsize::new(0);
static EVENTS: Mutex<Vec<String>> = Mutex::new(Vec::new());

const HEADER: &[u8] = b"GO\n";

fn event(e: String) {
    EVENTS.lock().unwrap_or_else(|p| p.into_inner()).push(e);
}

struct CountDone;

impl Drop for CountDone {
    fn drop(&mut self) {
        DONE.fetch_add(1, Ordering::SeqCst);
    }
}

fn set_buf(fd: i32, opt: libc::c_int, n: i32) {
    let r = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            &n as *const i32 as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    assert_eq!(r, 0, "setsockopt");
}

async fn header(conn: &ConnCtx) -> bool {
    let mut line = Vec::new();
    while !line.ends_with(b"\n") {
        let n = conn
            .with_data(|d| {
                let take = d
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(d.len(), |p| p + 1);
                line.extend_from_slice(&d[..take]);
                ParseResult::Consumed(take)
            })
            .await;
        if n == 0 {
            return false;
        }
    }
    true
}

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            let _done = CountDone;
            match ROLE.load(Ordering::SeqCst) {
                ROLE_HOLD_THEN_DRIVER_CLOSE => {
                    conn.enable_recv_forward();
                    conn.recv_ready().await;
                    TICK_CLOSED.store(false, Ordering::SeqCst);
                    *TICK_CLOSE.lock().unwrap() = Some(conn.token());
                    // Dropped at the close.
                    ringline::sleep(Duration::from_secs(10)).await;
                }
                ROLE_ECHO => {
                    conn.enable_recv_forward();
                    loop {
                        conn.recv_ready().await;
                        match conn.forward_held() {
                            Ok(f) => match f.await {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {}
                            },
                            Err(_) => break,
                        }
                    }
                }
                ROLE_STALLED_FORWARD => {
                    let addr = SINK_ADDR.lock().unwrap().expect("sink address");
                    let s = TcpStream::connect(addr).expect("connect to sink");
                    set_buf(s.as_raw_fd(), libc::SO_SNDBUF, 4096);
                    s.set_nonblocking(true).unwrap();
                    if !header(&conn).await {
                        event("end of stream before the header".into());
                        return;
                    }
                    let token = conn.token();
                    ringline::spawn(async move {
                        ringline::sleep(Duration::from_millis(200)).await;
                        *TICK_CLOSE.lock().unwrap() = Some(token);
                    })
                    .unwrap();
                    let len = BODY_LEN.load(Ordering::SeqCst);
                    let r = conn.forward_to(&SinkFd::socket(s.as_fd()), len).await;
                    event(format!("forward {:?}", r.map_err(|e| e.kind())));
                    // Wait on something else: the close must not need this
                    // task to end.
                    ringline::sleep(Duration::from_secs(10)).await;
                }
                _ => unreachable!(),
            }
        }
    }

    fn on_tick(&mut self, ctx: &mut DriverCtx<'_>) {
        if let Some(t) = TICK_CLOSE.lock().unwrap().take() {
            ctx.close(t);
            TICK_CLOSED.store(true, Ordering::SeqCst);
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

fn wait_done(n: usize, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if DONE.load(Ordering::SeqCst) >= n {
            return true;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    false
}

fn tls_configs() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let cert = rustls::pki_types::CertificateDer::from(cert.cert);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (Arc::new(server), Arc::new(client))
}

fn read_to_end(s: &mut impl Read) -> Vec<u8> {
    let mut v = Vec::new();
    let mut b = [0u8; 65536];
    loop {
        match s.read(&mut b) {
            Ok(0) | Err(_) => return v,
            Ok(n) => v.extend_from_slice(&b[..n]),
        }
    }
}

/// One slot (`max_connections(1)`), 20 rounds of two connections in it. The
/// first holds its bytes for `forward_held` and is closed with
/// `DriverCtx::close`; the second echoes with `forward_held` and must get
/// back exactly what it sent.
fn held_buffers_do_not_reach_the_next_connection(keep_open: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    DONE.store(0, Ordering::SeqCst);
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(1)
        .tick_timeout_us(1000)
        .keep_open_after_peer_fin(keep_open)
        .build()
        .expect("config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Handler>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    let mut wrong = Vec::new();
    for round in 0..20 {
        ROLE.store(ROLE_HOLD_THEN_DRIVER_CLOSE, Ordering::SeqCst);
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(b"SECRET-OF-CONN-1").unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let first = read_to_end(&mut c);
        assert!(first.is_empty(), "round {round}: the first got {first:?}");
        assert!(
            wait_done(2 * round + 1, Duration::from_secs(2)),
            "round {round}: the first connection's task was not dropped"
        );
        drop(c);

        ROLE.store(ROLE_ECHO, Ordering::SeqCst);
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(b"two").unwrap();
        c.shutdown(std::net::Shutdown::Write).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let second = read_to_end(&mut c);
        if second != b"two" {
            wrong.push((round, String::from_utf8_lossy(&second).into_owned()));
        }
        assert!(
            wait_done(2 * round + 2, Duration::from_secs(2)),
            "round {round}: the second connection's task did not end"
        );
    }
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    assert!(
        wrong.is_empty(),
        "the next connection got bytes that are not its own: {wrong:?}"
    );
}

#[test]
fn driver_close_gives_held_buffers_back_flag_off() {
    held_buffers_do_not_reach_the_next_connection(false);
}

#[test]
fn driver_close_gives_held_buffers_back_flag_on() {
    held_buffers_do_not_reach_the_next_connection(true);
}

/// A header and a 200 000-byte body, no end of stream, into a sink with a
/// 4 KiB send buffer that is never read; `DriverCtx::close` 200 ms later
/// must free the slot within 2 s. The forward does not resolve: the task
/// is dropped with it at the close.
fn driver_close_stops_stalled_forward(tls: bool, keep_open: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    DONE.store(0, Ordering::SeqCst);
    EVENTS.lock().unwrap_or_else(|p| p.into_inner()).clear();
    ROLE.store(ROLE_STALLED_FORWARD, Ordering::SeqCst);
    let len = 200_000;
    BODY_LEN.store(len, Ordering::SeqCst);
    let (server_tls, client_tls) = tls_configs();
    let mut builder = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(4)
        .tick_timeout_us(1000)
        .recv_accumulator_max(8 << 20)
        .keep_open_after_peer_fin(keep_open);
    if tls {
        builder = builder.tls(TlsConfig::new(server_tls));
    }
    let (runtime, handles) = RinglineBuilder::new(builder.build().expect("config"))
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Handler>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    // Accepted by the kernel, never read.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    set_buf(listener.as_raw_fd(), libc::SO_RCVBUF, 4096);
    *SINK_ADDR.lock().unwrap() = Some(listener.local_addr().unwrap());

    let mut c = TcpStream::connect(addr).unwrap();
    let mut all = HEADER.to_vec();
    all.resize(HEADER.len() + len, 7);
    let mut client = rustls::ClientConnection::new(client_tls, "localhost".try_into().unwrap())
        .expect("tls client");
    if tls {
        while client.is_handshaking() {
            client.complete_io(&mut c).expect("handshake");
        }
        client.set_buffer_limit(None);
        client.writer().write_all(&all).unwrap();
        let mut out = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut out).unwrap();
        }
        c.write_all(&out).unwrap();
    } else {
        c.write_all(&all).unwrap();
    }
    let start = Instant::now();
    let freed = wait_done(1, Duration::from_secs(3));
    let elapsed = start.elapsed();
    drop(listener);
    drop(c);
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    let events = EVENTS.lock().unwrap_or_else(|p| p.into_inner()).clone();
    // The close comes 200 ms after the forward starts.
    assert!(
        freed && elapsed < Duration::from_millis(2200),
        "tls={tls} keep_open={keep_open}: the slot was not freed within 2 s of the close \
         (freed={freed} after {elapsed:?}); events {events:?}"
    );
    assert!(events.is_empty(), "{events:?}");
}

#[test]
fn driver_close_stops_stalled_forward_flag_off() {
    driver_close_stops_stalled_forward(false, false);
}

#[test]
fn driver_close_stops_stalled_forward_flag_on() {
    driver_close_stops_stalled_forward(false, true);
}

#[test]
fn driver_close_stops_stalled_tls_forward_flag_off() {
    driver_close_stops_stalled_forward(true, false);
}

#[test]
fn driver_close_stops_stalled_tls_forward_flag_on() {
    driver_close_stops_stalled_forward(true, true);
}
