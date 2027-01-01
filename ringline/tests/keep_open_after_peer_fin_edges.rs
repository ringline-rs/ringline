//! `ConfigBuilder::keep_open_after_peer_fin`: the edges of "the peer's end
//! of stream ends the read half and closes nothing".
//!
//! - A FIN during a TLS handshake closes, flag on or off: inbound it frees
//!   the slot, outbound the `connect_tls` fails at once.
//! - The end of stream read by io_uring's fallback recv (the provided ring
//!   ran dry mid-message) and, with the `timestamps` feature, by the
//!   timestamping recvmsg, ends the read half like the multishot recv's.
//! - io_uring: a connection from `connect` whose task ended without
//!   `close()` closes at the peer's end of stream (no live task owns it),
//!   also when a later task has taken the ended task's id.
//!
//! See also `keep_open_after_peer_fin.rs`.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ringline::{
    AsyncEventHandler, Config, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder,
    TlsClientConfig, TlsConfig,
};

/// The tests share the handler's statics, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

/// What a connection task does; one of the `MODE_*` constants.
static MODE: AtomicU8 = AtomicU8::new(0);
/// Read to the end of stream and return.
const MODE_READ_TO_END: u8 = 0;
/// Gather the request with `NeedMore` (never consuming) until the end of
/// stream, wait `WAIT`, reply with the request's length in decimal.
const MODE_NEED_MORE_THEN_LEN: u8 = 1;
/// Read to the end of stream, wait `WAIT`, echo what was read.
const MODE_WAIT_THEN_ECHO: u8 = 2;
/// The first connection's task connects out as `OUT` says (to `TARGET`,
/// recording the outcome in `RESULT`) and returns without closing; every
/// later one holds for `HOLD`. `on_start` does nothing.
#[cfg(has_io_uring)]
const MODE_CONNECT_ONCE: u8 = 3;

/// Connection tasks started (`MODE_CONNECT_ONCE`).
static ACCEPTS: AtomicUsize = AtomicUsize::new(0);
#[cfg(has_io_uring)]
const HOLD: Duration = Duration::from_secs(3);

/// What the worker's `on_start` task does; one of the `OUT_*` constants.
static OUT: AtomicU8 = AtomicU8::new(0);
/// No outbound connection.
const OUT_NONE: u8 = 0;
/// `connect` to `TARGET`, record the outcome in `RESULT`, return without
/// closing. (Any value but `OUT_NONE` and `OUT_TLS` does this.)
#[cfg(has_io_uring)]
const OUT_PLAIN: u8 = 1;
/// `connect_tls` to `TARGET`, record the outcome in `RESULT`, return without
/// closing.
const OUT_TLS: u8 = 2;

static TARGET: Mutex<Option<SocketAddr>> = Mutex::new(None);
/// The outcome of the outbound connect: `Ok(())` or the error's kind.
static RESULT: Mutex<Option<Result<(), std::io::ErrorKind>>> = Mutex::new(None);

const WAIT: Duration = Duration::from_millis(50);

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            match MODE.load(Ordering::SeqCst) {
                MODE_READ_TO_END => {
                    while conn.with_data(|d| ParseResult::Consumed(d.len())).await != 0 {}
                }
                MODE_NEED_MORE_THEN_LEN => {
                    let mut len = 0usize;
                    let _ = conn
                        .with_data(|d| {
                            len = len.max(d.len());
                            ParseResult::NeedMore
                        })
                        .await;
                    ringline::sleep(WAIT).await;
                    if let Ok(sending) = conn.send(format!("{len}").as_bytes()) {
                        let _ = sending.await;
                    }
                }
                MODE_WAIT_THEN_ECHO => {
                    let mut request = Vec::new();
                    while conn
                        .with_data(|d| {
                            request.extend_from_slice(d);
                            ParseResult::Consumed(d.len())
                        })
                        .await
                        != 0
                    {}
                    ringline::sleep(WAIT).await;
                    if let Ok(sending) = conn.send(&request) {
                        let _ = sending.await;
                    }
                }
                #[cfg(has_io_uring)]
                MODE_CONNECT_ONCE => {
                    if ACCEPTS.fetch_add(1, Ordering::SeqCst) == 0 {
                        connect_out().await;
                    } else {
                        ringline::sleep(HOLD).await;
                    }
                }
                _ => unreachable!(),
            }
        }
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        // 3 is `MODE_CONNECT_ONCE`, which connects from `on_accept`.
        if OUT.load(Ordering::SeqCst) == OUT_NONE || MODE.load(Ordering::SeqCst) == 3 {
            return None;
        }
        Some(Box::pin(connect_out()))
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

/// Connect to `TARGET` as `OUT` says, record the outcome in `RESULT`, and
/// return without `close()`: no live task owns the connection then.
async fn connect_out() {
    let out = OUT.load(Ordering::SeqCst);
    let Some(target) = *TARGET.lock().unwrap() else {
        return;
    };
    let connecting = if out == OUT_TLS {
        ringline::connect_tls(target, "localhost")
    } else {
        ringline::connect(target)
    };
    let outcome = match connecting {
        Ok(f) => f.await.map(|_| ()).map_err(|e| e.kind()),
        Err(_) => Err(std::io::ErrorKind::Other),
    };
    *RESULT.lock().unwrap() = Some(outcome);
}

type Workers = Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>;

fn builder(keep_open: bool) -> ConfigBuilder {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(4)
        .keep_open_after_peer_fin(keep_open)
}

fn reset(mode: u8, out: u8, target: Option<SocketAddr>) {
    MODE.store(mode, Ordering::SeqCst);
    OUT.store(out, Ordering::SeqCst);
    *TARGET.lock().unwrap() = target;
    *RESULT.lock().unwrap() = None;
    ACCEPTS.store(0, Ordering::SeqCst);
}

/// Launch with a listener.
fn serve(mode: u8, config: Config) -> (ringline::ShutdownHandle, Workers, SocketAddr) {
    reset(mode, OUT_NONE, None);
    let (shutdown, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Handler>()
        .expect("launch");
    let addr = shutdown.bound_addr().expect("bound address");
    (shutdown, handles, addr)
}

/// Launch without a listener; the worker's `on_start` connects to `target`.
fn dial(out: u8, target: SocketAddr, config: Config) -> (ringline::ShutdownHandle, Workers) {
    reset(MODE_READ_TO_END, out, Some(target));
    RinglineBuilder::new(config)
        .launch::<Handler>()
        .expect("launch")
}

fn stop(shutdown: ringline::ShutdownHandle, handles: Workers) {
    shutdown.shutdown();
    for h in handles {
        let _ = h.join();
    }
}

fn connect(addr: SocketAddr) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match TcpStream::connect(addr) {
            Ok(s) => {
                s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                return s;
            }
            Err(e) if Instant::now() < deadline => {
                let _ = e;
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("connect: {e}"),
        }
    }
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

fn wait_for_result(within: Duration) -> Option<Result<(), std::io::ErrorKind>> {
    let deadline = Instant::now() + within;
    loop {
        if let Some(r) = *RESULT.lock().unwrap() {
            return Some(r);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Two clients start a TLS handshake (6 bytes of a record header) and send
/// their FIN, filling both slots of `max_connections(2)`. Each is closed at
/// once, and a third client then completes a handshake.
fn tls_handshake_fin_inbound(keep_open: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (server, client) = tls_configs();
    let config = builder(keep_open)
        .max_connections(2)
        .tls(TlsConfig::new(server))
        .build()
        .unwrap();
    let (shutdown, handles, addr) = serve(MODE_READ_TO_END, config);

    let mut held = Vec::new();
    for _ in 0..2 {
        let mut s = connect(addr);
        s.write_all(&[0x16, 3, 1, 1, 0, 1]).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        held.push(s);
    }
    for s in &mut held {
        let mut buf = [0u8; 64];
        let r = s.read(&mut buf);
        let closed = match &r {
            Ok(_) => true,
            Err(e) => !matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ),
        };
        assert!(
            closed,
            "keep_open={keep_open}: a FIN mid-handshake left the connection open: {r:?}"
        );
    }
    drop(held);
    // The slots are released when the Closes complete.
    std::thread::sleep(Duration::from_millis(200));

    let mut s = connect(addr);
    let mut tls = rustls::ClientConnection::new(client, "localhost".try_into().unwrap()).unwrap();
    let mut handshake = Ok((0, 0));
    while tls.is_handshaking() {
        handshake = tls.complete_io(&mut s);
        if handshake.is_err() {
            break;
        }
    }
    assert!(
        handshake.is_ok() && !tls.is_handshaking(),
        "keep_open={keep_open}: a client after two mid-handshake FINs: {handshake:?}"
    );
    drop(s);
    stop(shutdown, handles);
}

#[test]
fn tls_handshake_fin_inbound_releases_the_slot_flag_on() {
    tls_handshake_fin_inbound(true);
}

#[test]
fn tls_handshake_fin_inbound_releases_the_slot_flag_off() {
    tls_handshake_fin_inbound(false);
}

/// The server reads the ClientHello and sends its FIN: the `connect_tls`
/// fails at once, rather than at the handshake timeout.
fn tls_handshake_fin_outbound(keep_open: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (_, client) = tls_configs();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let config = builder(keep_open)
        .tls_client(TlsClientConfig::new(client))
        .build()
        .unwrap();
    let (shutdown, handles) = dial(OUT_TLS, listener.local_addr().unwrap(), config);
    let (mut peer, _) = listener.accept().unwrap();
    let mut buf = [0u8; 4096];
    let _ = peer.read(&mut buf);
    peer.shutdown(Shutdown::Write).unwrap();
    let start = Instant::now();
    let result = wait_for_result(Duration::from_secs(5));
    stop(shutdown, handles);
    assert!(
        matches!(result, Some(Err(_))),
        "keep_open={keep_open}: connect_tls after a FIN mid-handshake: {result:?} after {:?}",
        start.elapsed()
    );
}

#[test]
fn tls_handshake_fin_outbound_fails_the_connect_flag_on() {
    tls_handshake_fin_outbound(true);
}

#[test]
fn tls_handshake_fin_outbound_fails_the_connect_flag_off() {
    tls_handshake_fin_outbound(false);
}

/// A 64 KiB request into a two-buffer provided ring: the multishot recv
/// starves and io_uring's fallback recv reads the rest, FIN included. The
/// task gathers it with `NeedMore`, waits on a timer, and replies.
#[test]
fn flag_on_reply_after_a_fin_read_by_the_fallback_recv_is_delivered() {
    const RUNS: usize = 20;
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let config = builder(true).recv_buffer(2, 1024).build().unwrap();
    let (shutdown, handles, addr) = serve(MODE_NEED_MORE_THEN_LEN, config);
    let mut lost = Vec::new();
    for _ in 0..RUNS {
        let mut s = connect(addr);
        for _ in 0..16 {
            s.write_all(&[b'x'; 4096]).unwrap();
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(Duration::from_millis(20));
        s.shutdown(Shutdown::Write).unwrap();
        let mut got = String::new();
        let r = s.read_to_string(&mut got);
        if got != "65536" {
            lost.push(format!("{r:?} {got:?}"));
        }
    }
    stop(shutdown, handles);
    assert!(
        lost.is_empty(),
        "{} of {RUNS} replies lost, first: {:?}",
        lost.len(),
        lost.first()
    );
}

/// With `.timestamps(true)` io_uring reads through a timestamping recvmsg;
/// its end of stream ends the read half too.
#[cfg(feature = "timestamps")]
#[test]
fn flag_on_reply_after_a_fin_read_with_timestamps_is_delivered() {
    const RUNS: usize = 20;
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let config = builder(true).timestamps(true).build().unwrap();
    let (shutdown, handles, addr) = serve(MODE_WAIT_THEN_ECHO, config);
    let mut lost = 0;
    for _ in 0..RUNS {
        let mut s = connect(addr);
        s.write_all(b"PING\r\n").unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut got = Vec::new();
        let _ = s.read_to_end(&mut got);
        if got != b"PING\r\n" {
            lost += 1;
        }
    }
    stop(shutdown, handles);
    assert_eq!(lost, 0, "{lost} of {RUNS} replies lost");
}

/// io_uring: a connection from `connect` whose task has ended without
/// `close()` is closed at the peer's end of stream, since no live task owns
/// it. (On mio it stays open until a send fails; see the flag's rustdoc.)
#[cfg(has_io_uring)]
fn ownerless_outbound(keep_open: bool, use_tls: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (server, client) = tls_configs();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let config = builder(keep_open)
        .tls_client(TlsClientConfig::new(client))
        .build()
        .unwrap();
    let out = if use_tls { OUT_TLS } else { OUT_PLAIN };
    let (shutdown, handles) = dial(out, listener.local_addr().unwrap(), config);
    let (mut peer, _) = listener.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut tls = None;
    if use_tls {
        let mut c = rustls::ServerConnection::new(server).unwrap();
        while c.is_handshaking() {
            c.complete_io(&mut peer).expect("server handshake");
        }
        tls = Some(c);
    }
    let connected = wait_for_result(Duration::from_secs(5));
    assert_eq!(connected, Some(Ok(())), "tls={use_tls}: connect");
    // The task has returned by now.
    std::thread::sleep(Duration::from_millis(100));
    if let Some(c) = tls.as_mut() {
        c.send_close_notify();
        while c.wants_write() {
            c.write_tls(&mut peer).unwrap();
        }
    }
    peer.shutdown(Shutdown::Write).unwrap();
    let start = Instant::now();
    let mut rest = Vec::new();
    let r = peer.read_to_end(&mut rest);
    let elapsed = start.elapsed();
    stop(shutdown, handles);
    assert!(
        r.is_ok(),
        "keep_open={keep_open} tls={use_tls}: the ownerless connection stayed open: {r:?} after {elapsed:?}"
    );
}

#[cfg(has_io_uring)]
#[test]
fn ownerless_outbound_closes_at_the_peer_end_plaintext() {
    ownerless_outbound(true, false);
    ownerless_outbound(false, false);
}

#[cfg(has_io_uring)]
#[test]
fn ownerless_outbound_closes_at_the_peer_end_tls() {
    ownerless_outbound(true, true);
    ownerless_outbound(false, true);
}

/// io_uring: as `ownerless_outbound`, but the task that connected was an
/// accepted connection's, and a new client has since been accepted into
/// the same slot, so a live task has the ended task's id. The connection
/// from `connect` still closes at its peer's end of stream, not when the
/// unrelated task ends (`HOLD` later).
#[cfg(has_io_uring)]
fn ownerless_outbound_after_id_reuse(keep_open: bool, use_tls: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (server, client) = tls_configs();
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let config = builder(keep_open)
        .tls_client(TlsClientConfig::new(client))
        .build()
        .unwrap();
    let out = if use_tls { OUT_TLS } else { OUT_PLAIN };
    reset(MODE_CONNECT_ONCE, out, Some(target.local_addr().unwrap()));
    let (shutdown, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Handler>()
        .expect("launch");
    let addr = shutdown.bound_addr().expect("bound address");

    let mut first = connect(addr);
    let (mut peer, _) = target.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut tls = None;
    if use_tls {
        let mut c = rustls::ServerConnection::new(server).unwrap();
        while c.is_handshaking() {
            c.complete_io(&mut peer).expect("server handshake");
        }
        tls = Some(c);
    }
    assert_eq!(
        wait_for_result(Duration::from_secs(5)),
        Some(Ok(())),
        "connect"
    );
    // The first task has returned, and its connection has closed.
    let mut rest = Vec::new();
    first
        .read_to_end(&mut rest)
        .expect("first connection closes");
    // A second client takes the freed slot, so its task has the same id.
    let second = connect(addr);
    let deadline = Instant::now() + Duration::from_secs(5);
    while ACCEPTS.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(ACCEPTS.load(Ordering::SeqCst), 2, "second task started");
    std::thread::sleep(Duration::from_millis(50));

    if let Some(c) = tls.as_mut() {
        c.send_close_notify();
        while c.wants_write() {
            c.write_tls(&mut peer).unwrap();
        }
    }
    peer.shutdown(Shutdown::Write).unwrap();
    let start = Instant::now();
    let r = peer.read_to_end(&mut rest);
    let elapsed = start.elapsed();
    drop(second);
    stop(shutdown, handles);
    assert!(
        r.is_ok() && elapsed < Duration::from_secs(1),
        "keep_open={keep_open} tls={use_tls}: the ownerless connection stayed open: {r:?} after {elapsed:?}"
    );
}

#[cfg(has_io_uring)]
#[test]
fn ownerless_outbound_closes_at_the_peer_end_after_id_reuse_plaintext() {
    ownerless_outbound_after_id_reuse(true, false);
    ownerless_outbound_after_id_reuse(false, false);
}

#[cfg(has_io_uring)]
#[test]
fn ownerless_outbound_closes_at_the_peer_end_after_id_reuse_tls() {
    ownerless_outbound_after_id_reuse(true, true);
    ownerless_outbound_after_id_reuse(false, true);
}
