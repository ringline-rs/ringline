//! An outbound TLS connect whose peer resets the connection before the
//! handshake completes resolves with the socket's error.
//!
//! F23 in `docs/journal/2026-11-send-recv-paradigms-audit.md`: the error
//! depended on the backend and on when the reset landed, and in some cases
//! was `ConnectionAborted`, the error `ConnectFuture` reports when it finds
//! its slot recycled because nothing gave the connect waiter the error. Two
//! timings: the peer resets as soon as it accepts, and the peer reads the
//! ClientHello and then resets. Each runs `ROUNDS` connects in a row. Both
//! backends. Both timings reach the TLS receive-error arm first, so these
//! tests guard that arm; the failed-send arm in `abort_connection` is covered
//! by unit tests named in the journal's F23 row.
#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{ErrorKind, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, RinglineBuilder, TlsClientConfig};

const ROUNDS: usize = 20;

/// Where `Dial` connects.
static TARGET: Mutex<Option<SocketAddr>> = Mutex::new(None);
/// How each of `Dial`'s connects resolved: `Ok(())`, the error's kind, or
/// `None` if it had not resolved after 3 s. Set once all rounds ran.
type Outcome = Option<Result<(), ErrorKind>>;
static RESULTS: Mutex<Option<Vec<Outcome>>> = Mutex::new(None);
/// Serializes the tests: they share `TARGET` and `RESULTS`.
static SERIAL: Mutex<()> = Mutex::new(());

/// On the accepted connection, dials `TARGET` over TLS `ROUNDS` times and
/// records how each connect resolved.
struct Dial;

impl AsyncEventHandler for Dial {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let _conn = conn;
            let target = TARGET.lock().unwrap().expect("target set");
            let mut results = Vec::with_capacity(ROUNDS);
            for _ in 0..ROUNDS {
                let resolved = ringline::timeout(Duration::from_secs(3), async move {
                    ringline::connect(target).tls("localhost").await
                })
                .await;
                results.push(match resolved {
                    Err(_) => None,
                    Ok(Ok(_)) => Some(Ok(())),
                    Ok(Err(e)) => Some(Err(e.kind())),
                });
            }
            *RESULTS.lock().unwrap() = Some(results);
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Dial
    }
}

/// Close `stream` with `SO_LINGER {on, 0}`, which sends a reset.
fn reset(stream: TcpStream) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: a valid descriptor and a `linger` of the size passed.
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &linger as *const libc::linger as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "SO_LINGER: {}", std::io::Error::last_os_error());
    drop(stream);
}

/// Run `ROUNDS` TLS connects against a peer that accepts each connection,
/// reads the ClientHello first when `read_hello` is set, and resets it.
/// Returns how each connect resolved.
fn connects_to_a_resetting_peer(read_hello: bool) -> Vec<Outcome> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    *TARGET.lock().unwrap() = Some(listener.local_addr().unwrap());
    *RESULTS.lock().unwrap() = None;
    let (release, released) = mpsc::channel::<()>();
    let peer = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        loop {
            let stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if released.try_recv() == Err(mpsc::TryRecvError::Disconnected) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
                Err(e) => panic!("accept: {e}"),
            };
            stream.set_nonblocking(false).unwrap();
            if read_hello {
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut hello = [0u8; 4096];
                let _ = (&stream).read(&mut hello);
            }
            reset(stream);
        }
    });

    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(16)
        .send_pool(64, 16448)
        .tls_client(TlsClientConfig::builder().build().unwrap())
        .build()
        .expect("valid config");
    let (shutdown, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Dial>()
        .expect("launch failed");
    let trigger = TcpStream::connect(shutdown.bound_addr().expect("bound address"))
        .expect("the connection that starts the dials");

    let deadline = Instant::now() + Duration::from_secs(ROUNDS as u64 * 4);
    let results = loop {
        if let Some(results) = RESULTS.lock().unwrap().take() {
            break results;
        }
        assert!(Instant::now() < deadline, "the handler recorded nothing");
        std::thread::sleep(Duration::from_millis(5));
    };

    drop(trigger);
    drop(release);
    peer.join().unwrap();
    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    results
}

/// Every connect resolved with the socket's error: `ConnectionReset`, or
/// `BrokenPipe` for a write after the reset was taken.
fn assert_socket_errors(results: &[Outcome]) {
    let mut counts: Vec<(Outcome, usize)> = Vec::new();
    for r in results {
        match counts.iter_mut().find(|(o, _)| o == r) {
            Some((_, n)) => *n += 1,
            None => counts.push((*r, 1)),
        }
    }
    eprintln!("RESULT counts={counts:?}");
    for r in results {
        assert!(
            matches!(
                r,
                Some(Err(ErrorKind::ConnectionReset | ErrorKind::BrokenPipe))
            ),
            "a connect resolved {r:?}, not the socket's error (all: {counts:?})"
        );
    }
}

/// The peer resets as soon as it accepts, so the reset can reach the client
/// before or while it writes the ClientHello.
#[test]
fn a_reset_on_accept_resolves_the_tls_connect_with_the_socket_error() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert_socket_errors(&connects_to_a_resetting_peer(false));
}

/// The peer reads the ClientHello and then resets, so the reset reaches the
/// client while it waits for the ServerHello.
#[test]
fn a_reset_after_the_client_hello_resolves_the_tls_connect_with_the_socket_error() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert_socket_errors(&connects_to_a_resetting_peer(true));
}
