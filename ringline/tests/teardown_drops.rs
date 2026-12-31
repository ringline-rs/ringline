//! Futures and handles owned by a connection's task do what their drop
//! promises when the connection closes and the task is dropped. That drop
//! runs outside any task poll (`Executor::remove_connection`), where the
//! driver is not reachable.
//!
//! Each test closes a "victim" connection from another connection's task (a
//! "closer"), which tears the victim down on both backends, and checks what
//! the victim's task held.

#![allow(clippy::manual_async_fn)]

use std::any::Any;
use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, RinglineBuilder};

/// The tests share statics, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

/// What the next accepted connection's task does.
static ROLE: AtomicU8 = AtomicU8::new(VICTIM);
const VICTIM: u8 = 0;
const CLOSER: u8 = 1;

/// Which scenario the worker's standalone task sets up.
static SCENARIO: AtomicU8 = AtomicU8::new(0);
const ONESHOT_SENDER: u8 = 0;
const MPSC_LAST_SENDER: u8 = 1;
const MPSC_RECEIVER: u8 = 2;

static VICTIMS_DROPPED: AtomicUsize = AtomicUsize::new(0);
static OUTCOME: Mutex<Option<String>> = Mutex::new(None);

thread_local! {
    /// What the standalone task hands to the victim's task to hold.
    static HELD: RefCell<Option<Box<dyn Any>>> = const { RefCell::new(None) };
    /// The victim connections on this worker, for a closer to close.
    static VICTIM_CONNS: RefCell<Vec<ConnCtx>> = const { RefCell::new(Vec::new()) };
}

/// Counts the victim tasks that have been dropped.
struct CountDrop;

impl Drop for CountDrop {
    fn drop(&mut self) {
        VICTIMS_DROPPED.fetch_add(1, Ordering::SeqCst);
    }
}

/// Record how the standalone task's wait ended. A wake from the victim's
/// teardown resolves it at once; without the wake it is polled again only
/// when its 5 s timeout fires.
fn record<T>(started: Instant, outcome: Result<T, ringline::Elapsed>, ok: &str) {
    let outcome = match outcome {
        Ok(_) if started.elapsed() < Duration::from_secs(2) => ok.to_string(),
        Ok(_) => format!("{ok}, seen only after {:?}", started.elapsed()),
        Err(_) => "never woken".to_string(),
    };
    *OUTCOME.lock().unwrap() = Some(outcome);
}

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            let wait = Duration::from_secs(5);
            match SCENARIO.load(Ordering::SeqCst) {
                ONESHOT_SENDER => {
                    let (tx, rx) = ringline::oneshot::channel::<u32>();
                    HELD.with(|h| *h.borrow_mut() = Some(Box::new(tx)));
                    let started = Instant::now();
                    let r = ringline::timeout(wait, rx).await;
                    let r = r.map(|v| assert!(v.is_err(), "nothing was sent"));
                    record(started, r, "sender dropped");
                }
                MPSC_LAST_SENDER => {
                    let (tx, rx) = ringline::mpsc::channel::<u32>(1);
                    HELD.with(|h| *h.borrow_mut() = Some(Box::new(tx)));
                    let started = Instant::now();
                    let r = ringline::timeout(wait, rx.recv()).await;
                    let r = r.map(|v| assert!(v.is_none(), "nothing was sent"));
                    record(started, r, "sender dropped");
                }
                MPSC_RECEIVER => {
                    let (tx, rx) = ringline::mpsc::channel::<u32>(1);
                    tx.try_send(0).expect("an empty channel has room");
                    HELD.with(|h| *h.borrow_mut() = Some(Box::new(rx)));
                    let started = Instant::now();
                    // Full: parks until the receiver drains a slot or goes.
                    let r = ringline::timeout(wait, tx.send(1)).await;
                    let r = r.map(|v| assert!(v.is_err(), "the receiver is gone"));
                    record(started, r, "receiver dropped");
                }
                _ => unreachable!(),
            }
        }))
    }

    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            match ROLE.load(Ordering::SeqCst) {
                CLOSER => {
                    for victim in VICTIM_CONNS.with(|v| std::mem::take(&mut *v.borrow_mut())) {
                        victim.close();
                    }
                }
                _ => {
                    let _guard = CountDrop;
                    let _held = HELD.with(|h| h.borrow_mut().take());
                    VICTIM_CONNS.with(|v| v.borrow_mut().push(conn));
                    std::future::pending::<()>().await;
                }
            }
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn config() -> ringline::Config {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(16, 1024)
        .max_connections(16)
        .send_pool(16, 16384)
        .build()
        .expect("valid config")
}

/// Run `scenario`: a victim connection takes what the standalone task set
/// up, another connection closes it, and the standalone task reports how
/// its wait ended.
fn run(scenario: u8) -> Option<String> {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    *OUTCOME.lock().unwrap() = None;
    VICTIMS_DROPPED.store(0, Ordering::SeqCst);
    SCENARIO.store(scenario, Ordering::SeqCst);
    ROLE.store(VICTIM, Ordering::SeqCst);

    let (runtime, handles) = RinglineBuilder::new(config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Handler>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    let victim = std::net::TcpStream::connect(addr).expect("connect victim");
    // Let the victim's task take what it holds before it is closed.
    std::thread::sleep(Duration::from_millis(50));
    ROLE.store(CLOSER, Ordering::SeqCst);
    let closer = std::net::TcpStream::connect(addr).expect("connect closer");
    wait_until("the victim's task to be dropped", || {
        VICTIMS_DROPPED.load(Ordering::SeqCst) > 0
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while OUTCOME.lock().unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }

    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
    drop((victim, closer));
    OUTCOME.lock().unwrap().take()
}

/// A oneshot sender dropped with its connection's task wakes the receiver,
/// which sees the channel closed.
#[test]
fn a_oneshot_sender_dropped_with_its_connection_wakes_the_receiver() {
    assert_eq!(run(ONESHOT_SENDER).as_deref(), Some("sender dropped"));
}

/// The last mpsc sender dropped with its connection's task wakes the
/// receiver, which sees the channel closed.
#[test]
fn the_last_mpsc_sender_dropped_with_its_connection_wakes_the_receiver() {
    assert_eq!(run(MPSC_LAST_SENDER).as_deref(), Some("sender dropped"));
}

/// An mpsc receiver dropped with its connection's task wakes a blocked
/// sender, which sees the channel closed.
#[test]
fn an_mpsc_receiver_dropped_with_its_connection_wakes_a_blocked_sender() {
    assert_eq!(run(MPSC_RECEIVER).as_deref(), Some("receiver dropped"));
}

// ── An outbound connect whose task is dropped ───────────────────────────

static CONNECT_TARGET: Mutex<Option<std::net::SocketAddr>> = Mutex::new(None);
static CONNECT_TLS: AtomicBool = AtomicBool::new(false);
static CONNECT_SUBMITTED: AtomicUsize = AtomicUsize::new(0);

/// A victim's task starts an outbound connect (TLS when `CONNECT_TLS` is
/// set) and never polls it; the connect is submitted when it is made. The
/// connect completes with no task to take the connection.
struct ConnectsInConnection;

impl AsyncEventHandler for ConnectsInConnection {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            if ROLE.load(Ordering::SeqCst) == CLOSER {
                for victim in VICTIM_CONNS.with(|v| std::mem::take(&mut *v.borrow_mut())) {
                    victim.close();
                }
                return;
            }
            let _guard = CountDrop;
            let target = CONNECT_TARGET.lock().unwrap().expect("target set");
            let _connect = if CONNECT_TLS.load(Ordering::SeqCst) {
                ringline::connect_tls(target, "localhost")
            } else {
                ringline::connect(target)
            }
            .expect("connect submitted");
            CONNECT_SUBMITTED.fetch_add(1, Ordering::SeqCst);
            VICTIM_CONNS.with(|v| v.borrow_mut().push(conn));
            std::future::pending::<()>().await;
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        ConnectsInConnection
    }
}

/// A TLS client config whose handshakes never complete against a plain TCP
/// target, which reads the ClientHello and never answers.
fn tls_client() -> ringline::TlsClientConfig {
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    ringline::TlsClientConfig::new(std::sync::Arc::new(config))
}

/// A listener with a backlog of 0 whose accept queue is full, so the kernel
/// drops the next SYN and the connect stays in flight until the SYN is
/// retransmitted, about a second later. Returns the listener and the
/// connections that fill its queue.
fn full_listener() -> (std::net::TcpListener, Vec<std::net::TcpStream>) {
    use std::os::fd::FromRawFd;
    // SAFETY: plain socket calls on a fresh fd; `addr` outlives `bind`.
    let listener = unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
        let addr = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
            },
            sin_zero: [0; 8],
        };
        let rc = libc::bind(
            fd,
            &addr as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
        assert_eq!(rc, 0, "bind: {}", std::io::Error::last_os_error());
        assert_eq!(libc::listen(fd, 0), 0);
        std::net::TcpListener::from_raw_fd(fd)
    };
    let addr = listener.local_addr().unwrap();
    let mut fillers = Vec::new();
    for _ in 0..8 {
        match std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300)) {
            Ok(stream) => fillers.push(stream),
            Err(_) => return (listener, fillers),
        }
    }
    panic!("the listener's accept queue never filled");
}

type Workers = Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>;

/// Launch a server whose victim's task connects to `target`, close the
/// victim from another connection, and wait until its task is dropped.
/// Returns the runtime and the two client sockets, which stay open.
fn drop_a_connect_to(
    target: std::net::SocketAddr,
    tls: bool,
) -> (ringline::ShutdownHandle, Workers, [std::net::TcpStream; 2]) {
    CONNECT_SUBMITTED.store(0, Ordering::SeqCst);
    VICTIMS_DROPPED.store(0, Ordering::SeqCst);
    CONNECT_TLS.store(tls, Ordering::SeqCst);
    ROLE.store(VICTIM, Ordering::SeqCst);
    *CONNECT_TARGET.lock().unwrap() = Some(target);
    let mut config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(16, 1024)
        .max_connections(16)
        .send_pool(16, 16384)
        .blocking_threads(0)
        .resolver_threads(0)
        .spawner_threads(0);
    if tls {
        config = config.tls_client(tls_client());
    }
    let config = config.build().expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ConnectsInConnection>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    let victim = std::net::TcpStream::connect(addr).expect("connect victim");
    wait_until("the victim's connect", || {
        CONNECT_SUBMITTED.load(Ordering::SeqCst) == 1
    });
    ROLE.store(CLOSER, Ordering::SeqCst);
    let closer = std::net::TcpStream::connect(addr).expect("connect closer");
    wait_until("the victim's task to be dropped", || {
        VICTIMS_DROPPED.load(Ordering::SeqCst) > 0
    });
    (runtime, handles, [victim, closer])
}

/// Read `stream` until EOF. Returns false if it stays open for 3 s.
fn sees_eof(mut stream: std::net::TcpStream) -> bool {
    use std::io::Read;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return true,
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => return true,
            Err(_) => return false,
        }
    }
}

fn stop(runtime: ringline::ShutdownHandle, handles: Workers) {
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
}

/// An outbound connect whose target accepts at once (it has usually
/// completed before the victim's task is dropped) is closed with the task,
/// not left open with no owner.
fn a_completed_connect_is_closed(tls: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let target = std::net::TcpListener::bind("127.0.0.1:0").expect("bind target");
    let (runtime, handles, clients) = drop_a_connect_to(target.local_addr().unwrap(), tls);
    let (outbound, _) = target.accept().expect("accept the outbound connect");
    let closed = sees_eof(outbound);
    stop(runtime, handles);
    drop(clients);
    assert!(
        closed,
        "the outbound connection stayed open after its ConnectFuture was dropped"
    );
}

#[test]
fn a_connect_dropped_with_its_connection_is_closed() {
    a_completed_connect_is_closed(false);
}

#[test]
fn a_tls_connect_dropped_with_its_connection_is_closed() {
    a_completed_connect_is_closed(true);
}

/// An outbound connect still in flight when the victim's task is dropped is
/// closed when it completes.
fn an_in_flight_connect_is_closed(tls: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (target, fillers) = full_listener();
    let (runtime, handles, clients) = drop_a_connect_to(target.local_addr().unwrap(), tls);

    // Empty the queue; the retransmitted SYN then completes the connect.
    let filler_addrs: Vec<_> = fillers.iter().map(|f| f.local_addr().unwrap()).collect();
    target.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let outbound = loop {
        match target.accept() {
            Ok((stream, peer)) if !filler_addrs.contains(&peer) => break stream,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "the outbound connect never arrived"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("accept: {e}"),
        }
    };
    outbound.set_nonblocking(false).unwrap();
    let closed = sees_eof(outbound);
    stop(runtime, handles);
    drop((fillers, clients));
    assert!(
        closed,
        "the outbound connection stayed open after its in-flight ConnectFuture was dropped"
    );
}

#[test]
fn an_in_flight_connect_dropped_with_its_connection_is_closed() {
    an_in_flight_connect_is_closed(false);
}

#[test]
fn an_in_flight_tls_connect_dropped_with_its_connection_is_closed() {
    an_in_flight_connect_is_closed(true);
}

// ── A spawn whose task is dropped ───────────────────────────────────────

#[cfg(has_io_uring)]
static SPAWNED: AtomicUsize = AtomicUsize::new(0);

/// A victim's task starts a process and holds the `SpawnFuture` without
/// polling it, so the spawn's result arrives with nothing to take it.
#[cfg(has_io_uring)]
struct SpawnsInConnection;

#[cfg(has_io_uring)]
impl AsyncEventHandler for SpawnsInConnection {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            if ROLE.load(Ordering::SeqCst) == CLOSER {
                for victim in VICTIM_CONNS.with(|v| std::mem::take(&mut *v.borrow_mut())) {
                    victim.close();
                }
                return;
            }
            let _guard = CountDrop;
            let _spawn = ringline::process::Command::new("true")
                .spawn()
                .expect("submit spawn");
            SPAWNED.fetch_add(1, Ordering::SeqCst);
            VICTIM_CONNS.with(|v| v.borrow_mut().push(conn));
            std::future::pending::<()>().await;
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        SpawnsInConnection
    }
}

/// How many pidfds this process holds.
#[cfg(has_io_uring)]
fn open_pidfds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("read /proc/self/fd")
        .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
        .filter(|target| target.to_string_lossy() == "anon_inode:[pidfd]")
        .count()
}

/// A spawn whose task was dropped before its result was taken closes the
/// child's pidfd. io_uring only: on this line's mio backend a spawn's result
/// is never delivered.
#[cfg(has_io_uring)]
#[test]
fn a_spawn_dropped_with_its_connection_closes_its_pidfd() {
    const SPAWNS: usize = 10;
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    SPAWNED.store(0, Ordering::SeqCst);
    VICTIMS_DROPPED.store(0, Ordering::SeqCst);
    let before = open_pidfds();
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(16, 1024)
        .max_connections(16)
        .send_pool(16, 16384)
        .blocking_threads(0)
        .resolver_threads(0)
        .spawner_threads(1)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<SpawnsInConnection>()
        .expect("launch");
    let addr = runtime.bound_addr().unwrap();
    let mut clients = Vec::new();
    for i in 0..SPAWNS {
        ROLE.store(VICTIM, Ordering::SeqCst);
        let victim = std::net::TcpStream::connect(addr).expect("connect victim");
        wait_until("the victim's spawn", || SPAWNED.load(Ordering::SeqCst) > i);
        ROLE.store(CLOSER, Ordering::SeqCst);
        let closer = std::net::TcpStream::connect(addr).expect("connect closer");
        wait_until("the victim's task to be dropped", || {
            VICTIMS_DROPPED.load(Ordering::SeqCst) > i
        });
        clients.push((victim, closer));
    }
    // Let the spawns' results arrive and the event loop release them.
    let deadline = Instant::now() + Duration::from_secs(5);
    while open_pidfds() > before && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let leaked = open_pidfds().saturating_sub(before);
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
    drop(clients);
    assert_eq!(
        leaked, 0,
        "spawns dropped with their connections kept their pidfds"
    );
}

// ── A close in a destructor run at teardown ─────────────────────────────

const HELD_ROLE: u8 = 2;

thread_local! {
    /// Connections whose own task waits, for a victim to own.
    static HELD_CONNS: RefCell<Vec<ConnCtx>> = const { RefCell::new(Vec::new()) };
}

/// Closes the connection it owns when dropped, as a proxy's guard closes
/// the upstream connection of a client that went away.
struct CloseOnDrop(Vec<ConnCtx>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        for conn in &self.0 {
            conn.close();
        }
    }
}

/// A held connection's task waits. A victim's task owns the held
/// connections through a `CloseOnDrop`, and waits.
struct ClosesInDestructor;

impl AsyncEventHandler for ClosesInDestructor {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            match ROLE.load(Ordering::SeqCst) {
                CLOSER => {
                    for victim in VICTIM_CONNS.with(|v| std::mem::take(&mut *v.borrow_mut())) {
                        victim.close();
                    }
                }
                HELD_ROLE => {
                    HELD_CONNS.with(|h| h.borrow_mut().push(conn));
                    std::future::pending::<()>().await;
                }
                _ => {
                    let _guard = CountDrop;
                    let _owned =
                        CloseOnDrop(HELD_CONNS.with(|h| std::mem::take(&mut *h.borrow_mut())));
                    VICTIM_CONNS.with(|v| v.borrow_mut().push(conn));
                    std::future::pending::<()>().await;
                }
            }
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        ClosesInDestructor
    }
}

/// A `ConnCtx::close` run by a destructor when its connection's task is
/// dropped closes the connection it names.
#[test]
fn a_close_in_a_destructor_at_teardown_closes_the_connection() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    VICTIMS_DROPPED.store(0, Ordering::SeqCst);
    let (runtime, handles) = RinglineBuilder::new(config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ClosesInDestructor>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    ROLE.store(HELD_ROLE, Ordering::SeqCst);
    let held = std::net::TcpStream::connect(addr).expect("connect held");
    // Let the held connection's task register it.
    std::thread::sleep(Duration::from_millis(50));
    ROLE.store(VICTIM, Ordering::SeqCst);
    let victim = std::net::TcpStream::connect(addr).expect("connect victim");
    std::thread::sleep(Duration::from_millis(50));
    ROLE.store(CLOSER, Ordering::SeqCst);
    let closer = std::net::TcpStream::connect(addr).expect("connect closer");
    wait_until("the victim's task to be dropped", || {
        VICTIMS_DROPPED.load(Ordering::SeqCst) > 0
    });
    let closed = sees_eof(held);
    stop(runtime, handles);
    drop((victim, closer));
    assert!(
        closed,
        "the connection closed by a destructor at teardown stayed open"
    );
}
