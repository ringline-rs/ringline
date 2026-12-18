//! A plaintext connection whose peer resets while received bytes sit unread
//! in its accumulator keeps them for its task. The task reads the bytes,
//! then the reset's error once, then the end (`0`), whether the reset was
//! seen by the runtime's receive side or by a send that failed on it, and
//! while the task is parked on a timer rather than a read. Closing the
//! connection there dropped the task with the bytes unread. Both backends.

mod common;

use std::future::Future;
use std::io::{ErrorKind, Write};
use std::net::TcpStream;
use std::os::fd::AsRawFd;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, ParseResult, RinglineBuilder};

/// The worker threads `launch` returns.
type Workers = Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>;

fn launch<H: AsyncEventHandler>() -> (ringline::Runtime, Workers, std::net::SocketAddr) {
    launch_with::<H>(16)
}

fn launch_with<H: AsyncEventHandler>(
    max_connections: u32,
) -> (ringline::Runtime, Workers, std::net::SocketAddr) {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(max_connections)
        .send_pool(16, 16384)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<H>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    (runtime, handles, addr)
}

/// Reset the stream: `SO_LINGER {on, 0}`, then close.
fn reset(tcp: TcpStream) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `linger` outlives the call; the descriptor is open.
    let rc = unsafe {
        libc::setsockopt(
            tcp.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "SO_LINGER");
    drop(tcp);
}

/// Park the task on timers until `flag` is set.
async fn wait_for(flag: &AtomicBool) {
    while !flag.load(Ordering::Acquire) {
        ringline::sleep(Duration::from_millis(5)).await;
    }
}

/// Wait, at most 10 s, for `flag` to be set.
fn wait_set(flag: &AtomicBool) {
    for _ in 0..1000 {
        if flag.load(Ordering::Acquire) {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("the task never reached its partial read");
}

/// Wait, at most 10 s, for `slot` to be filled.
fn wait_recorded<T: Clone>(slot: &Mutex<Option<T>>) -> Option<T> {
    for _ in 0..1000 {
        if let Some(v) = slot.lock().unwrap().clone() {
            return Some(v);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    None
}

/// Read until the first `Ok(0)` or error: the bytes, the result that ended
/// the read, and the result of one more read after it.
type Seen = (Vec<u8>, Result<usize, ErrorKind>, Result<usize, ErrorKind>);

async fn read_to_end(conn: &mut Connection) -> Seen {
    let mut data = Vec::new();
    let end = loop {
        let result = conn
            .with_data_result(|d| {
                data.extend_from_slice(d);
                ParseResult::Consumed(d.len())
            })
            .await;
        match result {
            Ok(0) => break Ok(0),
            Ok(_) => {}
            Err(e) => break Err(e.kind()),
        }
    };
    let after = conn
        .with_data_result(|d| ParseResult::Consumed(d.len()))
        .await
        .map_err(|e| e.kind());
    (data, end, after)
}

/// Wait for the peer's `pingpong` and take only `ping`, leaving `pong` in
/// the accumulator.
async fn read_partly(conn: &mut Connection) {
    let first = conn
        .with_data_result(|d| {
            if d.len() < 8 {
                ParseResult::NeedMore
            } else {
                ParseResult::Consumed(4)
            }
        })
        .await;
    assert!(matches!(first, Ok(4)), "{first:?}");
}

fn connect_and_send(addr: std::net::SocketAddr) -> TcpStream {
    let mut tcp = TcpStream::connect(addr).expect("connect");
    tcp.write_all(b"pingpong").unwrap();
    tcp.flush().unwrap();
    tcp
}

// --- The receive side sees the reset ------------------------------------

static RECV_READ: AtomicBool = AtomicBool::new(false);
static RECV_GO: AtomicBool = AtomicBool::new(false);
static RECV_SEEN: Mutex<Option<(bool, Seen)>> = Mutex::new(None);

struct PartlyReadThenSleep;

impl AsyncEventHandler for PartlyReadThenSleep {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            read_partly(&mut conn).await;
            RECV_READ.store(true, Ordering::Release);
            wait_for(&RECV_GO).await;
            let alive = conn.is_alive();
            let seen = read_to_end(&mut conn).await;
            *RECV_SEEN.lock().unwrap() = Some((alive, seen));
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        PartlyReadThenSleep
    }
}

/// The peer resets while `pong` is unread and the task is parked on a
/// timer. The runtime's receive side sees the reset with no reader; the
/// connection stays open, so the task reads `pong`, then the reset, then
/// the end.
#[test]
fn a_reset_behind_unread_bytes_loses_none() {
    let (runtime, handles, addr) = launch::<PartlyReadThenSleep>();
    let tcp = connect_and_send(addr);
    wait_set(&RECV_READ);
    std::thread::sleep(Duration::from_millis(50));
    reset(tcp);
    std::thread::sleep(Duration::from_millis(200));
    RECV_GO.store(true, Ordering::Release);
    let seen = wait_recorded(&RECV_SEEN);
    runtime.shutdown();
    common::join_workers(&runtime, handles);
    let (alive, (data, end, after)) = seen.expect("the task was dropped with bytes unread");
    assert_eq!(data, b"pong", "the unread bytes were lost");
    assert_eq!(end, Err(ErrorKind::ConnectionReset));
    assert_eq!(after, Ok(0), "the error is reported once");
    // `is_alive` is not asserted false: the receive side of the mio
    // backend's poll selector does not see a reset before a read.
    let _ = alive;
}

// --- A receive a timed-out read left armed sees the reset ---------------

static ARMED_READ: AtomicBool = AtomicBool::new(false);
static ARMED_GO: AtomicBool = AtomicBool::new(false);
static ARMED_SEEN: Mutex<Option<Seen>> = Mutex::new(None);

struct PartlyReadThenTimeOut;

impl AsyncEventHandler for PartlyReadThenTimeOut {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            read_partly(&mut conn).await;
            // A read that wants more than `pong` parks and arms a receive;
            // the timeout drops it, and the receive may stay armed.
            let waited = ringline::timeout(
                Duration::from_millis(20),
                conn.with_data(|_| ParseResult::NeedMore),
            )
            .await;
            assert!(waited.is_err(), "the read resolved: {waited:?}");
            ARMED_READ.store(true, Ordering::Release);
            wait_for(&ARMED_GO).await;
            let seen = read_to_end(&mut conn).await;
            *ARMED_SEEN.lock().unwrap() = Some(seen);
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        PartlyReadThenTimeOut
    }
}

/// A read stops waiting under a `timeout` with `pong` unread, and the task
/// parks on a timer. The peer resets; a receive the read left armed fails
/// with no reader. The connection stays open, so the task reads `pong`,
/// then the reset, then the end.
#[test]
fn a_reset_found_by_a_receive_a_timed_out_read_left_loses_none() {
    let (runtime, handles, addr) = launch::<PartlyReadThenTimeOut>();
    let tcp = connect_and_send(addr);
    wait_set(&ARMED_READ);
    std::thread::sleep(Duration::from_millis(50));
    reset(tcp);
    std::thread::sleep(Duration::from_millis(200));
    ARMED_GO.store(true, Ordering::Release);
    let seen = wait_recorded(&ARMED_SEEN);
    runtime.shutdown();
    common::join_workers(&runtime, handles);
    let (data, end, after) = seen.expect("the task was dropped with bytes unread");
    assert_eq!(data, b"pong", "the unread bytes were lost");
    assert_eq!(end, Err(ErrorKind::ConnectionReset));
    assert_eq!(after, Ok(0), "the error is reported once");
}

// --- A send sees the reset ----------------------------------------------

static SEND_READ: AtomicBool = AtomicBool::new(false);
static SEND_GO: AtomicBool = AtomicBool::new(false);
static SEND_SEEN: Mutex<Option<(Result<(), ErrorKind>, Seen)>> = Mutex::new(None);

struct PartlyReadThenSend;

impl AsyncEventHandler for PartlyReadThenSend {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            read_partly(&mut conn).await;
            SEND_READ.store(true, Ordering::Release);
            wait_for(&SEND_GO).await;
            // The send fails on the reset socket after the task has parked
            // on the timer below, not on a read.
            let _ = conn.send(b"reply");
            ringline::sleep(Duration::from_millis(200)).await;
            let later = conn.send(b"later").map(|_| ()).map_err(|e| e.kind());
            let seen = read_to_end(&mut conn).await;
            *SEND_SEEN.lock().unwrap() = Some((later, seen));
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        PartlyReadThenSend
    }
}

/// The peer sends `more`, which stays in the socket, and resets while
/// `pong` is unread in the accumulator. A send the task makes before
/// parking on a timer fails on the reset socket. The connection stays open:
/// the task reads `pong` and `more`, then the send's error, then the end,
/// and a later send is refused.
#[test]
fn a_reset_found_by_a_send_behind_unread_bytes_loses_none() {
    let (runtime, handles, addr) = launch::<PartlyReadThenSend>();
    let mut tcp = connect_and_send(addr);
    wait_set(&SEND_READ);
    std::thread::sleep(Duration::from_millis(50));
    tcp.write_all(b"more").unwrap();
    tcp.flush().unwrap();
    std::thread::sleep(Duration::from_millis(50));
    reset(tcp);
    std::thread::sleep(Duration::from_millis(200));
    SEND_GO.store(true, Ordering::Release);
    let seen = wait_recorded(&SEND_SEEN);
    runtime.shutdown();
    common::join_workers(&runtime, handles);
    let (later, (data, end, after)) = seen.expect("the task was dropped with bytes unread");
    assert_eq!(data, b"pongmore", "the unread bytes were lost");
    assert!(
        matches!(
            end,
            Err(ErrorKind::ConnectionReset) | Err(ErrorKind::BrokenPipe)
        ),
        "{end:?}"
    );
    assert_eq!(after, Ok(0), "the error is reported once");
    assert!(later.is_err(), "a send after the failure: {later:?}");
}

// --- A send sees a reset that came after the FIN ------------------------

static FIN_READ: AtomicBool = AtomicBool::new(false);
static FIN_GO: AtomicBool = AtomicBool::new(false);
static FIN_SEEN: Mutex<Option<Seen>> = Mutex::new(None);

struct PartlyReadThenSendAfterFin;

impl AsyncEventHandler for PartlyReadThenSendAfterFin {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            read_partly(&mut conn).await;
            FIN_READ.store(true, Ordering::Release);
            wait_for(&FIN_GO).await;
            let _ = conn.send(b"reply");
            ringline::sleep(Duration::from_millis(200)).await;
            let seen = read_to_end(&mut conn).await;
            *FIN_SEEN.lock().unwrap() = Some(seen);
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        PartlyReadThenSendAfterFin
    }
}

/// The peer sends its FIN and then resets while `pong` is unread. A send
/// the task makes before parking on a timer fails on the reset socket. The
/// connection stays open, and the task reads `pong` and then the end of
/// the stream: `0` where the runtime had read the FIN before the send
/// failed, the send's error where it had not.
#[test]
fn a_reset_after_the_fin_found_by_a_send_loses_no_unread_bytes() {
    let (runtime, handles, addr) = launch::<PartlyReadThenSendAfterFin>();
    let tcp = connect_and_send(addr);
    wait_set(&FIN_READ);
    std::thread::sleep(Duration::from_millis(50));
    tcp.shutdown(std::net::Shutdown::Write).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    reset(tcp);
    std::thread::sleep(Duration::from_millis(200));
    FIN_GO.store(true, Ordering::Release);
    let seen = wait_recorded(&FIN_SEEN);
    runtime.shutdown();
    common::join_workers(&runtime, handles);
    let (data, end, after) = seen.expect("the task was dropped with bytes unread");
    assert_eq!(data, b"pong", "the unread bytes were lost");
    assert!(
        matches!(
            end,
            Ok(0) | Err(ErrorKind::ConnectionReset) | Err(ErrorKind::BrokenPipe)
        ),
        "{end:?}"
    );
    assert_eq!(after, Ok(0));
}

// --- A task that returns without reading frees the slot -----------------

static RETURN_READ: AtomicBool = AtomicBool::new(false);
static RETURN_GO: AtomicBool = AtomicBool::new(false);
static RETURN_SECOND: AtomicBool = AtomicBool::new(false);
static RETURN_ACCEPTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct PartlyReadThenSendThenReturn;

impl AsyncEventHandler for PartlyReadThenSendThenReturn {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            if RETURN_ACCEPTS.fetch_add(1, Ordering::AcqRel) > 0 {
                RETURN_SECOND.store(true, Ordering::Release);
                return;
            }
            read_partly(&mut conn).await;
            RETURN_READ.store(true, Ordering::Release);
            wait_for(&RETURN_GO).await;
            let _ = conn.send(b"reply");
            ringline::sleep(Duration::from_millis(200)).await;
            // Returns with `pong` and `more` unread.
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        PartlyReadThenSendThenReturn
    }
}

/// A connection kept open for its unread bytes after a failed send closes
/// when its task returns without reading them: with one connection slot,
/// a second connection is served.
#[test]
fn a_kept_connection_closes_when_its_task_returns() {
    let (runtime, handles, addr) = launch_with::<PartlyReadThenSendThenReturn>(1);
    let mut tcp = connect_and_send(addr);
    wait_set(&RETURN_READ);
    std::thread::sleep(Duration::from_millis(50));
    tcp.write_all(b"more").unwrap();
    tcp.flush().unwrap();
    std::thread::sleep(Duration::from_millis(50));
    reset(tcp);
    std::thread::sleep(Duration::from_millis(200));
    RETURN_GO.store(true, Ordering::Release);
    std::thread::sleep(Duration::from_millis(400));
    let _second = TcpStream::connect(addr).expect("connect");
    for _ in 0..500 {
        if RETURN_SECOND.load(Ordering::Acquire) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let served = RETURN_SECOND.load(Ordering::Acquire);
    runtime.shutdown();
    common::join_workers(&runtime, handles);
    assert!(served, "the first connection's slot was not released");
}
