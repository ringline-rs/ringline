//! Helpers shared by this crate's integration tests.

#![allow(dead_code)]

use std::net::TcpStream;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// A loopback port that refuses connections, held by the client end of an
/// established loopback connection. Nothing listens on it, so a connect to it
/// fails with `ConnectionRefused` on Linux and macOS, and the port stays in
/// use until the returned streams are dropped, so a port-0 bind is never
/// given it.
///
/// A bound socket that never listens does not work here: macOS drops a SYN
/// to it instead of refusing, so the connect times out.
///
/// The client end is bound to `127.0.0.1:0` before it connects. Before #990
/// it was not, and `async_outbound_connect_refused` saw a connection instead
/// of an error (CI run 44762364482). #990 measured the cause in a Debian
/// 6.12 VM with `ip_local_port_range` narrowed to 64 ports: a port held by
/// a `connect()`-ed socket was self-connected 6 times in 2,000 connects;
/// held by a socket that called `bind()` first, 0 times in 2,000.
pub fn refusing_port() -> ((TcpStream, TcpStream), u16) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let client = bound_connect(listener.local_addr().unwrap());
    let (server, _) = listener.accept().unwrap();
    let port = client.local_addr().unwrap().port();
    ((client, server), port)
}

/// A blocking TCP connection to `to` from a socket bound to `127.0.0.1:0`
/// first.
fn bound_connect(to: std::net::SocketAddr) -> TcpStream {
    use std::os::fd::FromRawFd;

    let std::net::SocketAddr::V4(to) = to else {
        panic!("bound_connect takes an IPv4 address");
    };
    let sockaddr = |ip: std::net::Ipv4Addr, port: u16| {
        // SAFETY: all-zero is a valid `sockaddr_in`.
        let mut a: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        {
            a.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        }
        a.sin_family = libc::AF_INET as libc::sa_family_t;
        a.sin_port = port.to_be();
        a.sin_addr.s_addr = u32::from(ip).to_be();
        a
    };
    let len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    #[cfg(target_os = "linux")]
    let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let kind = libc::SOCK_STREAM;
    // SAFETY: a new socket this function owns until it is wrapped below.
    let fd = unsafe { libc::socket(libc::AF_INET, kind, 0) };
    assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
    // SAFETY: `fd` is the new socket, and `stream` owns it from here.
    let stream = unsafe { TcpStream::from_raw_fd(fd) };
    let local = sockaddr(std::net::Ipv4Addr::LOCALHOST, 0);
    let remote = sockaddr(*to.ip(), to.port());
    // SAFETY: both addresses are valid `sockaddr_in`s of length `len`.
    unsafe {
        assert_eq!(
            libc::bind(fd, (&raw const local).cast(), len),
            0,
            "bind: {}",
            std::io::Error::last_os_error()
        );
        assert_eq!(
            libc::connect(fd, (&raw const remote).cast(), len),
            0,
            "connect: {}",
            std::io::Error::last_os_error()
        );
    }
    stream
}

/// How long [`join_workers`] waits for the workers to exit before it shuts
/// the runtime down and fails the test.
pub const WORKER_EXIT_DEADLINE: Duration = Duration::from_secs(30);

/// Join the workers of a runtime whose handler requests its own shutdown.
///
/// If the workers have not all exited within [`WORKER_EXIT_DEADLINE`] of the
/// call, this shuts the runtime down, waits up to 5 s for them, and fails the
/// test. A handler that never requests shutdown fails the test instead of
/// hanging it.
///
/// Panics as soon as a worker panics or returns an error.
#[track_caller]
pub fn join_workers(
    runtime: &ringline::Runtime,
    handles: Vec<JoinHandle<Result<(), ringline::Error>>>,
) {
    join_workers_within(runtime, handles, WORKER_EXIT_DEADLINE);
}

/// [`join_workers`] with a deadline other than [`WORKER_EXIT_DEADLINE`].
#[track_caller]
pub fn join_workers_within(
    runtime: &ringline::Runtime,
    handles: Vec<JoinHandle<Result<(), ringline::Error>>>,
    limit: Duration,
) {
    join_workers_progressing(runtime, handles, limit, || 0);
}

/// [`join_workers`] for a handler whose work takes longer than any fixed
/// deadline on a loaded machine: the deadline is `limit` after the last call
/// on which `progress` returned a new value.
#[track_caller]
pub fn join_workers_progressing(
    runtime: &ringline::Runtime,
    handles: Vec<JoinHandle<Result<(), ringline::Error>>>,
    limit: Duration,
    progress: impl Fn() -> u64,
) {
    let mut last = progress();
    let mut deadline = Instant::now() + limit;
    let mut running = handles;
    while !running.is_empty() {
        // Check each worker as it exits, so an error surfaces at once rather
        // than after the others.
        let (finished, still): (Vec<_>, Vec<_>) =
            running.into_iter().partition(|h| h.is_finished());
        for h in finished {
            h.join().expect("worker panicked").expect("worker failed");
        }
        running = still;
        if running.is_empty() {
            break;
        }
        let current = progress();
        if current != last {
            last = current;
            deadline = Instant::now() + limit;
        }
        if Instant::now() >= deadline {
            runtime.shutdown();
            let grace = Instant::now() + Duration::from_secs(5);
            while !running.iter().all(|h| h.is_finished()) && Instant::now() < grace {
                std::thread::sleep(Duration::from_millis(10));
            }
            let exited = running.iter().all(|h| h.is_finished());
            panic!(
                "the workers did not exit within {limit:?} of the call or of the last \
                 progress; after Runtime::shutdown they {}",
                if exited {
                    "exited, so shutdown was never requested"
                } else {
                    "were still running 5 s later"
                }
            );
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Bytes of a send that the kernel cannot take whole from a socket whose
/// peer reads nothing, so the send stalls with bytes left in ringline.
///
/// tcp(7) gives the maximum in `net.ipv4.tcp_wmem` as the largest send
/// buffer of a socket that has not set `SO_SNDBUF`, and the default in
/// `net.ipv4.tcp_rmem` as the initial receive buffer of one that has not
/// set `SO_RCVBUF`, so the sum covers the sender's buffer and the receive
/// buffer of a peer that reads nothing (1 MiB stands in for the default
/// where that file cannot be read). A host with larger buffers gets a
/// larger payload. 12 MiB is above the default maxima of Linux and macOS
/// (4 MiB), and is used where the sum is smaller or `tcp_wmem` cannot be
/// read. A multiple of 16 KiB.
///
/// `RINGLINE_TEST_STALLED_SEND_LEN` replaces the result, so that a run can
/// check that a test whose premise is a stalled send fails when the send
/// does not stall (at 65536, say); a value that is not a byte count panics.
/// A fill with a larger floor of its own (the mio fills in `abort.rs` and
/// `ticket_order.rs`) does not go below that floor.
/// Size the send pool with [`send_pool_slots_for`] when one send takes the
/// whole payload.
pub fn stalled_send_len() -> usize {
    if let Ok(s) = std::env::var("RINGLINE_TEST_STALLED_SEND_LEN") {
        return s.parse().expect("RINGLINE_TEST_STALLED_SEND_LEN: bytes");
    }
    let sysctl = |name: &str, field: usize| {
        std::fs::read_to_string(format!("/proc/sys/net/ipv4/{name}"))
            .ok()
            .and_then(|s| s.split_whitespace().nth(field)?.parse::<usize>().ok())
    };
    let largest_send_buffer = sysctl("tcp_wmem", 2).unwrap_or(0);
    let peer_receive_buffer = sysctl("tcp_rmem", 1).unwrap_or(1 << 20);
    (largest_send_buffer + peer_receive_buffer)
        .max(12 << 20)
        .next_multiple_of(16384)
}

/// Slots of 16 KiB for a send pool that holds a copy send of `len` bytes
/// whole, with 64 to spare: on io_uring `send` takes a slot per 16 KiB at
/// once, and fails when the pool runs out.
pub fn send_pool_slots_for(len: usize) -> u16 {
    u16::try_from(len.div_ceil(16384) + 64)
        .expect("tcp_wmem's maximum is too large for a 16 KiB-slot send pool")
}
