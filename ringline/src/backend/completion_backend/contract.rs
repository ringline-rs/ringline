//! A contract test suite for any [`CompletionBackend`].
//!
//! Each `pub(crate) fn` below checks one part of the contract in the module
//! documentation of [`super`], against a backend built by a [`Harness`]. The
//! harness also drives the peer end of each socket, so the same function
//! runs on a scripted backend and on real sockets. A backend runs the suite
//! with `contract_tests!(module_name, harness_expression)`, which makes one
//! `#[test]` per function.
//!
//! Every test declares the buffers its operations name before the backend,
//! or keeps a later one alive until that operation's completion has been
//! returned, and drains the backend before dropping it (contract 8).
//!
//! A test that a later extension relaxes says so in a `Relaxed when:` line.
//! The extension changes that test (or runs it only when `caps()` lacks the
//! extension) and adds its own.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::{
    Caps, Completion, CompletionBackend, F_EOF, F_MORE, F_NOTIF, F_PROGRESS, F_WAITED, Limits, Op,
    Wake,
};

/// What the peer of a stream socket sees once it has read every byte sent
/// to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerState {
    /// The connection is open and nothing more is waiting.
    Open,
    /// A read returned 0: the backend's side sent its FIN.
    Eof,
    /// A read failed with `ECONNRESET`.
    Reset,
}

/// Sets up one backend and plays the peer of each socket registered with it.
///
/// The `peer_*` methods call no `CompletionBackend` method on `b`.
pub(crate) trait Harness {
    type B: CompletionBackend;
    /// The far end of a registered socket.
    type Peer;

    /// The limits `setup` passes. At least 8 descriptors and 8 operations.
    fn limits(&self) -> Limits;
    fn setup(&mut self) -> Self::B;
    /// A connected stream socket registered with `b`, and its peer.
    fn stream(&mut self, b: &mut Self::B) -> (Fd<Self>, Self::Peer);
    /// An unconnected stream socket registered with `b`, and the address of
    /// a listener the harness owns, for [`Op::Connect`].
    fn unconnected(&mut self, b: &mut Self::B) -> (Fd<Self>, libc::sockaddr_storage, u32);
    /// The peer of `fd` after its `Connect` to the listener has completed.
    fn accept(&mut self, b: &mut Self::B, fd: Fd<Self>) -> Self::Peer;
    /// An unconnected stream socket registered with `b`, and an address
    /// whose `Connect` is refused. On loopback, hold the client end of an
    /// established connection and connect to its port, as
    /// `refusing_port` in `ringline/tests/common/mod.rs` does.
    fn refusing(&mut self, b: &mut Self::B) -> (Fd<Self>, libc::sockaddr_storage, u32);
    /// A datagram socket registered with `b`, its peer, and the peer's
    /// address for `try_send_to`.
    fn datagram(&mut self, b: &mut Self::B) -> (Fd<Self>, Self::Peer, SocketAddr);
    /// The peer sends `data`; it may block until `data` is accepted.
    fn peer_write(&mut self, b: &mut Self::B, p: &mut Self::Peer, data: &[u8]);
    /// The peer sends its FIN (`shutdown(SHUT_WR)`, so unread data does not
    /// turn it into a reset).
    fn peer_close(&mut self, b: &mut Self::B, p: &mut Self::Peer);
    /// The peer resets the connection (`SO_LINGER` 0, then close).
    fn peer_reset(&mut self, b: &mut Self::B, p: &mut Self::Peer);
    /// Append what the peer has received so far to `out`, without blocking,
    /// and report what it saw after the last byte.
    fn peer_read(&mut self, b: &mut Self::B, p: &mut Self::Peer, out: &mut Vec<u8>) -> PeerState;
    fn peer_send_datagram(&mut self, b: &mut Self::B, p: &mut Self::Peer, data: &[u8]);
    /// The next datagram the peer has received, without blocking.
    fn peer_recv_datagram(&mut self, b: &mut Self::B, p: &mut Self::Peer) -> Option<Vec<u8>>;
    /// A length that a `Send` on a socket from `stream` cannot complete
    /// while its peer reads nothing: more than the socket's send buffer and
    /// the peer's receive buffer hold together.
    fn unsendable_len(&self) -> usize;
    /// A connected stream socket registered with `b` whose send buffer is
    /// full, and its peer, which has read nothing. For a kernel socket:
    /// before registering it, write to it, non-blocking, in large writes and
    /// then single bytes until `EAGAIN`, and repeat 200 ms later until a
    /// round writes nothing, as [`fill_send_buffer`] does (contract 6
    /// covers registered descriptors only).
    fn full_stream(&mut self, b: &mut Self::B) -> (Fd<Self>, Self::Peer);
}

type Fd<H> = <<H as Harness>::B as CompletionBackend>::Fd;

/// Fill the send buffer of the stream socket `fd`, which must be
/// non-blocking, and return the bytes written. On Hermit the send passes no
/// flags: libc defines no `MSG_DONTWAIT` there, and Ringkern's `send`
/// ignores its flags, so only the socket's non-blocking mode keeps it from
/// blocking. Each round writes 4096-byte chunks and then single bytes until
/// `EAGAIN`: macOS refuses a write when the free space is smaller than both
/// the write and `SO_SNDLOWAT`, so single bytes take what the chunks leave.
/// Rounds repeat 200 ms apart until one writes nothing. The socket stays
/// full only for a while: on macOS loopback a 4-byte send succeeded again
/// about 4.7 s after the fill.
#[cfg_attr(has_io_uring, allow(dead_code))]
pub(crate) fn fill_send_buffer(fd: std::os::fd::RawFd) -> usize {
    let mut filled = 0;
    loop {
        let mut round = 0;
        for len in [4096, 1] {
            let chunk = [b'f'; 4096];
            loop {
                // SAFETY: `chunk` is valid for `len <= 4096` bytes.
                let n = unsafe { libc::send(fd, chunk.as_ptr().cast(), len, SEND_FLAGS) };
                if n <= 0 {
                    break;
                }
                round += n as usize;
            }
        }
        if round == 0 {
            return filled;
        }
        filled += round;
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[cfg(not(target_os = "hermit"))]
const SEND_FLAGS: libc::c_int = libc::MSG_DONTWAIT;
#[cfg(target_os = "hermit")]
const SEND_FLAGS: libc::c_int = 0;

/// How long a test waits for a completion before failing.
const DEADLINE: Duration = Duration::from_secs(10);
/// A bound well under `DEADLINE` for a wait that should end early.
const PROMPT: Duration = Duration::from_secs(5);
/// How long a test watches for something that should not happen.
const QUIET: Duration = Duration::from_millis(50);

/// Expand `$mac!($($args)* name, name, ...,)` with the name of every
/// contract function. `contract_tests!` and [`all`] both take their names
/// from here, so a function added to this list is a `#[test]` for every
/// harness that runs `contract_tests!` and an entry of [`all`].
macro_rules! with_contract_names {
    ($mac:ident!($($args:tt)*)) => {
        $mac!($($args)*
            each_operation_completes_once,
            recv_fills_the_submitted_buffer,
            send_is_never_short,
            send_reports_progress_before_waiting_for_room,
            sends_are_attempted_in_the_next_wait,
            a_send_on_a_full_socket_reports_progress_zero,
            close_completes_after_cancelling_pending_operations,
            close_sends_a_fin_after_sent_bytes,
            close_with_reset_resets_the_peer,
            shutdown_write_sends_a_fin_after_earlier_bytes,
            hangup_reports_bytes_with_1_or_waits_for_the_fin,
            recv_after_a_hangup_with_1_returns_the_bytes,
            recv_reports_a_peer_reset,
            hangup_completes_with_0_on_a_peer_reset,
            recv_after_a_hangup_on_a_peer_reset_reports_the_reset,
            read_closed_waits_behind_bytes_for_the_fin,
            read_closed_completes_on_a_peer_reset,
            read_closed_is_cancelled_by_close,
            connect_reaches_a_listener,
            connect_reports_a_refusal,
            completions_may_arrive_in_any_order,
            drain_leaves_nothing_outstanding_or_touched,
            submit_never_asks_for_retry_within_limits,
            wake_ends_the_current_or_next_wait,
            a_wake_before_an_arm_ends_the_next_wait,
            wake_after_the_backend_is_dropped_is_harmless,
            wait_returns_at_its_timeout,
            recv_hints_are_optional,
            one_recv_from_at_a_time,
            sock_opt_reads_beside_a_pending_recv,
        );
    };
}

/// Generate one `#[test]` per contract function for a harness expression.
/// The module also gets `NAMES`, the functions in the order of the list.
#[cfg_attr(not(test), allow(unused_macros))]
macro_rules! contract_tests {
    ($name:ident, $harness:expr) => {
        with_contract_names!(contract_tests!(@tests $name, $harness,));
    };
    (@tests $name:ident, $harness:expr, $($test:ident,)*) => {
        mod $name {
            #[allow(unused_imports)]
            use super::*;

            #[allow(dead_code)]
            pub(super) const NAMES: &[&str] = &[$(stringify!($test),)*];

            $(
                #[test]
                fn $test() {
                    $crate::backend::completion_backend::contract::$test(&mut $harness);
                }
            )*
        }
    };
}

/// The contract functions that call [`Harness::datagram`]. A harness for a
/// backend that refuses datagram sockets skips them.
pub(crate) const DATAGRAM_TESTS: &[&str] = &["one_recv_from_at_a_time"];

macro_rules! contract_list {
    ($($test:ident,)*) => {
        /// Every contract function, by name, each as a `fn()` that runs it
        /// on a new `H::default()`. For a backend that cannot run
        /// `contract_tests!`'s `#[test]`s, such as one that runs only inside
        /// a unikernel guest. Includes [`DATAGRAM_TESTS`].
        pub(crate) fn all<H: Harness + Default>() -> Vec<(&'static str, fn())> {
            vec![$((stringify!($test), (|| $test::<H>(&mut H::default())) as fn()),)*]
        }
    };
}

with_contract_names!(contract_list!());

/// A progress completion of a `Send` or `SendV` (contract 4), which leaves
/// the operation in flight.
fn is_progress(c: &Completion) -> bool {
    c.flags & F_PROGRESS != 0
}

/// Final completions for `user_data`: progress completions do not count.
fn count(out: &[Completion], user_data: u64) -> usize {
    out.iter()
        .filter(|c| c.user_data == user_data && !is_progress(c))
        .count()
}

fn has(out: &[Completion], user_data: u64) -> bool {
    count(out, user_data) > 0
}

/// The one final completion for `user_data`, and its position in `out`.
fn find(out: &[Completion], user_data: u64) -> (usize, Completion) {
    assert_eq!(count(out, user_data), 1, "user_data {user_data} in {out:?}");
    let i = out
        .iter()
        .position(|c| c.user_data == user_data && !is_progress(c))
        .unwrap();
    (i, out[i])
}

/// The results of the progress completions for `user_data`, in order.
fn progress(out: &[Completion], user_data: u64) -> Vec<i32> {
    out.iter()
        .filter(|c| c.user_data == user_data && is_progress(c))
        .map(|c| c.result)
        .collect()
}

/// Contract 4 and 5 for the progress completions of the send `user_data`
/// of `len` bytes, whose final completion is in `out`: their results do
/// not decrease, are at least 0 and less than `len`, and come before the
/// final completion.
fn check_progress(out: &[Completion], user_data: u64, len: usize) {
    let (end, _) = find(out, user_data);
    let mut last = 0;
    for (i, c) in out.iter().enumerate() {
        if c.user_data != user_data || !is_progress(c) {
            continue;
        }
        assert!(i < end, "progress after the final completion: {out:?}");
        assert!(
            c.result >= last && (c.result as usize) < len,
            "progress {} after {last}, of {len}",
            c.result
        );
        last = c.result;
    }
}

/// Wait until `done(out)`, calling `pump` after each wait so the peer can
/// make progress.
fn wait_for<H: Harness>(
    h: &mut H,
    b: &mut H::B,
    out: &mut Vec<Completion>,
    mut pump: impl FnMut(&mut H, &mut H::B),
    done: impl Fn(&[Completion]) -> bool,
) {
    let end = Instant::now() + DEADLINE;
    while !done(out) {
        assert!(Instant::now() < end, "timed out; completions: {out:?}");
        b.wait(out, Some(Duration::from_millis(10))).unwrap();
        pump(h, b);
    }
}

/// Give a misbehaving backend the chance to deliver extra completions.
fn settle<B: CompletionBackend>(b: &mut B, out: &mut Vec<Completion>) {
    for _ in 0..3 {
        b.wait(out, Some(Duration::from_millis(20))).unwrap();
    }
}

fn no_pump<H: Harness>(_: &mut H, _: &mut H::B) {}

/// End a test: drain, check nothing is left outstanding, drop the backend.
fn finish<B: CompletionBackend>(mut b: B, out: &mut Vec<Completion>) {
    assert_eq!(b.drain(out, Instant::now() + PROMPT).unwrap(), 0);
}

/// Read from the peer until it sees something other than `Open`.
fn peer_read_to_end<H: Harness>(
    h: &mut H,
    b: &mut H::B,
    p: &mut H::Peer,
    out: &mut Vec<Completion>,
    got: &mut Vec<u8>,
) -> PeerState {
    let end = Instant::now() + DEADLINE;
    loop {
        let state = h.peer_read(b, p, got);
        if state != PeerState::Open {
            return state;
        }
        assert!(Instant::now() < end, "the peer saw no FIN or reset");
        b.wait(out, Some(Duration::from_millis(10))).unwrap();
    }
}

/// Call `wait(Some(timeout))` repeatedly for `QUIET` with nothing ready and
/// return how many calls it took. With `waker`, another thread wakes the
/// backend after twice `QUIET`, which ends a wait that blocks for longer. A
/// backend that blocks as asked needs few calls; one that returns at once
/// needs thousands. Early returns are allowed, so the bound callers assert
/// is loose.
fn waits_during_quiet<B: CompletionBackend>(
    b: &mut B,
    out: &mut Vec<Completion>,
    timeout: Duration,
    waker: Option<B::Waker>,
) -> usize {
    let thread = waker.map(|w| {
        std::thread::spawn(move || {
            std::thread::sleep(2 * QUIET);
            w.wake();
        })
    });
    let t = Instant::now();
    let mut calls = 0;
    while t.elapsed() < QUIET {
        b.wait(out, Some(timeout)).unwrap();
        calls += 1;
    }
    if let Some(thread) = thread {
        thread.join().unwrap();
    }
    calls
}

/// Every operation has exactly one final completion, and no completion
/// arrives for an operation that was not submitted. Only a `Send` or `SendV`
/// has progress completions (contract 4).
///
/// Relaxed when: zero-copy sends (a second completion with `F_NOTIF`) or a
/// multishot datagram receive (one completion per datagram).
pub(crate) fn each_operation_completes_once<H: Harness>(h: &mut H) {
    let mut rbuf = [0u8; 16];
    let msg = *b"hello";
    let mut out = Vec::new();
    let mut b = h.setup();
    let (fd, mut peer) = h.stream(&mut b);
    // SAFETY (every `submit` in this file): the buffers, addresses and
    // iovecs named are declared before the backend, so they outlive it, and
    // each test drains the backend before dropping it; a buffer declared
    // later lives until its operation's completion has been returned.
    unsafe {
        b.submit(
            Op::Recv {
                fd,
                buf: rbuf.as_mut_ptr(),
                len: 16,
            },
            1,
        )
        .unwrap();
        b.submit(
            Op::Send {
                fd,
                buf: msg.as_ptr(),
                len: 5,
            },
            2,
        )
        .unwrap();
    }
    h.peer_write(&mut b, &mut peer, b"ping");
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 1) && has(o, 2));
    unsafe { b.submit(Op::Writable { fd }, 3).unwrap() };
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 3));
    unsafe { b.submit(Op::ShutdownWrite { fd }, 4).unwrap() };
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 4));
    h.peer_close(&mut b, &mut peer);
    unsafe { b.submit(Op::Hangup { fd }, 5).unwrap() };
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 5));
    settle(&mut b, &mut out);
    for ud in 1..=5 {
        find(&out, ud);
    }
    assert_eq!(out.iter().filter(|c| !is_progress(c)).count(), 5, "{out:?}");
    assert!(
        out.iter().all(|c| !is_progress(c) || c.user_data == 2),
        "progress on an operation other than a send: {out:?}"
    );
    check_progress(&out, 2, msg.len());
    assert_eq!(find(&out, 1).1.result, 4);
    assert_eq!(find(&out, 2).1.result, 5);
    assert_eq!(find(&out, 5).1.result, 0);
    finish(b, &mut out);
}

/// A `Recv` writes into the buffer it names and nowhere past its result.
///
/// Relaxed when: a receive with provided buffers, whose completion names a
/// buffer the backend lends instead.
pub(crate) fn recv_fills_the_submitted_buffer<H: Harness>(h: &mut H) {
    let mut buf = [0u8; 64];
    let mut out = Vec::new();
    let mut b = h.setup();
    let (fd, mut peer) = h.stream(&mut b);
    h.peer_write(&mut b, &mut peer, b"abcdef");
    unsafe {
        b.submit(
            Op::Recv {
                fd,
                buf: buf.as_mut_ptr(),
                len: 64,
            },
            1,
        )
        .unwrap()
    };
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 1));
    let n = find(&out, 1).1.result;
    assert!((1..=6).contains(&n), "result {n}");
    assert_eq!(&buf[..n as usize], &b"abcdef"[..n as usize]);
    assert!(buf[n as usize..].iter().all(|&x| x == 0));
    finish(b, &mut out);
}

/// `Send` and `SendV` complete with their full length, and the peer gets
/// every byte in order. Their progress completions, if any, do not decrease and
/// come first (contract 4).
pub(crate) fn send_is_never_short<H: Harness>(h: &mut H) {
    let data: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
    let iov: Vec<libc::iovec> = [0..10, 10..5000, 5000..data.len()]
        .into_iter()
        .map(|r| libc::iovec {
            iov_base: data[r.clone()].as_ptr() as *mut libc::c_void,
            iov_len: r.len(),
        })
        .collect();
    let mut got = Vec::new();
    let mut out = Vec::new();
    let len = data.len() as u32;
    let mut b = h.setup();
    let (fd, mut peer) = h.stream(&mut b);
    unsafe {
        b.submit(
            Op::Send {
                fd,
                buf: data.as_ptr(),
                len,
            },
            1,
        )
        .unwrap()
    };
    let mut pump = |h: &mut H, b: &mut H::B| {
        h.peer_read(b, &mut peer, &mut got);
    };
    wait_for(h, &mut b, &mut out, &mut pump, |o| has(o, 1));
    unsafe {
        b.submit(
            Op::SendV {
                fd,
                iov: iov.as_ptr(),
                iovcnt: 3,
            },
            2,
        )
        .unwrap()
    };
    wait_for(h, &mut b, &mut out, &mut pump, |o| has(o, 2));
    let end = Instant::now() + DEADLINE;
    while got.len() < 2 * data.len() && Instant::now() < end {
        b.wait(&mut out, Some(Duration::from_millis(10))).unwrap();
        h.peer_read(&mut b, &mut peer, &mut got);
    }
    assert_eq!(find(&out, 1).1.result, len as i32);
    assert_eq!(find(&out, 2).1.result, len as i32);
    check_progress(&out, 1, data.len());
    check_progress(&out, 2, data.len());
    assert_eq!(got.len(), 2 * data.len());
    assert!(got[..data.len()] == data[..] && got[data.len()..] == data[..]);
    finish(b, &mut out);
}

/// A `SendV` whose first slice fits in the socket and whose second does
/// not reports at least the first slice's bytes with `F_PROGRESS` while the
/// peer reads nothing. Once the peer reads, it completes with its full
/// length (contract 4). The portable driver settles the first slice's send on
/// that progress completion.
pub(crate) fn send_reports_progress_before_waiting_for_room<H: Harness>(h: &mut H) {
    const SMALL: usize = 10;
    let len = SMALL + h.unsendable_len();
    let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    let iov = [
        libc::iovec {
            iov_base: data.as_ptr() as *mut libc::c_void,
            iov_len: SMALL,
        },
        libc::iovec {
            iov_base: data[SMALL..].as_ptr() as *mut libc::c_void,
            iov_len: len - SMALL,
        },
    ];
    let mut got = Vec::new();
    let mut out = Vec::new();
    let mut b = h.setup();
    let (fd, mut peer) = h.stream(&mut b);
    unsafe {
        b.submit(
            Op::SendV {
                fd,
                iov: iov.as_ptr(),
                iovcnt: 2,
            },
            1,
        )
        .unwrap()
    };
    wait_for(h, &mut b, &mut out, no_pump, |o| {
        has(o, 1) || progress(o, 1).last().is_some_and(|&n| n as usize >= SMALL)
    });
    assert!(
        !has(&out, 1),
        "a send longer than the socket holds completed while the peer read nothing: {out:?}"
    );
    let mut pump = |h: &mut H, b: &mut H::B| {
        h.peer_read(b, &mut peer, &mut got);
    };
    wait_for(h, &mut b, &mut out, &mut pump, |o| has(o, 1));
    let end = Instant::now() + DEADLINE;
    while got.len() < len && Instant::now() < end {
        b.wait(&mut out, Some(Duration::from_millis(10))).unwrap();
        h.peer_read(&mut b, &mut peer, &mut got);
    }
    assert_eq!(find(&out, 1).1.result, len as i32);
    check_progress(&out, 1, len);
    assert!(got == data, "the peer got {} of {len} bytes", got.len());
    finish(b, &mut out);
}

/// Contract 4: a `Send` submitted to a socket whose send buffer is full
/// stops before its first byte, and reports that stop with a progress
/// completion of 0 carrying `F_WAITED`, before its final completion.
pub(crate) fn a_send_on_a_full_socket_reports_progress_zero<H: Harness>(h: &mut H) {
    let mut out = Vec::new();
    let mut b = h.setup();
    let (fd, mut peer) = h.full_stream(&mut b);
    let more = *b"more";
    unsafe {
        b.submit(
            Op::Send {
                fd,
                buf: more.as_ptr(),
                len: more.len() as u32,
            },
            2,
        )
        .unwrap()
    };
    let stopped_at_0 = |o: &[Completion]| {
        o.iter()
            .any(|c| c.user_data == 2 && is_progress(c) && c.result == 0 && c.flags & F_WAITED != 0)
    };
    wait_for(h, &mut b, &mut out, no_pump, |o| {
        has(o, 2) || stopped_at_0(o)
    });
    assert!(!has(&out, 2), "a send to a full socket completed: {out:?}");
    let mut got = Vec::new();
    let mut pump = |h: &mut H, b: &mut H::B| {
        h.peer_read(b, &mut peer, &mut got);
    };
    wait_for(h, &mut b, &mut out, &mut pump, |o| has(o, 2));
    assert_eq!(find(&out, 2).1.result, more.len() as i32);
    check_progress(&out, 2, more.len());
    finish(b, &mut out);
}

/// What contract 7's inference needs of a backend without
/// `Caps::SEND_WAITED`: it attempts each send in the wait that follows its
/// submission. A `Send` that fits in an empty socket completes in one
/// `wait(Some(ZERO))`, without `F_WAITED`, and a `Send` longer than the
/// socket holds is still in flight after it. A backend with the capability
/// may keep the small send in flight, and must set `F_WAITED` on the long
/// one, which waited for room.
pub(crate) fn sends_are_attempted_in_the_next_wait<H: Harness>(h: &mut H) {
    let small = *b"fits";
    let big: Vec<u8> = (0..h.unsendable_len()).map(|i| (i % 251) as u8).collect();
    let mut got = (Vec::new(), Vec::new());
    let mut out = Vec::new();
    let mut b = h.setup();
    let (s0, mut p0) = h.stream(&mut b);
    let (s1, mut p1) = h.stream(&mut b);
    unsafe {
        b.submit(
            Op::Send {
                fd: s0,
                buf: small.as_ptr(),
                len: small.len() as u32,
            },
            1,
        )
        .unwrap();
        b.submit(
            Op::Send {
                fd: s1,
                buf: big.as_ptr(),
                len: big.len() as u32,
            },
            2,
        )
        .unwrap();
    }
    b.wait(&mut out, Some(Duration::ZERO)).unwrap();
    let infers = !b.caps().contains(Caps::SEND_WAITED);
    if infers {
        let (_, c) = find(&out, 1);
        assert_eq!(c.result, small.len() as i32);
        assert_eq!(c.flags & F_WAITED, 0, "{out:?}");
        assert!(!has(&out, 2), "the long send completed: {out:?}");
    }
    // The long send's peer reads nothing until the backend has had at least
    // `QUIET` and 64 waits to fill the socket (a chunked `TestBackend` fills
    // it a chunk per wait), so the send waits for room.
    let t = Instant::now();
    let mut waits = 0;
    while t.elapsed() < QUIET || waits < 64 {
        b.wait(&mut out, Some(Duration::from_millis(1))).unwrap();
        h.peer_read(&mut b, &mut p0, &mut got.0);
        waits += 1;
    }
    assert!(!has(&out, 2), "the long send completed: {out:?}");
    let mut pump = |h: &mut H, b: &mut H::B| {
        h.peer_read(b, &mut p0, &mut got.0);
        h.peer_read(b, &mut p1, &mut got.1);
    };
    wait_for(h, &mut b, &mut out, &mut pump, |o| has(o, 1) && has(o, 2));
    let (_, small_done) = find(&out, 1);
    let (_, big_done) = find(&out, 2);
    assert_eq!(small_done.result, small.len() as i32);
    assert_eq!(
        small_done.flags & F_WAITED,
        0,
        "the small send fits: {out:?}"
    );
    assert_eq!(big_done.result, big.len() as i32);
    if !infers {
        assert_ne!(
            big_done.flags & F_WAITED,
            0,
            "the long send waited: {out:?}"
        );
    }
    check_progress(&out, 2, big.len());
    finish(b, &mut out);
}

/// `Close` completes after the descriptor's pending operations, which
/// complete with `-ECANCELED` (contract 2), with and without `reset`.
pub(crate) fn close_completes_after_cancelling_pending_operations<H: Harness>(h: &mut H) {
    let mut buf = [0u8; 16];
    let mut out = Vec::new();
    let mut b = h.setup();
    let (s0, _peer0) = h.stream(&mut b);
    let (s1, _peer1) = h.stream(&mut b);
    unsafe {
        b.submit(
            Op::Recv {
                fd: s0,
                buf: buf.as_mut_ptr(),
                len: 16,
            },
            1,
        )
        .unwrap();
        b.submit(Op::Hangup { fd: s1 }, 3).unwrap();
    }
    b.poll(&mut out).unwrap();
    assert!(out.is_empty(), "nothing is ready yet: {out:?}");
    unsafe {
        b.submit(
            Op::Close {
                fd: s0,
                reset: false,
            },
            2,
        )
        .unwrap();
        b.submit(
            Op::Close {
                fd: s1,
                reset: true,
            },
            4,
        )
        .unwrap();
    }
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 2) && has(o, 4));
    for (op, close) in [(1, 2), (3, 4)] {
        let (i, c) = find(&out, op);
        let (j, cl) = find(&out, close);
        assert_eq!(c.result, -libc::ECANCELED, "{out:?}");
        assert_eq!(cl.result, 0, "{out:?}");
        assert!(
            i < j,
            "Close completed before its descriptor's operation: {out:?}"
        );
    }
    finish(b, &mut out);
}

/// A graceful `Close` closes the descriptor: the peer receives the bytes
/// sent before it, then end of stream.
pub(crate) fn close_sends_a_fin_after_sent_bytes<H: Harness>(h: &mut H) {
    let msg = *b"goodbye";
    let mut got = Vec::new();
    let mut out = Vec::new();
    let mut b = h.setup();
    let (fd, mut peer) = h.stream(&mut b);
    unsafe {
        b.submit(
            Op::Send {
                fd,
                buf: msg.as_ptr(),
                len: msg.len() as u32,
            },
            1,
        )
        .unwrap()
    };
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 1));
    unsafe { b.submit(Op::Close { fd, reset: false }, 2).unwrap() };
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 2));
    assert_eq!(find(&out, 2).1.result, 0);
    let state = peer_read_to_end(h, &mut b, &mut peer, &mut out, &mut got);
    assert_eq!(state, PeerState::Eof);
    assert_eq!(got, msg);
    finish(b, &mut out);
}

/// `Close` with `reset` resets the connection.
pub(crate) fn close_with_reset_resets_the_peer<H: Harness>(h: &mut H) {
    let mut got = Vec::new();
    let mut out = Vec::new();
    let mut b = h.setup();
    let (fd, mut peer) = h.stream(&mut b);
    unsafe { b.submit(Op::Close { fd, reset: true }, 1).unwrap() };
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 1));
    assert_eq!(find(&out, 1).1.result, 0);
    let state = peer_read_to_end(h, &mut b, &mut peer, &mut out, &mut got);
    assert_eq!(state, PeerState::Reset);
    finish(b, &mut out);
}

/// `ShutdownWrite` sends a FIN after every byte of earlier sends, and the
/// socket still receives.
pub(crate) fn shutdown_write_sends_a_fin_after_earlier_bytes<H: Harness>(h: &mut H) {
    // Small enough to sit in a loopback socket's buffers unread, so the
    // bytes are still in flight when `ShutdownWrite` is submitted.
    let data: Vec<u8> = (0..16 * 1024).map(|i| (i % 253) as u8).collect();
    let mut rbuf = [0u8; 16];
    let mut got = Vec::new();
    let mut out = Vec::new();
    let mut b = h.setup();
    let (fd, mut peer) = h.stream(&mut b);
    unsafe {
        b.submit(
            Op::Send {
                fd,
                buf: data.as_ptr(),
                len: data.len() as u32,
            },
            1,
        )
        .unwrap()
    };
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 1));
    unsafe { b.submit(Op::ShutdownWrite { fd }, 2).unwrap() };
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 2));
    assert_eq!(find(&out, 2).1.result, 0);
    let state = peer_read_to_end(h, &mut b, &mut peer, &mut out, &mut got);
    assert_eq!(state, PeerState::Eof);
    assert!(
        got == data,
        "the peer got {} of {} bytes",
        got.len(),
        data.len()
    );
    h.peer_write(&mut b, &mut peer, b"after");
    unsafe {
        b.submit(
            Op::Recv {
                fd,
                buf: rbuf.as_mut_ptr(),
                len: 16,
            },
            3,
        )
        .unwrap()
    };
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 3));
    let n = find(&out, 3).1.result;
    assert!(n > 0 && rbuf[..n as usize] == b"after"[..n as usize], "{n}");
    finish(b, &mut out);
}

/// With only a `Hangup` armed, bytes from the peer either complete it with
/// 1 or leave it pending. After the peer's FIN it completes with 0, or with
/// 1 for the bytes that are still waiting.
pub(crate) fn hangup_reports_bytes_with_1_or_waits_for_the_fin<H: Harness>(h: &mut H) {
    let mut out = Vec::new();
    let mut b = h.setup();
    let (fd, mut peer) = h.stream(&mut b);
    unsafe { b.submit(Op::Hangup { fd }, 1).unwrap() };
    h.peer_write(&mut b, &mut peer, b"data");
    let t = Instant::now();
    while t.elapsed() < QUIET && !has(&out, 1) {
        b.wait(&mut out, Some(Duration::from_millis(10))).unwrap();
    }
    if has(&out, 1) {
        assert_eq!(find(&out, 1).1.result, 1, "bytes completed Hangup: {out:?}");
    } else {
        h.peer_close(&mut b, &mut peer);
        wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 1));
        let r = find(&out, 1).1.result;
        assert!(r == 0 || r == 1, "{out:?}");
    }
    finish(b, &mut out);
}

/// A `Hangup` that completes with 1 leaves the bytes for the next `Recv`,
/// which returns them, in order.
pub(crate) fn recv_after_a_hangup_with_1_returns_the_bytes<H: Harness>(h: &mut H) {
    let mut buf = [0u8; 16];
    let mut got = Vec::new();
    let mut out = Vec::new();
    let mut b = h.setup();
    let (fd, mut peer) = h.stream(&mut b);
    h.peer_write(&mut b, &mut peer, b"data");
    unsafe { b.submit(Op::Hangup { fd }, 1).unwrap() };
    let t = Instant::now();
    while t.elapsed() < QUIET && !has(&out, 1) {
        b.wait(&mut out, Some(Duration::from_millis(10))).unwrap();
    }
    if !has(&out, 1) {
        // A backend may wait for the FIN behind the bytes.
        h.peer_close(&mut b, &mut peer);
        wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 1));
    }
    assert_eq!(find(&out, 1).1.result, 1, "bytes were waiting: {out:?}");
    let mut ud = 2;
    while got.len() < 4 {
        unsafe {
            b.submit(
                Op::Recv {
                    fd,
                    buf: buf.as_mut_ptr(),
                    len: buf.len() as u32,
                },
                ud,
            )
            .unwrap()
        };
        wait_for(h, &mut b, &mut out, no_pump, |o| has(o, ud));
        let r = find(&out, ud).1.result;
        assert!(r > 0, "the Recv after the Hangup returned {r}: {out:?}");
        got.extend_from_slice(&buf[..r as usize]);
        ud += 1;
    }
    assert_eq!(got, b"data");
    finish(b, &mut out);
}

/// With only a `Hangup` armed, a peer reset completes it with 0.
pub(crate) fn hangup_completes_with_0_on_a_peer_reset<H: Harness>(h: &mut H) {
    let mut out = Vec::new();
    let mut b = h.setup();
    let (fd, mut peer) = h.stream(&mut b);
    unsafe { b.submit(Op::Hangup { fd }, 1).unwrap() };
    b.poll(&mut out).unwrap();
    h.peer_reset(&mut b, &mut peer);
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 1));
    assert_eq!(find(&out, 1).1.result, 0, "{out:?}");
    finish(b, &mut out);
}

/// A `Hangup` that completes on a peer reset leaves the socket's error for
/// the `Recv` after it, which fails with `-ECONNRESET`.
pub(crate) fn recv_after_a_hangup_on_a_peer_reset_reports_the_reset<H: Harness>(h: &mut H) {
    let mut buf = [0u8; 16];
    let mut out = Vec::new();
    let mut b = h.setup();
    let (fd, mut peer) = h.stream(&mut b);
    unsafe { b.submit(Op::Hangup { fd }, 1).unwrap() };
    b.poll(&mut out).unwrap();
    h.peer_reset(&mut b, &mut peer);
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 1));
    assert_eq!(find(&out, 1).1.result, 0, "{out:?}");
    unsafe {
        b.submit(
            Op::Recv {
                fd,
                buf: buf.as_mut_ptr(),
                len: 16,
            },
            2,
        )
        .unwrap()
    };
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 2));
    assert_eq!(find(&out, 2).1.result, -libc::ECONNRESET, "{out:?}");
    finish(b, &mut out);
}

/// With [`Caps::READ_CLOSED`], a `ReadClosed` stays pending while bytes
/// wait unread, completes with 0 at the peer's FIN, beside a pending
/// `Hangup`'s completion, and leaves the bytes for the next `Recv`.
pub(crate) fn read_closed_waits_behind_bytes_for_the_fin<H: Harness>(h: &mut H) {
    let mut buf = [0u8; 16];
    let mut out = Vec::new();
    let mut b = h.setup();
    if !b.caps().contains(Caps::READ_CLOSED) {
        finish(b, &mut out);
        return;
    }
    let (fd, mut peer) = h.stream(&mut b);
    unsafe { b.submit(Op::ReadClosed { fd }, 1).unwrap() };
    h.peer_write(&mut b, &mut peer, b"data");
    let t = Instant::now();
    while t.elapsed() < QUIET {
        b.wait(&mut out, Some(Duration::from_millis(10))).unwrap();
    }
    assert!(!has(&out, 1), "bytes completed ReadClosed: {out:?}");
    h.peer_close(&mut b, &mut peer);
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 1));
    assert_eq!(find(&out, 1).1.result, 0, "{out:?}");
    unsafe {
        b.submit(
            Op::Recv {
                fd,
                buf: buf.as_mut_ptr(),
                len: buf.len() as u32,
            },
            2,
        )
        .unwrap()
    };
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 2));
    let r = find(&out, 2).1.result;
    assert!(
        r > 0 && buf[..r as usize] == b"data"[..r as usize],
        "{out:?}"
    );
    finish(b, &mut out);
}

/// With [`Caps::READ_CLOSED`], a peer reset completes a `ReadClosed` with
/// 0, and the `Recv` after it reports the reset.
pub(crate) fn read_closed_completes_on_a_peer_reset<H: Harness>(h: &mut H) {
    let mut buf = [0u8; 16];
    let mut out = Vec::new();
    let mut b = h.setup();
    if !b.caps().contains(Caps::READ_CLOSED) {
        finish(b, &mut out);
        return;
    }
    let (fd, mut peer) = h.stream(&mut b);
    unsafe { b.submit(Op::ReadClosed { fd }, 1).unwrap() };
    b.poll(&mut out).unwrap();
    assert!(!has(&out, 1), "{out:?}");
    h.peer_reset(&mut b, &mut peer);
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 1));
    assert_eq!(find(&out, 1).1.result, 0, "{out:?}");
    unsafe {
        b.submit(
            Op::Recv {
                fd,
                buf: buf.as_mut_ptr(),
                len: 16,
            },
            2,
        )
        .unwrap()
    };
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 2));
    assert_eq!(find(&out, 2).1.result, -libc::ECONNRESET, "{out:?}");
    finish(b, &mut out);
}

/// With [`Caps::READ_CLOSED`], a `Close` completes a pending `ReadClosed`
/// with `-ECANCELED` before its own completion (contract 2).
pub(crate) fn read_closed_is_cancelled_by_close<H: Harness>(h: &mut H) {
    let mut out = Vec::new();
    let mut b = h.setup();
    if !b.caps().contains(Caps::READ_CLOSED) {
        finish(b, &mut out);
        return;
    }
    let (fd, _peer) = h.stream(&mut b);
    unsafe { b.submit(Op::ReadClosed { fd }, 1).unwrap() };
    b.poll(&mut out).unwrap();
    unsafe { b.submit(Op::Close { fd, reset: false }, 2).unwrap() };
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 2));
    assert_eq!(find(&out, 1).1.result, -libc::ECANCELED, "{out:?}");
    assert!(find(&out, 1).0 < find(&out, 2).0, "{out:?}");
    finish(b, &mut out);
}

/// A `Recv` fails with `-ECONNRESET` when the peer resets the connection.
pub(crate) fn recv_reports_a_peer_reset<H: Harness>(h: &mut H) {
    let mut buf = [0u8; 16];
    let mut out = Vec::new();
    let mut b = h.setup();
    let (fd, mut peer) = h.stream(&mut b);
    unsafe {
        b.submit(
            Op::Recv {
                fd,
                buf: buf.as_mut_ptr(),
                len: 16,
            },
            1,
        )
        .unwrap()
    };
    b.poll(&mut out).unwrap();
    h.peer_reset(&mut b, &mut peer);
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 1));
    assert_eq!(find(&out, 1).1.result, -libc::ECONNRESET, "{out:?}");
    finish(b, &mut out);
}

/// `Connect` on an unconnected socket completes with 0, after which the
/// socket carries bytes to the accepted peer.
pub(crate) fn connect_reaches_a_listener<H: Harness>(h: &mut H) {
    let msg = *b"hi";
    let mut got = Vec::new();
    let mut out = Vec::new();
    let mut b = h.setup();
    let (fd, addr, addr_len) = h.unconnected(&mut b);
    unsafe {
        b.submit(
            Op::Connect {
                fd,
                addr: &addr,
                addr_len,
            },
            1,
        )
        .unwrap()
    };
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 1));
    assert_eq!(find(&out, 1).1.result, 0, "{out:?}");
    let mut peer = h.accept(&mut b, fd);
    unsafe {
        b.submit(
            Op::Send {
                fd,
                buf: msg.as_ptr(),
                len: 2,
            },
            2,
        )
        .unwrap()
    };
    let mut pump = |h: &mut H, b: &mut H::B| {
        h.peer_read(b, &mut peer, &mut got);
    };
    wait_for(h, &mut b, &mut out, &mut pump, |o| has(o, 2));
    let end = Instant::now() + DEADLINE;
    while got.len() < 2 && Instant::now() < end {
        b.wait(&mut out, Some(Duration::from_millis(10))).unwrap();
        h.peer_read(&mut b, &mut peer, &mut got);
    }
    assert_eq!(got, msg);
    finish(b, &mut out);
}

/// `Connect` to an address that refuses completes with `-ECONNREFUSED`.
pub(crate) fn connect_reports_a_refusal<H: Harness>(h: &mut H) {
    let mut out = Vec::new();
    let mut b = h.setup();
    let (fd, addr, addr_len) = h.refusing(&mut b);
    unsafe {
        b.submit(
            Op::Connect {
                fd,
                addr: &addr,
                addr_len,
            },
            1,
        )
        .unwrap()
    };
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 1));
    assert_eq!(find(&out, 1).1.result, -libc::ECONNREFUSED, "{out:?}");
    finish(b, &mut out);
}

/// The suite and a driver must not depend on completion order (contract
/// 5). Each completion's `user_data` matches the buffer it filled.
pub(crate) fn completions_may_arrive_in_any_order<H: Harness>(h: &mut H) {
    let mut bufs = [[0u8; 16]; 8];
    let mut out = Vec::new();
    let mut b = h.setup();
    let mut streams = Vec::new();
    for (i, buf) in bufs.iter_mut().enumerate() {
        let (fd, peer) = h.stream(&mut b);
        unsafe {
            b.submit(
                Op::Recv {
                    fd,
                    buf: buf.as_mut_ptr(),
                    len: 16,
                },
                i as u64,
            )
            .unwrap()
        };
        streams.push(peer);
    }
    b.poll(&mut out).unwrap();
    for (i, peer) in streams.iter_mut().enumerate() {
        h.peer_write(&mut b, peer, &vec![i as u8 + 1; i + 1]);
    }
    wait_for(h, &mut b, &mut out, no_pump, |o| o.len() >= 8);
    for (i, buf) in bufs.iter().enumerate() {
        let n = find(&out, i as u64).1.result as usize;
        assert!(
            n >= 1 && buf[..n].iter().all(|&x| x == i as u8 + 1),
            "{i}: {buf:?}"
        );
    }
    finish(b, &mut out);
}

/// `drain` cancels everything and returns 0 outstanding within `PROMPT`,
/// and no operation writes driver memory afterwards (contract 8). After
/// `drain` the test only writes from the peers, which calls no
/// `CompletionBackend` method, and drops the backend.
pub(crate) fn drain_leaves_nothing_outstanding_or_touched<H: Harness>(h: &mut H) {
    let mut bufs = [[0xAAu8; 16]; 2];
    let mut out = Vec::new();
    let mut b = h.setup();
    let (s0, mut p0) = h.stream(&mut b);
    let (s1, mut p1) = h.stream(&mut b);
    let (s2, _p2) = h.stream(&mut b);
    unsafe {
        b.submit(
            Op::Recv {
                fd: s0,
                buf: bufs[0].as_mut_ptr(),
                len: 16,
            },
            1,
        )
        .unwrap();
        b.submit(
            Op::Recv {
                fd: s1,
                buf: bufs[1].as_mut_ptr(),
                len: 16,
            },
            2,
        )
        .unwrap();
        b.submit(Op::Hangup { fd: s2 }, 3).unwrap();
    }
    b.poll(&mut out).unwrap();
    let outstanding = b.drain(&mut out, Instant::now() + PROMPT).unwrap();
    assert_eq!(outstanding, 0);
    for ud in 1..=3 {
        assert_eq!(find(&out, ud).1.result, -libc::ECANCELED, "{out:?}");
    }
    assert_eq!(out.len(), 3, "{out:?}");
    h.peer_write(&mut b, &mut p0, b"late");
    h.peer_write(&mut b, &mut p1, b"late");
    // A backend whose kernel keeps a cancelled receive armed would write
    // these bytes into `bufs`. A backend that reads only inside `wait` and
    // `poll` cannot fail this check.
    std::thread::sleep(QUIET);
    drop(b);
    assert!(
        bufs.iter().flatten().all(|&x| x == 0xAA),
        "written after drain: {bufs:?}"
    );
}

/// Within `limits`, `submit` succeeds every time (contract 1).
pub(crate) fn submit_never_asks_for_retry_within_limits<H: Harness>(h: &mut H) {
    let limits = h.limits();
    let n = limits.max_in_flight.min(limits.max_fds);
    let mut bufs = vec![[0u8; 8]; n];
    let mut out = Vec::new();
    let mut b = h.setup();
    // A dropped peer would complete its receive, so the peers stay open.
    let mut peers = Vec::new();
    for (i, buf) in bufs.iter_mut().enumerate() {
        let (fd, peer) = h.stream(&mut b);
        peers.push(peer);
        let r = unsafe {
            b.submit(
                Op::Recv {
                    fd,
                    buf: buf.as_mut_ptr(),
                    len: 8,
                },
                i as u64,
            )
        };
        assert!(r.is_ok(), "submit {i} of {n} failed: {r:?}");
    }
    b.poll(&mut out).unwrap();
    assert!(out.is_empty(), "{out:?}");
    finish(b, &mut out);
    assert_eq!(out.len(), n);
}

/// A wake before `wait` ends that wait, and so does a wake from another
/// thread during it. A wake ends one wait: the waits after it block again.
pub(crate) fn wake_ends_the_current_or_next_wait<H: Harness>(h: &mut H) {
    let mut out = Vec::new();
    let mut b = h.setup();
    let w = b.waker();
    w.wake();
    let t = Instant::now();
    b.wait(&mut out, Some(DEADLINE)).unwrap();
    assert!(t.elapsed() < PROMPT, "an earlier wake did not end the wait");
    let calls = waits_during_quiet(&mut b, &mut out, DEADLINE, Some(w.clone()));
    assert!(
        calls <= 5,
        "{calls} waits in {QUIET:?} after a consumed wake"
    );
    let w2 = w.clone();
    let thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        w2.wake();
    });
    let t = Instant::now();
    b.wait(&mut out, Some(DEADLINE)).unwrap();
    assert!(
        t.elapsed() < PROMPT,
        "a wake from another thread did not end the wait"
    );
    thread.join().unwrap();
    let calls = waits_during_quiet(&mut b, &mut out, DEADLINE, Some(w.clone()));
    assert!(
        calls <= 5,
        "{calls} waits in {QUIET:?} after a consumed wake"
    );
    assert!(out.is_empty(), "{out:?}");
    finish(b, &mut out);
}

/// A wake made from another thread between waits ends the next wait even
/// when that wait first starts an operation submitted after the wake. Under
/// mio's poll selector, registering a descriptor drains the selector's
/// notify descriptor, which a wake also writes.
pub(crate) fn a_wake_before_an_arm_ends_the_next_wait<H: Harness>(h: &mut H) {
    let mut out = Vec::new();
    let mut b = h.setup();
    let w = b.waker();
    let (s1, _p1) = h.stream(&mut b);
    // SAFETY: a hangup poll references no caller memory.
    unsafe { b.submit(Op::Hangup { fd: s1 }, 1).unwrap() };
    b.wait(&mut out, Some(QUIET)).unwrap();
    let w2 = w.clone();
    std::thread::spawn(move || w2.wake()).join().unwrap();
    let (s2, _p2) = h.stream(&mut b);
    // SAFETY: as above.
    unsafe { b.submit(Op::Hangup { fd: s2 }, 2).unwrap() };
    let t = Instant::now();
    b.wait(&mut out, Some(DEADLINE)).unwrap();
    assert!(
        t.elapsed() < PROMPT,
        "a wake before the wait that starts an operation did not end it"
    );
    assert!(out.is_empty(), "{out:?}");
    finish(b, &mut out);
}

/// A waker outlives its backend.
pub(crate) fn wake_after_the_backend_is_dropped_is_harmless<H: Harness>(h: &mut H) {
    let mut out = Vec::new();
    let b = h.setup();
    let w = b.waker();
    finish(b, &mut out);
    w.wake();
    std::thread::spawn(move || w.wake()).join().unwrap();
}

/// With nothing ready, `wait` returns by its timeout with no completions,
/// and blocks for about that long.
pub(crate) fn wait_returns_at_its_timeout<H: Harness>(h: &mut H) {
    let mut buf = [0u8; 8];
    let mut out = Vec::new();
    let mut b = h.setup();
    let (fd, _peer) = h.stream(&mut b);
    unsafe {
        b.submit(
            Op::Recv {
                fd,
                buf: buf.as_mut_ptr(),
                len: 8,
            },
            1,
        )
        .unwrap()
    };
    let t = Instant::now();
    b.wait(&mut out, Some(Duration::from_millis(50))).unwrap();
    assert!(t.elapsed() < PROMPT);
    // About 5 calls with a 10 ms timeout; thousands if the timeout is
    // ignored and `wait` returns at once.
    let calls = waits_during_quiet(&mut b, &mut out, Duration::from_millis(10), None);
    assert!(calls <= 25, "{calls} waits of 10 ms in {QUIET:?}");
    assert!(out.is_empty(), "{out:?}");
    finish(b, &mut out);
}

/// On a `Recv`, `F_MORE` and `F_EOF` appear only when `caps()` reports
/// them, `F_NOTIF`, `F_WAITED` and `F_PROGRESS` never, and the end of stream
/// is the `Recv` that returns 0 (contract 7).
pub(crate) fn recv_hints_are_optional<H: Harness>(h: &mut H) {
    let mut got = Vec::new();
    let mut out = Vec::new();
    let mut b = h.setup();
    let (fd, mut peer) = h.stream(&mut b);
    let allowed = if b.caps().contains(Caps::RECV_HINTS) {
        F_MORE | F_EOF
    } else {
        0
    };
    h.peer_write(&mut b, &mut peer, b"abc");
    h.peer_close(&mut b, &mut peer);
    for ud in 0..16u64 {
        let mut buf = [0u8; 2];
        unsafe {
            b.submit(
                Op::Recv {
                    fd,
                    buf: buf.as_mut_ptr(),
                    len: 2,
                },
                ud,
            )
            .unwrap()
        };
        wait_for(h, &mut b, &mut out, no_pump, |o| has(o, ud));
        let c = find(&out, ud).1;
        assert_eq!(
            c.flags & !allowed,
            0,
            "flags {:#x} with caps {:?}",
            c.flags,
            b.caps()
        );
        assert_eq!(c.flags & (F_NOTIF | F_WAITED | F_PROGRESS), 0);
        assert!(progress(&out, ud).is_empty(), "{out:?}");
        assert!(c.result >= 0, "{c:?}");
        if c.result == 0 {
            assert_eq!(got, b"abc");
            finish(b, &mut out);
            return;
        }
        got.extend_from_slice(&buf[..c.result as usize]);
    }
    panic!("no Recv returned 0 after the peer's FIN; got {got:?}");
}

/// One `RecvFrom` receives one datagram and its source; `try_send_to`
/// sends one.
///
/// Relaxed when: a multishot datagram receive, with more than one
/// datagram operation in flight on the socket.
pub(crate) fn one_recv_from_at_a_time<H: Harness>(h: &mut H) {
    let mut out = Vec::new();
    let mut b = h.setup();
    let (fd, mut peer, peer_addr) = h.datagram(&mut b);
    h.peer_send_datagram(&mut b, &mut peer, b"one");
    h.peer_send_datagram(&mut b, &mut peer, b"two");
    for (ud, want) in [(1u64, &b"one"[..]), (2, &b"two"[..])] {
        let mut buf = [0u8; 64];
        // SAFETY: sockaddr_storage is plain data.
        let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut segment = u16::MAX;
        unsafe {
            let op = Op::RecvFrom {
                fd,
                buf: buf.as_mut_ptr(),
                len: 64,
                addr: &mut addr,
                segment: &mut segment,
            };
            b.submit(op, ud).unwrap();
        }
        wait_for(h, &mut b, &mut out, no_pump, |o| has(o, ud));
        let n = find(&out, ud).1.result;
        assert_eq!(&buf[..n.max(0) as usize], want);
        assert_ne!(addr.ss_family, 0, "RecvFrom wrote no source address");
        assert_eq!(
            segment, 0,
            "a datagram that was not coalesced has no segment size"
        );
    }
    assert_eq!(b.try_send_to(fd, b"back", &peer_addr, false).unwrap(), 4);
    let end = Instant::now() + DEADLINE;
    loop {
        if let Some(d) = h.peer_recv_datagram(&mut b, &mut peer) {
            assert_eq!(d, b"back");
            break;
        }
        assert!(Instant::now() < end, "the peer never received the datagram");
        b.wait(&mut out, Some(Duration::from_millis(10))).unwrap();
    }
    finish(b, &mut out);
}

/// `SockOpt` reads `SO_SNDBUF` on a stream as a positive value while a
/// `Recv` is pending on it, and leaves the `Recv` pending: it is on
/// neither side of contract 3.
pub(crate) fn sock_opt_reads_beside_a_pending_recv<H: Harness>(h: &mut H) {
    let mut out = Vec::new();
    let mut buf = [0u8; 16];
    let mut b = h.setup();
    let (fd, mut peer) = h.stream(&mut b);
    // SAFETY: `buf` outlives the backend's use of it (drained in `finish`).
    unsafe {
        let op = Op::Recv {
            fd,
            buf: buf.as_mut_ptr(),
            len: 16,
        };
        b.submit(op, 1).unwrap();
        let op = Op::SockOpt {
            fd,
            level: libc::SOL_SOCKET,
            name: libc::SO_SNDBUF,
        };
        b.submit(op, 2).unwrap();
    }
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 2));
    let c = find(&out, 2).1;
    assert!(c.result > 0, "SO_SNDBUF read as {c:?}");
    assert_eq!(c.flags, 0, "{c:?}");
    settle(&mut b, &mut out);
    assert!(
        !has(&out, 1),
        "the Recv completed with nothing sent: {out:?}"
    );
    h.peer_write(&mut b, &mut peer, b"hi");
    wait_for(h, &mut b, &mut out, no_pump, |o| has(o, 1));
    assert_eq!(find(&out, 1).1.result, 2);
    assert_eq!(&buf[..2], b"hi");
    finish(b, &mut out);
}

// The harness for `TestBackend`, and `any_fd`, use Unix-domain sockets, which
// Hermit does not have; they serve only `test_backend.rs`'s tests.
#[cfg(test)]
pub(crate) use test_harness::{DATAGRAM_CALLED, TestHarness, any_fd};

#[cfg(test)]
mod test_harness {
    use std::net::SocketAddr;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixDatagram, UnixStream};
    use std::time::Instant;

    use super::super::FdKind;
    use super::super::test_backend::{TestBackend, TestFd, TestOptions};
    use super::{
        Completion, CompletionBackend, DEADLINE, Harness, Limits, Op, PeerState, is_progress,
    };

    /// A descriptor for a backend that never uses it.
    pub(crate) fn any_fd() -> OwnedFd {
        UnixStream::pair().unwrap().0.into()
    }

    thread_local! {
        /// Set by [`TestHarness`]'s `datagram`, so a test can tell which
        /// contract functions call it.
        pub(crate) static DATAGRAM_CALLED: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
    }

    /// Runs the suite on [`TestBackend`] with the given options.
    pub(crate) struct TestHarness {
        opts: TestOptions,
    }

    impl TestHarness {
        pub(crate) fn new(opts: TestOptions) -> TestHarness {
            TestHarness { opts }
        }
    }

    impl Default for TestHarness {
        fn default() -> TestHarness {
            TestHarness::new(TestOptions::default())
        }
    }

    impl Harness for TestHarness {
        type B = TestBackend;
        type Peer = TestFd;

        fn limits(&self) -> Limits {
            Limits {
                max_fds: 64,
                max_in_flight: 64,
                max_file_ops: 0,
            }
        }

        fn setup(&mut self) -> TestBackend {
            TestBackend::new(self.limits(), self.opts)
        }

        fn stream(&mut self, b: &mut TestBackend) -> (TestFd, TestFd) {
            let fd = b.register(any_fd(), FdKind::Stream).unwrap();
            (fd, fd)
        }

        fn unconnected(&mut self, b: &mut TestBackend) -> (TestFd, libc::sockaddr_storage, u32) {
            let fd = b.register(any_fd(), FdKind::Stream).unwrap();
            // SAFETY: sockaddr_storage is plain data.
            let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            addr.ss_family = libc::AF_INET as libc::sa_family_t;
            (fd, addr, std::mem::size_of::<libc::sockaddr_in>() as u32)
        }

        fn accept(&mut self, _b: &mut TestBackend, fd: TestFd) -> TestFd {
            fd
        }

        fn refusing(&mut self, b: &mut TestBackend) -> (TestFd, libc::sockaddr_storage, u32) {
            let (fd, addr, len) = self.unconnected(b);
            b.fail_next(fd, libc::ECONNREFUSED);
            (fd, addr, len)
        }

        fn datagram(&mut self, b: &mut TestBackend) -> (TestFd, TestFd, SocketAddr) {
            DATAGRAM_CALLED.set(true);
            let fd: OwnedFd = UnixDatagram::pair().unwrap().0.into();
            let fd = b.register(fd, FdKind::Datagram).unwrap();
            (fd, fd, SocketAddr::from(([127, 0, 0, 1], 9)))
        }

        fn peer_write(&mut self, b: &mut TestBackend, p: &mut TestFd, data: &[u8]) {
            b.peer_write(*p, data);
        }

        fn peer_close(&mut self, b: &mut TestBackend, p: &mut TestFd) {
            b.peer_close(*p);
        }

        fn peer_reset(&mut self, b: &mut TestBackend, p: &mut TestFd) {
            b.peer_reset(*p);
        }

        fn peer_read(
            &mut self,
            b: &mut TestBackend,
            p: &mut TestFd,
            out: &mut Vec<u8>,
        ) -> PeerState {
            out.extend(b.take_sent(*p));
            b.peer_state(*p)
        }

        fn peer_send_datagram(&mut self, b: &mut TestBackend, p: &mut TestFd, data: &[u8]) {
            b.peer_send_datagram(*p, data);
        }

        fn peer_recv_datagram(&mut self, b: &mut TestBackend, p: &mut TestFd) -> Option<Vec<u8>> {
            b.take_sent_datagram(*p)
        }

        fn unsendable_len(&self) -> usize {
            2 * self.opts.send_buffer
        }

        fn full_stream(&mut self, b: &mut TestBackend) -> (TestFd, TestFd) {
            const FILL: u64 = u64::MAX;
            let (fd, peer) = self.stream(b);
            let fill = vec![b'f'; self.opts.send_buffer];
            let mut out = Vec::new();
            // SAFETY: `fill` outlives the send's final completion, awaited below.
            unsafe {
                b.submit(
                    Op::Send {
                        fd,
                        buf: fill.as_ptr(),
                        len: fill.len() as u32,
                    },
                    FILL,
                )
                .unwrap()
            };
            let end = Instant::now() + DEADLINE;
            while !out
                .iter()
                .any(|c: &Completion| c.user_data == FILL && !is_progress(c))
            {
                assert!(Instant::now() < end, "the fill never completed: {out:?}");
                b.poll(&mut out).unwrap();
            }
            (fd, peer)
        }
    }
}
