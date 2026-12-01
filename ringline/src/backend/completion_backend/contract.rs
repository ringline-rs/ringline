//! A contract test suite for any [`Backend`].
//!
//! Each `pub(crate) fn` below checks one part of the contract in the module
//! documentation of [`super`], against a backend built by a [`Harness`]. The
//! harness also drives the peer end of each socket, so the same function
//! runs on a scripted backend and on real sockets. A backend runs the suite
//! with `contract_tests!(module_name, harness_expression)`, which makes one
//! `#[test]` per function.
//!
//! A test that a later extension relaxes says so in a `Relaxed when:` line.
//! The extension changes that test (or runs it only when `caps()` lacks the
//! extension) and adds its own.

use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::time::{Duration, Instant};

use super::test_backend::{TestBackend, TestFd, TestOptions};
use super::{Backend, Caps, Completion, F_EOF, F_MORE, F_NOTIF, FdKind, Limits, Op, Wake};

/// Sets up one backend and plays the peer of each socket registered with it.
pub(crate) trait Harness {
    type B: Backend;
    /// The far end of a registered socket.
    type Peer;

    /// The limits `setup` passes. At least 8 descriptors and 8 operations.
    fn limits(&self) -> Limits;
    fn setup(&mut self) -> Self::B;
    /// A connected stream socket registered with `b`, and its peer.
    fn stream(&mut self, b: &mut Self::B) -> (Fd<Self>, Self::Peer);
    /// A datagram socket registered with `b`, its peer, and the peer's
    /// address for `try_send_to`.
    fn datagram(&mut self, b: &mut Self::B) -> (Fd<Self>, Self::Peer, SocketAddr);
    /// The peer sends `data`; it may block until `data` is accepted.
    fn peer_write(&mut self, b: &mut Self::B, p: &mut Self::Peer, data: &[u8]);
    /// The peer sends its FIN.
    fn peer_close(&mut self, b: &mut Self::B, p: &mut Self::Peer);
    /// Append what the peer has received so far to `out`, without blocking.
    fn peer_read(&mut self, b: &mut Self::B, p: &mut Self::Peer, out: &mut Vec<u8>);
    fn peer_send_datagram(&mut self, b: &mut Self::B, p: &mut Self::Peer, data: &[u8]);
    /// The next datagram the peer has received, without blocking.
    fn peer_recv_datagram(&mut self, b: &mut Self::B, p: &mut Self::Peer) -> Option<Vec<u8>>;
}

type Fd<H> = <<H as Harness>::B as Backend>::Fd;

/// How long a test waits for a completion before failing.
const DEADLINE: Duration = Duration::from_secs(10);
/// A bound well under `DEADLINE` for a wait that should end early.
const PROMPT: Duration = Duration::from_secs(5);

/// Generate one `#[test]` per contract function for a harness expression.
macro_rules! contract_tests {
    ($name:ident, $harness:expr) => {
        mod $name {
            #[allow(unused_imports)]
            use super::*;
            use $crate::backend::completion_backend::contract as c;

            #[test]
            fn each_operation_completes_once() {
                c::each_operation_completes_once(&mut $harness);
            }
            #[test]
            fn recv_fills_the_submitted_buffer() {
                c::recv_fills_the_submitted_buffer(&mut $harness);
            }
            #[test]
            fn send_is_never_short() {
                c::send_is_never_short(&mut $harness);
            }
            #[test]
            fn close_completes_after_cancelling_pending_operations() {
                c::close_completes_after_cancelling_pending_operations(&mut $harness);
            }
            #[test]
            fn completions_may_arrive_in_any_order() {
                c::completions_may_arrive_in_any_order(&mut $harness);
            }
            #[test]
            fn drain_leaves_nothing_outstanding_or_touched() {
                c::drain_leaves_nothing_outstanding_or_touched(&mut $harness);
            }
            #[test]
            fn submit_never_asks_for_retry_within_limits() {
                c::submit_never_asks_for_retry_within_limits(&mut $harness);
            }
            #[test]
            fn wake_ends_the_current_or_next_wait() {
                c::wake_ends_the_current_or_next_wait(&mut $harness);
            }
            #[test]
            fn wake_after_the_backend_is_dropped_is_harmless() {
                c::wake_after_the_backend_is_dropped_is_harmless(&mut $harness);
            }
            #[test]
            fn wait_returns_at_its_timeout() {
                c::wait_returns_at_its_timeout(&mut $harness);
            }
            #[test]
            fn recv_hints_are_optional() {
                c::recv_hints_are_optional(&mut $harness);
            }
            #[test]
            fn one_recv_from_at_a_time() {
                c::one_recv_from_at_a_time(&mut $harness);
            }
        }
    };
}

fn count(out: &[Completion], user_data: u64) -> usize {
    out.iter().filter(|c| c.user_data == user_data).count()
}

fn has(out: &[Completion], user_data: u64) -> bool {
    count(out, user_data) > 0
}

/// The one completion for `user_data`, and its position in `out`.
fn find(out: &[Completion], user_data: u64) -> (usize, Completion) {
    assert_eq!(count(out, user_data), 1, "user_data {user_data} in {out:?}");
    let i = out.iter().position(|c| c.user_data == user_data).unwrap();
    (i, out[i])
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
fn settle<B: Backend>(b: &mut B, out: &mut Vec<Completion>) {
    for _ in 0..3 {
        b.wait(out, Some(Duration::from_millis(20))).unwrap();
    }
}

fn no_pump<H: Harness>(_: &mut H, _: &mut H::B) {}

/// Every operation has exactly one completion, and no completion arrives
/// for an operation that was not submitted.
///
/// Relaxed when: zero-copy sends (a second completion with `F_NOTIF`) or a
/// multishot datagram receive (one completion per datagram).
pub(crate) fn each_operation_completes_once<H: Harness>(h: &mut H) {
    let mut b = h.setup();
    let (fd, mut peer) = h.stream(&mut b);
    let mut rbuf = [0u8; 16];
    let msg = *b"hello";
    let mut out = Vec::new();
    // SAFETY (every `submit` in this file): the buffers, addresses and
    // iovecs named outlive the completions the test waits for, or the drain
    // or drop of the backend that ends it.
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
    assert_eq!(out.len(), 5, "{out:?}");
    assert_eq!(find(&out, 1).1.result, 4);
    assert_eq!(find(&out, 2).1.result, 5);
}

/// A `Recv` writes into the buffer it names and nowhere past its result.
///
/// Relaxed when: a receive with provided buffers, whose completion names a
/// buffer the backend lends instead.
pub(crate) fn recv_fills_the_submitted_buffer<H: Harness>(h: &mut H) {
    let mut b = h.setup();
    let (fd, mut peer) = h.stream(&mut b);
    h.peer_write(&mut b, &mut peer, b"abcdef");
    let mut buf = [0u8; 64];
    let mut out = Vec::new();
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
}

/// `Send` and `SendV` complete with their full length, and the peer gets
/// every byte in order (contract 4).
pub(crate) fn send_is_never_short<H: Harness>(h: &mut H) {
    let mut b = h.setup();
    let (fd, mut peer) = h.stream(&mut b);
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
    let mut pump = |h: &mut H, b: &mut H::B| h.peer_read(b, &mut peer, &mut got);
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
    assert_eq!(got.len(), 2 * data.len());
    assert!(got[..data.len()] == data[..] && got[data.len()..] == data[..]);
}

/// `Close` completes after the descriptor's pending operations, which
/// complete with `-ECANCELED` (contract 2), with and without `reset`.
pub(crate) fn close_completes_after_cancelling_pending_operations<H: Harness>(h: &mut H) {
    let mut b = h.setup();
    let mut out = Vec::new();
    let mut buf = [0u8; 16];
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
}

/// The suite and a driver must not depend on completion order (contract
/// 5). Each completion's `user_data` matches the buffer it filled.
pub(crate) fn completions_may_arrive_in_any_order<H: Harness>(h: &mut H) {
    let mut b = h.setup();
    let mut out = Vec::new();
    let mut bufs = [[0u8; 16]; 8];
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
}

/// `drain` cancels everything, returns 0 outstanding for a backend that
/// can cancel synchronously, and nothing is written afterwards (contract
/// 8).
pub(crate) fn drain_leaves_nothing_outstanding_or_touched<H: Harness>(h: &mut H) {
    let mut b = h.setup();
    let mut out = Vec::new();
    let mut bufs = [[0xAAu8; 16]; 2];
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
        find(&out, ud);
    }
    h.peer_write(&mut b, &mut p0, b"late");
    h.peer_write(&mut b, &mut p1, b"late");
    let mut after = Vec::new();
    settle(&mut b, &mut after);
    drop(b);
    assert!(after.is_empty(), "completions after drain: {after:?}");
    assert!(
        bufs.iter().flatten().all(|&x| x == 0xAA),
        "written after drain: {bufs:?}"
    );
}

/// Within `limits`, `submit` succeeds every time (contract 1).
pub(crate) fn submit_never_asks_for_retry_within_limits<H: Harness>(h: &mut H) {
    let mut b = h.setup();
    let limits = h.limits();
    let n = limits.max_in_flight.min(limits.max_fds);
    let mut bufs = vec![[0u8; 8]; n];
    let mut out = Vec::new();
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
    assert_eq!(b.drain(&mut out, Instant::now() + PROMPT).unwrap(), 0);
    assert_eq!(out.len(), n);
}

/// A wake before `wait` ends that wait, and so does a wake from another
/// thread during it.
pub(crate) fn wake_ends_the_current_or_next_wait<H: Harness>(h: &mut H) {
    let mut b = h.setup();
    let mut out = Vec::new();
    let w = b.waker();
    w.wake();
    let t = Instant::now();
    b.wait(&mut out, Some(DEADLINE)).unwrap();
    assert!(t.elapsed() < PROMPT, "an earlier wake did not end the wait");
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
    assert!(out.is_empty(), "{out:?}");
}

/// A waker outlives its backend.
pub(crate) fn wake_after_the_backend_is_dropped_is_harmless<H: Harness>(h: &mut H) {
    let b = h.setup();
    let w = b.waker();
    drop(b);
    w.wake();
    std::thread::spawn(move || w.wake()).join().unwrap();
}

/// With nothing ready, `wait` returns by its timeout with no completions.
pub(crate) fn wait_returns_at_its_timeout<H: Harness>(h: &mut H) {
    let mut b = h.setup();
    let (fd, _peer) = h.stream(&mut b);
    let mut buf = [0u8; 8];
    let mut out = Vec::new();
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
    assert!(out.is_empty(), "{out:?}");
}

/// `F_MORE` and `F_EOF` appear only when `caps()` reports them, `F_NOTIF`
/// never, and the end of stream is the `Recv` that returns 0 (contract 7).
pub(crate) fn recv_hints_are_optional<H: Harness>(h: &mut H) {
    let mut b = h.setup();
    let (fd, mut peer) = h.stream(&mut b);
    let allowed = if b.caps().contains(Caps::RECV_HINTS) {
        F_MORE | F_EOF
    } else {
        0
    };
    h.peer_write(&mut b, &mut peer, b"abc");
    h.peer_close(&mut b, &mut peer);
    let mut got = Vec::new();
    let mut out = Vec::new();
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
        assert_eq!(c.flags & F_NOTIF, 0);
        assert!(c.result >= 0, "{c:?}");
        if c.result == 0 {
            assert_eq!(got, b"abc");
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
    let mut b = h.setup();
    let (fd, mut peer, peer_addr) = h.datagram(&mut b);
    h.peer_send_datagram(&mut b, &mut peer, b"one");
    h.peer_send_datagram(&mut b, &mut peer, b"two");
    let mut out = Vec::new();
    for (ud, want) in [(1u64, &b"one"[..]), (2, &b"two"[..])] {
        let mut buf = [0u8; 64];
        // SAFETY: sockaddr_storage is plain data.
        let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        unsafe {
            let op = Op::RecvFrom {
                fd,
                buf: buf.as_mut_ptr(),
                len: 64,
                addr: &mut addr,
            };
            b.submit(op, ud).unwrap();
        }
        wait_for(h, &mut b, &mut out, no_pump, |o| has(o, ud));
        let n = find(&out, ud).1.result;
        assert_eq!(&buf[..n.max(0) as usize], want);
        assert_ne!(addr.ss_family, 0, "RecvFrom wrote no source address");
    }
    assert_eq!(b.try_send_to(fd, b"back", &peer_addr).unwrap(), 4);
    let end = Instant::now() + DEADLINE;
    loop {
        if let Some(d) = h.peer_recv_datagram(&mut b, &mut peer) {
            assert_eq!(d, b"back");
            break;
        }
        assert!(Instant::now() < end, "the peer never received the datagram");
        b.wait(&mut out, Some(Duration::from_millis(10))).unwrap();
    }
}

/// A descriptor for a backend that never uses it.
pub(crate) fn any_fd() -> OwnedFd {
    UnixStream::pair().unwrap().0.into()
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

impl Harness for TestHarness {
    type B = TestBackend;
    type Peer = TestFd;

    fn limits(&self) -> Limits {
        Limits {
            max_fds: 64,
            max_in_flight: 64,
        }
    }

    fn setup(&mut self) -> TestBackend {
        TestBackend::new(self.limits(), self.opts)
    }

    fn stream(&mut self, b: &mut TestBackend) -> (TestFd, TestFd) {
        let fd = b.register(any_fd(), FdKind::Stream).unwrap();
        (fd, fd)
    }

    fn datagram(&mut self, b: &mut TestBackend) -> (TestFd, TestFd, SocketAddr) {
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

    fn peer_read(&mut self, b: &mut TestBackend, p: &mut TestFd, out: &mut Vec<u8>) {
        if b.is_open(*p) {
            out.extend(b.take_sent(*p));
        }
    }

    fn peer_send_datagram(&mut self, b: &mut TestBackend, p: &mut TestFd, data: &[u8]) {
        b.peer_send_datagram(*p, data);
    }

    fn peer_recv_datagram(&mut self, b: &mut TestBackend, p: &mut TestFd) -> Option<Vec<u8>> {
        b.take_sent_datagram(*p)
    }
}
