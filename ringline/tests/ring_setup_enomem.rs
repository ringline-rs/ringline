//! Launch retries a worker's `io_uring_setup(2)` that fails with `ENOMEM`,
//! and no other errno, on both io_uring drivers (#1091).
//!
//! The failures are injected with a seccomp filter that hands each worker
//! ring's setup to a supervisor thread (`SECCOMP_RET_USER_NOTIF`), which
//! answers the first ones with an errno and lets the rest reach the kernel.
//! The filter is installed on a dedicated thread and inherited only by the
//! threads that thread spawns (the workers), so it cannot reach another test
//! in this binary.

#![cfg(any(has_io_uring, uring_engine_only))]
#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, Error, RinglineBuilder};

struct NoopHandler;

impl AsyncEventHandler for NoopHandler {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn create_for_worker(_id: usize) -> Self {
        NoopHandler
    }
}

/// The worker ring's SQ size. The filter matches on it, so the one-entry ring
/// that tests whether the kernel charges rings is not counted.
const SQ_ENTRIES: u32 = 64;

/// Send every `io_uring_setup(SQ_ENTRIES, ..)` made by this thread, and by the
/// threads it spawns from now on, to the returned listener.
fn intercept_ring_setup() -> OwnedFd {
    let stmt = |code: u32, k: u32| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    };
    let skip_unless = |k: u32, jf: u8| libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        jt: 0,
        jf,
        k,
    };
    let load = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
    // The low half of the first argument.
    let arg0 = std::mem::offset_of!(libc::seccomp_data, args)
        + if cfg!(target_endian = "big") { 4 } else { 0 };
    let mut filter = [
        stmt(load, std::mem::offset_of!(libc::seccomp_data, nr) as u32),
        skip_unless(libc::SYS_io_uring_setup as u32, 3),
        stmt(load, arg0 as u32),
        skip_unless(SQ_ENTRIES, 1),
        stmt(libc::BPF_RET | libc::BPF_K, libc::SECCOMP_RET_USER_NOTIF),
        stmt(libc::BPF_RET | libc::BPF_K, libc::SECCOMP_RET_ALLOW),
    ];
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: `prog` and `filter` outlive the calls, and the kernel copies the
    // program. The returned descriptor is new and owned by nothing else.
    unsafe {
        assert_eq!(
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0),
            0,
            "PR_SET_NO_NEW_PRIVS: {}",
            io::Error::last_os_error()
        );
        let fd = libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &prog as *const libc::sock_fprog,
        );
        assert!(
            fd >= 0,
            "seccomp user notification, which this test needs: {}",
            io::Error::last_os_error()
        );
        OwnedFd::from_raw_fd(fd as i32)
    }
}

/// Answer the first `failures` setups with `errno` and pass the rest to the
/// kernel, until `stop`. Returns the number of setups made.
fn supervise(listener: OwnedFd, errno: i32, failures: u32, stop: &AtomicBool) -> u32 {
    let mut setups = 0;
    while !stop.load(Ordering::Acquire) {
        let mut poll = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `poll` outlives the call.
        let ready = unsafe { libc::poll(&mut poll, 1, 20) };
        if ready <= 0 || poll.revents & libc::POLLIN == 0 {
            continue;
        }
        // SAFETY: both structs are plain integers, the kernel requires the
        // first to be zeroed, and both outlive their calls.
        unsafe {
            let mut request: libc::seccomp_notif = std::mem::zeroed();
            assert_eq!(
                libc::ioctl(
                    listener.as_raw_fd(),
                    libc::SECCOMP_IOCTL_NOTIF_RECV,
                    &mut request
                ),
                0,
                "SECCOMP_IOCTL_NOTIF_RECV: {}",
                io::Error::last_os_error()
            );
            setups += 1;
            let mut response: libc::seccomp_notif_resp = std::mem::zeroed();
            response.id = request.id;
            if setups <= failures {
                response.error = -errno;
            } else {
                response.flags = libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32;
            }
            assert_eq!(
                libc::ioctl(
                    listener.as_raw_fd(),
                    libc::SECCOMP_IOCTL_NOTIF_SEND,
                    &mut response
                ),
                0,
                "SECCOMP_IOCTL_NOTIF_SEND: {}",
                io::Error::last_os_error()
            );
        }
    }
    setups
}

struct Outcome {
    result: Result<(), Error>,
    /// Worker ring setups made.
    setups: u32,
    /// How long `launch` took.
    elapsed: Duration,
}

/// Launch one worker whose first `failures` ring setups fail with `errno`,
/// and shut it down if it launched.
fn launch(errno: i32, failures: u32) -> Outcome {
    let stop = Arc::new(AtomicBool::new(false));
    let (listener_tx, listener_rx) = std::sync::mpsc::channel();
    let supervisor = std::thread::spawn({
        let stop = stop.clone();
        move || {
            let listener = listener_rx.recv().expect("listener");
            supervise(listener, errno, failures, &stop)
        }
    });
    let launched = std::thread::spawn(move || {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .sq_entries(SQ_ENTRIES)
            .cq_entries(256)
            .max_connections(16)
            .send_pool(16, 16384)
            .build()
            .expect("valid config");
        listener_tx.send(intercept_ring_setup()).unwrap();
        let start = Instant::now();
        let result = RinglineBuilder::new(config).launch::<NoopHandler>();
        let elapsed = start.elapsed();
        let result = result.map(|(runtime, handles)| {
            runtime.shutdown();
            for h in handles {
                h.join().expect("worker panicked").expect("worker failed");
            }
        });
        (result, elapsed)
    })
    .join();
    stop.store(true, Ordering::Release);
    let setups = supervisor.join().expect("supervisor panicked");
    let (result, elapsed) = launched.expect("launch thread panicked");
    Outcome {
        result,
        setups,
        elapsed,
    }
}

#[test]
fn an_enomem_that_clears_on_a_retry_does_not_fail_launch() {
    for failures in [1, 4] {
        let outcome = launch(libc::ENOMEM, failures);
        outcome
            .result
            .unwrap_or_else(|e| panic!("launch after {failures} ENOMEM: {e}"));
        assert_eq!(outcome.setups, failures + 1);
    }
}

#[test]
fn a_persistent_enomem_fails_launch_after_five_setups() {
    let outcome = launch(libc::ENOMEM, u32::MAX);
    let err = outcome.result.expect_err("launch must fail");
    assert!(matches!(err, Error::RingSetup(_)), "{err:?}");
    let text = err.to_string();
    assert!(
        text.starts_with("ring setup: io_uring_setup(2): "),
        "{text}"
    );
    assert!(text.contains(" (ENOMEM) after 5 attempts. "), "{text}");
    assert_eq!(outcome.setups, 5);
    // The four waits are 150 ms. The upper bound leaves room for a loaded
    // machine.
    assert!(
        (Duration::from_millis(150)..Duration::from_secs(5)).contains(&outcome.elapsed),
        "{:?}",
        outcome.elapsed
    );
}

#[test]
fn another_errno_fails_launch_on_the_first_setup() {
    for (errno, name) in [(libc::EPERM, "EPERM"), (libc::EAGAIN, "EAGAIN")] {
        let outcome = launch(errno, u32::MAX);
        let err = outcome.result.expect_err("launch must fail");
        assert!(matches!(err, Error::RingSetup(_)), "{err:?}");
        let text = err.to_string();
        assert!(text.contains(&format!(" ({name}). ")), "{text}");
        assert!(!text.contains("attempts"), "{text}");
        assert_eq!(outcome.setups, 1, "{name}");
    }
}
