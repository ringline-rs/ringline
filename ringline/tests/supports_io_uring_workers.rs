//! `ringline::supports(Capability::IoUringWorkers)` must describe the build it runs
//! in: true on the io_uring driver and on the portable driver on io_uring
//! (`--cfg ringline_uring_backend`), false where the portable driver runs on
//! `MioBackend` (including `force-mio` on Linux) and on Ringkern. When it is
//! true, the test also launches a runtime and sets up an io_uring ring of its
//! own.

use ringline::{Backend, Capability};

#[test]
fn supports_io_uring_matches_the_build() {
    let supported = ringline::supports(Capability::IoUringWorkers);
    eprintln!(
        "backend {}: supports(IoUringWorkers) = {supported}",
        ringline::backend()
    );

    #[cfg(feature = "force-mio")]
    assert!(!supported, "a force-mio build reports IoUringWorkers");

    let expected = match ringline::backend() {
        Backend::IoUring => true,
        #[cfg(uring_engine_only)]
        Backend::PortableIoUring => true,
        _ => false,
    };
    assert_eq!(
        supported, expected,
        "supports(IoUringWorkers) disagrees with the backend"
    );
    assert!(
        cfg!(target_os = "linux") || !supported,
        "IoUringWorkers is reported off Linux"
    );
}

#[cfg(target_os = "linux")]
mod own_ring {
    use std::future::Future;

    use ringline::{AsyncEventHandler, Capability, ConfigBuilder, Connection, RinglineBuilder};

    struct Idle;

    impl AsyncEventHandler for Idle {
        #[allow(clippy::manual_async_fn)]
        fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
            async move {}
        }

        fn create_for_worker(_id: usize) -> Self {
            Idle
        }
    }

    /// With the capability, after a successful launch the process sets up and
    /// uses a ring of its own while the workers run.
    #[test]
    fn supports_io_uring_lets_the_process_run_its_own_ring() {
        if !ringline::supports(Capability::IoUringWorkers) {
            eprintln!("skipped: needs Capability::IoUringWorkers");
            return;
        }
        let cfg = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .sq_entries(64)
            .cq_entries(128)
            .max_connections(16)
            .build()
            .expect("valid config");
        let (shutdown, handles) = RinglineBuilder::new(cfg).launch::<Idle>().expect("launch");

        let mut ring = io_uring::IoUring::new(8).expect("the process's own ring");
        let nop = io_uring::opcode::Nop::new().build().user_data(0x5a);
        // SAFETY: a NOP references no memory.
        unsafe { ring.submission().push(&nop).expect("SQ has room") };
        ring.submit_and_wait(1).expect("submit the NOP");
        let cqe = ring.completion().next().expect("the NOP's completion");
        assert_eq!(cqe.user_data(), 0x5a);
        assert_eq!(cqe.result(), 0);

        shutdown.shutdown();
        for h in handles {
            h.join().unwrap().unwrap();
        }
    }
}
