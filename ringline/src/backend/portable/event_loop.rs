//! The portable driver's event loop: it submits operations to the worker's
//! completion backend (`PortableBackend`) and dispatches their completions.

use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Context;
use std::time::{Duration, Instant};

use super::driver::Driver;
use crate::config::Config;
use crate::connection::{Lifecycle, ReadHalf};
#[cfg(test)]
use crate::driver_ops::DriverOps;
use crate::metrics;
use crate::runtime::handler::AsyncEventHandler;
use crate::runtime::io::{ConnCtx, DriverState, UdpSocket, set_driver_state_guarded};
use crate::runtime::task::Park;
use crate::runtime::waker::{STANDALONE_BIT, conn_waker, standalone_waker};
use crate::runtime::{CURRENT_TASK_ID, Executor};

use crate::backend::completion_backend::{Completion, CompletionBackend, Op};

use super::driver::{
    HeldFsync, InFlightRecv, PendingSend, RecvArm, RecvBuf, SendSide, UD_CANCEL, UD_CLOSE,
    UD_CLOSE_DRAIN, UD_CONNECT, UD_DISK, UD_FILE_CLOSE, UD_HANGUP, UD_READ_CLOSED, UD_RECV,
    UD_SEND, UD_SHUTDOWN, UD_SOCKOPT, UD_UDP_RECV, UD_WRITABLE, decode_user_data, encode_user_data,
};
#[cfg(uring_engine_only)]
use super::driver::{UD_FS_META, UD_NVME, UD_NVME_CLOSE, UD_PIDFD, UD_UDP_SEND};
#[cfg(all(test, uring_engine_only))]
use crate::backend::udp_drain::UDP_RECV_RETRY;
#[cfg(not(uring_engine_only))]
use crate::backend::udp_drain::{DrainAction, UDP_RECV_RETRY, udp_drain_action};

/// Mio-based event loop (one per worker thread).
pub(crate) struct AsyncEventLoop<A: AsyncEventHandler> {
    driver: Driver,
    handler: A,
    executor: Executor,
    /// The iteration's completions, taken from the backend so the handlers
    /// can borrow the driver; kept across iterations for its capacity.
    completions: Vec<Completion>,
    /// The longest a wait lasts (`ConfigBuilder::tick_timeout_us`), so that
    /// `on_tick` runs at least that often; `None` for no tick.
    tick: Option<Duration>,
    /// `ConfigBuilder::loop_diag`.
    loop_diag: bool,
    /// `ConfigBuilder::flush_interval_us` on `UringBackend`, `None` when it
    /// is 0 or the ring uses SQPOLL: while completions are dispatched, the
    /// loop submits queued sends and flushes the backend once this long has
    /// passed since the wait returned (`dispatch_completions`). `None` on
    /// `MioBackend` and `RingkernBackend`, which start operations only in
    /// their wait or poll.
    flush_interval: Option<Duration>,
    /// Completions the last `wait_for_io` handled, for `LoopDiag`.
    wait_completions: usize,
    /// Nanoseconds the last `wait_for_io` spent in the backend's `wait`,
    /// measured only with `loop_diag`.
    wait_ns: u64,
}

/// Per-worker event-loop diagnostics (`ConfigBuilder::loop_diag`), logged at
/// `info` when the worker exits: the iteration mix and the wait and work
/// stall buckets, as the io_uring driver logs them. The wait is the
/// backend's `wait` call; on `MioBackend` that includes the receive and send
/// system calls it makes for ready descriptors.
#[derive(Default)]
struct LoopDiag {
    iters: u64,
    /// Iterations whose task pass found no task ready.
    dead_iters: u64,
    /// Completions the waits returned.
    completions: u64,
    /// Tasks ready at each iteration's task pass.
    tasks: u64,
    /// Waits of at least 1, 5 and 10 ms.
    wait_ge: [u64; 3],
    wait_max_ns: u64,
    /// Iterations whose work, everything but the wait, took at least 1, 5
    /// and 10 ms.
    work_ge: [u64; 3],
    work_max_ns: u64,
}

impl LoopDiag {
    fn record(&mut self, wait_ns: u64, work_ns: u64, completions: usize, tasks: usize) {
        const BUCKETS_NS: [u64; 3] = [1_000_000, 5_000_000, 10_000_000];
        self.iters += 1;
        if tasks == 0 {
            self.dead_iters += 1;
        }
        self.completions += completions as u64;
        self.tasks += tasks as u64;
        for (i, &b) in BUCKETS_NS.iter().enumerate() {
            self.wait_ge[i] += u64::from(wait_ns >= b);
            self.work_ge[i] += u64::from(work_ns >= b);
        }
        self.wait_max_ns = self.wait_max_ns.max(wait_ns);
        self.work_max_ns = self.work_max_ns.max(work_ns);
    }

    /// The `[ringline diag]` and `[ringline stall]` lines.
    fn lines(&self) -> [String; 2] {
        let iters = self.iters.max(1) as f64;
        let dead_pct = 100.0 * self.dead_iters as f64 / iters;
        [
            format!(
                "[ringline diag] iters={} dead={} ({dead_pct:.1}%) \
                 completions_avg={:.2} tasks_avg={:.2}",
                self.iters,
                self.dead_iters,
                self.completions as f64 / iters,
                self.tasks as f64 / iters,
            ),
            format!(
                "[ringline stall] \
                 wait_ge_1ms={} wait_ge_5ms={} wait_ge_10ms={} wait_max={:.1}ms | \
                 work_ge_1ms={} work_ge_5ms={} work_ge_10ms={} work_max={:.1}ms",
                self.wait_ge[0],
                self.wait_ge[1],
                self.wait_ge[2],
                self.wait_max_ns as f64 / 1_000_000.0,
                self.work_ge[0],
                self.work_ge[1],
                self.work_ge[2],
                self.work_max_ns as f64 / 1_000_000.0,
            ),
        ]
    }
}

impl<A: AsyncEventHandler> AsyncEventLoop<A> {
    /// Take this worker's region control messages
    /// (`Runtime::register_region`), which `drain_channels` handles.
    #[cfg(any(
        uring_engine_only,
        all(target_os = "hermit", feature = "ringkern-backend")
    ))]
    pub(crate) fn set_region_rx(&mut self, rx: crate::region_registry::RegionControlRx) {
        self.driver.region_rx = Some(rx);
    }

    /// Report the panics caught in the `Drop` of removed futures.
    fn report_drop_panics(&mut self) {
        for payload in self.executor.take_drop_panics() {
            self.driver.panic_reporter.report("task drop", &*payload);
        }
    }

    /// Drop every task at worker exit and report panics in their `Drop`.
    pub(crate) fn drop_tasks(&mut self) {
        self.executor.drop_tasks();
        // Results delivered after their futures went.
        if let Some(rx) = self.driver.blocking_rx.take() {
            for response in rx.try_iter() {
                self.executor.task_slab.drop_noting_panic(response);
            }
            // Dropping it discards a response sent since the loop above.
            self.executor.task_slab.drop_noting_panic(rx);
        }
        self.report_drop_panics();
    }

    /// Report that this worker stopped for `cause`.
    pub(crate) fn report_worker_exit(&self, worker: usize, cause: &str) {
        self.driver.panic_reporter.report_worker_exit(worker, cause);
    }

    /// Whether this worker stopped on its own `request_shutdown()` while the
    /// runtime ran on, and was taken out of the accept rotation.
    pub(crate) fn stopped_itself(&self) -> bool {
        self.driver.panic_reporter.stopped_itself()
    }

    /// Report that this worker's drain has ended.
    pub(crate) fn report_worker_drained(&self, worker: usize) {
        self.driver.panic_reporter.report_worker_drained(worker);
    }

    /// Wait for the disk-I/O operations in flight, and count out the
    /// connections still open, before the event loop is dropped.
    pub(crate) fn drain_after_failure(&mut self) {
        self.driver.drain_disk_io_at_exit();
        self.driver.count_out_open_connections();
    }

    /// Whether exit left a read or write (`disk_io_borrowing`) running on a
    /// pool thread, on the ring in a `ringline_uring_backend` build, or, with
    /// the `ringkern` feature on Hermit, in Ringkern's completion ring, which
    /// can still use memory the event loop and its tasks own; the caller must then leak the event loop (#856).
    pub(crate) fn memory_in_use_at_exit(&self) -> bool {
        self.driver.disk_io_outstanding
    }

    /// Release what a leaked event loop would otherwise hold for the life of
    /// the process. The name matches the io_uring backend; the mio backend's
    /// Ringkern ring, if any, closes when the driver drops.
    ///
    /// # Safety
    /// No requirement; the signature matches the io_uring backend.
    pub(crate) unsafe fn close_ring(&mut self) {
        // Close the connections queued for this worker, as `Driver::drop`
        // would, so the acceptor sees the worker gone and routes around it.
        drop(self.driver.accept_rx.take());
        // Close this worker's sockets: no task reads or writes them again,
        // and a peer then sees the connection end. Each `Close` cancels the
        // connection's operations and closes its descriptor when the backend
        // runs it, in the `poll` below.
        self.driver.end_close_drains();
        for idx in 0..self.driver.backend_conns.len() {
            if let Some(fd) = std::mem::take(&mut self.driver.backend_conns[idx]).fd {
                let user_data = encode_user_data(UD_CLOSE, idx as u32, 0);
                // SAFETY: the operation names no memory.
                let _ = unsafe {
                    self.driver
                        .backend
                        .submit(Op::Close { fd, reset: false }, user_data)
                };
            }
        }
        self.driver.close_udp_sockets();
        let mut done = Vec::new();
        let _ = self.driver.backend.poll(&mut done);
        #[cfg(uring_engine_only)]
        self.driver.discard_fs_meta_completions(&done);
        // The backend neither drains nor drops: withdraw its share of
        // `RING_PUSH_RETRIES_PENDING` here, as `drain` and `Drop` would.
        #[cfg(uring_engine_only)]
        self.driver.backend.unpublish_push_retries();
        self.executor.wakes.deregister();
        // A pool's threads exit when the last reference to it goes; the
        // blocking, resolver and spawner pools are shared by the workers. A
        // disk-I/O thread still running an operation finishes it first, into
        // memory the leaked loop keeps valid. Dropping the receiver closes an
        // fd that a late open sends.
        self.driver.blocking_pool = None;
        self.driver.resolver = None;
        self.driver.spawner = None;
        self.driver.disk_io_pool = None;
        self.driver.blocking_tx = None;
        self.driver.resolve_tx = None;
        self.driver.spawn_tx = None;
        self.driver.disk_io_tx = None;
        self.driver.disk_io_rx = None;
    }

    /// The first task panic recorded under `TaskPanicPolicy::Shutdown`.
    pub(crate) fn take_task_panic(&mut self) -> Option<crate::JoinError> {
        self.driver.panic_reporter.take()
    }

    /// Create a new mio event loop.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        config: &Config,
        handler: A,
        accept_rx: Option<crate::handoff::Receiver<crate::acceptor::AcceptedConn>>,
        wake_fd: crate::wakeup::WakeFd,
        shutdown_flag: Arc<AtomicBool>,
        resolve_rx: Option<crossbeam_channel::Receiver<crate::resolver::ResolveResponse>>,
        resolve_tx: Option<crossbeam_channel::Sender<crate::resolver::ResolveResponse>>,
        resolver: Option<Arc<crate::resolver::ResolverPool>>,
        spawn_rx: Option<crossbeam_channel::Receiver<crate::spawner::SpawnResponse>>,
        spawn_tx: Option<crossbeam_channel::Sender<crate::spawner::SpawnResponse>>,
        spawner: Option<Arc<crate::spawner::SpawnerPool>>,
        blocking_rx: Option<crossbeam_channel::Receiver<crate::blocking::BlockingResponse>>,
        blocking_tx: Option<crossbeam_channel::Sender<crate::blocking::BlockingResponse>>,
        blocking_pool: Option<Arc<crate::blocking::BlockingPool>>,
    ) -> Result<Self, crate::error::Error> {
        // Create per-worker disk I/O pool and channels if configured.
        // Each worker gets its own pool instance (lightweight — just thread
        // handles) and its own channel pair. This avoids changing the
        // launch_inner / worker_fn signature.
        // Under `uring_engine_only`, `UringBackend` runs all fs and direct I/O
        // operations on the ring (`Caps::FILE_OPS | Caps::FS_META`), so no
        // `rl-disk-*` threads are spawned.
        let (disk_io_rx, disk_io_tx, disk_io_pool) = if !cfg!(uring_engine_only)
            && config.disk_io_threads > 0
            && (config.fs.is_some() || config.direct_io.is_some())
        {
            let pool = Arc::new(crate::disk_io_pool::DiskIoPool::start(
                config.worker_index,
                config.disk_io_threads,
                // `None` only in unit tests, which hold their own `WakeHandle`.
                config
                    .wake_keep_alive
                    .clone()
                    .unwrap_or_else(|| Arc::from(Vec::new())),
                #[cfg(test)]
                config.test_fault.clone(),
            ));
            let (tx, rx) = crossbeam_channel::unbounded::<crate::disk_io_pool::DiskIoResponse>();
            (Some(rx), Some(tx), Some(pool))
        } else {
            (None, None, None)
        };

        let driver = Driver::new(
            config,
            accept_rx,
            wake_fd,
            shutdown_flag,
            resolve_rx,
            resolve_tx,
            resolver,
            spawn_rx,
            spawn_tx,
            spawner,
            blocking_rx,
            blocking_tx,
            blocking_pool,
            disk_io_rx,
            disk_io_tx,
            disk_io_pool,
        )?;

        let mut executor = Executor::new(
            config.max_connections,
            config.standalone_task_capacity,
            crate::runtime::TIMER_SLOTS,
            config.udp_bind.len() as u32,
            config.udp_recv_queue_capacity,
        );
        executor.set_send_admission_order(config.send_admission_order);
        // A waker woken off this thread wakes the worker through its wake handle.
        if let Some(handle) = config
            .wake_keep_alive
            .as_ref()
            .and_then(|handles| handles.get(config.worker_index))
        {
            executor.wakes.set_wake_handle(handle.clone());
        }

        Ok(AsyncEventLoop {
            driver,
            handler,
            executor,
            completions: Vec::with_capacity(1024),
            tick: (config.tick_timeout_us > 0)
                .then(|| Duration::from_micros(config.tick_timeout_us)),
            loop_diag: config.loop_diag,
            flush_interval: flush_interval(config),
            wait_completions: 0,
            wait_ns: 0,
        })
    }

    /// Complete the fallible backend setup known before the runtime is ready.
    ///
    /// `run()` can still return an error after the listener becomes live.
    pub(crate) fn prepare_run(&mut self) -> Result<(), crate::error::Error> {
        Ok(())
    }

    /// Run the mio event loop until shutdown.
    pub(crate) fn run(&mut self) -> Result<(), crate::error::Error> {
        // Spawn UDP handler tasks for each bound UDP socket, and arm each
        // socket's receive.
        for udp_index in 0..self.driver.udp_sockets.len() {
            self.driver.arm_udp_recv(udp_index);
            let udp_socket = UdpSocket::new(udp_index as u32);
            // A panic while building the future is a task panic too.
            let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.handler.on_udp_bind(udp_socket)
            }));
            let future = match built {
                Ok(future) => future,
                Err(payload) => {
                    self.driver
                        .panic_reporter
                        .report("handler on_udp_bind", &*payload);
                    None
                }
            };
            if let Some(future) = future
                && let Some(idx) = self.executor.standalone_slab.spawn(future)
            {
                self.executor.ready_queue.push_back(idx | STANDALONE_BIT);
            }
        }

        // Spawn on_start task (client-only entry point).
        // A panic while building the future is a task panic too.
        let built =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.handler.on_start()));
        let future = match built {
            Ok(future) => future,
            Err(payload) => {
                self.driver
                    .panic_reporter
                    .report("handler on_start", &*payload);
                None
            }
        };
        if let Some(future) = future
            && let Some(idx) = self.executor.standalone_slab.spawn(future)
        {
            self.executor.ready_queue.push_back(idx | STANDALONE_BIT);
        }

        // Event-loop diagnostics are opt-in (`ConfigBuilder::loop_diag`):
        // they cost clock reads around the wait.
        let mut diag = self.loop_diag.then(LoopDiag::default);
        // The next `metrics::send_admission` sample, once a millisecond.
        let mut admission_sample_at = Instant::now();

        loop {
            let iter_start = diag.as_ref().map(|_| Instant::now());
            // 1. Fire expired timers, close TLS connections whose handshake
            // deadline has passed, and arm the UDP receives that are due.
            self.fire_deadlines();

            // 2. Compute poll timeout from nearest timer deadline. Don't
            // block at all while tasks are already runnable (woken after the
            // iteration's last poll of ready tasks: self-wakes it collected,
            // tasks woken from on_tick or by step 8's teardown). Sends queued
            // since the last wait need no zero timeout: `wait_for_io`
            // submits them, and the backend starts them before it blocks.
            // First release what futures dropped by `drain_pending_closes`
            // queued, so an idle worker does not hold it until its next
            // event, and a released timer no longer sets the timeout.
            crate::fs::release_orphans(&mut self.driver, &mut self.executor);
            self.executor.collect_wakeups();
            let timeout = self.poll_timeout_before_wait();

            // 3. and 4. Submit queued sends, wait for completions and for
            // the events of the driver's own sources, and handle them. The
            // sends the completions settled are delivered before step 6
            // polls the tasks that await them.
            self.wait_for_io(timeout)?;
            let wait_ns = self.wait_ns;
            self.arm_deferred_recvs();
            self.deliver_settled_sends();
            let now = Instant::now();
            if now >= admission_sample_at {
                admission_sample_at = now + Duration::from_millis(1);
                self.sample_send_admission();
            }

            // 5. Drain the cross-thread channels. The resolve, spawn and
            //    blocking channels are read only after a wake
            //    (`drain_channels`).
            self.drain_channels();

            // 6. Collect wakeups and poll ready tasks.
            self.executor.collect_wakeups();
            let tasks = self.executor.ready_queue.len();
            self.poll_ready_tasks();
            // Release what futures dropped outside the executor left behind:
            // timer slots, spawns, pidfd waits, connects, blocking and resolve
            // entries, abandoned operations' results, abandoned opens' files,
            // and abandoned reads' and writes' buffers. Futures dropped by
            // `drain_pending_closes` below are released before the next
            // poll for I/O events.
            crate::fs::release_orphans(&mut self.driver, &mut self.executor);

            // 6a. Deliver the sends settled during task polling (an empty
            // send, or one failed at the slot's reuse) and poll the tasks
            // they woke. Queued sends are submitted before the next wait.
            self.drain_send_completions();

            // 6a-bis. A forwarding source held because its sink was backed up
            // (no `Recv` armed on it) is resumed deliberately once the sink's
            // sends completed (step 4): nothing else reports that. What a
            // resumed source queues on its sink is submitted before the next
            // wait.
            self.drain_forward_resumes();
            // On `UringBackend`, a connection whose `forward_recv_buf` sends
            // held its receive at `forward_hold_cap` is resumed the same way
            // once enough slab entries have been released.
            #[cfg(uring_engine_only)]
            self.resume_forward_recvs();

            // 6b. Finish teardown of connections closed during this
            // iteration: executor cleanup (parked futures, waiter flags)
            // before the slot is released for reuse.
            self.finalize_closes();

            // 7. on_tick callback (synchronous). Set the executor's
            // driver_state thread-local so user code that calls
            // `ringline::spawn()` / wakers / `with_state` works from
            // inside the handler.
            {
                let handler = &mut self.handler;
                let driver_ptr = &mut self.driver as *mut Driver;
                let executor_ptr = &mut self.executor as *mut crate::runtime::Executor;
                let mut driver_state = DriverState {
                    driver: unsafe { NonNull::new_unchecked(driver_ptr) },
                    executor: unsafe { NonNull::new_unchecked(executor_ptr) },
                };
                let guard = unsafe { set_driver_state_guarded(&mut driver_state) };
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handler.on_tick();
                }));
                if let Err(payload) = result {
                    // SAFETY: the handler call has ended, so this is the only reference.
                    unsafe {
                        (*driver_ptr)
                            .panic_reporter
                            .report("handler on_tick", &*payload)
                    };
                }
                drop(guard);
            }

            self.report_drop_panics();

            // 8. Deliver the sends settled by on_tick, and finish any closes
            // it triggered.
            self.drain_send_completions();
            self.finalize_closes();

            // 8a. One send-capacity wake per iteration. A copy-pool permit
            // can come back at many points above — a send's completion (4),
            // a `clear_pending_sends` from an accept-time slot reuse (4), a
            // write error (4), a task's own send (6), or `finish_close`
            // inside either `drain_pending_closes` (6b, 8) — and each of
            // those sets `capacity_released` rather than touching the
            // executor.
            //
            // This is the single point that covers all of them, including
            // both `drain_send_completions` call sites: it is the last
            // thing in the iteration, so `free_count()` is the final figure
            // and no release can slip past it into the blocking `poll` at
            // the top of the next iteration. Waking from inside
            // `drain_send_completions` instead would fire twice per
            // iteration and would still leave step 8's teardown releases
            // unsignalled until the next iteration's step 6a — which only
            // runs after a `poll` that may block indefinitely.
            //
            // Nothing is lost by waking late: the iteration's last poll of
            // ready tasks (step 6, or `finalize_closes` at 6b and 8 when a
            // close was pending) has already run, so the head woken here is
            // polled in the next iteration, and step 2 sees a non-empty ready
            // queue and polls with a zero timeout.
            self.wake_capacity_if_released();

            if let (Some(diag), Some(start)) = (diag.as_mut(), iter_start) {
                let work_ns = (start.elapsed().as_nanos() as u64).saturating_sub(wait_ns);
                diag.record(wait_ns, work_ns, self.wait_completions, tasks);
            }

            // 9. Check shutdown.
            if self.driver.shutdown_local || self.driver.shutdown_flag.load(Ordering::Relaxed) {
                if let Some(diag) = &diag {
                    for line in diag.lines() {
                        log::info!("{line}");
                    }
                }
                if self.driver.shutdown_local {
                    let worker = self.driver.worker_index;
                    self.driver.panic_reporter.report_worker_stopped(worker);
                }
                self.send_queued_at_exit();
                self.driver.drain_disk_io_at_exit();
                self.driver.count_out_open_connections();
                return Ok(());
            }
        }
    }

    /// One `metrics::send_admission` sample: the send pool's slots in use
    /// and the connections waiting in the admission FIFO, as the io_uring
    /// driver takes it.
    fn sample_send_admission(&self) {
        use crate::metrics::{SEND_ADMISSION, send_admission as m};
        let pool = &self.driver.send_copy_pool;
        let used = pool.slot_count().saturating_sub(pool.free_count());
        let waiters = self.executor.send_waiters();
        SEND_ADMISSION.increment(m::SAMPLES);
        SEND_ADMISSION.add(m::USED_SUM, used as u64);
        SEND_ADMISSION.add(m::WAITERS_SUM, waiters as u64);
        if waiters > 0 {
            SEND_ADMISSION.increment(m::SAMPLES_WAITING);
        }
    }

    /// At exit, write what the sockets take now of the connections' queued
    /// sends, as io_uring's `run_shutdown` submits each connection's queue
    /// ahead of its `Close`: zero-timeout waits while a connection has a
    /// send to submit or a mid-pass submitted send to reap (whose completion
    /// may leave further queued batches dirty), at most `EXIT_SEND_PASSES` of
    /// them. A send still waiting for room is cancelled when the driver drops,
    /// and its peer reads a truncated stream.
    fn send_queued_at_exit(&mut self) {
        const EXIT_SEND_PASSES: usize = 64;
        for _ in 0..EXIT_SEND_PASSES {
            #[cfg(uring_engine_only)]
            let udp_sends = self.driver.udp_sends_in_flight();
            #[cfg(not(uring_engine_only))]
            let udp_sends = false;
            if self.driver.sends_dirty.is_empty()
                && self.driver.sends_submitted.is_empty()
                && !udp_sends
            {
                break;
            }
            if self.wait_for_io(Some(Duration::ZERO)).is_err() {
                break;
            }
        }
    }

    /// Under `defer_recv_arm`, a wait with no completion pending would block,
    /// so the deferred receives are armed now and the wait submits them.
    /// Otherwise the wait does not block, and they are armed after it.
    /// Returns the wait's timeout: zero while receives stay deferred.
    fn arm_deferred_recvs_before_wait(&mut self, timeout: Option<Duration>) -> Option<Duration> {
        if self.driver.deferred_recv_arms.is_empty() {
            return timeout;
        }
        if timeout != Some(Duration::ZERO) && !self.driver.backend.completion_pending() {
            self.arm_deferred_recvs();
        }
        if self.driver.deferred_recv_arms.is_empty() {
            timeout
        } else {
            Some(Duration::ZERO)
        }
    }

    /// Arm the receives `arm_reader` deferred (`Config::defer_recv_arm`),
    /// newest first, for connections still in the slot they were deferred
    /// in whose reader is still parked, or that are TLS connections reading
    /// to the peer's end with no reader (`Driver::tls_rearms`). An arm that closes the connection
    /// fails and wakes the reader.
    fn arm_deferred_recvs(&mut self) {
        if self.driver.deferred_recv_arms.is_empty() {
            return;
        }
        let mut arms = std::mem::take(&mut self.driver.deferred_recv_arms);
        for &(conn_index, generation, need) in arms.iter().rev() {
            let idx = conn_index as usize;
            if self.driver.connections.generation(conn_index) != generation
                || !self.driver.backend_conns[idx].recv_deferred
            {
                continue;
            }
            // A reader that parked twice arms with its latest `need`; the
            // older entry finds the flag clear.
            self.driver.backend_conns[idx].recv_deferred = false;
            // A TLS connection that has seen the peer's end reads to it with
            // no reader (`tls_rearms`); its `ReadClosed` completion left the
            // arm to this deferred one.
            if !self.executor.recv_waiters[idx] && !self.driver.tls_rearms(conn_index) {
                // `arm_hangups` skipped this connection while its receive
                // was deferred, so queue it again: if nothing else is armed
                // by the next wait, it gets a `Hangup`.
                self.driver.queue_recv_idle(conn_index);
                continue;
            }
            if let Some(err) = self.driver.arm_recv(conn_index, need) {
                self.executor.fail_recv(conn_index, generation, err);
                self.executor.wake_recv(conn_index);
            }
        }
        arms.clear();
        if self.driver.deferred_recv_arms.is_empty() {
            self.driver.deferred_recv_arms = arms;
        }
    }

    /// Step 1 of [`run`](Self::run): fire expired timers, retry due `AF_UNIX`
    /// connects after a full-backlog `EAGAIN`, close TLS connections whose
    /// handshake deadline has passed, arm the UDP receives whose retry time
    /// has come, and close the descriptors whose `CloseDrain` deadline has
    /// passed.
    ///
    /// The clock is read once, and only when one of the connect retries, UDP
    /// retries and close drains holds an entry; with none, an iteration reads
    /// it here only for an armed timer, connect timeout or handshake
    /// deadline.
    fn fire_deadlines(&mut self) {
        self.fire_expired_timers();
        let mut now = None;
        let mut clock = || *now.get_or_insert_with(Instant::now);
        if !self.driver.connect_retries.is_empty() {
            self.retry_connects(clock());
        }
        self.check_handshake_deadlines();
        if self.driver.next_udp_retry().is_some() {
            self.driver.arm_due_udp_recvs(clock());
        }
        if self.driver.next_close_drain_deadline().is_some() {
            self.driver.expire_close_drains(clock());
        }
    }

    /// Steps 3 and 4 of the run loop: submit the send-side operations of
    /// the connections with queued sends, arm a `Hangup` on each backend
    /// connection whose receive side went idle and that no reader armed a
    /// `Recv` on since, wait up to `timeout` for completions and for the
    /// events of the driver's own sources, then handle the events and the
    /// completions, and mark the sends that waited for room.
    fn wait_for_io(&mut self, timeout: Option<Duration>) -> Result<(), crate::error::Error> {
        // Return consumed UDP provided buffers and re-arm any socket that was
        // waiting for one, so the wait below submits the re-arm. Skipped when
        // neither list holds an entry, as on a worker with no UDP socket.
        #[cfg(uring_engine_only)]
        if !self.driver.udp_pending_replenish.is_empty()
            || !self.driver.udp_awaiting_buffers.is_empty()
        {
            self.driver.return_udp_buffers();
        }
        self.driver.submit_dirty_sends();
        self.driver.arm_hangups();
        let mut submitted = std::mem::take(&mut self.driver.sends_submitted);
        let mut completions = std::mem::take(&mut self.completions);
        completions.clear();
        let wait_start = self.loop_diag.then(Instant::now);
        let waited = self.driver.backend.wait(&mut completions, timeout);
        self.wait_ns = wait_start.map_or(0, |t| t.elapsed().as_nanos() as u64);
        if let Err(e) = waited {
            #[cfg(uring_engine_only)]
            self.driver.discard_fs_meta_completions(&completions);
            completions.clear();
            self.completions = completions;
            self.driver.sends_submitted = submitted;
            return Err(crate::error::Error::Io(e));
        }
        #[cfg(test)]
        if let Some(fault) = &self.driver.test_fault
            && let Err(e) = fault.check()
        {
            #[cfg(uring_engine_only)]
            self.driver.discard_fs_meta_completions(&completions);
            completions.clear();
            self.completions = completions;
            self.driver.sends_submitted = submitted;
            return Err(e);
        }

        // The receives completed below are one batch: they share one
        // arrival time, read by the first.
        self.driver.recv_batch.begin();
        self.wait_completions = completions.len();
        #[cfg(uring_engine_only)]
        if !self.driver.udp_sockets.is_empty() {
            self.driver.udp_batch_recv_at = Instant::now();
        }

        let batch_start = self.flush_interval.map(|_| Instant::now());
        self.dispatch_completions(&mut completions, batch_start);
        self.completions = completions;
        self.driver.note_sends_waited(&mut submitted);
        // Keep the allocation, unless a mid-batch flush submitted sends, which
        // the next wait takes.
        if self.driver.sends_submitted.is_empty() {
            self.driver.sends_submitted = submitted;
        }
        Ok(())
    }

    /// Handle `completions` in order. With `flush_interval` set, every 16
    /// completions the loop reads the clock and, once the interval has
    /// passed since `batch_start` (when the wait returned) or since the
    /// last such flush, submits the connections' queued sends and flushes the
    /// backend, so the SQEs pushed while handling a long batch enter the
    /// kernel before the batch ends, as the io_uring driver's
    /// `drain_completions` does.
    fn dispatch_completions(
        &mut self,
        completions: &mut Vec<Completion>,
        batch_start: Option<Instant>,
    ) {
        let (Some(interval), Some(mut last_flush)) = (self.flush_interval, batch_start) else {
            for completion in completions.drain(..) {
                self.handle_completion(completion);
            }
            return;
        };
        for (i, completion) in completions.drain(..).enumerate() {
            self.handle_completion(completion);
            // Check the clock every 16 completions to amortise its cost.
            if i & 0xF == 0xF {
                let now = Instant::now();
                if now.duration_since(last_flush) >= interval {
                    self.driver.submit_dirty_sends();
                    // A refused submit leaves the SQEs queued for the next
                    // flush or wait.
                    let _ = self.driver.backend.flush();
                    last_flush = now;
                }
            }
        }
    }

    /// Send every fsync released by completed writes (#905). Under
    /// `uring_engine_only`, any deferred `Op::Close` is submitted only after
    /// the whole batch so multiple fsyncs released together for the same file
    /// are all submitted before the slot enters closing state.
    fn send_released_fsyncs(&mut self, released: Vec<HeldFsync>) {
        #[cfg(uring_engine_only)]
        let mut orders = Vec::new();
        for held in released {
            #[cfg(uring_engine_only)]
            if let HeldFsync::Backend { order, .. } = &held {
                orders.push(*order);
            }
            self.send_released_fsync(held);
        }
        #[cfg(uring_engine_only)]
        for order in orders {
            if !self.driver.write_orders.has_held(order)
                && let Some(close_fd) = self.driver.deferred_file_closes.remove(&order)
            {
                // SAFETY: `Op::Close` names no memory and runs after every
                // earlier operation on `close_fd` (contract 2).
                let _ = unsafe {
                    self.driver.backend.submit(
                        Op::Close {
                            fd: close_fd,
                            reset: false,
                        },
                        encode_user_data(UD_FILE_CLOSE, 0, 0),
                    )
                };
            }
        }
    }

    /// Send an fsync the completed writes before it released (#905). If the
    /// pool or backend refuses it, complete it with `EIO`, so its future
    /// resolves.
    fn send_released_fsync(&mut self, held: HeldFsync) {
        #[cfg(not(uring_engine_only))]
        let (key, work) = held;
        #[cfg(uring_engine_only)]
        let (key, work) = match held {
            HeldFsync::Pool((key, work)) => (key, work),
            HeldFsync::Backend { key, fd, order: _ } => {
                let slot = match self.driver.disk_slots_free.pop() {
                    Some(slot) => slot,
                    None => {
                        self.driver.disk_slots.push(None);
                        (self.driver.disk_slots.len() - 1) as u32
                    }
                };
                self.driver.disk_slots[slot as usize] = Some((key, fd));
                let ud = encode_user_data(UD_DISK, 0, slot);
                // SAFETY: `Op::Fsync` names no memory.
                if unsafe { self.driver.backend.submit(Op::Fsync { fd }, ud) }.is_err() {
                    self.driver.disk_slots[slot as usize] = None;
                    self.driver.disk_slots_free.push(slot);
                    if let Some(subsystem) = self.driver.disk_io_in_flight.remove(&key) {
                        self.driver.disk_io_counts[subsystem as usize] -= 1;
                    }
                    self.executor.wake_disk_io(key, -libc::EIO);
                }
                return;
            }
        };
        let sent = match (
            self.driver.disk_io_pool.as_ref(),
            self.driver.disk_io_tx.as_ref(),
        ) {
            (Some(pool), Some(tx)) => crate::disk_io_pool::send_request(
                pool,
                tx,
                self.driver.wake_handle,
                &self.driver.disk_io_wake_pending,
                key,
                work,
            )
            .is_ok(),
            _ => false,
        };
        if !sent {
            if let Some(subsystem) = self.driver.disk_io_in_flight.remove(&key) {
                self.driver.disk_io_counts[subsystem as usize] -= 1;
            }
            self.executor.wake_disk_io(key, -libc::EIO);
        }
    }

    /// Install one connection from the accept channel: register it and
    /// spawn its accept task, start its TLS handshake, or close it if the
    /// connection table is full or registration fails.
    fn install_accepted(&mut self, conn: crate::acceptor::AcceptedConn) {
        let crate::acceptor::AcceptedConn {
            fd,
            listener,
            peer: peer_addr,
        } = conn;
        let raw_fd = std::os::fd::IntoRawFd::into_raw_fd(fd);

        let conn_index = match self.driver.connections.allocate() {
            Some(idx) => idx,
            None => {
                metrics::CONNECTIONS.increment(metrics::conn::ACCEPT_TABLE_FULL);
                unsafe {
                    libc::close(raw_fd);
                }
                return;
            }
        };

        // Set peer address.
        if let Some(cs) = self.driver.connections.get_mut(conn_index) {
            cs.peer_addr = Some(peer_addr);
            cs.listener = Some(listener);
        }

        // The backend makes the stream nonblocking and, on Apple targets,
        // sets `SO_NOSIGPIPE` when it registers it.
        let std_stream = unsafe { std::net::TcpStream::from_raw_fd(raw_fd) };
        // `TCP_NODELAY` is already as configured: the socket took it from
        // its listener, or the acceptor thread set it
        // (`acceptor::accepted_nodelay`).
        let idx = conn_index as usize;
        let tls = self
            .driver
            .tls_table
            .as_ref()
            .is_some_and(|t| t.has_server_config_for(Some(listener)));

        // The backend receives on the stream, plaintext or TLS.
        if self
            .driver
            .attach_recv_stream(conn_index, OwnedFd::from(std_stream), tls)
            .is_err()
        {
            metrics::CONNECTIONS.increment(metrics::conn::ACCEPT_REGISTER_FAILED);
            self.driver.connections.release(conn_index);
            return;
        }

        self.driver.accumulators.reset(conn_index);
        self.driver.arrival[idx].clear();
        // Defensive: a freshly allocated slot should have an empty send
        // queue, but if anything survived, its awaited sends must be
        // failed and its permits returned rather than dropped.
        self.driver.clear_pending_sends(idx, || {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection slot reused by a new accept",
            )
        });

        // TLS path: defer accept until the handshake completes
        // (`apply_tls_recv_result`). The receive stays armed until then.
        if tls && let Some(ref mut tls_table) = self.driver.tls_table {
            if tls_table.create(conn_index, Some(listener)).is_err() {
                self.driver.close_connection(conn_index);
            } else {
                let generation = self.driver.connections.generation(conn_index);
                let driver = &mut self.driver;
                driver
                    .handshake_deadlines
                    .arm(conn_index, generation, |i, g| {
                        crate::tls::handshake_deadline::in_progress(&driver.connections, i, g)
                    });
                // A failure closed the connection, which has no reader.
                let _ = self.driver.arm_recv(conn_index, None);
            }
            return;
        }

        // Plaintext path: mark connection as established and spawn accept task.
        if let Some(cs) = self.driver.connections.get_mut(conn_index) {
            cs.established = true;
        }

        metrics::CONNECTIONS.increment(metrics::conn::ACCEPTED);
        metrics::CONNECTIONS_ACTIVE.increment();

        // Spawn async accept task.
        self.spawn_accept_task(conn_index);
    }

    /// Drain the cross-thread channels: accept, region control and disk I/O
    /// on every call, and resolve, spawn and blocking when a wait since the
    /// last call saw the worker's wake (`CompletionBackend::take_woken`), as
    /// the io_uring driver drains them after its wake fd fires.
    ///
    /// The resolve, spawn and blocking pools send a response and then wake
    /// the worker, so a response is in its channel before the wait that
    /// reports its wake returns. The record is taken here, before the
    /// channels are read; only a `wait` sets it, and none runs between the
    /// take and the reads. A response sent after its channel was read has its
    /// wake recorded by a later wait, which ends at once, and the next call
    /// reads it.
    fn drain_channels(&mut self) {
        let woken = self.driver.backend.take_woken();
        // A disk-I/O completion queued from here on wakes the worker again;
        // one queued before is read below. A swap, not a store: if a pool
        // thread's swap comes first in the flag's order, its release
        // synchronizes with this acquire, so the channel read below sees its
        // response; otherwise that thread reads `false` and wakes the worker.
        // The load skips the swap on an iteration with no disk-I/O wake. If it
        // reads `false` while the flag is set, no wait here has returned the
        // wake of the pool thread that set it (the selector event, or an
        // acquire swap of `MioBackend`'s wake flag in `wait`, comes after the
        // set and before the wait's return, and either makes the set visible
        // to this load), so the next wait returns and the next iteration
        // swaps.
        if self.driver.disk_io_wake_pending.load(Ordering::Relaxed) {
            self.driver
                .disk_io_wake_pending
                .swap(false, Ordering::AcqRel);
        }
        // Drain accept channel (server mode).
        loop {
            let item = match self.driver.accept_rx {
                Some(ref rx) => rx.try_recv().ok(),
                None => None,
            };
            let Some(conn) = item else {
                break;
            };
            self.install_accepted(conn);
            // After the install, so `Runtime::stop_accepting` returns only
            // once the connection has a task or is closed.
            if let Some(ref accept) = self.driver.accept_state {
                accept.handled(self.driver.worker_index);
            }
        }

        #[cfg(any(
            uring_engine_only,
            all(target_os = "hermit", feature = "ringkern-backend")
        ))]
        self.driver.drain_region_control();

        if woken {
            self.drain_pool_responses();
        }

        // Drain disk I/O responses.
        let mut released = Vec::new();
        let mut opened_files = Vec::new();
        if let Some(ref rx) = self.driver.disk_io_rx {
            while let Ok(response) = rx.try_recv() {
                // The operation is done: it no longer counts against its
                // subsystem's bound.
                if let Some(subsystem) = self.driver.disk_io_in_flight.remove(&response.key) {
                    self.driver.disk_io_counts[subsystem as usize] -= 1;
                }
                self.driver.disk_io_borrowing.remove(&response.key);
                // A completed write releases the fsyncs held behind it
                // (#905).
                released.extend(self.driver.write_orders.end_write(response.key));
                // Handle open completions: install fd or release slot.
                if let Some((kind, file_index)) = self.driver.pending_fs_opens.remove(&response.key)
                {
                    let (files, fds) = match kind {
                        crate::fs::FileKind::Fs => {
                            (&mut self.driver.fs_files, &mut self.driver.fs_fds)
                        }
                        crate::fs::FileKind::DirectIo => (
                            &mut self.driver.direct_io_files,
                            &mut self.driver.direct_io_fds,
                        ),
                    };
                    if self.executor.take_abandoned_open(response.key) {
                        // Nothing holds a handle to this file: drop the fd, if
                        // the open succeeded, and free the slot.
                        drop(response.opened);
                        if let Some(files) = files {
                            files.release(file_index);
                        }
                        continue;
                    }
                    if let Some(opened) = response.opened {
                        // Success: the fd moves into the kind's fd vector. It
                        // closes when the file is closed and every operation
                        // queued on it has dropped its hold, or when the
                        // worker exits.
                        fds[file_index as usize] = Some(std::sync::Arc::new(opened));
                        // A backend that runs file operations takes a
                        // duplicate for the reads and writes it can run.
                        if self.driver.backend_files
                            && let Some(fd) = fds[file_index as usize].clone()
                        {
                            opened_files.push((kind, file_index, fd));
                        }
                        // Convert to success (0) for the open future.
                        self.executor.wake_disk_io(response.key, 0);
                    } else {
                        // Failure — release the pre-allocated file slot.
                        if let Some(files) = files {
                            files.release(file_index);
                        }
                        self.executor.wake_disk_io(response.key, response.result);
                    }
                    continue;
                }

                // A stat's metadata travels with the result.
                self.executor
                    .wake_disk_io_with(response.key, response.result, response.metadata);
            }
        }
        for (kind, file_index, fd) in opened_files {
            let _ = self.driver.offer_file_to_backend(kind, file_index, &fd);
        }
        self.send_released_fsyncs(released);

        // on_notify (synchronous), when a wait since the last call saw the
        // worker's wake (`CompletionBackend::take_woken`), as the io_uring
        // driver calls it when its wake fd fires. Set the executor's
        // driver_state thread-local so user code that calls
        // `ringline::spawn()` / wakers / `with_state` works from inside the
        // handler.
        if woken {
            let handler = &mut self.handler;
            let driver_ptr = &mut self.driver as *mut Driver;
            let executor_ptr = &mut self.executor as *mut crate::runtime::Executor;
            let mut driver_state = DriverState {
                driver: unsafe { NonNull::new_unchecked(driver_ptr) },
                executor: unsafe { NonNull::new_unchecked(executor_ptr) },
            };
            let guard = unsafe { set_driver_state_guarded(&mut driver_state) };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                handler.on_notify();
            }));
            if let Err(payload) = result {
                // SAFETY: the handler call has ended, so this is the only reference.
                unsafe {
                    (*driver_ptr)
                        .panic_reporter
                        .report("handler on_notify", &*payload)
                };
            }
            drop(guard);
        }
    }

    /// Deliver the responses waiting in the resolve, spawn and blocking
    /// channels. [`drain_channels`](Self::drain_channels) calls it after a
    /// wake.
    fn drain_pool_responses(&mut self) {
        // Drain DNS resolve responses.
        if let Some(ref rx) = self.driver.resolve_rx {
            while let Ok(response) = rx.try_recv() {
                self.executor
                    .deliver_resolve(response.request_id, response.result);
            }
        }

        // Drain process spawn responses.
        if let Some(ref rx) = self.driver.spawn_rx {
            while let Ok(response) = rx.try_recv() {
                self.executor
                    .deliver_spawn(response.request_id, response.result);
            }
        }

        // Drain blocking responses.
        if let Some(ref rx) = self.driver.blocking_rx {
            while let Ok(response) = rx.try_recv() {
                if let Err(ref payload) = response.result {
                    self.driver
                        .panic_reporter
                        .report("spawn_blocking closure", &**payload);
                }
                self.executor
                    .deliver_blocking(response.request_id, response.result);
            }
        }
    }

    /// Close `conn_index` because the runtime cannot go on with it — a write
    /// failed, a receive ran past `recv_accumulator_max`, or the TLS engine
    /// rejected a received record — and report
    /// `err` to a reader parked on `with_data_result`, as a failed socket
    /// read is reported. `read` is set first, so the close reads as a
    /// failure and not as the peer's close.
    ///
    /// A `writable` gate is woken too: one waiting behind queued sends has
    /// no `Writable` whose completion would wake it, and `finalize_closes`
    /// polls it before the close drops the connection's task, so it
    /// resolves with the recorded error.
    ///
    /// A connection whose close is already requested is left as that close
    /// left it, as on io_uring: its own task closed it, or an earlier error
    /// was reported, so the reader does not see this one (F7 in
    /// `docs/journal/2026-11-send-recv-paradigms-audit.md`).
    ///
    /// A connection that is not yet established has no reader: its connect
    /// waiter, if any, takes `err` (F23), as a failed connect or TLS
    /// handshake read reports it.
    ///
    /// An established connection whose read half already ended with an
    /// error and that is not closing (a receive error behind unread buffered
    /// bytes, plaintext or TLS) stays open: `err` is not reported to the
    /// reader and the task closes the connection.
    ///
    /// A plaintext connection whose read half is open is read first
    /// (`begin_abort_drain`), with its write half shut so later sends fail
    /// with `EPIPE`. When the reading ends (`finish_abort_drain`), or at once
    /// if it cannot start, the read half ends with `err`, and the connection
    /// closes unless it holds bytes no task has read
    /// (`keeps_unread_bytes`): then it stays open for its task to read them
    /// and then `err`. The same holds for a connection whose read half ended
    /// with the peer's FIN, whose reader gets the bytes and then `0`.
    fn abort_connection(&mut self, conn_index: u32, err: io::Error) {
        let Some(cs) = self.driver.connections.get_mut(conn_index) else {
            return;
        };
        // A connection already reading its socket after a failed send keeps
        // that send's error: the first one is the reader's.
        if cs.close_requested() || cs.abort_draining {
            self.wake_writable(conn_index);
            return;
        }
        // The read half already ended with a receive error behind unread
        // buffered bytes (`fail_read` or `complete_tls_recv`), and the
        // connection stays open so its task reads those bytes and then that
        // error. A later error, such as that of a send already queued, fails
        // only the sends; the receive error already shut the write half, so
        // later sends fail at once with `EPIPE` (`write_shutdown_refusal`)
        // instead of each being queued to fail on the socket. No
        // `ShutdownWrite` is submitted; a pending one is dropped with the
        // queue.
        if cs.established && matches!(cs.read, ReadHalf::Error) {
            self.shut_write_after_read_error(conn_index);
            return;
        }
        // The read half already ended with the peer's FIN or close_notify, so
        // no receive is armed to see a reset that came after it, and this
        // error, a send's in practice, is the first to report it (RINGLINE-60).
        // Plaintext received before the end that no task has read stays
        // readable, as behind a receive error: the write half shuts as above,
        // `failed_after_eof` turns `is_alive` false, and the reader gets the
        // plaintext and then the end it already had (`0`), not this error.
        if cs.established
            && matches!(cs.read, ReadHalf::Eof { .. })
            && self.driver.recv_buffered(conn_index) > 0
            && (self.driver.forward_conn[conn_index as usize].is_none()
                || self
                    .driver
                    .tls_table
                    .as_ref()
                    .is_some_and(|t| t.has(conn_index)))
        {
            if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                cs.failed_after_eof = true;
            }
            self.shut_write_after_failure(conn_index);
            #[cfg(uring_engine_only)]
            {
                if self
                    .driver
                    .take_sealed(conn_index)
                    .is_some_and(|s| s.close_notify)
                {
                    self.driver.drop_retained_close_notify_flag(conn_index);
                }
                self.driver.sync_sealed(&mut self.executor);
            }
            self.wake_writable(conn_index);
            return;
        }
        let Some(cs) = self.driver.connections.get(conn_index) else {
            return;
        };
        let generation = cs.generation;
        let established = cs.established;
        let idx = conn_index as usize;
        if !established {
            if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                cs.read = ReadHalf::Error;
            }
            self.executor.wake_connect(conn_index, Err(err));
            self.driver.close_connection(conn_index);
            self.wake_writable(conn_index);
            return;
        }
        // For a plaintext connection whose read half is open, read bytes
        // already queued in the socket before ending the read half. With no
        // receive-side operation in flight, `begin_abort_drain` arms an
        // `Op::RecvDontWait`; otherwise it cancels the in-flight receive or
        // hangup first.
        let dontwait_armed = self.driver.backend_conns[idx].arm == RecvArm::Idle;
        if self.driver.recv_direct(conn_index)
            && !cs.recv_finished()
            && self.driver.begin_abort_drain(conn_index)
        {
            self.driver.abort_drains[idx] = Some(crate::backend::portable::driver::AbortDrain {
                generation,
                err,
                dontwait_armed,
                remaining: crate::backend::portable::driver::ABORT_DRAIN_BUDGET,
            });
            // The write half shuts now, so later sends fail at once with
            // `EPIPE`; whether the connection closes is decided when the
            // reading ends (`finish_abort_drain`).
            if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                cs.abort_draining = true;
            }
            self.shut_write_after_failure(conn_index);
            self.wake_writable(conn_index);
            return;
        }
        let keep_open = self.keeps_unread_bytes(conn_index);
        if let Some(cs) = self.driver.connections.get_mut(conn_index) {
            cs.read = ReadHalf::Error;
        }
        if keep_open {
            self.shut_write_after_failure(conn_index);
        }
        self.executor.fail_recv(conn_index, generation, err);
        if !keep_open {
            self.driver.close_connection(conn_index);
        }
        self.wake_writable(conn_index);
    }

    /// Shut the write half of a connection whose read half ended with an
    /// error and that stays open for its unread bytes
    /// (`shut_write_after_failure`), drop the TLS output sealed for it and
    /// still waiting for send-pool slots, and wake a `writable` future to
    /// resolve with `EPIPE`.
    fn shut_write_after_read_error(&mut self, conn_index: u32) {
        self.shut_write_after_failure(conn_index);
        #[cfg(uring_engine_only)]
        {
            if self
                .driver
                .take_sealed(conn_index)
                .is_some_and(|s| s.close_notify)
            {
                self.driver.drop_retained_close_notify_flag(conn_index);
            }
            self.driver.sync_sealed(&mut self.executor);
        }
        self.wake_writable(conn_index);
    }

    /// Shut `conn_index`'s write half after a send failed, or after a
    /// receive failed on a connection kept open for its unread bytes,
    /// without a `shutdown(2)`: later sends fail at once with `EPIPE`
    /// (`write_shutdown_refusal`). As `SendHalf::shutdown_write` does, a
    /// bounded send waiting for send-pool capacity fails with `BrokenPipe`.
    /// A `forward_to_conn` into this connection settles with `EPIPE`: the
    /// connection may stay open for its task to read unread bytes, so the
    /// settle in `drain_pending_closes` may be far off, and the forward's
    /// source may get no further event. A FIN pending behind queued sends is
    /// not sent.
    fn shut_write_after_failure(&mut self, conn_index: u32) {
        let Some(cs) = self.driver.connections.get_mut(conn_index) else {
            return;
        };
        cs.write = crate::connection::WriteHalf::Shutdown;
        let generation = cs.generation;
        self.executor.fail_waiting_bounded_sends(
            conn_index,
            generation,
            io::ErrorKind::BrokenPipe,
            "write half shut: a send or receive on this connection failed",
        );
        if let Some(source) = self.driver.forward_feeder[conn_index as usize].take() {
            self.driver
                .finish_forward(source, Some(io::Error::from_raw_os_error(libc::EPIPE)));
            self.executor.wake_recv(source);
        }
    }

    /// Whether an established plaintext connection whose read half is
    /// ending with a send's error holds received bytes no task has read, and
    /// no forward takes them. Such a connection stays open with its write
    /// half shut, so its task reads the bytes and then the error, and it
    /// closes when the task drops it.
    fn keeps_unread_bytes(&self, conn_index: u32) -> bool {
        self.driver
            .connections
            .get(conn_index)
            .is_some_and(|c| c.established)
            && !self
                .driver
                .tls_table
                .as_ref()
                .is_some_and(|t| t.has(conn_index))
            && self.driver.forward_conn[conn_index as usize].is_none()
            && self.driver.recv_buffered(conn_index) > 0
    }

    /// End the read half of a connection that read its socket after a send
    /// failed: record the send's error for the reader, which sees the bytes
    /// the receives attached first, and close the connection unless it holds
    /// bytes no task has read (`keeps_unread_bytes`).
    fn finish_abort_drain(&mut self, conn_index: u32) {
        let Some(cs) = self.driver.connections.get_mut(conn_index) else {
            return;
        };
        if !std::mem::replace(&mut cs.abort_draining, false) {
            return;
        }
        cs.read = ReadHalf::Error;
        let Some(drain) = self.driver.abort_drains[conn_index as usize].take() else {
            debug_assert!(
                false,
                "a draining connection without its abort_drains entry"
            );
            self.driver.close_connection(conn_index);
            return;
        };
        let (generation, err) = (drain.generation, drain.err);
        let keep_open = self.keeps_unread_bytes(conn_index);
        // A forward from this connection owns the bytes the drain read: they
        // go to the sink first. If they complete its length it settles with
        // the count; otherwise it settles with the error recorded below. If
        // the sink refuses them, it settles with that refusal and the bytes
        // stay in the accumulator.
        if self.driver.forward_conn[conn_index as usize].is_some() {
            if self
                .driver
                .forward_take_accumulated(&mut self.executor, conn_index)
                .is_none()
            {
                self.driver.finish_forward_at_close(conn_index);
            }
            self.executor.wake_recv(conn_index);
        }
        self.executor.fail_recv(conn_index, generation, err);
        if !keep_open {
            self.driver.close_connection(conn_index);
        }
    }

    /// Release the connections that `forward_recv_over_cap` no longer holds.
    /// The receive is armed for a parked read, a running `forward_to_conn`
    /// or a TLS connection reading to the peer's end (`Driver::tls_rearms`).
    /// Any other connection is queued for a `Hangup`: the one that reported
    /// the peer's FIN or reset may have completed while the receive it asks
    /// for was held.
    #[cfg(uring_engine_only)]
    fn resume_forward_recvs(&mut self) {
        if self.driver.forward_recv_held_conns.is_empty() {
            return;
        }
        for conn_index in std::mem::take(&mut self.driver.forward_recv_held_conns) {
            let ci = conn_index as usize;
            // Its slot was released.
            if !self.driver.forward_recv_held[ci] {
                continue;
            }
            if self.driver.forward_recv_over_cap(conn_index) {
                self.driver.forward_recv_held_conns.push(conn_index);
                continue;
            }
            self.driver.forward_recv_held[ci] = false;
            if self.executor.recv_waiters[ci]
                || self.driver.forward_conn[ci].is_some()
                || self.driver.tls_rearms(conn_index)
            {
                if let Some(err) = self.driver.arm_recv(conn_index, None) {
                    self.fail_reader(conn_index, err);
                }
            } else {
                self.driver.queue_recv_idle(conn_index);
            }
        }
    }

    /// Resume sources whose sink queue has drained below the cap: arm the
    /// source's `Recv`, which `arm_recv` held at the cap.
    ///
    /// Returns true if any source was resumed, which is the caller's signal
    /// that the sink may now have newly queued bytes to send.
    fn drain_forward_resumes(&mut self) -> bool {
        if self.driver.forward_resume.is_empty() {
            return false;
        }
        let queued = std::mem::take(&mut self.driver.forward_resume);
        let mut still_blocked = Vec::new();
        let mut ready = Vec::new();
        for source in queued {
            let i = source as usize;
            if self.driver.forward_conn[i].is_none() {
                self.driver.forward_resume_flag[i] = false;
                continue;
            }
            if self.driver.forward_sink_full(source) {
                // Still backed up: stays queued, flag stays set.
                still_blocked.push(source);
                continue;
            }
            self.driver.forward_resume_flag[i] = false;
            ready.push(source);
        }
        self.driver.forward_resume = still_blocked;
        let progressed = !ready.is_empty();
        for source in ready {
            // The source's accumulator may hold bytes: a TLS source's
            // plaintext, decrypted before the hold, or a plaintext source's
            // last receive. They go first.
            if self.driver.forward_conn[source as usize].is_some()
                && self
                    .driver
                    .forward_take_accumulated(&mut self.executor, source)
                    .is_some()
            {
                self.executor.wake_recv(source);
            }
            if self.driver.forward_conn[source as usize].is_some()
                && let Some(err) = self.driver.arm_recv(source, None)
            {
                self.fail_reader(source, err);
            }
        }
        progressed
    }

    /// Settle a running forward short at EOF: the requested length is not
    /// coming, and a truncated forward resolves `Ok` with what it moved (the
    /// io_uring path resolves the same way).
    fn finish_forward_at_eof(&mut self, conn_index: u32) {
        if self.driver.forward_conn[conn_index as usize].is_some() {
            self.driver.finish_forward(conn_index, None);
            self.executor.wake_recv(conn_index);
        }
    }

    /// A TLS connection's `Recv` completed: `buf` is what the receive owned
    /// (`crate::tls::tls_recv_arm`), and `result` the bytes the backend wrote,
    /// or an error. The bytes are fed to the connection's TLS engine, which
    /// puts the plaintext in the accumulator and queues its output. The
    /// receive is armed again at once while the handshake runs, after the
    /// connection's `ReadClosed` has reported the peer's FIN or reset
    /// (`Driver::tls_rearms`), or for a forward; otherwise only a parked
    /// read arms it, at once or when a `Hangup` reports bytes, as on a
    /// plaintext connection. Every path ends the receive in the engine.
    fn complete_tls_recv(
        &mut self,
        conn_index: u32,
        generation: u32,
        buf: Option<Vec<u8>>,
        result: i32,
    ) {
        if result <= 0 {
            self.driver.cancel_recv_buf(conn_index, RecvBuf::Tls(buf));
            match result {
                0 => self.tls_eof(conn_index),
                // Only a `Close` cancels, and the connection is gone by then.
                e if e == -libc::ECANCELED => {}
                e => {
                    let established = self
                        .driver
                        .connections
                        .get(conn_index)
                        .is_some_and(|c| c.established);
                    if !established {
                        self.executor
                            .wake_connect(conn_index, Err(io::Error::from_raw_os_error(-e)));
                    }
                    // Plaintext no task has read yet stays readable: the
                    // read half ends with the error, which a reader gets
                    // after the plaintext, and the connection stays open
                    // until its task closes it, with its write half shut
                    // as after a failed send. A receive armed with no
                    // reader after the peer's end can decrypt records ahead
                    // of a reset.
                    if established && self.driver.recv_buffered(conn_index) > 0 {
                        if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                            cs.read = ReadHalf::Error;
                        }
                        self.fail_reader(conn_index, io::Error::from_raw_os_error(-e));
                        self.shut_write_after_read_error(conn_index);
                        return;
                    }
                    self.fail_read(conn_index, -e);
                }
            }
            return;
        }
        let idx = conn_index as usize;
        let received = result as usize;
        metrics::BYTES.add(metrics::bytes::RECEIVED, received as u64);
        metrics::RECV_DIRECT.add(metrics::recv_direct::BYTES, received as u64);
        // The feed's plaintext is recorded as the growth of `recv_buffered`,
        // before `apply_tls_recv_result` moves any of it to a forward.
        let buffered_before_feed = self.driver.arrival_feed_start(conn_index);
        #[cfg(not(uring_engine_only))]
        let tls_result = {
            let Some(tls_table) = self.driver.tls_table.as_mut() else {
                return;
            };
            // SAFETY: the receive came from `tls_recv_arm` for this connection,
            // and the backend wrote `received` bytes at its target, within the
            // length it was armed with.
            let mut out = std::mem::take(&mut self.driver.tls_out);
            let tls_result = unsafe {
                crate::tls::backend_mio::feed_tls_received_mio(
                    tls_table,
                    &mut self.driver.accumulators,
                    &mut out,
                    conn_index,
                    buf,
                    received,
                )
            };
            self.driver
                .arrival_feed_end(conn_index, buffered_before_feed);
            // Handshake output and alerts go out behind what is queued.
            for bytes in out.drain(..) {
                self.driver.queue_send(idx, PendingSend::plain(bytes));
            }
            self.driver.tls_out = out;
            tls_result
        };
        #[cfg(uring_engine_only)]
        let tls_result = {
            let hold = self.driver.sealed_waiting(conn_index);
            let Some(tls_table) = self.driver.tls_table.as_mut() else {
                return;
            };
            let mut out = crate::tls::backend_portable_uring::TlsOutput {
                chunks: &mut self.driver.tls_out_scratch,
                held: &mut self.driver.tls_held_scratch,
                hold,
            };
            // SAFETY: the receive came from `tls_recv_arm` for this connection,
            // and the backend wrote `received` bytes at its target, within the
            // length it was armed with.
            let mut tls_result = unsafe {
                crate::tls::backend_portable_uring::feed_tls_received(
                    tls_table,
                    &mut self.driver.accumulators,
                    &mut self.driver.send_copy_pool,
                    conn_index,
                    generation,
                    buf,
                    received,
                    &mut out,
                )
            };
            self.driver
                .arrival_feed_end(conn_index, buffered_before_feed);
            if !self.place_tls_output(conn_index) {
                tls_result = crate::tls::TlsRecvResult::Error(io::Error::other(
                    "TLS output waiting for send-pool slots is over its limit",
                ));
            }
            tls_result
        };
        self.apply_tls_recv_result(conn_index, tls_result);
        if !self.is_live(conn_index, generation) {
            return;
        }
        if self.driver.forward_conn[idx].is_some() || self.driver.tls_rearms(conn_index) {
            // A forward's next receive is held while its sink is at
            // `forward_hold_cap` (`arm_recv`).
            if let Some(err) = self.driver.arm_recv(conn_index, None) {
                self.fail_reader(conn_index, err);
            }
        } else {
            self.driver.queue_recv_idle(conn_index);
        }
    }

    /// Queue TLS output placed in `tls_out_scratch` as pool-backed sends, and
    /// hold any `tls_held_scratch` bytes behind a sealed ticket in the
    /// admission queue immediately (`sync_sealed`). Returns `false` if
    /// `hold_sealed` refuses the held bytes.
    #[cfg(uring_engine_only)]
    fn place_tls_output(&mut self, conn_index: u32) -> bool {
        let idx = conn_index as usize;
        if !self.driver.tls_out_scratch.is_empty() {
            let mut chunks = std::mem::take(&mut self.driver.tls_out_scratch);
            for chunk in chunks.drain(..) {
                self.driver.queue_send(
                    idx,
                    PendingSend::pool_slot(chunk.slot, chunk.ptr, chunk.len as usize, None),
                );
            }
            self.driver.tls_out_scratch = chunks;
        }
        if self.driver.tls_held_scratch.is_empty() {
            return true;
        }
        let held = std::mem::take(&mut self.driver.tls_held_scratch);
        let ok = self.driver.hold_sealed(conn_index, &held, false, true);
        self.driver.tls_held_scratch = held;
        self.driver.tls_held_scratch.clear();
        self.driver.sync_sealed(&mut self.executor);
        ok
    }

    /// A TLS connection's `Recv` returned 0: the peer's FIN. A FIN without
    /// the peer's close_notify is a truncation, not a clean TLS shutdown.
    /// Before the handshake completes no task holds the connection, so it is
    /// closed here.
    fn tls_eof(&mut self, conn_index: u32) {
        let close_notify_seen = self
            .driver
            .tls_table
            .as_mut()
            .and_then(|t| t.get_mut(conn_index))
            .map(|tc| tc.peer_sent_close_notify)
            .unwrap_or(true);
        self.finish_forward_at_eof(conn_index);
        if let Some(cs) = self.driver.connections.get_mut(conn_index) {
            cs.note_eof(!close_notify_seen);
        }
        let established = self
            .driver
            .connections
            .get(conn_index)
            .is_some_and(|c| c.established);
        if !established {
            // An outbound connect resolves with `handshake_eof()`; an inbound
            // connection has no task to report to.
            self.executor
                .wake_connect(conn_index, Err(crate::tls::handshake_eof()));
            self.driver.close_connection(conn_index);
            return;
        }
        self.executor.wake_recv(conn_index);
    }

    /// Act on the outcome of feeding a TLS connection's ciphertext: start
    /// the connection's task or resolve its connect when the handshake
    /// completes, wake the reader, hand plaintext to a forward, and end the
    /// read half at the peer's close_notify or close the connection on an
    /// error.
    fn apply_tls_recv_result(&mut self, conn_index: u32, result: crate::tls::TlsRecvResult) {
        let idx = conn_index as usize;
        match result {
            crate::tls::TlsRecvResult::HandshakeJustCompleted { peer_closed } => {
                let is_outbound = self
                    .driver
                    .connections
                    .get(conn_index)
                    .map(|c| c.outbound)
                    .unwrap_or(false);
                if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                    cs.established = true;
                }
                self.driver.submit_read_closed(conn_index);
                if is_outbound {
                    // Counted in with `established`; `finish_close` counts
                    // out.
                    metrics::CONNECTIONS_ACTIVE.increment();
                    self.executor.wake_connect(conn_index, Ok(()));
                } else {
                    metrics::CONNECTIONS.increment(metrics::conn::ACCEPTED);
                    metrics::CONNECTIONS_ACTIVE.increment();
                    self.spawn_accept_task(conn_index);
                }
                // Wake recv waiter if data accumulated during handshake.
                self.executor.wake_recv(conn_index);
                // The peer's close_notify came in the same feed as its last
                // handshake flight. Handle it as the `Closed` arm does: the
                // task reads what arrived, then EOF. No forward exists yet:
                // no task holds the connection.
                if peer_closed && let Some(cs) = self.driver.connections.get_mut(conn_index) {
                    cs.note_eof(false);
                }
            }
            crate::tls::TlsRecvResult::Ok => {
                self.executor.wake_recv(conn_index);
                // A TLS source forwards from the accumulator, which is where
                // the engine just wrote the plaintext.
                if self.driver.forward_conn[idx].is_some() {
                    self.driver
                        .forward_take_accumulated(&mut self.executor, conn_index);
                }
            }
            crate::tls::TlsRecvResult::Error(err) => {
                let established = self
                    .driver
                    .connections
                    .get(conn_index)
                    .map(|c| c.established)
                    .unwrap_or(false);
                if !established {
                    // No task reads yet: an outbound connect takes the
                    // failure; a failed inbound handshake has nobody to tell.
                    let err = std::io::Error::new(std::io::ErrorKind::ConnectionReset, err);
                    self.executor.wake_connect(conn_index, Err(err));
                    self.driver.close_connection(conn_index);
                } else {
                    self.abort_connection(conn_index, err);
                }
            }
            crate::tls::TlsRecvResult::Closed => {
                // The peer's close_notify ends the read half; the connection
                // stays open for its task.
                self.finish_forward_at_eof(conn_index);
                if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                    cs.note_eof(false);
                }
                self.executor.wake_recv(conn_index);
            }
        }
    }

    /// A `Connect` completed: `result` is 0 or a negated errno. A connect
    /// that succeeded starts receiving on the stream (a server-speaks-first
    /// greeting, or a TLS connection's handshake) and submits what was
    /// queued; one that failed wakes its waiter with the error and closes
    /// the connection — except an `AF_UNIX` connect with a timeout refused
    /// with `-EAGAIN` by a full listener backlog, which is scheduled for
    /// retry until its deadline (`retry_connects`). A `Connect` whose
    /// connection is gone was cancelled by its `Close` (or completed just
    /// before it), and only gives back its slot.
    fn complete_connect(&mut self, conn_index: u32, slot: u32, result: i32) {
        let Some(entry) = self
            .driver
            .connect_slots
            .get_mut(slot as usize)
            .and_then(Option::take)
        else {
            debug_assert!(false, "Connect completion for empty slot {slot}");
            return;
        };
        self.driver.connect_slots_free.push(slot);
        debug_assert_eq!(entry.conn_index, conn_index);
        if !self.is_live(conn_index, entry.generation) {
            return;
        }
        let idx = conn_index as usize;
        if self.driver.backend_conns[idx].send == (SendSide::Connect { slot }) {
            self.driver.backend_conns[idx].send = SendSide::Idle;
        }
        // Sends queued while the connect ran (a TLS client's flight, a
        // `shutdown_write`) go out in the pass before the next wait. A close
        // requested meanwhile waits for them too, so this comes before the
        // lifecycle check.
        self.driver.mark_send_dirty(idx);
        let Some(cs) = self.driver.connections.get_mut(conn_index) else {
            return;
        };
        // A close requested while the connect ran (its timeout, or a dropped
        // `ConnectFuture`) owns the connection.
        if !matches!(cs.lifecycle, Lifecycle::Connecting) {
            return;
        }
        // A Unix listener whose backlog is full refuses with EAGAIN at once,
        // and a freed slot completes nothing. With a connect timeout, try
        // again until it passes; without one, resolve WouldBlock below.
        if result == -libc::EAGAIN
            && self.driver.connect_deadlines[idx].is_some()
            && matches!(cs.peer_addr, Some(crate::connection::PeerAddr::Unix(_)))
        {
            self.driver.schedule_connect_retry(
                conn_index,
                entry.generation,
                entry.addr,
                entry.addr_len,
                Instant::now(),
            );
            return;
        }
        // The backend is done with the address.
        drop(entry.addr);
        self.driver
            .connect_retries
            .retain(|r| !(r.conn_index == conn_index && r.generation == entry.generation));
        let Some(cs) = self.driver.connections.get_mut(conn_index) else {
            return;
        };
        if self.driver.connect_deadlines[idx].take().is_some() {
            self.driver.connect_pending -= 1;
        }
        if result < 0 {
            self.executor
                .wake_connect(conn_index, Err(io::Error::from_raw_os_error(-result)));
            self.driver.close_connection(conn_index);
            return;
        }
        cs.mark_connected();

        // No `ConnectFuture` is waiting: it was dropped while the connect was
        // in flight, so no task will use the connection. Close it, plain or
        // TLS, rather than leave it established with no owner.
        if !self.executor.connect_waiters[idx] {
            self.driver.close_connection(conn_index);
            return;
        }

        // The receive side starts idle, so a `Hangup` is armed before the
        // next wait unless a receive is armed first: by a reader that
        // parks, or below, for a TLS connection's handshake.
        self.driver.queue_recv_idle(conn_index);

        let tls = self
            .driver
            .tls_table
            .as_ref()
            .is_some_and(|t| t.has(conn_index));
        self.driver.backend_conns[idx].tls = tls;

        // TLS client path: queue the ClientHello and arm the receive for
        // the server's flight; the connect waiter is woken when the
        // handshake completes (`apply_tls_recv_result`).
        if tls && self.driver.tls_table.is_some() {
            let generation = self.driver.connections.generation(conn_index);
            #[cfg(not(uring_engine_only))]
            if let Some(ref mut tls_table) = self.driver.tls_table {
                let mut out = std::mem::take(&mut self.driver.tls_out);
                crate::tls::backend_mio::flush_tls_output_mio_queued(
                    tls_table, &mut out, conn_index,
                );
                for bytes in out.drain(..) {
                    self.driver.queue_send(idx, PendingSend::plain(bytes));
                }
                self.driver.tls_out = out;
            }
            #[cfg(uring_engine_only)]
            {
                let hold = self.driver.sealed_waiting(conn_index);
                let flushed = if let Some(ref mut tls_table) = self.driver.tls_table {
                    let mut out = crate::tls::backend_portable_uring::TlsOutput {
                        chunks: &mut self.driver.tls_out_scratch,
                        held: &mut self.driver.tls_held_scratch,
                        hold,
                    };
                    crate::tls::backend_portable_uring::flush_tls_output(
                        tls_table,
                        &mut self.driver.send_copy_pool,
                        conn_index,
                        generation,
                        &mut out,
                    )
                } else {
                    true
                };
                let placed = self.place_tls_output(conn_index);
                if !flushed || !placed {
                    let err = if !placed {
                        io::Error::other("TLS output waiting for send-pool slots is over its limit")
                    } else {
                        io::Error::other("TLS handshake output failed")
                    };
                    self.executor.wake_connect(conn_index, Err(err));
                    self.driver.close_connection(conn_index);
                    return;
                }
            }
            let driver = &mut self.driver;
            driver
                .handshake_deadlines
                .arm(conn_index, generation, |i, g| {
                    crate::tls::handshake_deadline::in_progress(&driver.connections, i, g)
                });
            if let Some(err) = self.driver.arm_recv(conn_index, None) {
                self.executor.wake_connect(conn_index, Err(err));
            }
            return;
        }

        if let Some(cs) = self.driver.connections.get_mut(conn_index) {
            cs.established = true;
        }
        metrics::CONNECTIONS_ACTIVE.increment();
        self.executor.wake_connect(conn_index, Ok(()));
    }

    /// Handle one completion of an operation the driver submitted to its
    /// backend.
    fn handle_completion(&mut self, completion: Completion) {
        let (tag, conn_index, payload) = decode_user_data(completion.user_data);
        match tag {
            UD_RECV => self.complete_recv(payload, completion.result),
            UD_HANGUP => self.complete_hangup(conn_index, payload, completion.result),
            UD_WRITABLE => self.complete_writable(conn_index, payload, completion.result),
            UD_SEND => {
                if let Some((conn_index, err)) =
                    self.driver
                        .complete_send(payload, completion.result, completion.flags)
                {
                    self.fail_connection_on_send_error(conn_index, err);
                } else if completion.flags & crate::backend::completion_backend::F_NOTIF == 0
                    && !self.driver.sends_outstanding(conn_index as usize)
                {
                    // A `writable` future waits until the queue is written.
                    self.wake_writable(conn_index);
                }
            }
            UD_SHUTDOWN => self
                .driver
                .complete_shutdown(conn_index, payload, completion.result),
            UD_CONNECT => self.complete_connect(conn_index, payload, completion.result),
            UD_UDP_RECV => {
                self.complete_udp_recv(payload as usize, completion.result, completion.flags)
            }
            #[cfg(uring_engine_only)]
            UD_UDP_SEND => self.complete_udp_send(conn_index, payload, completion.result),
            UD_SOCKOPT => self.complete_sock_opt(conn_index, payload, completion.result),
            UD_DISK => self.complete_disk(payload, completion.result),
            #[cfg(uring_engine_only)]
            UD_FS_META => self.complete_fs_meta(payload, completion.result),
            #[cfg(uring_engine_only)]
            UD_NVME => self.complete_nvme(completion.user_data, payload, completion.result),
            #[cfg(uring_engine_only)]
            UD_NVME_CLOSE => self.complete_nvme_close(payload as u16),
            #[cfg(uring_engine_only)]
            UD_PIDFD => self.executor.wake_pidfd(payload, completion.result),
            // Nothing waits on a `Close`: `finish_close` has released the
            // slot, and a file's or UDP socket's handle is gone.
            UD_CLOSE_DRAIN => self.driver.close_drain_completed(
                conn_index,
                payload,
                false,
                true,
                completion.result,
            ),
            UD_READ_CLOSED => self.complete_read_closed(conn_index, payload, completion.result),
            UD_CLOSE if payload == super::driver::CLOSE_PAYLOAD_DRAIN => {
                self.driver.drain_close_completed();
            }
            UD_CLOSE | UD_FILE_CLOSE | UD_CANCEL => {}
            _ => debug_assert!(false, "unknown completion {completion:?}"),
        }
    }

    /// Whether connection `conn_index` is open with `generation`.
    fn is_live(&self, conn_index: u32, generation: u32) -> bool {
        self.driver
            .connections
            .get(conn_index)
            .is_some_and(|c| c.generation == generation)
    }

    /// Record `err` for `conn_index`'s reader, whose connection the driver
    /// closed, and wake it so its read resolves.
    fn fail_reader(&mut self, conn_index: u32, err: io::Error) {
        let generation = self.driver.connections.generation(conn_index);
        self.executor.fail_recv(conn_index, generation, err);
        self.executor.wake_recv(conn_index);
    }

    /// A read error, or a `Hangup` that failed: close the connection, and
    /// keep the exact error for `with_data_result` (`with_data` still sees
    /// EOF).
    ///
    /// On an established connection whose accumulator holds bytes no task has
    /// read yet (and no active forward), the read half ends with the error
    /// without closing the connection, so the reader consumes the buffered
    /// bytes and then sees the error, and the task closes the connection
    /// (matching `complete_tls_recv`). Its write half shuts, so later sends
    /// fail at once with `EPIPE` and a bounded send waiting for send-pool
    /// capacity fails with `BrokenPipe`.
    fn fail_read(&mut self, conn_index: u32, errno: i32) {
        let established = self
            .driver
            .connections
            .get(conn_index)
            .is_some_and(|c| c.established);
        if established
            && self.driver.forward_conn[conn_index as usize].is_none()
            && self.driver.recv_buffered(conn_index) > 0
        {
            if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                cs.read = ReadHalf::Error;
            }
            self.fail_reader(conn_index, io::Error::from_raw_os_error(errno));
            self.shut_write_after_read_error(conn_index);
            return;
        }
        if let Some(cs) = self.driver.connections.get_mut(conn_index) {
            cs.read = ReadHalf::Error;
        }
        let generation = self.driver.connections.generation(conn_index);
        self.executor
            .fail_recv(conn_index, generation, io::Error::from_raw_os_error(errno));
        self.driver.close_connection(conn_index);
    }

    /// A `Recv` completed. A plaintext connection's buffer goes back to its
    /// accumulator with the bytes received, and the reader is woken; a
    /// forward from the connection takes the bytes and arms the next `Recv`.
    /// `0` is the peer's FIN, and an error ends the read half (closing the
    /// connection when no unread bytes remain buffered). A TLS connection's
    /// bytes go to its engine (`complete_tls_recv`).
    fn complete_recv(&mut self, slot: u32, result: i32) {
        let Some(InFlightRecv {
            conn_index,
            generation,
            buf,
        }) = self.driver.recv_slots[slot as usize].take()
        else {
            debug_assert!(false, "a Recv completion for an empty slot {slot}");
            return;
        };
        self.driver.recv_slots_free.push(slot);
        let idx = conn_index as usize;
        // One lookup of the connection gives what `is_live`,
        // `Driver::abort_drain_pending` and the lifecycle check would each
        // look up again. A connection reading its socket after a failed send
        // takes the bytes of the receives that read its socket
        // (`abort_connection`). The occupant's state is read only when its
        // generation is the completion's.
        let (same_gen, draining, open) = match self.driver.connections.get(conn_index) {
            Some(c) if c.generation == generation => (
                true,
                c.abort_draining,
                matches!(c.lifecycle, Lifecycle::Open),
            ),
            _ => (false, false, false),
        };
        let open_or_draining = open || draining;
        if !open_or_draining || self.driver.backend_conns[idx].arm != (RecvArm::Recv { slot }) {
            metrics::RECV_DIRECT.increment(metrics::recv_direct::STALE);
            if same_gen && self.driver.backend_conns[idx].arm == (RecvArm::Recv { slot }) {
                self.driver.backend_conns[idx].arm = RecvArm::Idle;
                self.driver.backend_conns[idx].held = 0;
            }
            // The connection closed while the receive was in flight; its
            // `Close` cancelled it, or its `CloseDrain` waited for it. A TLS
            // receive's buffer is returned to its engine while the slot is
            // still occupied, or drops if the TLS state is gone.
            match buf {
                RecvBuf::Accumulator(buf) => self.driver.accumulators.recycle_direct(buf),
                RecvBuf::Tls(buf) => {
                    if same_gen {
                        self.driver.cancel_recv_buf(conn_index, RecvBuf::Tls(buf));
                    }
                }
            }
            if !same_gen {
                self.driver
                    .close_drain_completed(conn_index, generation, false, false, result);
            }
            return;
        }
        let state = &mut self.driver.backend_conns[idx];
        state.arm = RecvArm::Idle;
        let buf = match buf {
            // `held` still counts the bytes this buffer held before the
            // receive; `record_arrival` reads it, and the code after
            // `attach_received` clears it.
            RecvBuf::Accumulator(buf) => buf,
            RecvBuf::Tls(buf) => {
                state.held = 0;
                state.data_waiting = false;
                self.complete_tls_recv(conn_index, generation, buf, result);
                return;
            }
        };
        let received = result.max(0) as usize;
        if received > 0 {
            metrics::BYTES.add(metrics::bytes::RECEIVED, received as u64);
            metrics::RECV_DIRECT.add(metrics::recv_direct::BYTES, received as u64);
            // Before the bytes join the accumulator, while `recv_buffered`
            // counts only the bytes the buffer held before.
            self.driver.record_arrival(conn_index, received);
        }
        // SAFETY: the backend wrote `received` bytes into the buffer's spare
        // capacity, behind its length.
        unsafe {
            self.driver
                .accumulators
                .attach_received(conn_index, buf, received)
        };
        let state = &mut self.driver.backend_conns[idx];
        state.held = 0;
        state.data_waiting = false;
        if draining {
            // Receive again, without waiting, after a receive that returned
            // bytes, until one returns `-EAGAIN`, the end or an error, or
            // `ABORT_DRAIN_BUDGET` bytes have been read. After a failure of
            // the receive in flight at the abort (its cancel), which read
            // nothing, receive once more without waiting.
            let (dontwait_armed, remaining) = match self.driver.abort_drains[idx].as_mut() {
                Some(d) => {
                    d.remaining = d.remaining.saturating_sub(received);
                    (d.dontwait_armed, d.remaining)
                }
                None => (true, 0),
            };
            let again = !self.driver.send_queues[idx].aborted
                && remaining > 0
                && (result > 0 || (result < 0 && !dontwait_armed));
            if again && self.driver.begin_abort_drain(conn_index) {
                if let Some(d) = self.driver.abort_drains[idx].as_mut() {
                    d.dontwait_armed = true;
                }
                return;
            }
            self.finish_abort_drain(conn_index);
            return;
        }
        match result {
            n if n > 0 => {
                // A forward owns this connection's bytes: they go to the
                // sink's send queue, and the next receive is armed now, or
                // held while the sink is at `forward_hold_cap`.
                if self.driver.forward_conn[idx].is_some() {
                    if self
                        .driver
                        .forward_take_accumulated(&mut self.executor, conn_index)
                        .is_some()
                    {
                        self.executor.wake_recv(conn_index);
                    }
                    if self.driver.forward_conn[idx].is_some() {
                        if let Some(err) = self.driver.arm_recv(conn_index, None) {
                            self.fail_reader(conn_index, err);
                        }
                        return;
                    }
                }
                self.executor.wake_recv(conn_index);
                self.driver.queue_recv_idle(conn_index);
            }
            0 => {
                // Peer FIN: the read half is finished and the connection
                // stays open for its task. A parked read sees `0`.
                self.finish_forward_at_eof(conn_index);
                if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                    cs.note_eof(false);
                }
                self.executor.wake_recv(conn_index);
            }
            e if e == -libc::ECANCELED => {}
            e => self.fail_read(conn_index, -e),
        }
    }

    /// A `Hangup` completed: `1` reports bytes waiting, which a `Recv` takes
    /// when a reader or a forward wants them; `0` reports the peer's FIN or
    /// reset with nothing waiting, which a `Recv` armed at once tells apart
    /// and reports to the reader.
    fn complete_hangup(&mut self, conn_index: u32, generation: u32, result: i32) {
        let idx = conn_index as usize;
        if !self.is_live(conn_index, generation) {
            // A closed TLS connection's `CloseDrain` may wait on it.
            self.driver
                .close_drain_completed(conn_index, generation, true, false, result);
            return;
        }
        if self.driver.backend_conns[idx].arm != RecvArm::Hangup {
            return;
        }
        self.driver.backend_conns[idx].arm = RecvArm::Idle;
        if self.driver.abort_drain_pending(conn_index) {
            if !self.driver.send_queues[idx].aborted && self.driver.begin_abort_drain(conn_index) {
                if let Some(d) = self.driver.abort_drains[idx].as_mut() {
                    d.dontwait_armed = true;
                }
                return;
            }
            self.finish_abort_drain(conn_index);
            return;
        }
        if !self
            .driver
            .connections
            .get(conn_index)
            .is_some_and(|c| matches!(c.lifecycle, Lifecycle::Open))
        {
            return;
        }
        let count_hangup =
            !self.driver.backend_conns[idx].tls && self.driver.recv_buffered(conn_index) == 0;
        let arm = match result {
            1 => {
                self.driver.backend_conns[idx].data_waiting = true;
                let forwarding = self.driver.forward_conn[idx].is_some();
                // A TLS connection is read under the same rule as a plaintext
                // one: the bytes stay in the socket until a read parks or a
                // forward runs, so nothing is decrypted that no task asked
                // for. Once its `ReadClosed` has reported the peer's end,
                // it reads to the end with no reader (`tls_rearms`).
                self.executor.recv_waiters[idx] || forwarding || self.driver.tls_rearms(conn_index)
            }
            0 => {
                if count_hangup {
                    metrics::RECV_DIRECT.increment(metrics::recv_direct::HANGUP);
                }
                true
            }
            e if e == -libc::ECANCELED => false,
            e => {
                if count_hangup {
                    metrics::RECV_DIRECT.increment(metrics::recv_direct::HANGUP);
                }
                self.fail_read(conn_index, -e);
                false
            }
        };
        if arm {
            let need = self.driver.backend_conns[idx].need;
            if let Some(err) = self.driver.arm_recv(conn_index, need) {
                self.fail_reader(conn_index, err);
            }
        }
    }

    /// A TLS connection's `ReadClosed` completed: the peer's FIN or reset
    /// has arrived, or the socket has an error. The connection then receives
    /// with no reader until it reads the end (`Driver::tls_rearms`): the
    /// receive is armed now if none is in flight, and re-armed after each
    /// completion. An error result changes nothing; a receive reports it.
    fn complete_read_closed(&mut self, conn_index: u32, generation: u32, result: i32) {
        if !self.is_live(conn_index, generation) {
            return;
        }
        let idx = conn_index as usize;
        let state = &mut self.driver.backend_conns[idx];
        state.read_closed_armed = false;
        if result != 0 {
            return;
        }
        state.peer_end = true;
        if state.arm != RecvArm::Idle || state.recv_deferred {
            // A `Recv` in flight re-arms when it completes; a `Hangup`
            // completes now that the end has arrived.
            return;
        }
        let need = state.need;
        if let Some(err) = self.driver.arm_recv(conn_index, need) {
            self.fail_reader(conn_index, err);
        }
    }

    /// A `Writable` completed: keep its result for the `writable` future
    /// whose task is registered, wake it, and let the connection's queued
    /// sends go, which waited behind the `Writable` (contract 3).
    fn complete_writable(&mut self, conn_index: u32, generation: u32, result: i32) {
        let idx = conn_index as usize;
        if !self.is_live(conn_index, generation)
            || self.driver.backend_conns[idx].send != SendSide::Writable
        {
            return;
        }
        self.driver.backend_conns[idx].send = SendSide::Idle;
        if result == -libc::ECANCELED {
            return;
        }
        if let Some(task) = self.driver.send_queues[idx].writable_task {
            self.driver.backend_conns[idx].writable_event = Some((task, result));
        }
        self.wake_writable(conn_index);
        if self.driver.sends_outstanding(idx) {
            self.driver.mark_send_dirty(idx);
        }
    }

    /// Wake the task of a `writable` future waiting on `conn_index`, which
    /// polls again.
    fn wake_writable(&mut self, conn_index: u32) {
        if let Some(task) = self
            .driver
            .send_queues
            .get_mut(conn_index as usize)
            .and_then(|state| state.writable_task.take())
        {
            self.executor.wake_task(task);
        }
    }

    /// Mark in the completion table the awaited sends queued or in flight
    /// on a connection whose send waited for room
    /// (`Driver::room_waited_sends`), before any task reads
    /// `SendCompletion::waited_for_room`.
    fn mark_room_waited_sends(&mut self) {
        for id in self.driver.room_waited_sends.drain(..) {
            self.executor.send_completions.mark_send_waited_for_room(id);
        }
    }

    /// A send failed (`EPIPE`, `ECONNRESET`): fail the sends still queued
    /// behind it, and end the connection through `abort_connection`, which
    /// closes it, or keeps it open with its write half shut while it holds
    /// bytes no task has read, and tells the reader why.
    /// `Driver::complete_send` failed the failed operation's own sends.
    fn fail_connection_on_send_error(&mut self, conn_index: u32, e: io::Error) {
        // Every queued awaited send fails with the same error the write
        // produced (cloned per id — `io::Error` is not `Clone`), and every
        // bounded one gives its copy-pool permit back.
        self.driver.clear_pending_sends(conn_index as usize, || {
            crate::backend::portable::driver::clone_io_error(&e)
        });
        #[cfg(uring_engine_only)]
        {
            if self
                .driver
                .take_sealed(conn_index)
                .is_some_and(|s| s.close_notify)
            {
                self.driver.drop_retained_close_notify_flag(conn_index);
            }
            self.driver.sync_sealed(&mut self.executor);
        }
        // The reader learns of the write error too, not a clean end.
        self.abort_connection(conn_index, e);
    }

    /// UDP socket `idx`'s receive completed.
    ///
    /// On `UringBackend`, this handles a multishot `RecvMsgMulti` completion
    /// backed by a per-socket provided buffer ring, preserving `UDP_GRO`
    /// segment boundaries and `MSG_TRUNC` dropping on both connected and
    /// unconnected sockets. Elsewhere, it handles a one-shot `RecvFrom`
    /// completion and arms the next receive.
    fn complete_udp_recv(&mut self, idx: usize, result: i32, flags: u32) {
        #[cfg(uring_engine_only)]
        {
            fn parse_recvmsg_name(name: &[u8]) -> Option<std::net::SocketAddr> {
                if name.len() < std::mem::size_of::<libc::sa_family_t>() {
                    return None;
                }
                let max = std::mem::size_of::<libc::sockaddr_storage>();
                let copy_len = name.len().min(max);
                let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        name.as_ptr(),
                        &mut storage as *mut _ as *mut u8,
                        copy_len,
                    );
                }
                crate::backend::sockaddr_to_socket_addr(&storage, copy_len as u32)
            }

            if idx >= self.driver.udp_sockets.len() {
                return;
            }
            let has_more = flags & crate::backend::completion_backend::F_MORE != 0;
            if !has_more {
                self.driver.udp_sockets[idx].armed = false;
            }
            let bid_opt = crate::backend::completion_backend::completion_buffer_id(flags);

            if result <= 0 {
                if let Some(bid) = bid_opt {
                    self.driver.udp_provided_bufs[idx].on_handout();
                    self.driver.udp_pending_replenish.push((idx as u32, bid));
                }
                if !has_more {
                    self.driver.on_udp_recv_ended(idx, -result);
                }
                return;
            }

            self.driver.udp_sockets[idx].errors = 0;
            let Some(bid) = bid_opt else {
                if !has_more {
                    self.driver.arm_udp_recv(idx);
                }
                return;
            };
            self.driver.udp_provided_bufs[idx].on_handout();

            let buf_len = result as usize;
            let buf = {
                let udp_bufs = &self.driver.udp_provided_bufs[idx];
                let (buf_ptr, _) = udp_bufs.get_buffer(bid);
                // SAFETY: `buf_ptr` belongs to the socket's provided buffer
                // ring and stays valid until `bid` is replenished.
                unsafe { std::slice::from_raw_parts(buf_ptr, buf_len) }
            };

            let parse_result = crate::backend::uring::abi::RecvMsgOut::parse(
                buf,
                &self.driver.udp_sockets[idx].recv_msghdr,
            );
            let mut handed_to_queue = false;
            if let Ok(msg_out) = parse_result
                && !msg_out.is_name_data_truncated()
                && !msg_out.is_payload_truncated()
                && let Some(peer) = parse_recvmsg_name(msg_out.name_data())
            {
                metrics::UDP.increment(metrics::udp::DATAGRAMS_RECEIVED);
                if idx < self.executor.udp_recv_queues.len() {
                    if self.executor.udp_recv_queues[idx].len()
                        >= self.executor.udp_recv_queue_capacity
                    {
                        metrics::UDP.increment(metrics::udp::DATAGRAMS_DROPPED);
                    } else {
                        let payload = msg_out.payload_data();
                        let segment_size =
                            if self.driver.udp_gro && !msg_out.is_control_data_truncated() {
                                crate::backend::udp_gro::parse_segment_size(msg_out.control_data())
                                    .unwrap_or(0)
                            } else {
                                0
                            };
                        let payload_ptr = payload.as_ptr();
                        let payload_len = payload.len() as u32;
                        self.executor.udp_recv_queues[idx].push_back(
                            crate::runtime::PendingUdpDatagram {
                                peer,
                                buf: crate::runtime::PendingUdpBuf::Kernel {
                                    bid,
                                    ptr: payload_ptr,
                                    payload_len,
                                },
                                recv_at: self.driver.udp_batch_recv_at,
                                segment_size,
                                consumed: 0,
                            },
                        );
                        handed_to_queue = true;
                        self.executor.wake_udp_recv(idx as u32);
                    }
                }
            }

            if !handed_to_queue {
                self.driver.udp_pending_replenish.push((idx as u32, bid));
            }
            if !has_more {
                self.driver.arm_udp_recv(idx);
            }
        }
        #[cfg(not(uring_engine_only))]
        {
            let _ = flags;
            if idx >= self.driver.udp_sockets.len() {
                return;
            }
            if result == -libc::ECANCELED || result == -libc::EBADF {
                self.driver.take_udp_datagram(idx, result);
                return;
            }
            if result < 0 {
                self.driver.take_udp_datagram(idx, result);
                let e = io::Error::from_raw_os_error(-result);
                let errors = self.driver.udp_sockets[idx].errors;
                match udp_drain_action(&e, errors) {
                    DrainAction::Retry | DrainAction::Skip => {
                        self.driver.udp_sockets[idx].errors = errors + 1;
                        self.driver.arm_udp_recv(idx);
                    }
                    DrainAction::Stop => {
                        if self.driver.udp_log_due(idx) {
                            log_udp_drain_error(idx as u32, &e);
                        }
                        self.driver.udp_sockets[idx].errors = 0;
                        self.driver
                            .retry_udp_recv_at(idx, Instant::now() + UDP_RECV_RETRY);
                    }
                }
                return;
            }
            self.driver.udp_sockets[idx].errors = 0;
            if let Some((data, peer, segment_size)) = self.driver.take_udp_datagram(idx, result) {
                metrics::UDP.increment(metrics::udp::DATAGRAMS_RECEIVED);
                if self.executor.udp_recv_queues[idx].len() >= self.executor.udp_recv_queue_capacity
                {
                    // Drop on the floor, as the io_uring backend does.
                    metrics::UDP.increment(metrics::udp::DATAGRAMS_DROPPED);
                } else {
                    self.executor.udp_recv_queues[idx].push_back(
                        crate::runtime::PendingUdpDatagram {
                            peer,
                            buf: crate::runtime::PendingUdpBuf::Owned(data),
                            recv_at: std::time::Instant::now(),
                            segment_size: segment_size.into(),
                            consumed: 0,
                        },
                    );
                    self.executor.wake_udp_recv(idx as u32);
                }
            }
            self.driver.arm_udp_recv(idx);
        }
    }

    /// Completion of an asynchronous UDP send (`UD_UDP_SEND`) on `UringBackend`.
    ///
    /// A connected-peer send that failed with `-ECONNREFUSED` from an earlier
    /// datagram's ICMP error is resent once from its slot before releasing the
    /// slot and copy-pool buffer.
    #[cfg(uring_engine_only)]
    fn complete_udp_send(&mut self, udp_index: u32, payload: u32, result: i32) {
        let (slot_idx, pool_slot) = super::driver::decode_udp_send_payload(payload);
        let idx = udp_index as usize;

        if result == -libc::ECONNREFUSED
            && let Some(sock) = self.driver.udp_sockets.get_mut(idx)
            && let Some(slot) = sock.send_slots.get_mut(slot_idx as usize)
            && slot.to_connected_peer
            && !slot.resent
        {
            slot.resent = true;
            let fd = sock.fd;
            let op = if slot.fast_path {
                let (ptr, len) = slot.fast_buf;
                Op::SendDatagram {
                    fd,
                    buf: ptr as *const u8,
                    len,
                }
            } else {
                Op::SendMsgDatagram {
                    fd,
                    msg: (&*slot.send_msghdr as *const libc::msghdr).cast::<libc::c_void>(),
                }
            };
            let ud = encode_user_data(UD_UDP_SEND, udp_index, payload);
            // SAFETY: `slot` and `pool_slot` remain held until the retry
            // completes.
            if unsafe { self.driver.backend.submit(op, ud) }.is_ok() {
                return;
            }
        }

        self.driver.send_copy_pool.release(pool_slot);
        self.driver.capacity_released = true;

        let mut slot_returned = false;
        if idx < self.driver.udp_sockets.len() {
            let sock = &mut self.driver.udp_sockets[idx];
            if (slot_idx as usize) < sock.send_slots.len() {
                sock.send_freelist.push(slot_idx);
                slot_returned = true;
            }
        }

        if slot_returned {
            self.executor.wake_udp_send_ready(udp_index);
        }

        if result < 0 {
            metrics::UDP.increment(metrics::udp::SEND_ERRORS);
            self.driver.store_udp_send_error(udp_index, -result);
        } else {
            metrics::UDP.increment(metrics::udp::DATAGRAMS_SENT);
        }
    }

    /// The `SockOpt` or `SetSockOpt` of `conn_index`'s `SockOptFuture`
    /// completed: keep the result for the future and wake its task. A future dropped
    /// meanwhile left no task, and the result is dropped.
    fn complete_sock_opt(&mut self, conn_index: u32, generation: u32, result: i32) {
        let Some(read) = self.driver.sock_opts.get_mut(conn_index as usize) else {
            return;
        };
        if !read.in_flight || read.generation != generation {
            return;
        }
        read.in_flight = false;
        if let Some(task) = read.task {
            read.result = Some(result);
            self.executor.wake_task(task);
        }
    }

    /// A `Read`, `Write`, or `Fsync` the backend ran completed: account for it
    /// as a pool response is, release the fsyncs held behind a write, and wake
    /// its waiter.
    fn complete_disk(&mut self, slot: u32, result: i32) {
        let Some(key) = self.driver.take_disk_slot(slot) else {
            return;
        };
        if let Some(subsystem) = self.driver.disk_io_in_flight.remove(&key) {
            self.driver.disk_io_counts[subsystem as usize] -= 1;
        }
        self.driver.disk_io_borrowing.remove(&key);
        let released = self.driver.write_orders.end_write(key);
        self.executor.wake_disk_io_with(key, result, None);
        self.send_released_fsyncs(released);
    }

    /// An NVMe passthrough command (`Op::UringCmd80`) that `UringBackend` ran
    /// completed.
    #[cfg(uring_engine_only)]
    fn complete_nvme(&mut self, ud_raw: u64, payload: u32, result: i32) {
        let slab_idx = (payload & 0xFFFF) as u16;
        let Some(nvme_cmd_slab) = self.driver.nvme_cmd_slab.as_mut() else {
            return;
        };
        let Some(key) = nvme_cmd_slab.key_for(slab_idx, ud_raw) else {
            return;
        };
        let device_index = nvme_cmd_slab.release(slab_idx);
        if let Some(devices) = self.driver.nvme_devices.as_mut()
            && let Some(dev) = devices.get_mut(device_index)
        {
            dev.in_flight = dev.in_flight.saturating_sub(1);
        }
        // Encode a positive device status word as a negative value at or below
        // -0x1_0000 so the awaiting future decodes `NvmeStatus`, matching the
        // io_uring driver.
        let result = crate::nvme::status_result(result);
        self.executor.wake_disk_io(key, result);
    }

    /// An NVMe device's `Op::Close` completed on `UringBackend`: release its
    /// table slot.
    #[cfg(uring_engine_only)]
    fn complete_nvme_close(&mut self, device_index: u16) {
        if let Some(slot) = self.driver.nvme_backend_fds.get_mut(device_index as usize) {
            *slot = None;
        }
        if let Some(devices) = self.driver.nvme_devices.as_mut() {
            devices.release(device_index);
        }
    }

    /// An fs metadata operation (`OpenAt`, `Statx`, `RenameAt`, `UnlinkAt`,
    /// `MkDirAt`) that `UringBackend` ran completed.
    #[cfg(uring_engine_only)]
    fn complete_fs_meta(&mut self, slot: u32, result: i32) {
        let Some(meta) = self
            .driver
            .fs_meta_slots
            .get_mut(slot as usize)
            .and_then(Option::take)
        else {
            return;
        };
        self.driver.fs_meta_slots_free.push(slot);
        if let Some(subsystem) = self.driver.disk_io_in_flight.remove(&meta.key) {
            self.driver.disk_io_counts[subsystem as usize] -= 1;
        }
        match meta.op {
            super::driver::FsMetaOp::Open { kind, file_index } => {
                let opened = (result >= 0).then(|| {
                    // SAFETY: `Op::OpenAt` installed a fresh process fd;
                    // nothing else owns it.
                    unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(result) }
                });
                let key = meta.key;
                meta.reclaim();
                if self.executor.take_abandoned_open(key) {
                    drop(opened);
                    let files = match kind {
                        crate::fs::FileKind::Fs => &mut self.driver.fs_files,
                        crate::fs::FileKind::DirectIo => &mut self.driver.direct_io_files,
                    };
                    if let Some(files) = files {
                        files.release(file_index);
                    }
                    return;
                }
                if let Some(opened) = opened {
                    let fd = std::sync::Arc::new(opened);
                    if self.driver.backend_files
                        && let Err(err) = self.driver.offer_file_to_backend(kind, file_index, &fd)
                    {
                        let files = match kind {
                            crate::fs::FileKind::Fs => &mut self.driver.fs_files,
                            crate::fs::FileKind::DirectIo => &mut self.driver.direct_io_files,
                        };
                        if let Some(files) = files {
                            files.release(file_index);
                        }
                        let errno = err.raw_os_error().unwrap_or(libc::EIO);
                        self.executor.wake_disk_io(key, -errno);
                        return;
                    }
                    let fds = match kind {
                        crate::fs::FileKind::Fs => &mut self.driver.fs_fds,
                        crate::fs::FileKind::DirectIo => &mut self.driver.direct_io_fds,
                    };
                    fds[file_index as usize] = Some(fd);
                    self.executor.wake_disk_io(key, 0);
                } else {
                    let files = match kind {
                        crate::fs::FileKind::Fs => &mut self.driver.fs_files,
                        crate::fs::FileKind::DirectIo => &mut self.driver.direct_io_files,
                    };
                    if let Some(files) = files {
                        files.release(file_index);
                    }
                    self.executor.wake_disk_io(key, result);
                }
            }
            super::driver::FsMetaOp::Statx { buf } => {
                let metadata = if result >= 0 {
                    // SAFETY: the kernel wrote `buf` before posting the CQE
                    // and `buf` stays owned by `meta` until `reclaim`.
                    Some(crate::fs::Metadata::from_statx(unsafe { &*buf }))
                } else {
                    None
                };
                let key = meta.key;
                meta.reclaim();
                self.executor.wake_disk_io_with(key, result, metadata);
            }
            super::driver::FsMetaOp::PathOnly => {
                let key = meta.key;
                meta.reclaim();
                self.executor.wake_disk_io_with(key, result, None);
            }
        }
    }

    /// Steps 6b and 8: when a close is pending, poll the ready tasks, then
    /// drain the pending closes.
    ///
    /// A close requested before step 6 — a read or write error seen in step
    /// 4 — gives its task the step-6 poll before the teardown below (#371).
    /// A close requested after that poll — by a receive the forward resumes
    /// of 6a-bis armed and the backend refused, or by `on_tick` — comes too
    /// late for it, and `drain_send_completions` polls only when it
    /// delivered a settled send. So the task it woke is polled here, before
    /// `drain_pending_closes` drops it.
    ///
    /// The poll takes the whole ready queue, not only that task: tasks the
    /// step-6 pass's own `collect_wakeups` queued (one that woke itself
    /// through its `Waker`) and, at step 8, tasks `on_tick` spawned or woke
    /// through the executor are polled here too (a wake through a `Waker`
    /// from `on_tick` reaches the thread-local queue and is collected at step
    /// 2). Only in an iteration with a close pending: with none, this step
    /// polls nothing, and those tasks are polled by `drain_send_completions`
    /// if it delivers a settled send, otherwise in the next iteration.
    fn finalize_closes(&mut self) {
        if !self.driver.pending_closes.is_empty() && !self.executor.ready_queue.is_empty() {
            self.poll_ready_tasks();
        }
        self.drain_pending_closes();
    }

    /// Compute the wait timeout at step 2 of `run()`: zero when tasks are
    /// runnable or a `pending_closes` entry can finalize now (for example,
    /// after `release_orphans` queued a close), otherwise the nearest
    /// deadline or tick, adjusted for deferred receives.
    fn poll_timeout_before_wait(&mut self) -> Option<Duration> {
        let timeout = if self.executor.ready_queue.is_empty() && !self.has_ready_pending_close() {
            self.compute_poll_timeout()
        } else {
            Some(Duration::ZERO)
        };
        self.arm_deferred_recvs_before_wait(timeout)
    }

    /// Whether the pending close of `conn_index` waits for a bounded send in
    /// the admission FIFO: one left waiting when the connection's task
    /// returned (`ConnSendState::task_returned`). An explicit `close()`,
    /// `abort`, a panic, a shut write half or a queued close_notify fails
    /// the waiting sends instead, so none is left to hold the close; worker
    /// exit does not wait for them. `drain_pending_closes` runs every
    /// iteration, so a send that leaves the FIFO by a cancel releases the
    /// close in the iteration it was dropped in.
    fn close_held_for_waiting_send(&self, conn_index: u32) -> bool {
        let st = &self.driver.send_queues[conn_index as usize];
        st.task_returned
            && !st.aborted
            && !self.driver.shutdown_local
            && !self.driver.shutdown_flag.load(Ordering::Relaxed)
            && self.executor.send_waiting_on(conn_index)
    }

    /// Whether `pending_closes` holds a connection that `drain_pending_closes`
    /// can advance now (finalize, or place sealed output) without waiting for
    /// sends.
    ///
    /// `fire_deadlines` (handshake timeouts) and `release_orphans` at the top
    /// of the iteration can push to `pending_closes`, or a close deadline can
    /// pass, before `wait_for_io`. With `tick_timeout_us(0)`, blocking in
    /// `wait_for_io(None)` would hold that close until an unrelated event.
    fn has_ready_pending_close(&self) -> bool {
        if self.driver.pending_closes.is_empty() {
            return false;
        }
        let now = Instant::now();
        self.driver.pending_closes.iter().any(|&conn_index| {
            if self.driver.abort_drain_pending(conn_index) {
                return false;
            }
            let idx = conn_index as usize;
            let sq = &self.driver.send_queues[idx];
            !(self.driver.close_waits_for_sends(idx)
                || self.close_held_for_waiting_send(conn_index))
                || sq.aborted
                || sq.close_notify_deadline.is_some_and(|d| now >= d)
                || !self.driver.has_stream(idx)
        })
    }

    /// Finish teardown for connections whose close was requested, once
    /// their sends have completed.
    ///
    /// An entry with sends queued or a `Send` in flight
    /// (`Driver::close_waits_for_sends`) is retained for a later pass: the
    /// task stays alive so its awaited sends can complete, and each send's
    /// completion marks the connection for its next one. A send that fails
    /// clears the queue (`fail_connection_on_send_error`), which ends the
    /// wait. A graceful TLS close (`Driver::close_connection_graceful`) or
    /// fatal encrypt close (`DriverCtx::close`) has already queued its
    /// close_notify (or, on `uring_engine_only`, held it in `sealed`, which
    /// `place_sealed_at_close` places or drops here); an abrupt close
    /// (`Driver::close_connection`) sends no alert.
    ///
    /// The wait for the sends is unbounded for an established connection's
    /// close, as on io_uring. A connection closed before its handshake or
    /// connect completed, or closed after a TLS encrypt error
    /// (`DriverCtx::close`), has a `close_notify_deadline`. Once it passes,
    /// `finish_close` fails the sends that did not go and closes the
    /// connection: with a FIN when a close_notify was queued, and otherwise
    /// with a reset.
    ///
    /// Executor cleanup runs first — the slot must not be released (and
    /// reusable) while a stale parked future, waiter flags, or a recv-sink
    /// raw pointer still reference it.
    ///
    /// A bounded send left waiting for send-pool capacity when the
    /// connection's task returned holds the close as a queued send does
    /// (`close_held_for_waiting_send`): it keeps its place and is sent
    /// whole, all its pieces if it is split.
    fn drain_pending_closes(&mut self) {
        let mut i = 0;
        while i < self.driver.pending_closes.len() {
            let conn_index = self.driver.pending_closes[i];
            let idx = conn_index as usize;
            debug_assert!(
                self.driver.send_queues[idx].close_pending,
                "pending_closes entry {conn_index} without close_pending"
            );
            // A failed send's connection reads its socket before it closes;
            // `finish_abort_drain` clears `abort_draining` when the reading
            // ends.
            if self.driver.abort_drain_pending(conn_index) {
                i += 1;
                continue;
            }
            // An aborted connection writes nothing more (`submit_sends`), so
            // what is queued does not hold its close.
            let aborted = self.driver.send_queues[idx].aborted;
            let deadline_passed = self.driver.send_queues[idx]
                .close_notify_deadline
                .is_some_and(|deadline| std::time::Instant::now() >= deadline);
            let outstanding = self.driver.close_waits_for_sends(idx)
                || self.close_held_for_waiting_send(conn_index);
            let done = !outstanding || aborted || deadline_passed || !self.driver.has_stream(idx);
            if !done {
                i += 1;
                continue;
            }
            #[cfg(uring_engine_only)]
            {
                let send_failed = self.driver.backend_conns[idx].send_failed;
                let write_shut = self
                    .driver
                    .connections
                    .get(conn_index)
                    .is_some_and(|c| matches!(c.write, crate::connection::WriteHalf::Shutdown));
                let has_stream = self.driver.has_stream(idx);
                if !outstanding
                    && !aborted
                    && !deadline_passed
                    && !send_failed
                    && !write_shut
                    && has_stream
                    && self.driver.place_sealed_at_close(conn_index)
                {
                    self.driver.sync_sealed(&mut self.executor);
                    let generation = self.driver.connections.generation(conn_index);
                    self.executor.fail_waiting_bounded_sends(
                        conn_index,
                        generation,
                        io::ErrorKind::NotConnected,
                        "connection is closing",
                    );
                    i += 1;
                    continue;
                }
                if aborted || send_failed || !has_stream {
                    if self
                        .driver
                        .take_sealed(conn_index)
                        .is_some_and(|s| s.close_notify)
                    {
                        self.driver.drop_retained_close_notify_flag(conn_index);
                    }
                } else if deadline_passed || write_shut {
                    self.driver.drop_sealed(conn_index);
                }
                self.driver.sync_sealed(&mut self.executor);
            }
            self.driver.pending_closes.swap_remove(i);

            // A forward feeding this connection cannot make progress once the
            // sink is gone, and the source gets no further readable event if
            // its peer goes quiet — so fail it here rather than leave the
            // future parked forever.
            if let Some(source) = self.driver.forward_feeder[idx].take() {
                self.driver
                    .finish_forward(source, Some(io::Error::from_raw_os_error(libc::EPIPE)));
                self.executor.wake_recv(source);
            }
            // This connection's own forward, if it is a source. The awaiting
            // task usually lives at *another* index — a proxy's inbound task
            // owns the upstream connection — so the result is recorded rather
            // than dropped; `remove_connection` re-wakes that owner below, and
            // the future reads the count before checking the generation.
            // A new forward on a reused slot leaves it; the future matches
            // results by generation.
            // A source closed after a failed read resolves with that error,
            // which the future takes when it is polled (as `with_data_result`
            // takes it); a local close, or a close after the peer's FIN,
            // records none and resolves `Ok`.
            if self.driver.forward_conn[idx].is_some() {
                self.driver.finish_forward_at_close(conn_index);
            }
            self.driver.forward_resume_flag[idx] = false;
            // A `writable` future on another task than the connection's,
            // which `remove_connection` drops, polls again and finds the slot
            // released.
            self.wake_writable(conn_index);

            // Drops the connection's task if it is still alive, with the
            // driver state installed so the futures it holds clean up as
            // inside a poll.
            crate::runtime::io::with_driver_state(
                &mut self.driver,
                &mut self.executor,
                |_, executor| executor.remove_connection(conn_index),
            );
            self.driver.finish_close(conn_index);
        }
    }

    /// Wake the send-capacity FIFO head if any copy-pool permit came back
    /// this iteration, and clear the flag. Called once, as the last thing in
    /// the run loop; see the call site for why that point and not inside
    /// [`drain_send_completions`](Self::drain_send_completions).
    ///
    /// Separate from the loop body so the tests can drive it directly.
    ///
    /// Under `SendAdmissionOrder::Budget` it also runs when the admission
    /// queue asks for a scan (`Executor::send_scan_due`): a waiter can become
    /// able to pass the head without any permit coming back.
    fn wake_capacity_if_released(&mut self) {
        #[cfg(uring_engine_only)]
        self.driver.sync_sealed(&mut self.executor);
        if !(self.driver.capacity_released || self.executor.send_scan_due()) {
            return;
        }
        self.driver.capacity_released = false;
        #[cfg(not(uring_engine_only))]
        {
            let driver = &self.driver;
            self.executor
                .wake_send_capacity_in(&driver.send_copy_pool, |conn| driver.send_idle(conn));
        }
        #[cfg(uring_engine_only)]
        {
            // A pool slot may have come back for a task parked in `send_ready`.
            for udp_index in 0..self.executor.udp_send_ready_waiters.len() {
                self.executor.wake_udp_send_ready(udp_index as u32);
            }
            let mut serve = Vec::new();
            loop {
                let driver = &self.driver;
                self.executor
                    .wake_send_capacity_in(&driver.send_copy_pool, |conn| driver.send_idle(conn));
                self.executor.take_sealed_serve(&mut serve);
                if serve.is_empty() {
                    return;
                }
                let mut head_served = false;
                for ticket in serve.drain(..) {
                    let Some(conn_index) = self.executor.sealed_ticket_conn(ticket) else {
                        continue;
                    };
                    let was_head = self.executor.is_send_head(ticket);
                    let passing = !was_head
                        && matches!(
                            self.executor.send_admission_order(),
                            crate::SendAdmissionOrder::Budget { .. }
                        );
                    if passing {
                        self.driver.send_copy_pool.begin_passing();
                    }
                    let served = self.driver.serve_sealed(conn_index);
                    if passing {
                        self.driver.send_copy_pool.end_passing();
                    }
                    if served {
                        if passing {
                            self.executor.mark_sealed_ticket_passed(ticket);
                        } else {
                            self.executor.remove_sealed_ticket(ticket);
                        }
                        head_served |= was_head;
                    }
                }
                if !head_served {
                    return;
                }
            }
        }
    }

    /// Deliver the sends that step 4's completions settled, and mark the
    /// ones that waited for room, before step 6 polls the tasks they woke.
    fn deliver_settled_sends(&mut self) {
        self.mark_room_waited_sends();
        while let Some((id, result)) = self.driver.settled_sends.pop_front() {
            self.executor.complete_send(id, result);
        }
    }

    /// Drain the driver's settled sends and re-poll the tasks they woke.
    ///
    /// `Driver::settled_sends` is keyed by id rather than by connection;
    /// `Executor::complete_send` routes each result to the operation that
    /// produced it. Draining here keeps the results ahead of
    /// `drain_pending_closes`, so a send whose last byte reached the socket
    /// is recorded `Ok` before `Executor::remove_connection` would resolve
    /// it as `ConnectionAborted`.
    ///
    /// Returned copy-pool permits are *not* signalled here: the driver sets
    /// `capacity_released` wherever a permit goes back, and the run loop
    /// issues one `wake_send_capacity` per iteration (see step 8a).
    fn drain_send_completions(&mut self) {
        self.mark_room_waited_sends();
        loop {
            let mut delivered = false;
            while let Some((id, result)) = self.driver.settled_sends.pop_front() {
                self.executor.complete_send(id, result);
                delivered = true;
            }
            if !delivered {
                break;
            }
            // Re-poll tasks woken by the completions so they can consume
            // the results and potentially submit more sends.
            self.executor.collect_wakeups();
            self.poll_ready_tasks();
        }
    }

    /// Fire all expired timers and push the associated tasks to the ready queue.
    fn fire_expired_timers(&mut self) {
        self.executor.fire_expired_timers();

        // Check for timed-out connect operations. `connect_pending` counts
        // armed deadlines so the common no-outbound-connects case skips the
        // scan entirely. The scan also finds the earliest deadline left,
        // which bounds the next wait (`next_connect_deadline`).
        if self.driver.connect_pending > 0 {
            let now = Instant::now();
            let mut timed_out: Vec<u32> = Vec::new();
            let mut min: Option<Instant> = None;
            for (idx, deadline) in self.driver.connect_deadlines.iter().enumerate() {
                if let Some(dl) = *deadline {
                    if now >= dl {
                        timed_out.push(idx as u32);
                    } else {
                        min = Some(min.map_or(dl, |m| m.min(dl)));
                    }
                }
            }
            self.driver.connect_deadline_min = min;
            for conn_index in timed_out {
                self.driver.connect_deadlines[conn_index as usize] = None;
                self.driver.connect_pending -= 1;
                self.driver
                    .connect_retries
                    .retain(|r| r.conn_index != conn_index);
                let err = io::Error::new(io::ErrorKind::TimedOut, "connect timed out");
                self.executor.wake_connect(conn_index, Err(err));
                self.driver.close_connection(conn_index);
            }
        }
    }

    /// Resubmit `AF_UNIX` connects whose full-backlog `EAGAIN` retry is due
    /// (`Driver::connect_retries`).
    ///
    /// An entry is dropped when its slot no longer holds the connect (a later
    /// generation, a completed or closed connect). One whose deadline has
    /// passed is not resubmitted: `fire_expired_timers` removes it and
    /// resolves the connect `TimedOut`. An entry whose `ConnectFuture` was
    /// dropped closes its connection, since no completion is coming.
    pub(crate) fn retry_connects(&mut self, now: Instant) {
        let mut i = 0;
        while i < self.driver.connect_retries.len() {
            let (ci, generation, next_at) = {
                let entry = &self.driver.connect_retries[i];
                (entry.conn_index, entry.generation, entry.next_at)
            };
            let idx = ci as usize;
            let live = self.driver.connections.get(ci).is_some_and(|c| {
                c.generation == generation && matches!(c.lifecycle, Lifecycle::Connecting)
            });
            if !live {
                self.driver.connect_retries.swap_remove(i);
                continue;
            }
            if !self.executor.connect_waiters[idx] {
                self.driver.connect_retries.swap_remove(i);
                self.driver.close_connection(ci);
                continue;
            }
            let expired = self.driver.connect_deadlines[idx].is_some_and(|d| d <= now);
            if expired {
                // Left for `fire_expired_timers`, which removes it and
                // resolves `TimedOut`.
                i += 1;
                continue;
            }
            match next_at {
                Some(at) if at <= now => {}
                _ => {
                    i += 1;
                    continue;
                }
            }
            let Some(fd) = self.driver.backend_conns[idx].fd else {
                self.driver.connect_retries.swap_remove(i);
                continue;
            };
            let Some((storage, addr_len)) = self.driver.connect_retries[i].addr.take() else {
                debug_assert!(false, "ConnectRetry due with no stored address");
                self.driver.connect_retries.swap_remove(i);
                continue;
            };
            let slot = match self.driver.connect_slots_free.pop() {
                Some(slot) => slot,
                None => {
                    self.driver.connect_slots.push(None);
                    (self.driver.connect_slots.len() - 1) as u32
                }
            };
            let addr_ptr: *const libc::sockaddr_storage = &*storage;
            let op = Op::Connect {
                fd,
                addr: addr_ptr,
                addr_len,
            };
            // SAFETY: `storage` stays owned by `connect_slots[slot]` until
            // the completion arrives, and nothing writes it.
            let submitted = unsafe {
                self.driver
                    .backend
                    .submit(op, encode_user_data(UD_CONNECT, ci, slot))
            };
            if submitted.is_ok() {
                self.driver.connect_slots[slot as usize] = Some(super::driver::InFlightConnect {
                    conn_index: ci,
                    generation,
                    addr: storage,
                    addr_len,
                });
                self.driver.backend_conns[idx].send = SendSide::Connect { slot };
                self.driver.connect_retries[i].next_at = None;
            } else {
                self.driver.connect_slots_free.push(slot);
                self.driver
                    .schedule_connect_retry(ci, generation, storage, addr_len, now);
            }
            i += 1;
        }
    }

    /// The bound on the backend's wait: the earliest of the next tick
    /// (`ConfigBuilder::tick_timeout_us`), the earliest timer (a heap peek),
    /// TLS handshake deadline, connect deadline, connect retry and close
    /// deadline. `None`, a wait with no bound, when there is no tick and no
    /// deadline. The io_uring driver bounds its wait the same way
    /// (`wait_bound`).
    fn compute_poll_timeout(&mut self) -> Option<Duration> {
        let deadline = [
            self.executor.timer_pool.next_deadline(),
            self.driver.handshake_deadlines.next_deadline(),
            self.driver.next_connect_deadline(),
            self.driver.next_connect_retry(),
            self.driver.next_close_deadline(),
            self.driver.next_close_drain_deadline(),
            self.driver.next_udp_retry(),
        ]
        .into_iter()
        .flatten()
        .min();
        let until = deadline.map(|d| d.saturating_duration_since(Instant::now()));
        match (until, self.tick) {
            (Some(until), Some(tick)) => Some(until.min(tick)),
            (until, tick) => until.or(tick),
        }
    }

    /// Close every TLS connection whose handshake has not completed by its
    /// deadline (`ConfigBuilder::tls_handshake_timeout`). An outbound connect
    /// resolves `TimedOut`; an inbound connection has no task to report to.
    fn check_handshake_deadlines(&mut self) {
        if self.driver.handshake_deadlines.is_empty() {
            return;
        }
        let now = Instant::now();
        loop {
            let driver = &mut self.driver;
            let Some(conn_index) = driver.handshake_deadlines.pop_expired(now, |i, g| {
                crate::tls::handshake_deadline::in_progress(&driver.connections, i, g)
            }) else {
                return;
            };
            metrics::CONNECTIONS.increment(metrics::conn::TLS_HANDSHAKE_TIMEOUT);
            self.executor
                .wake_connect(conn_index, Err(crate::tls::handshake_deadline::timed_out()));
            self.driver.close_connection(conn_index);
        }
    }

    /// Spawn an async task for a newly accepted connection.
    fn spawn_accept_task(&mut self, conn_index: u32) {
        let generation = self.driver.connections.generation(conn_index);
        let conn_ctx = ConnCtx::new(conn_index, generation);
        // The handler owns the read side for the connection's lifetime; record
        // the claim here, since `Connection::for_accept` cannot reach the
        // driver from outside a task poll.
        self.driver.recv_half_taken[conn_index as usize] = true;
        self.driver.send_half_taken[conn_index as usize] = true;
        let conn = crate::Connection::for_accept(conn_ctx);
        let future = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Box::pin(self.handler.on_accept(conn))
        })) {
            Ok(future) => future,
            Err(payload) => {
                // The handler panicked building the connection's future:
                // close the connection and skip task setup.
                self.driver.close_connection(conn_index);
                self.driver
                    .panic_reporter
                    .report("handler on_accept", &*payload);
                return;
            }
        };
        self.executor.owner_task[conn_index as usize] = Some(conn_index);
        self.executor.task_slab.spawn(conn_index, future);
        self.executor.ready_queue.push_back(conn_index);
    }

    /// Poll all tasks in the ready queue (both connection and standalone tasks).
    fn poll_ready_tasks(&mut self) {
        // First release what futures dropped outside the executor left
        // behind (for example, a closed connection's timer slot), so tasks
        // polled in this pass can reuse it.
        crate::fs::release_orphans(&mut self.driver, &mut self.executor);
        self.mark_room_waited_sends();
        // Form raw pointers once and access driver/executor exclusively through
        // them for the duration of this method. This avoids Stacked Borrows
        // violations: accessing self.driver or self.executor directly after
        // forming these pointers would invalidate them, but futures dereference
        // them via with_state() during poll.
        let driver = &mut self.driver as *mut Driver;
        let executor = &mut self.executor as *mut Executor;

        // Safety: We have valid mutable references to self.driver and self.executor
        // that outlive this method. Creating NonNull from &mut is safe.
        let mut driver_state = DriverState {
            driver: unsafe { NonNull::new_unchecked(driver) },
            executor: unsafe { NonNull::new_unchecked(executor) },
        };
        let driver_state_guard = unsafe { set_driver_state_guarded(&mut driver_state) };

        // Safety: we have exclusive access to driver/executor via self, and
        // only access them through these raw pointers until the guard drops.
        let driver = unsafe { &mut *driver };
        let executor = unsafe { &mut *executor };

        // Per-batch dedup: same strategy as the io_uring backend.
        // See that backend's poll_ready_tasks for the full safety argument,
        // including the initial_len boundary that prevents lost wakeups when
        // the internal wake path re-queues a task mid-pass, and why a
        // Context-driven self-wake is not polled again within the same pass.

        let initial_len = executor.ready_queue.len();

        // Bytes sealed before this pass (by the previous pass's last tasks,
        // or while completions were drained) do not count towards a flush
        // inside it.
        driver.send_copy_pool.take_sealed_bytes();

        let mut i = 0;
        while i < executor.ready_queue.len() {
            // Once the tasks polled so far have sealed `SUBMIT_AFTER_SEALED`
            // bytes of TLS records, submit queued sends and flush the backend
            // before polling the next task. On `UringBackend` the SQEs pushed
            // so far enter the kernel now, before the next task seals its
            // records, instead of waiting for every ready task to run
            // (docs/journal/2026-12-tls-large-reply-copy-cost.md). On
            // `MioBackend` and `RingkernBackend` TLS does not seal into
            // `SendCopyPool` slots and `CompletionBackend::flush` is a no-op.
            if driver.send_copy_pool.sealed_bytes() >= SUBMIT_AFTER_SEALED {
                driver.send_copy_pool.take_sealed_bytes();
                driver.submit_dirty_sends();
                #[cfg(uring_engine_only)]
                metrics::RING.increment(metrics::ring::SUBMIT_MID_PASS);
                // A refused submit leaves the SQEs queued for the next flush
                // or `wait_for_io`.
                let _ = driver.backend.flush();
            }
            let raw_id = executor.ready_queue[i];
            let in_initial_batch = i < initial_len;
            i += 1;

            if raw_id & STANDALONE_BIT != 0 {
                // Standalone task.
                let task_idx = (raw_id & !STANDALONE_BIT) as usize;
                if in_initial_batch && task_idx < executor.poll_dedup_standalone.len() {
                    if executor.poll_dedup_standalone[task_idx] {
                        continue;
                    }
                    executor.poll_dedup_standalone[task_idx] = true;
                }
                let task_idx = task_idx as u32;
                if let Some(mut fut) = executor.standalone_slab.take_ready(task_idx) {
                    let waker = standalone_waker(executor.wakes.id(), task_idx);
                    let mut cx = Context::from_waker(&waker);

                    CURRENT_TASK_ID.with(|c| c.set(raw_id));
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        fut.as_mut().poll(&mut cx)
                    }));
                    match result {
                        Ok(std::task::Poll::Ready(())) => {
                            executor.standalone_slab.remove(task_idx);
                            if let Some(payload) = crate::task_panic::drop_caught(fut) {
                                driver.panic_reporter.report("standalone task", &*payload);
                            }
                        }
                        Ok(std::task::Poll::Pending) => {
                            match executor.standalone_slab.park(task_idx, fut) {
                                Park::Parked => {}
                                // Woken during the poll: its slot read `Polling`.
                                Park::Woken => executor.ready_queue.push_back(raw_id),
                                // It cancelled itself. `Drop` is user code, and a
                                // panic in it must not end the worker.
                                Park::Cancelled(fut) => {
                                    let dropped = crate::task_panic::drop_caught(fut);
                                    executor.standalone_slab.remove(task_idx);
                                    if let Some(payload) = dropped {
                                        driver.panic_reporter.report("standalone task", &*payload);
                                    }
                                }
                            }
                        }
                        Err(payload) => {
                            let dropped = crate::task_panic::drop_caught(fut);
                            executor.standalone_slab.remove(task_idx);
                            driver.panic_reporter.report("standalone task", &*payload);
                            if let Some(payload) = dropped {
                                driver.panic_reporter.report("standalone task", &*payload);
                            }
                        }
                    }
                }
            } else {
                // Connection task.
                let conn_index = raw_id as usize;
                if in_initial_batch && conn_index < executor.poll_dedup_conn.len() {
                    if executor.poll_dedup_conn[conn_index] {
                        continue;
                    }
                    executor.poll_dedup_conn[conn_index] = true;
                }
                let conn_index = conn_index as u32;
                if let Some(mut fut) = executor.task_slab.take_ready(conn_index) {
                    let waker = conn_waker(executor.wakes.id(), conn_index);
                    let mut cx = Context::from_waker(&waker);

                    CURRENT_TASK_ID.with(|c| c.set(conn_index));
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        fut.as_mut().poll(&mut cx)
                    }));
                    match result {
                        Ok(std::task::Poll::Ready(())) => {
                            // Task completed — connection handler is done.
                            crate::runtime::io::close_for_ended_task(
                                driver, executor, conn_index, false,
                            );
                            executor.remove_connection_task(conn_index);
                            if let Some(payload) = crate::task_panic::drop_caught(fut) {
                                driver.panic_reporter.report(
                                    &format!("connection task (connection {conn_index} closed)"),
                                    &*payload,
                                );
                            }
                        }
                        Ok(std::task::Poll::Pending) => {
                            // Woken during the poll: its slot read `Polling`.
                            if executor.task_slab.park(conn_index, fut) {
                                executor.ready_queue.push_back(conn_index);
                            }
                        }
                        Err(payload) => {
                            // Close first: a half owned by a top-level future
                            // drops below, after `catch_unwind` returned, and
                            // would otherwise send close_notify.
                            crate::runtime::io::close_for_ended_task(
                                driver, executor, conn_index, true,
                            );
                            let dropped = crate::task_panic::drop_caught(fut);
                            executor.remove_connection_task(conn_index);
                            let site = format!("connection task (connection {conn_index} closed)");
                            driver.panic_reporter.report(&site, &*payload);
                            if let Some(payload) = dropped {
                                driver.panic_reporter.report(&site, &*payload);
                            }
                        }
                    }
                }
            }
        }

        // Reset dedup bits for the initial-batch entries only.
        let reset_end = initial_len.min(executor.ready_queue.len());
        for idx in 0..reset_end {
            let raw_id = executor.ready_queue[idx];
            if raw_id & STANDALONE_BIT != 0 {
                let task_idx = (raw_id & !STANDALONE_BIT) as usize;
                if task_idx < executor.poll_dedup_standalone.len() {
                    executor.poll_dedup_standalone[task_idx] = false;
                }
            } else {
                let conn_index = raw_id as usize;
                if conn_index < executor.poll_dedup_conn.len() {
                    executor.poll_dedup_conn[conn_index] = false;
                }
            }
        }

        drop(driver_state_guard);

        // Clear processed entries.
        executor.ready_queue.clear();

        // Drain any wakeups that happened during polling.
        executor.collect_wakeups();
    }
}

/// TLS record bytes sealed since the task pass began or since its last
/// mid-pass flush, after which the pass submits dirty sends and flushes the
/// backend before polling its next task
/// (docs/journal/2026-12-tls-large-reply-copy-cost.md).
const SUBMIT_AFTER_SEALED: usize = 64 * 1024;

/// `AsyncEventLoop::flush_interval` for `config`: `flush_interval_us` on
/// `UringBackend`, unless it is 0 or the ring uses SQPOLL, where the
/// kernel's thread submits.
fn flush_interval(config: &Config) -> Option<Duration> {
    (cfg!(uring_engine_only) && !config.sqpoll && config.flush_interval_us > 0)
        .then(|| Duration::from_micros(config.flush_interval_us))
}

/// Logs the error that delayed a UDP socket's next receive.
#[cfg(not(uring_engine_only))]
fn log_udp_drain_error(udp_index: u32, e: &io::Error) {
    if e.kind() != io::ErrorKind::WouldBlock {
        log::warn!(
            "udp socket {udp_index}: receive failed, next receive in {} ms: {e}",
            UDP_RECV_RETRY.as_millis()
        );
    }
}

#[cfg(test)]
mod tests {
    //! Event-loop tests for the bounded-send path.
    //!
    //! The driver-level bounded-send tests live in
    //! `backend/portable/driver.rs`. The ones here need an `Executor` as
    //! well — the two orders in which a completion and a teardown can reach
    //! it (the close route and the returning-task route), and the capacity
    //! wake the loop issues once per iteration — so they build a whole
    //! `AsyncEventLoop` and call the run-loop steps directly. The
    //! connection scaffolding (`attach_conn`, `token`) is shared with the
    //! driver tests.

    use super::*;

    use crate::backend::completion_backend::F_WAITED;
    use crate::backend::portable::driver::CLOSE_DRAIN_TIMEOUT;
    use crate::backend::portable::driver::tests::{
        attach_backend_conn, attach_backend_conn_with, attach_conn, set_socket_buf, token,
    };
    use crate::backend::udp_drain::MAX_DRAIN_ERRORS;
    use crate::config::ConfigBuilder;

    use std::future::Future;
    use std::io::Read;

    /// A handler that does nothing: these tests never accept a connection
    /// through the loop, they attach one directly.
    struct NoopHandler;

    impl AsyncEventHandler for NoopHandler {
        #[allow(clippy::manual_async_fn)]
        fn on_accept(&self, _conn: crate::Connection) -> impl Future<Output = ()> + 'static {
            async move {}
        }

        fn create_for_worker(_worker_id: usize) -> Self {
            NoopHandler
        }
    }

    /// Single-worker config with the driver tests' tiny 4 x 64-byte send
    /// pool, and no filesystem subsystem so no disk-I/O threads start.
    fn test_config() -> Config {
        ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .no_fs()
            .build()
            .expect("valid test config")
    }

    /// Build an event loop with no acceptor and no optional subsystems.
    ///
    /// `prepare_run` is not called; it does nothing on mio. As in
    /// `driver::tests::test_driver`,
    /// the returned `WakeHandle` must stay bound for the loop's lifetime.
    fn test_loop(config: &Config) -> (AsyncEventLoop<NoopHandler>, crate::wakeup::WakeHandle) {
        test_loop_with_accept(config, None)
    }

    /// A sleep dropped on a worker other than the one that allocated its
    /// timer slot releases nothing. The slot is in the first worker's pool;
    /// releasing it into the second's would put a live slot on that pool's
    /// free list.
    #[test]
    fn a_sleep_dropped_on_another_worker_releases_nothing() {
        let config = test_config();
        let (mut first, _first_wake) = test_loop(&config);
        let sleep = {
            let mut state = DriverState {
                driver: NonNull::from(&mut first.driver),
                executor: NonNull::from(&mut first.executor),
            };
            let _guard = unsafe { set_driver_state_guarded(&mut state) };
            crate::runtime::io::try_sleep(Duration::from_secs(60)).expect("a free timer slot")
        };
        // Registering the second worker makes it this thread's worker.
        let (mut second, _second_wake) = test_loop(&config);
        let first_generations = first.executor.timer_pool.generations.clone();
        let second_generations = second.executor.timer_pool.generations.clone();
        {
            let mut state = DriverState {
                driver: NonNull::from(&mut second.driver),
                executor: NonNull::from(&mut second.executor),
            };
            let _guard = unsafe { set_driver_state_guarded(&mut state) };
            drop(sleep);
        }
        crate::fs::release_orphans(&mut second.driver, &mut second.executor);
        assert_eq!(second.executor.timer_pool.generations, second_generations);
        assert_eq!(first.executor.timer_pool.generations, first_generations);
    }

    /// Run `f` with `el`'s driver and executor as this thread's driver state,
    /// as a task poll does.
    fn in_poll<R>(el: &mut AsyncEventLoop<NoopHandler>, f: impl FnOnce() -> R) -> R {
        let mut state = DriverState {
            driver: NonNull::from(&mut el.driver),
            executor: NonNull::from(&mut el.executor),
        };
        let _guard = unsafe { set_driver_state_guarded(&mut state) };
        f()
    }

    /// Give `el` a resolver pool of `threads` threads. Its answers go to a
    /// channel nothing drains, so a request stays pending until its future
    /// goes. The pool's threads hold `wake` open while they can still write
    /// to it.
    fn give_resolver(
        el: &mut AsyncEventLoop<NoopHandler>,
        threads: usize,
        wake: &crate::wakeup::WakeHandle,
    ) -> crossbeam_channel::Receiver<crate::resolver::ResolveResponse> {
        let (tx, rx) = crossbeam_channel::unbounded();
        el.driver.resolve_tx = Some(tx);
        el.driver.resolver = Some(Arc::new(crate::resolver::ResolverPool::start(
            threads,
            Arc::from(vec![wake.clone()]),
        )));
        rx
    }

    /// The same for the blocking pool.
    fn give_blocking_pool(
        el: &mut AsyncEventLoop<NoopHandler>,
        threads: usize,
        wake: &crate::wakeup::WakeHandle,
    ) -> crossbeam_channel::Receiver<crate::blocking::BlockingResponse> {
        let (tx, rx) = crossbeam_channel::unbounded();
        el.driver.blocking_tx = Some(tx);
        el.driver.blocking_pool = Some(Arc::new(crate::blocking::BlockingPool::start(
            threads,
            Arc::from(vec![wake.clone()]),
        )));
        rx
    }

    /// A resolve future dropped before its result arrives removes its
    /// `pending_resolves` entry: at once inside a task poll, and through the
    /// orphan queue outside one. A request the pool cannot take leaves no
    /// entry either (#582).
    #[test]
    fn a_dropped_resolve_future_leaves_no_entry() {
        let config = test_config();
        let (mut el, wake) = test_loop(&config);

        // A pool with no threads cannot take the request.
        let _answers = give_resolver(&mut el, 0, &wake);
        assert!(in_poll(&mut el, || crate::runtime::io::resolve("127.0.0.1", 80)).is_err());
        assert!(el.executor.pending_resolves.is_empty());

        let _answers = give_resolver(&mut el, 1, &wake);
        let start = |el: &mut AsyncEventLoop<NoopHandler>| {
            in_poll(el, || {
                crate::runtime::io::resolve("127.0.0.1", 80).expect("resolve")
            })
        };

        // Dropped inside a task poll.
        let resolving = start(&mut el);
        assert_eq!(el.executor.pending_resolves.len(), 1);
        in_poll(&mut el, || drop(resolving));
        assert!(el.executor.pending_resolves.is_empty());

        // Dropped outside one, as at connection teardown.
        let resolving = start(&mut el);
        drop(resolving);
        assert_eq!(
            el.executor.pending_resolves.len(),
            1,
            "outside a poll the release waits for the event loop"
        );
        crate::fs::release_orphans(&mut el.driver, &mut el.executor);
        assert!(el.executor.pending_resolves.is_empty());
    }

    /// A `spawn_blocking` request the pool cannot take leaves no entry
    /// (#582).
    #[test]
    fn a_failed_blocking_request_leaves_no_entry() {
        let config = test_config();
        let (mut el, wake) = test_loop(&config);
        let _results = give_blocking_pool(&mut el, 0, &wake);
        assert!(in_poll(&mut el, || crate::runtime::io::spawn_blocking(|| ())).is_err());
        assert!(el.executor.pending_blocking.is_empty());
    }

    /// A resolve future or blocking handle dropped on a worker other than
    /// the one that created it releases nothing. Request ids start at 0 on
    /// every worker, so a release there would remove that worker's own,
    /// unrelated request (#582).
    #[test]
    fn a_handle_dropped_on_another_worker_releases_nothing() {
        let config = test_config();
        let (mut first, first_wake) = test_loop(&config);
        let _a = give_resolver(&mut first, 1, &first_wake);
        let _b = give_blocking_pool(&mut first, 1, &first_wake);
        let resolving = in_poll(&mut first, || {
            crate::runtime::io::resolve("127.0.0.1", 80).expect("resolve")
        });
        let blocking = in_poll(&mut first, || {
            crate::runtime::io::spawn_blocking(|| ()).expect("spawn_blocking")
        });

        // Registering the second worker makes it this thread's worker. Its
        // own requests get the same ids as the first worker's.
        let (mut second, second_wake) = test_loop(&config);
        let _c = give_resolver(&mut second, 1, &second_wake);
        let _d = give_blocking_pool(&mut second, 1, &second_wake);
        let _own_resolving = in_poll(&mut second, || {
            crate::runtime::io::resolve("127.0.0.1", 80).expect("resolve")
        });
        let _own_blocking = in_poll(&mut second, || {
            crate::runtime::io::spawn_blocking(|| ()).expect("spawn_blocking")
        });

        in_poll(&mut second, || {
            drop(resolving);
            drop(blocking);
        });
        crate::fs::release_orphans(&mut second.driver, &mut second.executor);
        assert_eq!(second.executor.pending_resolves.len(), 1);
        assert_eq!(second.executor.pending_blocking.len(), 1);
        assert_eq!(first.executor.pending_resolves.len(), 1);
        assert_eq!(first.executor.pending_blocking.len(), 1);
    }

    /// [`test_loop`] with an acceptor channel, for the tests that drive
    /// `drain_channels`' accept path.
    fn test_loop_with_accept(
        config: &Config,
        accept_rx: Option<crate::handoff::Receiver<crate::acceptor::AcceptedConn>>,
    ) -> (AsyncEventLoop<NoopHandler>, crate::wakeup::WakeHandle) {
        test_loop_with_handler(config, NoopHandler, accept_rx)
    }

    /// [`test_loop_with_accept`] for a handler whose `on_accept` the test
    /// drives through `spawn_accept_task`.
    fn test_loop_with_handler<H: AsyncEventHandler>(
        config: &Config,
        handler: H,
        accept_rx: Option<crate::handoff::Receiver<crate::acceptor::AcceptedConn>>,
    ) -> (AsyncEventLoop<H>, crate::wakeup::WakeHandle) {
        let ((), handle) = crate::wakeup::create_wake_fd().expect("wake fd");
        let event_loop = AsyncEventLoop::new(
            config,
            handler,
            accept_rx,
            handle.as_wake_fd(),
            Arc::new(AtomicBool::new(false)),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .expect("build mio event loop");
        (event_loop, handle)
    }

    /// [`test_loop`] with a resolve channel, for the tests of when
    /// `drain_channels` reads the pools' channels. Returns the sender a
    /// resolver thread would answer on.
    fn test_loop_with_resolve(
        config: &Config,
    ) -> (
        AsyncEventLoop<NoopHandler>,
        crate::wakeup::WakeHandle,
        crossbeam_channel::Sender<crate::resolver::ResolveResponse>,
    ) {
        let ((), handle) = crate::wakeup::create_wake_fd().expect("wake fd");
        let (tx, rx) = crossbeam_channel::unbounded();
        let event_loop = AsyncEventLoop::new(
            config,
            NoopHandler,
            None,
            handle.as_wake_fd(),
            Arc::new(AtomicBool::new(false)),
            Some(rx),
            Some(tx.clone()),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .expect("build mio event loop");
        (event_loop, handle, tx)
    }

    /// Send a resolve response for `request_id` and wake the worker from
    /// another thread, as a resolver thread does.
    fn answer_resolve(
        tx: &crossbeam_channel::Sender<crate::resolver::ResolveResponse>,
        wake: &crate::wakeup::WakeHandle,
        request_id: u64,
    ) {
        let (tx, wake) = (tx.clone(), wake.clone());
        std::thread::spawn(move || {
            tx.send(crate::resolver::ResolveResponse {
                request_id,
                result: Ok("127.0.0.1:1".parse().unwrap()),
            })
            .unwrap();
            wake.wake();
        })
        .join()
        .unwrap();
    }

    fn resolved(el: &AsyncEventLoop<NoopHandler>, request_id: u64) -> bool {
        el.executor
            .pending_resolves
            .get(&request_id)
            .is_some_and(|(_, slot)| slot.is_some())
    }

    /// A pool response is read by the `drain_channels` that follows the wait
    /// its wake ended, and not before a wake: the resolve, spawn and blocking
    /// channels are read only after one.
    #[test]
    fn a_pool_response_is_drained_after_its_wake() {
        let config = test_config();
        let (mut el, wake, tx) = test_loop_with_resolve(&config);
        el.executor.pending_resolves.insert(1, (0, None));
        el.executor.pending_resolves.insert(2, (0, None));

        // A response with no wake yet is left in the channel.
        tx.send(crate::resolver::ResolveResponse {
            request_id: 1,
            result: Ok("127.0.0.1:1".parse().unwrap()),
        })
        .unwrap();
        el.wait_for_io(Some(Duration::ZERO)).unwrap();
        el.drain_channels();
        assert!(!resolved(&el, 1), "drained without a wake");

        // The wake that follows a response ends the wait, and the drain
        // after it delivers both.
        answer_resolve(&tx, &wake, 2);
        let start = Instant::now();
        el.wait_for_io(Some(Duration::from_secs(5))).unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "the wake did not end the wait"
        );
        el.drain_channels();
        assert!(resolved(&el, 1), "the earlier response was not delivered");
        assert!(resolved(&el, 2), "the response was not delivered");
    }

    /// A response sent and woken after `drain_channels` read its channel is
    /// read by the next iteration: its wake ends the next wait at once.
    #[test]
    fn a_pool_response_sent_after_the_drain_is_drained_next() {
        let config = test_config();
        let (mut el, wake, tx) = test_loop_with_resolve(&config);
        el.executor.pending_resolves.insert(1, (0, None));
        el.executor.pending_resolves.insert(2, (0, None));

        answer_resolve(&tx, &wake, 1);
        el.wait_for_io(Some(Duration::from_secs(5))).unwrap();
        el.drain_channels();
        assert!(resolved(&el, 1), "the first response was not delivered");

        // Sent after the drain above read the channel.
        answer_resolve(&tx, &wake, 2);
        let start = Instant::now();
        el.wait_for_io(Some(Duration::from_secs(5))).unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "the second wake did not end the wait"
        );
        el.drain_channels();
        assert!(resolved(&el, 2), "the second response was not delivered");
    }

    /// `drain_channels` clears the disk-I/O wake flag, so a completion queued
    /// after it wakes the worker.
    #[test]
    fn drain_channels_clears_the_disk_io_wake_flag() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        el.driver
            .disk_io_wake_pending
            .store(true, std::sync::atomic::Ordering::Relaxed);
        el.drain_channels();
        assert!(
            !el.driver
                .disk_io_wake_pending
                .load(std::sync::atomic::Ordering::Relaxed)
        );
    }

    /// A dropped future's key is released while its operation is still in
    /// the disk-I/O pool, and the next key may take the same table slot; the
    /// late response carries the old generation and is not delivered to the
    /// operation that now holds the slot (#574).
    ///
    /// Pool build only: under `uring_engine_only`, `fs_open` and `fs_stat` run
    /// on `UringBackend` rather than the disk-I/O pool.
    #[cfg(not(uring_engine_only))]
    #[test]
    fn a_late_pool_response_does_not_reach_the_slot_s_next_operation() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .disk_io_threads(1)
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        let dir =
            std::env::temp_dir().join(format!("ringline-mio-late-response-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("fifo");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);

        let open_key = el.executor.begin_disk_io(0);
        let old = el.executor.begin_disk_io(0);
        {
            let mut ctx = el.driver.make_ctx();
            // Blocks the pool's only thread until a writer opens the FIFO.
            ctx.fs_open(&fifo, crate::fs::OpenFlags::READ, 0, open_key)
                .expect("submit open");
            // Queued behind the open; fails with ENOENT when it runs.
            ctx.fs_stat(&dir.join("missing"), false, old)
                .expect("submit stat");
        }
        el.executor.abandon_disk_io(old);
        let new = el.executor.begin_disk_io(0);
        assert_eq!(old as u32, new as u32, "the free slot is reused");
        assert_ne!(old, new);

        let writer = std::fs::OpenOptions::new().write(true).open(&fifo);
        let deadline = Instant::now() + Duration::from_secs(5);
        while el.driver.disk_io_in_flight.contains_key(&old) {
            assert!(
                Instant::now() < deadline,
                "the abandoned stat never completed"
            );
            el.drain_channels();
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            el.executor.take_disk_io_result(new),
            None,
            "the abandoned stat's result reached the slot's next operation"
        );
        el.driver
            .make_ctx()
            .fs_stat(&dir, false, new)
            .expect("submit stat");
        assert_eq!(
            drain_until_result(&mut el, new),
            0,
            "the new stat's own result"
        );
        drop(writer);
        drop(el);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Drain disk-I/O completions (pool and backend) until `key`'s result
    /// arrives, for at most 5 s.
    fn drain_until_result(
        el: &mut AsyncEventLoop<NoopHandler>,
        key: crate::runtime::DiskIoKey,
    ) -> i32 {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            #[cfg(uring_engine_only)]
            let _ = el.wait_for_io(Some(Duration::ZERO));
            el.drain_channels();
            if let Some(result) = el.executor.take_disk_io_result(key) {
                return result;
            }
            assert!(Instant::now() < deadline, "no result for key {key}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// An fsync submitted while a write on the same file is in the pool is
    /// held, not sent, and is sent once the write completes (#905). The
    /// pool's one thread is held in the open of a FIFO, so the write waits
    /// in the pool's queue.
    ///
    /// Pool build only: over io_uring the write runs on the ring, and its
    /// result arrives through the backend, not the pool's channel.
    #[cfg(not(uring_engine_only))]
    #[test]
    fn an_fsync_waits_in_the_worker_for_an_earlier_write() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .disk_io_threads(1)
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        let dir =
            std::env::temp_dir().join(format!("ringline-mio-fsync-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("fifo");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let path = dir.join("file");

        let open_seq = el.executor.begin_disk_io(0);
        let (index, generation) = el
            .driver
            .make_ctx()
            .fs_open(
                &path,
                crate::fs::OpenFlags::WRITE | crate::fs::OpenFlags::CREATE,
                0o600,
                open_seq,
            )
            .expect("submit open");
        assert!(drain_until_result(&mut el, open_seq) >= 0, "open");
        let file = crate::fs::File::new(index, generation);

        static DATA: &[u8] = b"ordered";
        let blocker = el.executor.begin_disk_io(0);
        let write_seq = el.executor.begin_disk_io(0);
        let sync_seq = el.executor.begin_disk_io(0);
        {
            let mut ctx = el.driver.make_ctx();
            // Holds the pool's only thread until a writer opens the FIFO.
            ctx.fs_open(&fifo, crate::fs::OpenFlags::READ, 0, blocker)
                .expect("submit blocker");
            unsafe { ctx.fs_write(file, 0, DATA.as_ptr(), DATA.len() as u32, write_seq) }
                .expect("submit write");
            ctx.fs_fsync(file, sync_seq).expect("submit fsync");
        }
        assert_eq!(el.driver.write_orders.held(), 1, "the fsync is held");

        // Release the pool thread: the blocker's open, then the write, run.
        let writer = std::fs::OpenOptions::new().write(true).open(&fifo).unwrap();
        assert_eq!(drain_until_result(&mut el, write_seq), DATA.len() as i32);
        assert_eq!(el.driver.write_orders.held(), 0, "the write released it");
        assert_eq!(drain_until_result(&mut el, sync_seq), 0, "fsync");
        drop(writer);
        drop(el);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A direct I/O open passes `O_DIRECT` (Linux) and, with `dsync`,
    /// `O_DSYNC` to the `open(2)` the pool makes (on macOS the open sets
    /// `F_NOCACHE`, which `F_GETFL` does not show); an fs open adds neither.
    #[test]
    fn direct_io_open_passes_direct_and_dsync_to_open() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .disk_io_threads(1)
            .direct_io(crate::direct_io::DirectIoConfig::default())
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        // In the working directory: tmpfs may refuse O_DIRECT.
        let path = std::env::current_dir()
            .unwrap()
            .join(format!(".ringline-mio-open-flags-{}", std::process::id()));
        std::fs::write(&path, [0u8; 4096]).unwrap();
        let getfl = |fd: &std::os::fd::OwnedFd| unsafe {
            libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(fd), libc::F_GETFL, 0)
        };
        let seq = el.executor.begin_disk_io(0);
        let (index, _) = el
            .driver
            .make_ctx()
            .fs_open(&path, crate::fs::OpenFlags::READ_WRITE, 0, seq)
            .expect("submit fs open");
        assert!(drain_until_result(&mut el, seq) >= 0, "fs open");
        let plain = getfl(
            el.driver.fs_fds[index as usize]
                .as_ref()
                .expect("installed"),
        );
        let direct = |el: &mut AsyncEventLoop<NoopHandler>, dsync| {
            let seq = el.executor.begin_disk_io(0);
            let options = crate::direct_io::DirectIoOpenOptions::new().dsync(dsync);
            let (index, _) = el
                .driver
                .make_ctx()
                .direct_io_open(&path, options, seq)
                .expect("submit direct open");
            assert!(
                drain_until_result(el, seq) >= 0,
                "direct open, dsync {dsync}"
            );
            getfl(
                el.driver.direct_io_fds[index as usize]
                    .as_ref()
                    .expect("installed"),
            )
        };
        let unsynced = direct(&mut el, false);
        let flagged = direct(&mut el, true);
        let _ = std::fs::remove_file(&path);
        assert_eq!(plain & libc::O_DSYNC, 0);
        assert_eq!(unsynced & libc::O_DSYNC, 0);
        assert_eq!(flagged & libc::O_DSYNC, libc::O_DSYNC);
        #[cfg(target_os = "linux")]
        {
            assert_eq!(plain & libc::O_DIRECT, 0);
            assert_eq!(unsynced & libc::O_DIRECT, libc::O_DIRECT);
            assert_eq!(flagged & libc::O_DIRECT, libc::O_DIRECT);
        }
    }

    /// A write and a read submitted after a held fsync on the same file run
    /// and complete while it stays held, and the fsync is sent once the
    /// write before it completes (#905). The earlier write is a stand-in
    /// entry in `write_orders`.
    ///
    /// Pool build only: over io_uring the write runs on the ring, and its
    /// result arrives through the backend, not the pool's channel.
    #[cfg(not(uring_engine_only))]
    #[test]
    fn a_held_fsync_delays_no_later_write_or_read() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .disk_io_threads(1)
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        let path =
            std::env::temp_dir().join(format!("ringline-mio-fsync-later-{}", std::process::id()));
        std::fs::write(&path, b"0123").unwrap();
        let open_seq = el.executor.begin_disk_io(0);
        let (index, generation) = el
            .driver
            .make_ctx()
            .fs_open(&path, crate::fs::OpenFlags::READ_WRITE, 0, open_seq)
            .expect("submit open");
        assert!(drain_until_result(&mut el, open_seq) >= 0, "open");
        let file = crate::fs::File::new(index, generation);
        const EARLIER: crate::runtime::DiskIoKey = u64::MAX;
        el.driver.write_orders.begin_write(
            crate::disk_order::OrderKey {
                kind: crate::fs::FileKind::Fs,
                index,
                generation,
            },
            EARLIER,
        );

        static DATA: &[u8] = b"later";
        let mut buf = [0u8; 4];
        let [sync_seq, write_seq, read_seq] = [(); 3].map(|()| el.executor.begin_disk_io(0));
        {
            let mut ctx = el.driver.make_ctx();
            ctx.fs_fsync(file, sync_seq).expect("submit fsync");
            unsafe { ctx.fs_write(file, 8, DATA.as_ptr(), DATA.len() as u32, write_seq) }
                .expect("submit write");
            unsafe { ctx.fs_read(file, 0, buf.as_mut_ptr(), 4, read_seq) }.expect("submit read");
        }
        assert_eq!(el.driver.write_orders.held(), 1, "the fsync is held");
        assert_eq!(drain_until_result(&mut el, write_seq), DATA.len() as i32);
        assert_eq!(drain_until_result(&mut el, read_seq), 4);
        assert_eq!(
            el.driver.write_orders.held(),
            1,
            "a later write or read does not release it"
        );
        let released = el.driver.write_orders.end_write(EARLIER);
        el.send_released_fsyncs(released);
        assert_eq!(drain_until_result(&mut el, sync_seq), 0, "fsync");
        drop(el);
        let _ = std::fs::remove_file(&path);
    }

    /// A parked standalone task, so that waking it is observable (a task
    /// that is already Ready is not re-queued).
    fn parked_standalone(executor: &mut Executor) -> u32 {
        let idx = executor
            .standalone_slab
            .spawn(Box::pin(std::future::pending::<()>()))
            .expect("free standalone slot");
        park(executor, idx | STANDALONE_BIT);
        idx | STANDALONE_BIT
    }

    /// Return a Ready standalone task to Parked.
    fn park(executor: &mut Executor, task_id: u32) {
        let idx = task_id & !STANDALONE_BIT;
        let future = executor
            .standalone_slab
            .take_ready(idx)
            .expect("task is Ready");
        executor.standalone_slab.park(idx, future);
    }

    /// Departure 4 of the series design, on the `drain_pending_closes`
    /// route: a close requested while the send is still queued is finalized
    /// only after the send completes and its completion is delivered, so the
    /// send resolves `Ok` although the connection is torn down. Here the
    /// ordering alone saves the result.
    ///
    /// This covers only that route.
    /// `Executor::remove_connection` has two other callers, both in
    /// `poll_ready_tasks`, whose step-6 pass runs *before* the send
    /// completes; see
    /// `bounded_send_owned_by_another_task_survives_its_connection_task_returning`.
    #[test]
    fn bounded_completion_is_delivered_before_teardown() {
        let config = test_config();
        let (mut event_loop, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_conn(&mut event_loop.driver);
        let conn = token(&event_loop.driver, conn_index);

        // The submitting future is on a standalone task: one owned by the
        // connection's own task is dropped by teardown before it could ever
        // read a result (`SendCompletions::remove_connection`).
        let task_id = parked_standalone(&mut event_loop.executor);
        let payload = vec![b'z'; 200];
        let id = event_loop
            .executor
            .enqueue_send_capacity(conn_index, conn.generation, 4, task_id);
        event_loop
            .driver
            .make_ctx()
            .send_bounded(conn, &payload, id)
            .expect("admitted");
        event_loop.executor.mark_send_submitted(id);

        // Close requested while the send is still queued.
        event_loop.driver.close_connection(conn_index);
        event_loop.drain_pending_closes();
        assert!(
            event_loop.driver.pending_closes.contains(&conn_index),
            "the close waits for the queued send"
        );

        // The send completes in a wait, and the close finishes behind it.
        pump_until(&mut event_loop, |el| {
            !el.driver.sends_outstanding(conn_index as usize)
        });
        event_loop.drain_send_completions();
        event_loop.drain_pending_closes();

        let result = event_loop
            .executor
            .take_send_result(id)
            .expect("the operation resolved");
        assert_eq!(
            result.expect("the bytes reached the socket, so this is not ConnectionAborted"),
            200,
            "a real completion must beat the teardown's synthetic abort"
        );
        assert!(
            event_loop.driver.stream_fd(conn_index as usize).is_none(),
            "the teardown ran once the send completed"
        );
        assert_eq!(
            event_loop.driver.send_copy_pool.free_count(),
            4,
            "the permit came back with the completion"
        );

        let mut buf = vec![0u8; 200];
        client
            .read_exact(&mut buf)
            .expect("the peer got the whole message");
    }

    /// The `poll_ready_tasks` route into `Executor::remove_connection`:
    /// teardown runs at step 6, *before* the send completes, so ordering
    /// cannot save the result and the provisional-abort rule has to.
    ///
    /// A standalone task owns a bounded send on connection X. X's own task
    /// then returns `Poll::Ready`, so `poll_ready_tasks` closes and removes
    /// X while the send is still queued; the send then completes with every
    /// byte written. The owner must be told
    /// `Ok(len)`, not `ConnectionAborted`: the message was delivered.
    ///
    /// Before the fix (teardown recording `Done(Err(ConnectionAborted))`,
    /// which `complete` then discarded as a second result) this failed with
    /// `Custom { kind: ConnectionAborted, error: "connection closed" }`.
    #[test]
    fn bounded_send_owned_by_another_task_survives_its_connection_task_returning() {
        let config = test_config();
        let (mut event_loop, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_conn(&mut event_loop.driver);
        let conn = token(&event_loop.driver, conn_index);

        // Owner: a standalone task, which outlives the connection.
        let task_id = parked_standalone(&mut event_loop.executor);
        let payload = vec![b'q'; 200];
        let id = event_loop
            .executor
            .enqueue_send_capacity(conn_index, conn.generation, 4, task_id);
        event_loop
            .driver
            .make_ctx()
            .send_bounded(conn, &payload, id)
            .expect("admitted");
        event_loop.executor.mark_send_submitted(id);

        // Step 6: the connection's own task runs and returns Ready.
        // `NoopHandler::on_accept` is `async move {}`, so the first poll
        // completes it and `poll_ready_tasks` takes the
        // close_connection + remove_connection_task branch.
        event_loop.spawn_accept_task(conn_index);
        event_loop.poll_ready_tasks();
        assert!(
            event_loop.driver.send_queues[conn_index as usize].close_pending,
            "the returning task requested the close"
        );
        assert!(
            !event_loop.driver.queued_sends[conn_index as usize].is_empty(),
            "teardown ran with the send still queued — the case under test"
        );

        // The send completes in a wait; deliver it and finalize the close.
        pump_until(&mut event_loop, |el| {
            !el.driver.sends_outstanding(conn_index as usize)
        });
        event_loop.drain_send_completions();
        event_loop.drain_pending_closes();

        let result = event_loop
            .executor
            .take_send_result(id)
            .expect("the operation resolved");
        assert_eq!(
            result.expect("every byte reached the socket, so this is not an abort"),
            200,
            "the returning task's exit leaves another task's send in place"
        );
        assert!(
            event_loop.driver.stream_fd(conn_index as usize).is_none(),
            "the teardown finished"
        );
        assert_eq!(
            event_loop.driver.send_copy_pool.free_count(),
            4,
            "the permit came back with the completion"
        );

        let mut buf = vec![0u8; 200];
        client
            .read_exact(&mut buf)
            .expect("the peer got the whole message");
        assert!(buf.iter().all(|&b| b == b'q'));
    }

    /// Permits returning during an iteration wake the capacity head exactly
    /// once, at the end of the iteration — not once per released permit.
    ///
    /// "Once" is counted at the source (`Executor::send_capacity_wakes`),
    /// not inferred from `ready_queue.len()`: `wake_task` pushes only on a
    /// Parked → Ready transition, so a second wake of the same head in the
    /// same iteration would leave the queue length at 1 too. The last block
    /// shows the counter does move when a wake really is issued.
    #[test]
    fn capacity_head_is_woken_once_per_iteration_when_permits_return() {
        let config = test_config();
        let (mut event_loop, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_conn(&mut event_loop.driver);
        let conn = token(&event_loop.driver, conn_index);

        // A waiter for three slots sits at the head of the FIFO. Two
        // one-slot sends are in flight behind it, so only two slots are
        // free: the head cannot be admitted until they complete.
        let head_task = parked_standalone(&mut event_loop.executor);
        let head =
            event_loop
                .executor
                .enqueue_send_capacity(conn_index, conn.generation, 3, head_task);
        for _ in 0..2 {
            let task = parked_standalone(&mut event_loop.executor);
            let id =
                event_loop
                    .executor
                    .enqueue_send_capacity(conn_index, conn.generation, 1, task);
            event_loop
                .driver
                .make_ctx()
                .send_bounded(conn, b"sixty-odd bytes is one slot", id)
                .expect("admitted");
            event_loop.executor.mark_send_submitted(id);
        }
        assert_eq!(event_loop.driver.send_copy_pool.free_count(), 2);
        assert!(
            !event_loop.executor.send_capacity_turn(head, 2),
            "the head needs three slots"
        );
        assert!(event_loop.executor.ready_queue.is_empty());

        // Both sends reach the socket in one `SendV`: two permits come back.
        pump_until(&mut event_loop, |el| {
            !el.driver.sends_outstanding(conn_index as usize)
        });
        assert_eq!(event_loop.driver.send_copy_pool.free_count(), 4);
        assert!(
            event_loop.driver.capacity_released,
            "the driver records the release instead of waking"
        );
        assert!(
            event_loop.executor.ready_queue.is_empty(),
            "the driver must not touch the executor itself"
        );

        event_loop.wake_capacity_if_released();

        assert_eq!(
            event_loop.executor.send_capacity_wakes, 1,
            "two released permits, one wake"
        );
        assert_eq!(
            event_loop.executor.ready_queue.len(),
            1,
            "and that wake reached the head"
        );
        assert_eq!(event_loop.executor.ready_queue[0], head_task);
        assert!(
            event_loop.executor.send_capacity_turn(head, 4),
            "the head can now be admitted"
        );
        assert!(
            !event_loop.driver.capacity_released,
            "the flag is consumed by the wake"
        );

        // Nothing was released since, so a further call wakes nobody —
        // re-park the head first, so a second wake would be visible.
        park(&mut event_loop.executor, head_task);
        event_loop.executor.ready_queue.clear();
        event_loop.wake_capacity_if_released();
        assert_eq!(
            event_loop.executor.send_capacity_wakes, 1,
            "the head is woken once per iteration, not once per call"
        );
        assert!(event_loop.executor.ready_queue.is_empty());

        // The counter is what the assertions above rest on, so show it can
        // move: a permit released in the *next* iteration wakes the head
        // again.
        event_loop.driver.capacity_released = true;
        event_loop.wake_capacity_if_released();
        assert_eq!(
            event_loop.executor.send_capacity_wakes, 2,
            "a genuine second release does wake the head again"
        );
        assert_eq!(event_loop.executor.ready_queue, vec![head_task]);
    }

    /// A connected socket pair; the server end is handed over as a raw fd
    /// (as the acceptor thread does), the client end returned so the test
    /// keeps the connection alive.
    fn accepted_socket() -> (
        std::os::fd::RawFd,
        std::net::TcpStream,
        std::net::SocketAddr,
    ) {
        use std::os::fd::IntoRawFd;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener address");
        let client = std::net::TcpStream::connect(addr).expect("connect to the listener");
        let (server, peer) = listener.accept().expect("accept the connection");
        server
            .set_nonblocking(true)
            .expect("nonblocking server end");
        (server.into_raw_fd(), client, peer)
    }

    /// A connection accepted while the table is full is closed before it
    /// reaches a handler, and counted (#598).
    #[test]
    fn an_accept_into_a_full_table_is_closed_and_counted() {
        use std::io::Read;
        let config = test_config();
        let (accept_tx, accept_rx) = std::sync::mpsc::channel();
        let (mut event_loop, _wake) = test_loop_with_accept(&config, Some(accept_rx));
        while event_loop.driver.connections.allocate().is_some() {}
        let (fd, mut client, peer) = accepted_socket();
        let before = metrics::CONNECTIONS
            .value(metrics::conn::ACCEPT_TABLE_FULL)
            .unwrap_or(0);

        accept_tx
            .send(crate::acceptor::AcceptedConn {
                fd: unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) },
                listener: crate::ListenerId::from_index(0),
                peer: crate::connection::PeerAddr::Tcp(peer),
            })
            .expect("send");
        event_loop.drain_channels();

        let after = metrics::CONNECTIONS
            .value(metrics::conn::ACCEPT_TABLE_FULL)
            .unwrap_or(0);
        assert!(
            after > before,
            "the drop was not counted ({before} -> {after})"
        );
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("read timeout");
        let mut b = [0u8; 1];
        assert_eq!(
            client.read(&mut b).expect("read"),
            0,
            "the accepted fd was not closed"
        );
    }

    /// The accept-time slot-reuse clear in `drain_channels` disposes of
    /// whatever the previous occupant left queued: permit back, id failed.
    ///
    /// One of the permit-disposal sites; a bare `queued_sends[idx].clear()`
    /// here strands the id and trips `SlotReservation`'s drop assert.
    #[test]
    fn accept_time_slot_reuse_fails_a_stale_bounded_send() {
        let config = test_config();
        let (accept_tx, accept_rx) = std::sync::mpsc::channel();
        let (mut event_loop, _wake) = test_loop_with_accept(&config, Some(accept_rx));
        let (conn_index, _client) = attach_conn(&mut event_loop.driver);
        let conn = token(&event_loop.driver, conn_index);

        let task_id = parked_standalone(&mut event_loop.executor);
        let id = event_loop
            .executor
            .enqueue_send_capacity(conn_index, conn.generation, 1, task_id);
        event_loop
            .driver
            .make_ctx()
            .send_bounded(conn, b"stranded", id)
            .expect("admitted");
        event_loop.executor.mark_send_submitted(id);
        assert_eq!(event_loop.driver.send_copy_pool.free_count(), 3);

        // Free the slot with its send queue still populated — the state the
        // defensive clear exists for. No production path gets here today,
        // which is exactly why nothing else would notice it regressing.
        std::mem::take(&mut event_loop.driver.backend_conns[conn_index as usize]);
        event_loop.driver.connections.release(conn_index);

        let (server_fd, _peer, peer_addr) = accepted_socket();
        accept_tx
            .send(crate::acceptor::AcceptedConn {
                // SAFETY: `accepted_socket` gave up ownership of `server_fd`.
                fd: unsafe { std::os::fd::FromRawFd::from_raw_fd(server_fd) },
                listener: crate::ListenerId::from_index(0),
                peer: crate::connection::PeerAddr::Tcp(peer_addr),
            })
            .expect("queue the accept");
        event_loop.drain_channels();
        assert!(
            event_loop.driver.recv_on_backend(conn_index),
            "the free list is LIFO, so the accept reused the same slot"
        );
        assert!(
            event_loop.driver.queued_sends[conn_index as usize].is_empty(),
            "the stale entry went"
        );
        assert_eq!(
            event_loop.driver.send_copy_pool.free_count(),
            4,
            "its permit came back to the pool"
        );

        event_loop.drain_send_completions();
        let err = event_loop
            .executor
            .take_send_result(id)
            .expect("the stranded id must be told")
            .expect_err("the send never went");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(
            err.to_string().contains("reused by a new accept"),
            "unexpected message: {err}"
        );
    }

    /// A send error fans out to every queued bounded id with the real
    /// errno, not a synthetic abort — through the event loop's own
    /// `fail_connection_on_send_error`, one of the permit-disposal sites.
    /// Driving the helper rather than re-implementing its body is the point:
    /// a bare `queued_sends[idx].clear()` there must fail this test.
    #[test]
    fn write_error_fails_queued_bounded_sends_with_the_real_error() {
        let config = test_config();
        let (mut event_loop, _wake) = test_loop(&config);
        let (conn_index, client) = attach_conn(&mut event_loop.driver);
        let idx = conn_index as usize;
        let conn = token(&event_loop.driver, conn_index);

        // Abort the peer: SO_LINGER 0 makes the close an RST.
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        let rc = unsafe {
            libc::setsockopt(
                std::os::fd::AsRawFd::as_raw_fd(&client),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                &linger as *const libc::linger as *const libc::c_void,
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "setsockopt: {}", io::Error::last_os_error());
        drop(client);

        // The RST is asynchronous: the first write after it may still
        // succeed, so send until one fails. The probe sends are submitted
        // and completed outside the loop, so that the error stays with the
        // test instead of closing the connection.
        let mut write_err = None;
        for _ in 0..500 {
            event_loop
                .driver
                .make_ctx()
                .send(conn, b"x")
                .expect("queued");
            let failed = crate::backend::portable::driver::tests::pump_sends(
                &mut event_loop.driver,
                Duration::ZERO,
            );
            if let Some((_, e)) = failed.into_iter().next() {
                write_err = Some(e);
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        let write_err = write_err.expect("writing to an aborted peer must fail");
        event_loop.driver.backend_conns[idx].send_failed = false;
        assert!(
            write_err.raw_os_error().is_some(),
            "the fan-out has an errno to preserve: {write_err:?}"
        );
        // Which errno the probe saw is not the property under test and is not
        // stable across platforms: Linux reports ECONNRESET for the first
        // write after the reset and EPIPE for every later one, macOS reports
        // ECONNRESET throughout. What must hold is that whatever the failing
        // send returned reaches every queued id verbatim, rather than the
        // synthetic `ConnectionAborted` that teardown would otherwise supply
        // (that one carries no errno, which is what distinguishes it).

        // Two bounded sends queued against the dead socket.
        let mut ids = Vec::new();
        for payload in [&b"a"[..], &b"b"[..]] {
            let task_id = parked_standalone(&mut event_loop.executor);
            let id =
                event_loop
                    .executor
                    .enqueue_send_capacity(conn_index, conn.generation, 1, task_id);
            event_loop
                .driver
                .make_ctx()
                .send_bounded(conn, payload, id)
                .expect("admission does not touch the socket");
            event_loop.executor.mark_send_submitted(id);
            ids.push(id);
        }

        // The send carrying them hits the write error, and the loop routes
        // it through `fail_connection_on_send_error`.
        pump_until(&mut event_loop, |el| !el.driver.sends_outstanding(idx));
        assert!(
            event_loop.driver.queued_sends[idx].is_empty(),
            "the failed connection's queue is discarded"
        );
        assert_eq!(
            event_loop.driver.send_copy_pool.free_count(),
            4,
            "a failed connection still returns its permits"
        );
        pump_until(&mut event_loop, |el| {
            !el.driver.abort_drain_pending(conn_index)
        });
        assert!(
            event_loop.driver.send_queues[idx].close_pending,
            "a hard write error closes the connection once the socket is read"
        );

        event_loop.drain_send_completions();
        let mut seen: Option<(Option<i32>, io::ErrorKind)> = None;
        for id in ids {
            let err = event_loop
                .executor
                .take_send_result(id)
                .unwrap_or_else(|| panic!("{id:?} was never told"))
                .expect_err("the write failed");
            assert!(
                err.raw_os_error().is_some(),
                "{id:?} got a synthetic error, not the real write failure: {err:?}"
            );
            // Every id was failed by one write, so they must agree.
            match seen {
                None => seen = Some((err.raw_os_error(), err.kind())),
                Some(first) => assert_eq!(
                    (err.raw_os_error(), err.kind()),
                    first,
                    "{id:?} disagrees with its queue-mate about the write error"
                ),
            }
        }
    }

    // ── Receive arrival log ────────────────────────────────────────

    fn at(base: u64, ms: u64) -> u64 {
        base + ms * 1_000_000
    }

    /// Wait until the server side of `conn_index` holds at least `n` unread
    /// bytes. On macOS, loopback bytes are not always readable when the
    /// client's `write_all` returns.
    fn wait_for_bytes(el: &AsyncEventLoop<NoopHandler>, conn_index: u32, n: usize) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut peek = vec![0u8; n];
        let fd = el
            .driver
            .stream_fd(conn_index as usize)
            .expect("the connection has a stream");
        loop {
            // SAFETY: `peek` outlives the call and holds `n` bytes.
            let got = unsafe { libc::recv(fd, peek.as_mut_ptr().cast(), n, libc::MSG_PEEK) };
            if got >= n as isize {
                return;
            }
            assert!(Instant::now() < deadline, "the written bytes never arrived");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Wait for the backend's completions, until at least one is ready.
    fn wait_completions<H: AsyncEventHandler>(el: &mut AsyncEventLoop<H>) -> Vec<Completion> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut out = Vec::new();
        while out.is_empty() {
            assert!(Instant::now() < deadline, "no completion arrived");
            el.driver
                .backend
                .wait(&mut out, Some(Duration::from_millis(10)))
                .expect("wait");
        }
        out
    }

    /// Run the loop's wait and dispatch (`wait_for_io`) until `done`.
    fn pump_until<H: AsyncEventHandler>(
        el: &mut AsyncEventLoop<H>,
        done: impl Fn(&AsyncEventLoop<H>) -> bool,
    ) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !done(el) {
            assert!(Instant::now() < deadline, "the loop never got there");
            el.wait_for_io(Some(Duration::from_millis(10)))
                .expect("wait_for_io");
        }
    }

    /// Poll a `forward_to_conn` future, running the loop between polls so
    /// the sends it queued complete, until it resolves.
    fn poll_forward_to_end(
        el: &mut AsyncEventLoop<NoopHandler>,
        fut: &mut crate::backend::portable::conn_io::ForwardFuture<'_>,
    ) -> Result<usize, crate::error::ForwardError> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        loop {
            if let std::task::Poll::Ready(r) =
                in_poll(el, || std::pin::Pin::new(&mut *fut).poll(&mut cx))
            {
                return r;
            }
            assert!(Instant::now() < deadline, "the forward never resolved");
            el.wait_for_io(Some(Duration::from_millis(10)))
                .expect("wait_for_io");
            el.deliver_settled_sends();
        }
    }

    /// Write `data` from the client and receive it on backend connection
    /// `conn_index` in a batch whose time is `time`. The socket must hold
    /// no unread bytes before the write.
    fn read_in_batch(
        el: &mut AsyncEventLoop<NoopHandler>,
        client: &mut std::net::TcpStream,
        conn_index: u32,
        data: &[u8],
        time: u64,
    ) {
        use std::io::Write;
        client.write_all(data).expect("client write");
        wait_for_bytes(el, conn_index, data.len());
        assert!(el.driver.arm_recv(conn_index, None).is_none());
        let done = wait_completions(el);
        el.driver.recv_batch.begin_at(time);
        for completion in done {
            el.handle_completion(completion);
        }
    }

    /// Read one `\n`-terminated line with `with_data` and return the
    /// connection's `recv_arrival` afterwards.
    fn read_line(el: &mut AsyncEventLoop<NoopHandler>, ctx: ConnCtx) -> Option<(u64, u64)> {
        let waker = std::task::Waker::noop();
        let mut fut = std::pin::pin!(ctx.with_data(|d| match d.iter().position(|&b| b == b'\n') {
            Some(i) => crate::ParseResult::Consumed(i + 1),
            None => crate::ParseResult::NeedMore,
        }));
        in_poll(el, || {
            let mut cx = std::task::Context::from_waker(waker);
            assert!(
                fut.as_mut().poll(&mut cx).is_ready(),
                "the line is complete"
            );
            ctx.recv_arrival().map(|a| (a.first_ns(), a.last_ns()))
        })
    }

    /// Each read records its bytes at its batch's time, and a pipelined
    /// line reports the batch of its own first byte.
    #[test]
    fn reads_report_the_batch_that_read_each_byte() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let base = crate::recv::arrival::monotonic_ns();

        read_in_batch(&mut el, &mut client, conn_index, b"a\n", at(base, 1));
        assert_eq!(read_line(&mut el, ctx), Some((at(base, 1), at(base, 1))));

        read_in_batch(&mut el, &mut client, conn_index, b"b\nc", at(base, 2));
        read_in_batch(&mut el, &mut client, conn_index, b"c\n", at(base, 3));
        assert_eq!(read_line(&mut el, ctx), Some((at(base, 2), at(base, 2))));
        assert_eq!(read_line(&mut el, ctx), Some((at(base, 2), at(base, 3))));
    }

    /// An awaited send that is refused after its id is registered, or a
    /// `build` or `submit_batch` that sends nothing, leaves no entry in the
    /// completion table: no completion would ever free it. Mio refuses a
    /// plain send only on a stale or aborted connection; it never runs out
    /// of pool for one.
    #[test]
    fn a_refused_awaited_send_leaves_no_entry() {
        use crate::handler::SendPart;
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_conn(&mut el.driver);
        let generation = el.driver.connections.generation(conn_index);
        let stale = ConnCtx::new(conn_index, generation.wrapping_add(1));
        let conn = ConnCtx::new(conn_index, generation);
        el.driver.send_queues[conn_index as usize].aborted = true;
        let (live_index, _live_client) = attach_conn(&mut el.driver);
        let live = ConnCtx::new(live_index, el.driver.connections.generation(live_index));
        let kind = |r: io::Result<crate::SendCompletion>| r.err().map(|e| e.kind());
        let batch_kind = |r: io::Result<(usize, crate::SendCompletion)>| r.err().map(|e| e.kind());
        crate::runtime::io::with_driver_state(&mut el.driver, &mut el.executor, |_, _| {
            for _ in 0..10 {
                // Refused by the driver after the id is registered.
                assert_eq!(kind(stale.send(b"x")), Some(io::ErrorKind::NotConnected));
                let aborted = Some(io::ErrorKind::ConnectionAborted);
                assert_eq!(kind(conn.send(b"x")), aborted);
                assert_eq!(kind(conn.forward_recv_buf(b"x")), aborted);
                assert_eq!(
                    kind(conn.send_parts().build(|b| b.copy(b"x").submit())),
                    aborted
                );
                assert_eq!(
                    batch_kind(conn.send_parts().submit_batch(vec![SendPart::Copy(b"x")])),
                    aborted
                );

                // Empty batch and unsubmitted closure: on `uring_engine_only`
                // `SendBuilder::submit` checks connection state before parts
                // (so an aborted connection reports `ConnectionAborted`),
                // while a live connection reports `InvalidInput` on all builds.
                let invalid = Some(io::ErrorKind::InvalidInput);
                let empty_aborted = if cfg!(uring_engine_only) {
                    aborted
                } else {
                    invalid
                };
                assert_eq!(kind(conn.send_parts().build(|b| b.submit())), empty_aborted);
                assert_eq!(kind(live.send_parts().build(|b| b.submit())), invalid);
                let unsubmitted = conn.send_parts().build(|b| {
                    let _unsubmitted = b.copy(b"x");
                    Ok(())
                });
                assert_eq!(kind(unsubmitted), invalid);
                assert_eq!(
                    batch_kind(conn.send_parts().submit_batch(Vec::new())),
                    invalid
                );
            }
        });
        assert_eq!(el.executor.send_completions.live(), 0);
    }

    /// A `build` closure that panics leaves no entry in the completion
    /// table. Mio registers the id only after the closure returns.
    #[test]
    fn a_panicking_build_closure_leaves_no_entry() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_conn(&mut el.driver);
        let conn = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        for _ in 0..10 {
            let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                crate::runtime::io::with_driver_state(&mut el.driver, &mut el.executor, |_, _| {
                    conn.send_parts()
                        .build(|_b| -> io::Result<()> { panic!("a build closure panics") })
                })
            }));
            assert!(built.is_err(), "the panic reached the caller");
        }
        assert_eq!(el.executor.send_completions.live(), 0);
    }

    /// Bytes no consumer has taken keep their arrival entries across many
    /// receives: while a `Recv` is in flight, the bytes its buffer held
    /// count as unread when the completion records its own arrival.
    #[test]
    fn an_unconsumed_long_message_keeps_its_arrival_entries() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        let start = crate::recv::arrival::monotonic_ns();
        for i in 0..80u64 {
            read_in_batch(&mut el, &mut client, conn_index, b"x", start + i * 1_000);
        }
        let idx = conn_index as usize;
        assert_eq!(el.driver.recv_buffered(conn_index), 80);
        assert!(
            el.driver.arrival[idx].len() >= 65,
            "{} arrival entries for 80 unread single-byte receives",
            el.driver.arrival[idx].len()
        );
    }

    /// `recv_ready` does not resolve on bytes an armed `Recv`'s buffer holds
    /// (`BackendConn::held`): a read cannot take them until the receive
    /// completes. It resolves once they are in the accumulator.
    #[test]
    fn recv_ready_ignores_bytes_an_in_flight_receive_holds() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        el.driver.backend_conns[conn_index as usize].held = 5;
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut fut = std::pin::pin!(ctx.recv_ready());
        assert!(
            in_poll(&mut el, || fut.as_mut().poll(&mut cx)).is_pending(),
            "held bytes are not readable"
        );
        el.driver.backend_conns[conn_index as usize].held = 0;
        read_in_batch(
            &mut el,
            &mut client,
            conn_index,
            b"hello",
            crate::recv::arrival::monotonic_ns(),
        );
        let mut fut = std::pin::pin!(ctx.recv_ready());
        assert!(
            in_poll(&mut el, || fut.as_mut().poll(&mut cx)).is_ready(),
            "accumulated bytes are readable"
        );
    }

    /// `finish_close` empties the slot's arrival log.
    #[test]
    fn a_closed_slot_releases_its_arrival_log() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        read_in_batch(
            &mut el,
            &mut client,
            conn_index,
            b"a\nb",
            crate::recv::arrival::monotonic_ns(),
        );
        assert_eq!(el.driver.arrival[conn_index as usize].delivered(), 3);
        el.driver.finish_close(conn_index);
        assert_eq!(el.driver.arrival[conn_index as usize].delivered(), 0);
        assert_eq!(el.driver.arrival[conn_index as usize].len(), 0);
    }

    /// An accepted connection starts with an empty log, whatever the slot's
    /// log held.
    #[test]
    fn an_accepted_slot_starts_with_an_empty_arrival_log() {
        let config = test_config();
        let (accept_tx, accept_rx) = std::sync::mpsc::channel();
        let (mut el, _wake) = test_loop_with_accept(&config, Some(accept_rx));
        el.driver.recv_batch.begin();
        el.driver.record_arrival(0, 100);
        let (fd, _client, peer) = accepted_socket();
        accept_tx
            .send(crate::acceptor::AcceptedConn {
                fd: unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) },
                listener: crate::ListenerId::from_index(0),
                peer: crate::connection::PeerAddr::Tcp(peer),
            })
            .expect("send");
        el.drain_channels();
        assert!(
            el.driver.connections.get(0).is_some(),
            "precondition: slot 0"
        );
        assert_eq!(el.driver.arrival[0].delivered(), 0);
    }

    /// `abort` on the sink of a running forward: the forward's next push is
    /// refused, and the sink's close finishes although bytes are still queued
    /// on it, which `finish_close` does not write.
    #[test]
    fn abort_ends_a_forward_into_the_sink_and_its_close_finishes() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, _client) = attach_conn(&mut el.driver);
        let (sink, _sink_client) = attach_conn(&mut el.driver);
        el.driver.forward_conn[source as usize] =
            Some(crate::backend::portable::driver::MioForwardState {
                sink_index: sink,
                sink_generation: el.driver.connections.generation(sink),
                len: 1 << 30,
                taken: 0,
            });
        el.driver.forward_feeder[sink as usize] = Some(source);
        let chunk = vec![0u8; 1 << 16];
        assert!(
            el.driver
                .forward_push(&mut el.executor, source, bytes::Bytes::from(chunk.clone()))
                .is_ok()
        );

        assert!(el.driver.abort(sink));
        assert!(
            el.driver
                .forward_push(&mut el.executor, source, bytes::Bytes::from(chunk.clone()))
                .is_err(),
            "a forward into an aborted sink is refused"
        );
        // Queued directly, past the `closing_refusal` an aborted connection's
        // sends get, to stand for anything left on the queue at the drain.
        el.driver.queued_sends[sink as usize].push_back(
            crate::backend::portable::driver::PendingSend::plain(chunk.clone()),
        );
        el.drain_pending_closes();
        assert!(
            !el.driver.pending_closes.contains(&sink),
            "the aborted sink's close did not finish"
        );
        assert!(matches!(
            &el.driver.forward_done[source as usize],
            Some((_, crate::backend::portable::driver::ForwardDone::Settled(Err(e)), _)) if e.raw_os_error() == Some(libc::EPIPE)
        ));
    }

    /// A forward's source torn down after a failed read leaves the error
    /// recorded: the future takes it when polled, and a future dropped
    /// unpolled leaves it for the source's reader, as on io_uring.
    #[test]
    fn a_forward_sources_teardown_leaves_its_read_error_for_the_future() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, _client) = attach_conn(&mut el.driver);
        let (sink, _sink_client) = attach_conn(&mut el.driver);
        let generation = el.driver.connections.generation(source);
        el.driver.forward_conn[source as usize] =
            Some(crate::backend::portable::driver::MioForwardState {
                sink_index: sink,
                sink_generation: el.driver.connections.generation(sink),
                len: 1 << 30,
                taken: 0,
            });
        el.driver.forward_feeder[sink as usize] = Some(source);
        el.executor.fail_recv(
            source,
            generation,
            io::Error::from_raw_os_error(libc::ECONNRESET),
        );
        assert!(el.driver.abort(source));
        el.drain_pending_closes();
        assert!(matches!(
            el.driver.forward_done[source as usize],
            Some((
                _,
                crate::backend::portable::driver::ForwardDone::SourceClosed,
                _
            ))
        ));
        assert_eq!(
            el.executor
                .take_recv_error(source, generation)
                .and_then(|e| e.raw_os_error()),
            Some(libc::ECONNRESET),
            "the teardown took the source's read error"
        );
    }

    /// A forward future held unpolled while its source is torn down and the
    /// slot goes to a new connection with its own forward: polled then, it
    /// resolves with its own (empty) result and leaves the later forward's
    /// state and result alone.
    #[test]
    fn a_stale_forward_future_does_not_take_a_later_forwards_state() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, _client) = attach_conn(&mut el.driver);
        let (sink, _sink_client) = attach_conn(&mut el.driver);
        let sink_gen = el.driver.connections.generation(sink);
        let ctx1 = ConnCtx::new(source, el.driver.connections.generation(source));
        let mut f1 = Box::pin(in_poll(&mut el, || {
            ctx1.forward_to(sink, sink_gen, 1 << 30)
        }));
        assert!(el.driver.forward_conn[source as usize].is_some());

        // F1's source is torn down; its slot goes to a new connection.
        assert!(el.driver.abort(source));
        el.drain_pending_closes();
        let (source2, _client2) = attach_conn(&mut el.driver);
        assert_eq!(source2, source, "precondition: the slot is reused");
        let ctx2 = ConnCtx::new(source2, el.driver.connections.generation(source2));
        assert_ne!(ctx1.generation, ctx2.generation);
        let mut f2 = Box::pin(in_poll(&mut el, || {
            ctx2.forward_to(sink, sink_gen, 1 << 30)
        }));
        assert!(el.driver.forward_conn[source as usize].is_some());

        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let r = in_poll(&mut el, || f1.as_mut().poll(&mut cx));
        assert!(matches!(r, std::task::Poll::Ready(Ok(0))), "{r:?}");
        assert!(
            el.driver.forward_conn[source as usize].is_some(),
            "the stale future took the later forward's state"
        );
        assert_eq!(el.driver.forward_feeder[sink as usize], Some(source));

        // F2's source is torn down too; F2 gets its own count, which F1
        // (polled already) cannot have taken.
        el.driver.forward_sends[source as usize]
            .as_mut()
            .unwrap()
            .completed = 7;
        assert!(el.driver.abort(source));
        el.drain_pending_closes();
        let r = in_poll(&mut el, || f2.as_mut().poll(&mut cx));
        assert!(matches!(r, std::task::Poll::Ready(Ok(7))), "{r:?}");
    }

    /// A forward future held unpolled while its source is torn down keeps
    /// its own count when a new connection on the slot starts a forward
    /// before it polls.
    #[test]
    fn a_stale_forward_future_keeps_its_own_count() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, _client) = attach_conn(&mut el.driver);
        let (sink, _sink_client) = attach_conn(&mut el.driver);
        let sink_gen = el.driver.connections.generation(sink);
        let ctx1 = ConnCtx::new(source, el.driver.connections.generation(source));
        let mut f1 = Box::pin(in_poll(&mut el, || {
            ctx1.forward_to(sink, sink_gen, 1 << 30)
        }));
        el.driver.forward_sends[source as usize]
            .as_mut()
            .unwrap()
            .completed = 5;
        assert!(el.driver.abort(source));
        el.drain_pending_closes();

        let (source2, _client2) = attach_conn(&mut el.driver);
        assert_eq!(source2, source, "precondition: the slot is reused");
        let ctx2 = ConnCtx::new(source2, el.driver.connections.generation(source2));
        let mut f2 = Box::pin(in_poll(&mut el, || {
            ctx2.forward_to(sink, sink_gen, 1 << 30)
        }));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let r = in_poll(&mut el, || f2.as_mut().poll(&mut cx));
        assert!(r.is_pending(), "{r:?}");
        let r = in_poll(&mut el, || f1.as_mut().poll(&mut cx));
        assert!(matches!(r, std::task::Poll::Ready(Ok(5))), "{r:?}");
    }

    /// How the source of a parked forward is released in
    /// `a_parked_forward_keeps_its_count_when_its_slot_is_reused`.
    #[derive(Clone, Copy, Debug)]
    enum SourceRelease {
        Abort,
        PeerReset,
    }

    /// What the later connection's forward does in
    /// `a_parked_forward_keeps_its_count_when_its_slot_is_reused`.
    #[derive(Clone, Copy, Debug)]
    enum LaterForward {
        /// Settles at once (`len == 0`) and resolves.
        Settles,
        /// Settles at once and is dropped before it polls.
        SettlesThenDropped,
        /// Is dropped while it runs.
        DroppedRunning,
    }

    /// A forward that took all its bytes and is parked on its send keeps
    /// its record when its source is released and a later connection on the
    /// slot runs a forward that settles or is dropped: once its send
    /// completes it resolves with the full count, and no send-table entry
    /// or record is left behind.
    #[test]
    fn a_parked_forward_keeps_its_count_when_its_slot_is_reused() {
        for release in [SourceRelease::Abort, SourceRelease::PeerReset] {
            for later in [
                LaterForward::Settles,
                LaterForward::SettlesThenDropped,
                LaterForward::DroppedRunning,
            ] {
                let case = format!("{release:?}/{later:?}");
                let config = test_config();
                let (mut el, _wake) = test_loop(&config);
                let (source, _client) = attach_backend_conn(&mut el.driver);
                let (sink, _sink_client) = attach_backend_conn(&mut el.driver);
                let sink_gen = el.driver.connections.generation(sink);
                assert!(el.driver.accumulators.append(source, b"chunk"));
                let ctx1 = ConnCtx::new(source, el.driver.connections.generation(source));
                // The accumulator covers `len`: F1 takes its bytes and
                // settles on the spot, with its send queued on the sink.
                let mut f1 = Box::pin(in_poll(&mut el, || ctx1.forward_to(sink, sink_gen, 5)));
                assert!(el.driver.forward_conn[source as usize].is_none());
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                let r = in_poll(&mut el, || f1.as_mut().poll(&mut cx));
                assert!(r.is_pending(), "{case}: {r:?}");
                let (id, _) = *el
                    .driver
                    .forward_record_mut(source, ctx1.generation)
                    .and_then(|(_, _, s)| s.as_ref())
                    .and_then(|s| s.pending.front())
                    .expect("a pending send");

                match release {
                    SourceRelease::Abort => assert!(el.driver.abort(source)),
                    SourceRelease::PeerReset => el.fail_read(source, libc::ECONNRESET),
                }
                el.drain_pending_closes();
                let (source2, _client2) = attach_backend_conn(&mut el.driver);
                assert_eq!(source2, source, "{case}: precondition: the slot is reused");
                let ctx2 = ConnCtx::new(source2, el.driver.connections.generation(source2));
                assert_ne!(ctx1.generation, ctx2.generation);
                match later {
                    LaterForward::Settles => {
                        let mut f2 =
                            Box::pin(in_poll(&mut el, || ctx2.forward_to(sink, sink_gen, 0)));
                        let r = in_poll(&mut el, || f2.as_mut().poll(&mut cx));
                        assert!(matches!(r, std::task::Poll::Ready(Ok(0))), "{case}: {r:?}");
                        in_poll(&mut el, || drop(f2));
                    }
                    LaterForward::SettlesThenDropped => {
                        let f2 = in_poll(&mut el, || ctx2.forward_to(sink, sink_gen, 0));
                        in_poll(&mut el, || drop(f2));
                    }
                    LaterForward::DroppedRunning => {
                        let f2 = in_poll(&mut el, || ctx2.forward_to(sink, sink_gen, 1 << 30));
                        assert!(el.driver.forward_conn[source as usize].is_some());
                        in_poll(&mut el, || drop(f2));
                    }
                }

                let r = in_poll(&mut el, || f1.as_mut().poll(&mut cx));
                assert!(r.is_pending(), "{case}: F1 resolved before its send: {r:?}");
                el.executor.complete_send(id, Ok(5));
                let r = in_poll(&mut el, || f1.as_mut().poll(&mut cx));
                assert!(
                    matches!(r, std::task::Poll::Ready(Ok(5))),
                    "{case}: F1 did not resolve with its count: {r:?}"
                );
                in_poll(&mut el, || drop(f1));
                assert_eq!(el.executor.send_completions.live(), 0, "{case}");
                assert!(el.driver.forward_done[source as usize].is_none(), "{case}");
                assert!(el.driver.forward_done_displaced.is_empty(), "{case}");
            }
        }
    }

    /// Two forwards parked on their sends under successive connections on
    /// one source slot are both displaced by a third forward's record: each
    /// finds its own record by generation and resolves with its own count.
    #[test]
    fn two_displaced_forwards_on_one_slot_keep_their_own_counts() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, _client) = attach_backend_conn(&mut el.driver);
        let (sink, _sink_client) = attach_backend_conn(&mut el.driver);
        let sink_gen = el.driver.connections.generation(sink);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let mut parked = Vec::new();
        for payload in [&b"chunk"[..], &b"abc"[..]] {
            let (conn, client) = if parked.is_empty() {
                (source, None)
            } else {
                let (c, cl) = attach_backend_conn(&mut el.driver);
                (c, Some(cl))
            };
            assert_eq!(conn, source, "precondition: the slot is reused");
            assert!(el.driver.accumulators.append(source, payload));
            let ctx = ConnCtx::new(source, el.driver.connections.generation(source));
            let len = payload.len();
            // The accumulator covers `len`: the forward settles on the spot,
            // with its send queued on the sink.
            let mut f = Box::pin(in_poll(&mut el, || ctx.forward_to(sink, sink_gen, len)));
            let r = in_poll(&mut el, || f.as_mut().poll(&mut cx));
            assert!(r.is_pending(), "{r:?}");
            let (id, _) = *el
                .driver
                .forward_record_mut(source, ctx.generation)
                .and_then(|(_, _, s)| s.as_ref())
                .and_then(|s| s.pending.front())
                .expect("a pending send");
            assert!(el.driver.abort(source));
            el.drain_pending_closes();
            parked.push((f, id, len, client));
        }
        let (third, _client3) = attach_backend_conn(&mut el.driver);
        assert_eq!(third, source, "precondition: the slot is reused");
        let ctx3 = ConnCtx::new(source, el.driver.connections.generation(source));
        let mut f3 = Box::pin(in_poll(&mut el, || ctx3.forward_to(sink, sink_gen, 0)));
        let r = in_poll(&mut el, || f3.as_mut().poll(&mut cx));
        assert!(matches!(r, std::task::Poll::Ready(Ok(0))), "{r:?}");
        assert_eq!(
            el.driver.forward_done_displaced.len(),
            2,
            "precondition: both parked records are displaced"
        );
        for (_, id, len, _) in &parked {
            el.executor.complete_send(*id, Ok(*len as u32));
        }
        // The later forward polls first, so a lookup that ignored the
        // generation would hand it the first forward's record.
        for (f, _, len, _) in parked.iter_mut().rev() {
            let r = in_poll(&mut el, || f.as_mut().poll(&mut cx));
            assert!(
                matches!(r, std::task::Poll::Ready(Ok(n)) if n == *len),
                "expected Ok({len}): {r:?}"
            );
        }
        for (f, ..) in parked {
            in_poll(&mut el, || drop(f));
        }
        in_poll(&mut el, || drop(f3));
        assert!(el.driver.forward_done_displaced.is_empty());
        assert_eq!(el.executor.send_completions.live(), 0);
    }

    /// A forward parked on its send when the sink's slot is released
    /// resolves `EPIPE`, as on io_uring, whatever error the release failed
    /// the send with.
    #[test]
    fn a_forward_whose_sink_is_released_with_a_send_pending_reports_epipe() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, _client) = attach_backend_conn(&mut el.driver);
        let (sink, _sink_client) = attach_backend_conn(&mut el.driver);
        let sink_gen = el.driver.connections.generation(sink);
        assert!(el.driver.accumulators.append(source, b"chunk"));
        let ctx = ConnCtx::new(source, el.driver.connections.generation(source));
        let mut f = Box::pin(in_poll(&mut el, || ctx.forward_to(sink, sink_gen, 5)));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let r = in_poll(&mut el, || f.as_mut().poll(&mut cx));
        assert!(r.is_pending(), "{r:?}");
        assert!(el.driver.abort(sink));
        el.drain_pending_closes();
        assert_ne!(
            el.driver.connections.generation(sink),
            sink_gen,
            "precondition: the sink's slot is released"
        );
        let r = in_poll(&mut el, || f.as_mut().poll(&mut cx));
        match r {
            std::task::Poll::Ready(Err(e)) => {
                assert_eq!(e.forwarded(), 0);
                assert_eq!(e.error().raw_os_error(), Some(libc::EPIPE), "{e:?}");
            }
            r => panic!("expected EPIPE: {r:?}"),
        }
        in_poll(&mut el, || drop(f));
        assert_eq!(el.executor.send_completions.live(), 0);
    }

    /// A forward future dropped with a send pending, running or settled,
    /// gives the send up: once the send completes its entry leaves the
    /// executor's send table.
    #[test]
    fn a_dropped_forwards_pending_send_leaves_the_send_table() {
        for settled in [false, true] {
            let config = test_config();
            let (mut el, _wake) = test_loop(&config);
            let (source, _client) = attach_backend_conn(&mut el.driver);
            let (sink, _sink_client) = attach_backend_conn(&mut el.driver);
            let sink_gen = el.driver.connections.generation(sink);
            assert!(el.driver.accumulators.append(source, b"chunk"));
            let ctx = ConnCtx::new(source, el.driver.connections.generation(source));
            let len = if settled { 5 } else { 1 << 30 };
            let f = in_poll(&mut el, || ctx.forward_to(sink, sink_gen, len));
            assert_eq!(
                el.driver.forward_conn[source as usize].is_none(),
                settled,
                "precondition"
            );
            let id = el
                .driver
                .forward_sends_mut(source, ctx.generation)
                .and_then(|s| s.pending.front().map(|&(id, _)| id))
                .expect("a pending send");
            assert_eq!(el.executor.send_completions.live(), 1);
            in_poll(&mut el, || drop(f));
            el.executor.complete_send(id, Ok(5));
            assert_eq!(
                el.executor.send_completions.live(),
                0,
                "settled={settled}: the dropped forward's send kept its entry"
            );
        }
    }

    /// A running forward whose future is not polled keeps a `pending`
    /// element and a send-table entry only for the sends that have not
    /// settled: queuing the next chunk takes the settled results, and the
    /// future still counts them when it polls.
    #[test]
    fn an_unpolled_forward_holds_only_its_unsettled_sends() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, _client) = attach_backend_conn(&mut el.driver);
        let (sink, _sink_client) = attach_backend_conn(&mut el.driver);
        let sink_gen = el.driver.connections.generation(sink);
        let ctx = ConnCtx::new(source, el.driver.connections.generation(source));
        let mut f = Box::pin(in_poll(&mut el, || ctx.forward_to(sink, sink_gen, 1 << 30)));
        for _ in 0..16 {
            assert!(el.driver.accumulators.append(source, b"chunk"));
            assert!(
                el.driver
                    .forward_take_accumulated(&mut el.executor, source)
                    .is_none()
            );
            let id = el
                .driver
                .forward_sends_mut(source, ctx.generation)
                .and_then(|s| s.pending.back().map(|&(id, _)| id))
                .expect("a pending send");
            el.executor.complete_send(id, Ok(5));
        }
        let pending = el
            .driver
            .forward_sends_mut(source, ctx.generation)
            .map(|s| s.pending.len());
        assert_eq!(pending, Some(1), "settled sends were kept");
        assert_eq!(el.executor.send_completions.live(), 1);
        assert!(el.driver.abort(source));
        el.drain_pending_closes();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let r = in_poll(&mut el, || f.as_mut().poll(&mut cx));
        assert!(matches!(r, std::task::Poll::Ready(Ok(80))), "{r:?}");
        assert_eq!(el.executor.send_completions.live(), 0);
    }

    /// A forward created in one task and awaited in another hands its
    /// pending sends to the awaiting task, so their completions wake it.
    #[test]
    fn a_forward_awaited_in_another_task_owns_its_sends() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, _client) = attach_backend_conn(&mut el.driver);
        let (sink, _sink_client) = attach_backend_conn(&mut el.driver);
        let sink_gen = el.driver.connections.generation(sink);
        assert!(el.driver.accumulators.append(source, b"chunk"));
        let ctx = ConnCtx::new(source, el.driver.connections.generation(source));
        let (creator, awaiter) = (3u32, 9u32);
        let saved = CURRENT_TASK_ID.with(|c| c.replace(creator));
        let mut f = Box::pin(in_poll(&mut el, || ctx.forward_to(sink, sink_gen, 5)));
        let id = el
            .driver
            .forward_sends_mut(source, ctx.generation)
            .and_then(|s| s.pending.front().map(|&(id, _)| id))
            .expect("a pending send");
        CURRENT_TASK_ID.with(|c| c.set(awaiter));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let r = in_poll(&mut el, || f.as_mut().poll(&mut cx));
        assert!(r.is_pending(), "{r:?}");
        CURRENT_TASK_ID.with(|c| c.set(saved));
        assert_eq!(
            el.executor.send_completions.complete(id, Ok(5)),
            Some(awaiter),
            "the send's completion wakes the awaiting task"
        );
        let r = in_poll(&mut el, || f.as_mut().poll(&mut cx));
        assert!(matches!(r, std::task::Poll::Ready(Ok(5))), "{r:?}");
    }

    /// A forward polled by a connection task that then exits, and polled
    /// again by a later task with the same id (the next connection on the
    /// slot), gives that task its pending sends: the exit took their owner
    /// away, and comparing task ids cannot see that.
    #[test]
    fn a_forward_polled_by_a_later_task_with_the_same_id_owns_its_sends() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, _client) = attach_backend_conn(&mut el.driver);
        let (sink, _sink_client) = attach_backend_conn(&mut el.driver);
        let sink_gen = el.driver.connections.generation(sink);
        assert!(el.driver.accumulators.append(source, b"chunk"));
        let ctx = ConnCtx::new(source, el.driver.connections.generation(source));
        let task = 3u32;
        let saved = CURRENT_TASK_ID.with(|c| c.replace(task));
        let mut f = Box::pin(in_poll(&mut el, || ctx.forward_to(sink, sink_gen, 5)));
        let id = el
            .driver
            .forward_sends_mut(source, ctx.generation)
            .and_then(|s| s.pending.front().map(|&(id, _)| id))
            .expect("a pending send");
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let r = in_poll(&mut el, || f.as_mut().poll(&mut cx));
        assert!(r.is_pending(), "{r:?}");
        // The task exits; a later task with the same id polls the forward.
        let _ = el.executor.send_completions.remove_task(task);
        let r = in_poll(&mut el, || f.as_mut().poll(&mut cx));
        assert!(r.is_pending(), "{r:?}");
        CURRENT_TASK_ID.with(|c| c.set(saved));
        assert_eq!(
            el.executor.send_completions.complete(id, Ok(5)),
            Some(task),
            "the send's completion wakes the task that polled last"
        );
        let r = in_poll(&mut el, || f.as_mut().poll(&mut cx));
        assert!(matches!(r, std::task::Poll::Ready(Ok(5))), "{r:?}");
    }

    /// A result left by a forward whose future was leaked unpolled is not
    /// taken by the next forward on the same connection.
    #[test]
    fn a_new_forward_does_not_take_a_leaked_forwards_result() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, _client) = attach_conn(&mut el.driver);
        let (sink, _sink_client) = attach_conn(&mut el.driver);
        let sink_gen = el.driver.connections.generation(sink);
        let ctx = ConnCtx::new(source, el.driver.connections.generation(source));
        // `len == 0` settles on the spot and leaves its result.
        let f1 = in_poll(&mut el, || ctx.forward_to(sink, sink_gen, 0));
        assert!(el.driver.forward_done[source as usize].is_some());
        std::mem::forget(f1);

        let mut f2 = Box::pin(in_poll(&mut el, || ctx.forward_to(sink, sink_gen, 1 << 30)));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let r = in_poll(&mut el, || f2.as_mut().poll(&mut cx));
        assert!(r.is_pending(), "{r:?}");
    }

    /// As above, but the later forward's source is torn down too before the
    /// stale future polls: the stale future leaves the later forward's
    /// result for it.
    #[test]
    fn a_stale_forward_future_does_not_take_a_later_forwards_result() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, _client) = attach_conn(&mut el.driver);
        let (sink, _sink_client) = attach_conn(&mut el.driver);
        let sink_gen = el.driver.connections.generation(sink);
        let ctx1 = ConnCtx::new(source, el.driver.connections.generation(source));
        let mut f1 = Box::pin(in_poll(&mut el, || {
            ctx1.forward_to(sink, sink_gen, 1 << 30)
        }));
        assert!(el.driver.abort(source));
        el.drain_pending_closes();

        let (source2, _client2) = attach_conn(&mut el.driver);
        assert_eq!(source2, source, "precondition: the slot is reused");
        let ctx2 = ConnCtx::new(source2, el.driver.connections.generation(source2));
        let mut f2 = Box::pin(in_poll(&mut el, || {
            ctx2.forward_to(sink, sink_gen, 1 << 30)
        }));
        el.driver.forward_sends[source as usize]
            .as_mut()
            .unwrap()
            .completed = 7;
        assert!(el.driver.abort(source));
        el.drain_pending_closes();
        assert!(el.driver.forward_done[source as usize].is_some());

        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let r = in_poll(&mut el, || f1.as_mut().poll(&mut cx));
        assert!(matches!(r, std::task::Poll::Ready(Ok(0))), "{r:?}");
        let r = in_poll(&mut el, || f2.as_mut().poll(&mut cx));
        assert!(matches!(r, std::task::Poll::Ready(Ok(7))), "{r:?}");
    }

    /// A sink whose write failed is closing but not aborted: the failed
    /// write takes `fail_connection_on_send_error`, which requests a close
    /// without setting `aborted`. A forward into it is refused from then on,
    /// not only once the close is processed at the end of the pass (PL7).
    #[test]
    fn a_forward_into_a_sink_whose_write_failed_is_refused() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, _client) = attach_conn(&mut el.driver);
        let (sink, _sink_client) = attach_conn(&mut el.driver);
        el.driver.forward_conn[source as usize] =
            Some(crate::backend::portable::driver::MioForwardState {
                sink_index: sink,
                sink_generation: el.driver.connections.generation(sink),
                len: 1 << 30,
                taken: 0,
            });
        el.driver.forward_feeder[sink as usize] = Some(source);
        let chunk = vec![0u8; 64];
        assert!(
            el.driver
                .forward_push(&mut el.executor, source, bytes::Bytes::from(chunk.clone()))
                .is_ok()
        );

        el.fail_connection_on_send_error(sink, io::Error::from_raw_os_error(libc::ECONNRESET));
        assert!(
            !el.driver.send_queues[sink as usize].aborted,
            "precondition: a failed write does not abort the sink"
        );
        assert!(
            matches!(
                el.driver.connections.get(sink).unwrap().write,
                crate::connection::WriteHalf::Shutdown
            ),
            "precondition: the failed write shut the sink's write half"
        );
        assert!(
            el.driver
                .forward_push(&mut el.executor, source, bytes::Bytes::from(chunk.clone()))
                .is_err(),
            "a forward into a sink whose write failed is refused"
        );
        assert!(
            matches!(
                &el.driver.forward_done[source as usize],
                Some((_, crate::backend::portable::driver::ForwardDone::Settled(Err(e)), _))
                    if e.raw_os_error() == Some(libc::EPIPE)
            ),
            "the forward settles with EPIPE"
        );
    }

    /// A failed send shuts the sink's write half without closing it while
    /// the sink holds bytes its task has not read, so the settle in
    /// `drain_pending_closes` may never come. A forward into the sink, which
    /// may be parked on a quiet source, settles with `EPIPE` when the write
    /// half shuts, whatever state the sink's read half is in: open (the
    /// socket is read first), ended by a receive error behind unread bytes,
    /// or ended by the peer's FIN with bytes unread.
    #[test]
    fn a_forward_into_a_sink_kept_open_after_a_failed_send_settles() {
        for sink_read in [
            ReadHalf::Open,
            ReadHalf::Error,
            ReadHalf::Eof { truncated: false },
        ] {
            let config = test_config();
            let (mut el, _wake) = test_loop(&config);
            let (source, _client) = attach_conn(&mut el.driver);
            let (sink, _sink_client) = attach_conn(&mut el.driver);
            assert!(el.driver.accumulators.append(sink, b"unread"));
            el.driver.connections.get_mut(sink).unwrap().read = sink_read;
            el.driver.forward_conn[source as usize] =
                Some(crate::backend::portable::driver::MioForwardState {
                    sink_index: sink,
                    sink_generation: el.driver.connections.generation(sink),
                    len: 1 << 30,
                    taken: 0,
                });
            el.driver.forward_feeder[sink as usize] = Some(source);

            el.fail_connection_on_send_error(sink, io::Error::from_raw_os_error(libc::ECONNRESET));

            assert!(
                !cs_closing(&el, sink),
                "{sink_read:?}: precondition: the sink stays open"
            );
            assert!(
                matches!(
                    &el.driver.forward_done[source as usize],
                    Some((_, crate::backend::portable::driver::ForwardDone::Settled(Err(e)), _))
                        if e.raw_os_error() == Some(libc::EPIPE)
                ),
                "{sink_read:?}: the forward settles with EPIPE"
            );
            assert!(el.driver.forward_conn[source as usize].is_none());
            assert_eq!(el.driver.forward_feeder[sink as usize], None);
        }
    }

    /// A sink whose write fails mid-forward resolves the forward with the
    /// bytes whose sends completed and with the write's own error, as on
    /// io_uring: not the bytes it queued, and not `EPIPE`. The second chunk
    /// was queued on the sink and never written.
    #[test]
    fn a_forward_into_a_failing_sink_counts_completed_sends_and_takes_the_sends_error() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, _src_client) = attach_backend_conn(&mut el.driver);
        let (sink, _sink_client) = attach_backend_conn(&mut el.driver);
        let src_gen = el.driver.connections.generation(source);
        let sink_gen = el.driver.connections.generation(sink);
        let mut fut = in_poll(&mut el, || {
            ConnCtx::new(source, src_gen).forward_to(sink, sink_gen, 1 << 20)
        });

        assert!(el.driver.accumulators.append(source, &[1u8; 100]));
        assert!(
            el.driver
                .forward_take_accumulated(&mut el.executor, source)
                .is_none()
        );
        pump_until(&mut el, |el| !el.driver.sends_outstanding(sink as usize));
        el.deliver_settled_sends();

        assert!(el.driver.accumulators.append(source, &[2u8; 50]));
        assert!(
            el.driver
                .forward_take_accumulated(&mut el.executor, source)
                .is_none()
        );
        assert!(
            el.driver.sends_outstanding(sink as usize),
            "precondition: the second chunk is queued on the sink"
        );
        el.fail_connection_on_send_error(sink, io::Error::from_raw_os_error(libc::ECONNRESET));

        match poll_forward_to_end(&mut el, &mut fut) {
            Err(e) => {
                assert_eq!(e.forwarded(), 100, "only the first chunk's send completed");
                assert_eq!(
                    e.error().raw_os_error(),
                    Some(libc::ECONNRESET),
                    "the sink's own error, not EPIPE"
                );
            }
            other => panic!("expected Err(ECONNRESET) after 100 bytes, got {other:?}"),
        }
    }

    /// A forward that took its whole length resolves only once the sink's
    /// send of the last chunk completes, with the bytes sent.
    #[test]
    fn a_forward_resolves_once_its_last_send_completes() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, _src_client) = attach_backend_conn(&mut el.driver);
        let (sink, mut sink_client) = attach_backend_conn(&mut el.driver);
        let src_gen = el.driver.connections.generation(source);
        let sink_gen = el.driver.connections.generation(sink);
        assert!(el.driver.accumulators.append(source, b"hello world"));
        let mut fut = in_poll(&mut el, || {
            ConnCtx::new(source, src_gen).forward_to(sink, sink_gen, 5)
        });
        assert_eq!(el.driver.accumulators.data(source), b" world");
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let r = in_poll(&mut el, || std::pin::Pin::new(&mut fut).poll(&mut cx));
        assert!(r.is_pending(), "resolved before its send completed: {r:?}");
        assert_eq!(poll_forward_to_end(&mut el, &mut fut).expect("forward"), 5);
        let mut got = [0u8; 5];
        sink_client.read_exact(&mut got).expect("sink peer read");
        assert_eq!(&got, b"hello");
    }

    /// What a forward resolved with: the count, or the error's errno.
    type ForwardSeen = std::rc::Rc<std::cell::Cell<Option<Result<usize, Option<i32>>>>>;

    /// A `forward_to_conn` task parked on its quiet source is woken when a
    /// failed send shuts its sink's write half without closing the sink
    /// (the sink holds bytes its task has not read), and resolves with
    /// `EPIPE`. Without the wake it stays parked until the source receives
    /// something.
    #[test]
    fn a_forward_task_parked_on_its_source_ends_when_its_sink_s_send_fails() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, _client) = attach_conn(&mut el.driver);
        let (sink, _sink_client) = attach_conn(&mut el.driver);
        let sink_generation = el.driver.connections.generation(sink);
        let source_ctx = ConnCtx::new(source, el.driver.connections.generation(source));
        let seen: ForwardSeen = Default::default();
        let record = seen.clone();
        let task: crate::runtime::task::BoxFuture = Box::pin(async move {
            let result = source_ctx.forward_to(sink, sink_generation, 1 << 20).await;
            record.set(Some(result.map_err(|e| e.error().raw_os_error())));
        });
        let idx = el.executor.standalone_slab.spawn(task).expect("free slot");
        el.executor.ready_queue.push_back(idx | STANDALONE_BIT);
        el.poll_ready_tasks();
        assert_eq!(seen.get(), None, "the forward parks on its source");
        assert_eq!(el.driver.forward_feeder[sink as usize], Some(source));

        assert!(el.driver.accumulators.append(sink, b"unread"));
        el.fail_connection_on_send_error(sink, io::Error::from_raw_os_error(libc::ECONNRESET));
        el.executor.collect_wakeups();
        el.poll_ready_tasks();

        assert!(!cs_closing(&el, sink), "precondition: the sink stays open");
        assert_eq!(seen.get(), Some(Err(Some(libc::EPIPE))), "the forward ends");
    }

    /// A failed send that shuts the write half fails a bounded send waiting
    /// for send-pool capacity on the connection with `BrokenPipe`, as
    /// `SendHalf::shutdown_write` does, whatever state the read half is in.
    /// Left waiting, it would wait until slots came back, and then be
    /// refused.
    #[test]
    fn a_bounded_send_waiting_when_a_send_fails_fails() {
        for read in [
            ReadHalf::Open,
            ReadHalf::Error,
            ReadHalf::Eof { truncated: false },
        ] {
            let (mut el, _wake) = test_loop(&test_config());
            let (conn_index, _client) = attach_conn(&mut el.driver);
            assert!(el.driver.accumulators.append(conn_index, b"unread"));
            el.driver.connections.get_mut(conn_index).unwrap().read = read;
            let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
            let free = el.driver.send_copy_pool.free_count();
            let held = el
                .driver
                .send_copy_pool
                .reserve_slots(crate::buffer::send_copy::SlotOwner::NONE, free)
                .expect("the free slots");
            let mut send = Box::pin(ctx.send_backpressured(b"waiting"));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(
                in_poll(&mut el, || send.as_mut().poll(&mut cx)).is_pending(),
                "the pool is full"
            );

            el.fail_connection_on_send_error(
                conn_index,
                io::Error::from_raw_os_error(libc::ECONNRESET),
            );

            match in_poll(&mut el, || send.as_mut().poll(&mut cx)) {
                std::task::Poll::Ready(Err(e)) => {
                    assert_eq!(e.kind(), io::ErrorKind::BrokenPipe, "{read:?}: {e}")
                }
                other => panic!("{read:?}: the waiting send was not failed: {other:?}"),
            }
            in_poll(&mut el, || drop(send));
            el.driver.send_copy_pool.release_reservation(held);
        }
    }

    /// A receive that fails on a connection kept open for its unread bytes
    /// (plaintext, through `fail_read`, or a TLS connection's decrypted
    /// plaintext, through `complete_tls_recv`) shuts the write half: a
    /// bounded send waiting for send-pool capacity fails with `BrokenPipe`,
    /// a parked `writable` is woken and refused, and a later send fails at
    /// once with `EPIPE`. Left waiting, the bounded send would wait until
    /// slots came back.
    #[test]
    fn a_bounded_send_waiting_when_a_receive_fails_behind_unread_bytes_fails() {
        for tls in [false, true] {
            // A TLS send's admission needs slots that hold a whole record.
            let config = ConfigBuilder::new()
                .workers(1)
                .pin_to_core(false)
                .max_connections(16)
                .send_pool(4, if tls { 16448 } else { 64 })
                .no_fs()
                .build()
                .expect("valid test config");
            let (mut el, _wake) = test_loop(&config);
            let (conn_index, _client) = attach_conn(&mut el.driver);
            let generation = el.driver.connections.generation(conn_index);
            let _peer = tls.then(|| install_handshaked_tls(&mut el, conn_index));
            assert!(el.driver.accumulators.append(conn_index, b"unread"));
            let ctx = ConnCtx::new(conn_index, generation);
            fill_socket(&mut el, conn_index);
            let (gate, _) = gate_task(&mut el, ctx);
            assert_eq!(gate.get(), None, "tls {tls}: `writable` is parked");
            let free = el.driver.send_copy_pool.free_count();
            let held = el
                .driver
                .send_copy_pool
                .reserve_slots(crate::buffer::send_copy::SlotOwner::NONE, free)
                .expect("the free slots");
            // On `MioBackend` a TLS send seals into the connection's queue,
            // not the send pool, and waits for nothing.
            let waits = !tls || cfg!(uring_engine_only);
            // `in_poll` leaves `CURRENT_TASK_ID` at the gate's task, and the
            // bounded send's failure would wake the gate.
            CURRENT_TASK_ID.with(|c| c.set(conn_index));
            let mut send = Box::pin(ctx.send_backpressured(b"waiting"));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            if waits {
                assert!(
                    in_poll(&mut el, || send.as_mut().poll(&mut cx)).is_pending(),
                    "tls {tls}: the pool is full"
                );
            }

            if tls {
                let target = crate::tls::tls_recv_arm(
                    el.driver.tls_table.as_mut().unwrap(),
                    conn_index,
                    4096,
                )
                .expect("a TLS receive target");
                el.complete_tls_recv(conn_index, generation, target.buf, -libc::ECONNRESET);
            } else {
                el.fail_read(conn_index, libc::ECONNRESET);
            }

            let cs = el.driver.connections.get(conn_index).unwrap();
            assert!(
                !cs.close_requested(),
                "tls {tls}: precondition: the connection stays open"
            );
            assert_eq!(cs.read, ReadHalf::Error, "tls {tls}");
            assert_eq!(
                cs.write,
                crate::connection::WriteHalf::Shutdown,
                "tls {tls}"
            );
            if waits {
                match in_poll(&mut el, || send.as_mut().poll(&mut cx)) {
                    std::task::Poll::Ready(Err(e)) => {
                        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe, "tls {tls}: {e}")
                    }
                    other => panic!("tls {tls}: the waiting send was not failed: {other:?}"),
                }
            }
            el.poll_ready_tasks();
            assert_eq!(
                gate.get(),
                Some(Err(io::ErrorKind::BrokenPipe)),
                "tls {tls}: the parked `writable` is woken and refused"
            );
            in_poll(&mut el, || drop(send));
            el.driver.send_copy_pool.release_reservation(held);
            let later = in_poll(&mut el, || ctx.send(b"later"));
            assert_eq!(
                later.err().and_then(|e| e.raw_os_error()),
                Some(libc::EPIPE),
                "tls {tls}: a later send fails at once"
            );
        }
    }

    /// A forward source resumed by `drain_forward_resumes` arms its `Recv`,
    /// which completes in a batch of its own, not in the batch of the reads
    /// before the tasks ran.
    #[test]
    fn a_forward_resume_begins_a_batch() {
        use std::io::Write;
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, mut client) = attach_backend_conn(&mut el.driver);
        let (sink, _sink_client) = attach_conn(&mut el.driver);
        el.driver.forward_conn[source as usize] =
            Some(crate::backend::portable::driver::MioForwardState {
                sink_index: sink,
                sink_generation: el.driver.connections.generation(sink),
                len: 1 << 20,
                taken: 0,
            });
        // A read in the loop's batch, before the tasks ran.
        el.driver
            .recv_batch
            .begin_at(crate::recv::arrival::monotonic_ns());
        el.driver.record_arrival(source, 1);
        client.write_all(b"x").expect("client write");
        wait_for_bytes(&el, source, 1);
        el.driver.mark_forward_resume(source);
        assert!(el.drain_forward_resumes());
        assert!(
            matches!(
                el.driver.backend_conns[source as usize].arm,
                RecvArm::Recv { .. }
            ),
            "the resume armed the source's Recv"
        );
        pump_until(&mut el, |el| {
            el.driver.arrival[source as usize].delivered() == 2
        });
        assert_eq!(el.driver.arrival[source as usize].delivered(), 2);
        assert_eq!(el.driver.arrival[source as usize].len(), 2);
    }

    /// A task woken by a send error is polled before `drain_pending_closes`
    /// drops it: the poll window a close promises (#371) holds on this path
    /// too. With only unawaited sends queued, `drain_send_completions`
    /// delivers nothing and so polls nothing, so the finalize step has to
    /// poll the woken task itself.
    #[test]
    fn a_task_woken_by_a_send_error_is_polled_before_its_close_finalizes() {
        use std::cell::Cell;
        use std::rc::Rc;

        let config = test_config();
        let (mut event_loop, _wake) = test_loop(&config);
        let (conn_index, client) = attach_conn(&mut event_loop.driver);
        let idx = conn_index as usize;
        let conn = token(&event_loop.driver, conn_index);

        // The connection's task: park on a read and record what it resolves
        // to. `None` after teardown means the task was dropped unpolled.
        let seen: Rc<Cell<Option<Result<usize, io::ErrorKind>>>> = Rc::new(Cell::new(None));
        let record = Rc::clone(&seen);
        let ctx = ConnCtx::new(conn_index, conn.generation);
        event_loop.executor.task_slab.spawn(
            conn_index,
            Box::pin(async move {
                let result = ctx
                    .with_data_result(|d| crate::ParseResult::Consumed(d.len()))
                    .await;
                record.set(Some(result.map_err(|e| e.kind())));
            }),
        );
        event_loop.executor.ready_queue.push_back(conn_index);
        event_loop.poll_ready_tasks();
        assert!(
            event_loop.executor.recv_waiters[idx],
            "the task parked on its read"
        );

        // Abort the peer: SO_LINGER 0 makes the close an RST.
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        let rc = unsafe {
            libc::setsockopt(
                std::os::fd::AsRawFd::as_raw_fd(&client),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                &linger as *const libc::linger as *const libc::c_void,
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "setsockopt: {}", io::Error::last_os_error());
        drop(client);

        // Queue an unawaited send and wait for its completion, until one
        // fails (the RST is asynchronous, so the first write after it may
        // still succeed). The loop routes the error through
        // `fail_connection_on_send_error`, which requests the close and wakes
        // the parked task.
        let mut closed = false;
        for _ in 0..500 {
            event_loop
                .driver
                .make_ctx()
                .send(conn, b"x")
                .expect("queued");
            pump_until(&mut event_loop, |el| {
                !el.driver.sends_outstanding(idx)
                    || el.driver.send_queues[idx].close_pending
                    || el.driver.abort_drain_pending(conn_index)
            });
            if event_loop.driver.send_queues[idx].close_pending
                || event_loop.driver.abort_drain_pending(conn_index)
            {
                closed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(closed, "writing to an aborted peer must fail");
        pump_until(&mut event_loop, |el| {
            !el.driver.abort_drain_pending(conn_index)
        });
        assert!(
            event_loop.driver.send_queues[idx].close_pending,
            "with nothing unread, the close goes ahead once the socket is read"
        );
        assert!(
            event_loop.executor.ready_queue.contains(&conn_index),
            "the write error woke the task"
        );

        // Steps 6a and 6b as the loop runs them.
        event_loop.drain_send_completions();
        event_loop.finalize_closes();

        // The task was polled, and `fail_connection_on_send_error` recorded
        // the write error for it. Which errno is not stable across platforms
        // (Linux: `ECONNRESET` then `EPIPE`; macOS: `ECONNRESET`).
        match seen.get() {
            Some(Err(io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset)) => {}
            other => panic!("the task must be polled and see the write error, got {other:?}"),
        }
        assert!(
            !event_loop.executor.task_slab.has_task(conn_index),
            "the close finalized"
        );
    }

    thread_local! {
        /// Where the handed-off send's result lands, for the test to read.
        static HANDOFF_RESULT: std::cell::RefCell<Option<io::Result<u32>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// `on_accept` queues an awaited send, hands the unpolled future to a
    /// spawned task, and returns.
    struct HandoffHandler;

    impl AsyncEventHandler for HandoffHandler {
        #[allow(clippy::manual_async_fn)]
        fn on_accept(&self, conn: crate::Connection) -> impl Future<Output = ()> + 'static {
            async move {
                let (mut tx, _rx) = conn.split();
                let fut = tx.send(b"hello").expect("queued");
                crate::spawn(async move {
                    let r = fut.await;
                    HANDOFF_RESULT.with(|c| *c.borrow_mut() = Some(r));
                })
                .expect("spawned");
            }
        }

        fn create_for_worker(_worker_id: usize) -> Self {
            HandoffHandler
        }
    }

    /// A `SendCompletion` created by the connection task and first polled by the
    /// spawned task it was handed to, after the connection task returned,
    /// resolves with the delivered byte count. The connection task's return
    /// leaves the entry without an owner; the spawned task's poll records
    /// itself as the owner, and the send's completion wakes that task.
    #[test]
    fn a_send_future_handed_to_a_spawned_task_resolves_after_its_creator_returns() {
        let config = test_config();
        let (mut el, _wake) = test_loop_with_handler(&config, HandoffHandler, None);
        let (conn_index, mut client) = attach_conn(&mut el.driver);
        HANDOFF_RESULT.with(|c| *c.borrow_mut() = None);

        el.spawn_accept_task(conn_index);
        // The connection task queues the send, spawns, and returns; the
        // spawned task polls the future in the same pass.
        el.poll_ready_tasks();
        assert!(
            !el.driver.queued_sends[conn_index as usize].is_empty(),
            "the send is still queued when the connection task returns"
        );
        for _ in 0..5 {
            el.wait_for_io(Some(Duration::from_millis(10)))
                .expect("wait_for_io");
            el.drain_send_completions();
            el.drain_pending_closes();
            el.executor.collect_wakeups();
            el.poll_ready_tasks();
        }
        let mut buf = [0u8; 5];
        client.read_exact(&mut buf).expect("the peer got the bytes");
        assert_eq!(&buf, b"hello");
        assert_eq!(el.executor.send_completions.live(), 0, "the entry is gone");
        let result = HANDOFF_RESULT.with(|c| c.borrow_mut().take());
        assert_eq!(
            result.map(|r| r.map_err(|e| e.kind())),
            Some(Ok(5)),
            "the spawned task's send resolves with the delivered count"
        );
    }

    /// `on_accept` queues an awaited send, hands the unpolled future to a
    /// spawned task that awaits a timer before polling it, and returns.
    struct LateHandoffHandler;

    impl AsyncEventHandler for LateHandoffHandler {
        #[allow(clippy::manual_async_fn)]
        fn on_accept(&self, conn: crate::Connection) -> impl Future<Output = ()> + 'static {
            async move {
                let (mut tx, _rx) = conn.split();
                let fut = tx.send(b"hello").expect("queued");
                crate::spawn(async move {
                    crate::sleep(std::time::Duration::from_millis(5)).await;
                    let r = fut.await;
                    HANDOFF_RESULT.with(|c| *c.borrow_mut() = Some(r));
                })
                .expect("spawned");
            }
        }

        fn create_for_worker(_worker_id: usize) -> Self {
            LateHandoffHandler
        }
    }

    /// The handed-off future is first polled after the send completed and
    /// after the connection task returned and its connection was released.
    /// It resolves with the delivered count: the entry outlives its creator
    /// and the release, and the result waits for the poll.
    #[test]
    fn a_send_future_first_polled_after_its_completion_and_its_creator_s_release_resolves_delivered()
     {
        let config = test_config();
        let (mut el, _wake) = test_loop_with_handler(&config, LateHandoffHandler, None);
        let (conn_index, mut client) = attach_conn(&mut el.driver);
        HANDOFF_RESULT.with(|c| *c.borrow_mut() = None);

        el.spawn_accept_task(conn_index);
        // The connection task queues the send, spawns, and returns; the
        // spawned task parks on its timer.
        el.poll_ready_tasks();
        // The send completes and the close finalizes before the timer fires.
        pump_until(&mut el, |el| {
            !el.driver.sends_outstanding(conn_index as usize)
        });
        el.drain_send_completions();
        el.drain_pending_closes();
        assert!(
            el.driver.stream_fd(conn_index as usize).is_none(),
            "the close finalized"
        );
        let mut buf = [0u8; 5];
        client.read_exact(&mut buf).expect("the peer got the bytes");
        assert_eq!(&buf, b"hello");
        assert!(
            HANDOFF_RESULT.with(|c| c.borrow().is_none()),
            "the spawned task has not polled the send yet"
        );

        std::thread::sleep(std::time::Duration::from_millis(10));
        el.fire_expired_timers();
        el.executor.collect_wakeups();
        el.poll_ready_tasks();
        let result = HANDOFF_RESULT.with(|c| c.borrow_mut().take());
        assert_eq!(
            result.map(|r| r.map_err(|e| e.kind())),
            Some(Ok(5)),
            "the handed-off send resolves with the delivered count"
        );
        assert_eq!(el.executor.send_completions.live(), 0, "the entry is gone");
    }

    /// The read half is finished and nothing is closing: the peer's end
    /// requested no close (`docs/half-close-design.md`). `truncated` is a TLS
    /// FIN without the peer's close_notify.
    fn assert_half_open(el: &AsyncEventLoop<NoopHandler>, conn_index: u32, truncated: bool) {
        let cs = el
            .driver
            .connections
            .get(conn_index)
            .expect("the slot is held");
        assert_eq!(cs.read, ReadHalf::Eof { truncated });
        assert_eq!(cs.lifecycle, Lifecycle::Open);
        assert!(
            !el.driver.send_queues[conn_index as usize].close_pending,
            "the end requested a close"
        );
        assert!(!el.driver.pending_closes.contains(&conn_index));
        assert!(
            el.driver.stream_fd(conn_index as usize).is_some(),
            "the stream is still held"
        );
    }

    /// The peer's FIN finishes the read half and requests no close, with no
    /// reader parked: the `Hangup` armed while nothing reads sees it, and
    /// the `Recv` it arms reads the end of the stream.
    #[test]
    fn a_fin_finishes_the_read_half_and_requests_no_close() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, client) = attach_backend_conn(&mut el.driver);
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("peer half-close");
        pump_until(&mut el, |el| {
            el.driver
                .connections
                .get(conn_index)
                .is_some_and(|c| c.recv_finished())
        });
        assert_half_open(&el, conn_index, false);
    }

    /// Bytes stay in the socket while no reader waits: the `Hangup` armed
    /// while nothing reads reports them, and no `Recv` is armed until a
    /// reader parks.
    #[test]
    fn bytes_stay_in_the_socket_until_a_reader_parks() {
        use std::io::Write;
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        let idx = conn_index as usize;
        client.write_all(b"hello").expect("client write");
        pump_until(&mut el, |el| el.driver.backend_conns[idx].data_waiting);
        for _ in 0..3 {
            el.wait_for_io(Some(Duration::from_millis(5)))
                .expect("wait_for_io");
        }
        assert_eq!(el.driver.backend_conns[idx].arm, RecvArm::Idle);
        assert!(
            el.driver.accumulators.is_empty(conn_index),
            "nothing read the bytes"
        );
        // A reader parks: its `Recv` takes them.
        assert!(el.driver.arm_recv(conn_index, None).is_none());
        pump_until(&mut el, |el| el.driver.accumulators.len(conn_index) == 5);
    }

    /// A reader that parks while the `Hangup` is in flight gets its `Recv`
    /// when the `Hangup` reports bytes, with the `need` it parked with.
    #[test]
    fn a_hangup_that_reports_bytes_arms_the_parked_readers_recv() {
        use std::io::Write;
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        let idx = conn_index as usize;
        // The start of a message, received.
        client.write_all(&[1u8; 100]).expect("client write");
        wait_for_bytes(&el, conn_index, 100);
        assert!(el.driver.arm_recv(conn_index, None).is_none());
        pump_until(&mut el, |el| el.driver.accumulators.len(conn_index) == 100);
        // Nothing reads: the next wait arms the `Hangup`.
        pump_until(&mut el, |el| {
            el.driver.backend_conns[idx].arm == RecvArm::Hangup
        });
        // The parser asks for the rest of a 1 MiB message and parks.
        let need = 1 << 20;
        el.executor.recv_waiters[idx] = true;
        assert!(el.driver.arm_recv(conn_index, Some(need)).is_none());
        assert_eq!(el.driver.backend_conns[idx].arm, RecvArm::Hangup);
        client.write_all(b"hello").expect("client write");
        // The `Hangup`'s completion arms the `Recv`, which runs in the next
        // wait.
        pump_until(&mut el, |el| {
            matches!(el.driver.backend_conns[idx].arm, RecvArm::Recv { .. })
        });
        let RecvArm::Recv { slot } = el.driver.backend_conns[idx].arm else {
            unreachable!()
        };
        let room = el.driver.recv_slots[slot as usize]
            .as_ref()
            .map(|r| r.buf.accumulator().capacity() - r.buf.accumulator().len())
            .expect("the Recv's buffer");
        assert!(room >= need, "sized by the parked need: {room}");
        pump_until(&mut el, |el| el.driver.accumulators.len(conn_index) == 105);
    }

    /// A parser's `NeedAtLeast` sizes the buffer the next `Recv` writes
    /// into: room for the rest of the message.
    #[test]
    fn a_recv_armed_with_need_has_room_for_the_rest_of_the_message() {
        use std::io::Write;
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        let idx = conn_index as usize;
        client.write_all(&[1u8; 100]).expect("client write");
        wait_for_bytes(&el, conn_index, 100);
        assert!(el.driver.arm_recv(conn_index, None).is_none());
        pump_until(&mut el, |el| el.driver.accumulators.len(conn_index) == 100);
        let need = 1 << 20;
        assert!(el.driver.arm_recv(conn_index, Some(need)).is_none());
        let RecvArm::Recv { slot } = el.driver.backend_conns[idx].arm else {
            panic!("no Recv armed");
        };
        let inflight = el.driver.recv_slots[slot as usize]
            .as_ref()
            .expect("the Recv's buffer");
        assert_eq!(
            inflight.buf.accumulator().len(),
            100,
            "the buffered bytes travel with it"
        );
        assert!(
            inflight.buf.accumulator().capacity() - inflight.buf.accumulator().len() >= need,
            "room for {need} more bytes: {}",
            inflight.buf.accumulator().capacity() - inflight.buf.accumulator().len()
        );
        assert_eq!(el.driver.recv_buffered(conn_index), 100);
    }

    /// A forward whose sink is at `forward_hold_cap` holds its source: no
    /// `Recv` is armed, and the source is queued for `drain_forward_resumes`,
    /// which arms it once the sink drains.
    #[test]
    fn a_forward_over_the_hold_cap_holds_its_sources_recv() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, _client) = attach_backend_conn(&mut el.driver);
        let (sink, _sink_client) = attach_conn(&mut el.driver);
        el.driver.forward_conn[source as usize] =
            Some(crate::backend::portable::driver::MioForwardState {
                sink_index: sink,
                sink_generation: el.driver.connections.generation(sink),
                len: 1 << 20,
                taken: 0,
            });
        el.driver.forward_feeder[sink as usize] = Some(source);
        for _ in 0..el.driver.forward_hold_cap {
            el.driver.queued_sends[sink as usize].push_back(
                crate::backend::portable::driver::PendingSend::plain(vec![0u8; 8]),
            );
        }
        assert!(el.driver.arm_recv(source, None).is_none());
        assert_eq!(
            el.driver.backend_conns[source as usize].arm,
            RecvArm::Idle,
            "a held source arms no Recv"
        );
        assert!(el.driver.forward_resume.contains(&source));
        el.driver.clear_pending_sends(sink as usize, || {
            io::Error::new(io::ErrorKind::ConnectionAborted, "test")
        });
        assert!(el.drain_forward_resumes());
        assert!(matches!(
            el.driver.backend_conns[source as usize].arm,
            RecvArm::Recv { .. }
        ));
    }

    /// A send the socket cannot take at once waits in the backend, and
    /// completes once the peer reads.
    #[test]
    fn a_send_larger_than_the_socket_completes_once_the_peer_reads() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        let idx = conn_index as usize;
        let len = 16 << 20;
        el.driver.queue_send(
            idx,
            crate::backend::portable::driver::PendingSend::plain(vec![7u8; len]),
        );
        el.wait_for_io(Some(Duration::from_millis(10)))
            .expect("wait_for_io");
        assert!(
            matches!(el.driver.backend_conns[idx].send, SendSide::Send { .. }),
            "{len} bytes fill the socket"
        );
        let reader = std::thread::spawn(move || {
            let mut got = 0;
            let mut buf = vec![0u8; 1 << 16];
            while got < len {
                got += client.read(&mut buf).expect("read");
            }
            got
        });
        pump_until(&mut el, |el| !el.driver.sends_outstanding(idx));
        assert_eq!(reader.join().expect("reader"), len);
    }

    /// After the peer's FIN no receive is armed, so when the peer then resets
    /// while a reply waits for room, the send's error completion is what
    /// reports it, and closes the connection.
    #[test]
    fn a_reset_after_a_fin_while_a_send_waits_closes_the_connection() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, client) = attach_backend_conn(&mut el.driver);
        let idx = conn_index as usize;
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("peer half-close");
        pump_until(&mut el, |el| {
            el.driver
                .connections
                .get(conn_index)
                .is_some_and(|c| c.recv_finished())
        });
        el.driver.queue_send(
            idx,
            crate::backend::portable::driver::PendingSend::plain(vec![7u8; 16 << 20]),
        );
        el.wait_for_io(Some(Duration::from_millis(10)))
            .expect("wait_for_io");
        assert!(
            matches!(el.driver.backend_conns[idx].send, SendSide::Send { .. }),
            "the reply fills the socket"
        );
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        let rc = unsafe {
            libc::setsockopt(
                std::os::fd::AsRawFd::as_raw_fd(&client),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&raw const linger).cast(),
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0);
        drop(client);
        pump_until(&mut el, |el| {
            el.driver
                .connections
                .get(conn_index)
                .is_none_or(|c| c.close_requested())
        });
    }

    /// A connection closed with a `Recv` in flight releases its slot at
    /// once; the buffer stays in `recv_slots` until the cancelled `Recv`
    /// completes, and that completion leaves the slot's next connection
    /// alone.
    #[test]
    fn a_recv_in_flight_at_close_keeps_its_buffer_until_its_completion() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_backend_conn(&mut el.driver);
        assert!(el.driver.arm_recv(conn_index, None).is_none());
        let RecvArm::Recv { slot } = el.driver.backend_conns[conn_index as usize].arm else {
            panic!("no Recv armed");
        };
        el.driver.close_connection(conn_index);
        el.drain_pending_closes();
        assert!(el.driver.recv_slots[slot as usize].is_some());
        let (next, _next_client) = attach_backend_conn(&mut el.driver);
        assert_eq!(next, conn_index, "the free list is LIFO");
        assert!(el.driver.arm_recv(next, None).is_none());
        let armed = el.driver.backend_conns[next as usize].arm;
        pump_until(&mut el, |el| el.driver.recv_slots[slot as usize].is_none());
        assert_eq!(
            el.driver.backend_conns[next as usize].arm, armed,
            "the old completion left the next connection's Recv"
        );
    }

    /// A TLS connection's receive goes through the backend: a reader that
    /// waits gets a `Recv` armed when the `Hangup` reports bytes, and the
    /// peer's close_notify it reads finishes the read half.
    #[test]
    fn a_waiting_readers_tls_receive_goes_through_the_backend() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn_with(&mut el.driver, true);
        let mut peer = install_handshaked_tls(&mut el, conn_index);
        el.executor.recv_waiters[conn_index as usize] = true;
        std::io::Write::write_all(&mut client, &peer.close_notify()).expect("send the alert");
        pump_until(&mut el, |el| {
            el.driver
                .connections
                .get(conn_index)
                .is_some_and(|c| c.recv_finished())
        });
        assert_half_open(&el, conn_index, false);
    }

    /// An established TLS connection that nobody reads reads nothing: the
    /// `Hangup` reports the peer's record, the bytes stay in the socket, and
    /// no plaintext reaches the accumulator until a reader parks.
    #[test]
    fn an_unread_tls_connection_decrypts_nothing() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn_with(&mut el.driver, true);
        let idx = conn_index as usize;
        let mut peer = install_handshaked_tls(&mut el, conn_index);
        std::io::Write::write_all(&mut client, &peer.app_data(b"ping")).expect("send a record");
        pump_until(&mut el, |el| el.driver.backend_conns[idx].data_waiting);
        for _ in 0..3 {
            el.wait_for_io(Some(Duration::from_millis(5)))
                .expect("wait_for_io");
        }
        assert_eq!(el.driver.backend_conns[idx].arm, RecvArm::Idle);
        assert_eq!(el.driver.recv_buffered(conn_index), 0, "nothing decrypted");
        // A reader parks: its `Recv` takes the record.
        el.executor.recv_waiters[idx] = true;
        assert!(el.driver.arm_recv(conn_index, None).is_none());
        pump_until(&mut el, |el| el.driver.accumulators.len(conn_index) == 4);
    }

    /// The peer's close_notify without a FIN stays in the socket of an
    /// established TLS connection that nobody reads; a parked read reaches it
    /// and finishes the read half cleanly.
    #[test]
    fn an_unread_tls_close_notify_without_a_fin_is_seen_at_the_next_read() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn_with(&mut el.driver, true);
        let idx = conn_index as usize;
        let mut peer = install_handshaked_tls(&mut el, conn_index);
        std::io::Write::write_all(&mut client, &peer.close_notify()).expect("send the alert");
        pump_until(&mut el, |el| el.driver.backend_conns[idx].data_waiting);
        for _ in 0..3 {
            el.wait_for_io(Some(Duration::from_millis(5)))
                .expect("wait_for_io");
        }
        assert!(
            !el.driver
                .connections
                .get(conn_index)
                .is_some_and(|c| c.recv_finished()),
            "the close_notify was read with no reader"
        );
        el.executor.recv_waiters[idx] = true;
        assert!(el.driver.arm_recv(conn_index, None).is_none());
        pump_until(&mut el, |el| {
            el.driver
                .connections
                .get(conn_index)
                .is_some_and(|c| c.recv_finished())
        });
        assert_half_open(&el, conn_index, false);
    }

    /// Once the peer's FIN arrives, an established TLS connection that
    /// nobody reads receives to the end: its `ReadClosed` arms the `Recv`,
    /// the record ahead of the end is decrypted into the accumulator, and
    /// the close_notify and FIN finish the read half cleanly, so
    /// `peer_closed` turns true while the connection is idle (RINGLINE-57).
    #[test]
    #[cfg_attr(
        all(mio_unsupported_force_poll_poll, not(uring_engine_only)),
        ignore = "mio's poll selector has no ReadClosed; see the poll-selector variant below"
    )]
    fn an_unread_tls_connection_reads_to_the_end_after_the_peers_fin() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn_with(&mut el.driver, true);
        let idx = conn_index as usize;
        let mut peer = install_handshaked_tls(&mut el, conn_index);
        assert!(el.driver.backend_conns[idx].read_closed_armed);
        // The record arrives first and is left unread.
        std::io::Write::write_all(&mut client, &peer.app_data(b"ping")).expect("send a record");
        pump_until(&mut el, |el| el.driver.backend_conns[idx].data_waiting);
        for _ in 0..3 {
            el.wait_for_io(Some(Duration::from_millis(5)))
                .expect("wait_for_io");
        }
        assert_eq!(
            el.driver.recv_buffered(conn_index),
            0,
            "decrypted before the FIN"
        );
        // Then the close_notify and the FIN.
        std::io::Write::write_all(&mut client, &peer.close_notify()).expect("send the alert");
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("peer half-close");
        pump_until(&mut el, |el| {
            el.driver
                .connections
                .get(conn_index)
                .is_some_and(|c| c.recv_finished())
        });
        assert!(!el.executor.recv_waiters[idx]);
        assert_eq!(el.driver.accumulators.data(conn_index), b"ping");
        assert_half_open(&el, conn_index, false);
    }

    /// Under mio's poll selector, which has no `ReadClosed`, the peer's FIN
    /// behind a record nobody has read is seen only when a read reaches it:
    /// nothing is decrypted after the FIN arrives, and a reader that parks
    /// then gets the record and a clean end.
    #[test]
    #[cfg(all(mio_unsupported_force_poll_poll, not(uring_engine_only)))]
    fn under_the_poll_selector_an_unread_tls_fin_is_seen_at_the_next_read() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn_with(&mut el.driver, true);
        let idx = conn_index as usize;
        let mut peer = install_handshaked_tls(&mut el, conn_index);
        assert!(!el.driver.backend_conns[idx].read_closed_armed);
        std::io::Write::write_all(&mut client, &peer.app_data(b"ping")).expect("send a record");
        std::io::Write::write_all(&mut client, &peer.close_notify()).expect("send the alert");
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("peer half-close");
        pump_until(&mut el, |el| el.driver.backend_conns[idx].data_waiting);
        for _ in 0..3 {
            el.wait_for_io(Some(Duration::from_millis(5)))
                .expect("wait_for_io");
        }
        assert_eq!(el.driver.recv_buffered(conn_index), 0, "nothing decrypted");
        assert!(
            !el.driver
                .connections
                .get(conn_index)
                .is_some_and(|c| c.recv_finished()),
            "the FIN was read with no reader"
        );
        // A reader parks, and parks again each time a receive wakes it, as
        // a task's read does: a staging `Hangup` (Hermit) can take the
        // record alone, and its receive wakes the reader before the
        // close_notify is read.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !el
            .driver
            .connections
            .get(conn_index)
            .is_some_and(|c| c.recv_finished())
        {
            assert!(Instant::now() < deadline, "the read never reached the end");
            if !el.executor.recv_waiters[idx] && el.driver.backend_conns[idx].arm == RecvArm::Idle {
                el.executor.recv_waiters[idx] = true;
                assert!(el.driver.arm_recv(conn_index, None).is_none());
            }
            el.wait_for_io(Some(Duration::from_millis(10)))
                .expect("wait_for_io");
        }
        assert_eq!(el.driver.accumulators.data(conn_index), b"ping");
        assert_half_open(&el, conn_index, false);
    }

    /// A reset behind a record nobody has read loses no plaintext. The
    /// reset reports the peer's end (`ReadClosed`), so the runtime reads to
    /// it with no reader: the record is decrypted, and the reset ends the
    /// read half without closing the connection, so the record stays for
    /// the reader, which gets it and then the error. Closing there dropped
    /// the task with the plaintext unread.
    #[test]
    #[cfg_attr(
        all(mio_unsupported_force_poll_poll, not(uring_engine_only)),
        ignore = "mio's poll selector has no ReadClosed, so nothing reads to a reset with no reader"
    )]
    fn a_reset_behind_an_unread_tls_record_loses_no_plaintext() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn_with(&mut el.driver, true);
        let idx = conn_index as usize;
        let mut peer = install_handshaked_tls(&mut el, conn_index);
        std::io::Write::write_all(&mut client, &peer.app_data(b"ping")).expect("send a record");
        pump_until(&mut el, |el| el.driver.backend_conns[idx].data_waiting);
        assert_eq!(
            el.driver.recv_buffered(conn_index),
            0,
            "decrypted before the reset"
        );
        reset_stream(client);
        assert_reset_keeps_the_plaintext(&mut el, conn_index);
    }

    /// A reset that arrives behind the peer's FIN, with a record ahead of
    /// both, loses no plaintext either: the record decrypted with no reader
    /// stays for the reader, whatever the receive finds after it.
    #[test]
    #[cfg_attr(
        all(mio_unsupported_force_poll_poll, not(uring_engine_only)),
        ignore = "mio's poll selector has no ReadClosed, so nothing reads to a reset with no reader"
    )]
    fn a_reset_after_the_tls_peers_fin_loses_no_plaintext() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn_with(&mut el.driver, true);
        let mut peer = install_handshaked_tls(&mut el, conn_index);
        std::io::Write::write_all(&mut client, &peer.app_data(b"ping")).expect("send a record");
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("peer half-close");
        reset_stream(client);
        assert_reset_keeps_the_plaintext(&mut el, conn_index);
    }

    /// Run the loop until `conn_index`'s read half ends, with no reader,
    /// and check the record `ping` is in the accumulator and the connection
    /// still open; a reader then gets the record, and any error after it.
    fn assert_reset_keeps_the_plaintext(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) {
        pump_until(el, |el| {
            el.driver
                .connections
                .get(conn_index)
                .is_none_or(|c| c.recv_finished())
        });
        let cs = el.driver.connections.get(conn_index).expect("slot held");
        assert_eq!(cs.lifecycle, Lifecycle::Open, "the reset closed it unread");
        assert!(!cs.close_requested(), "the reset closed it unread");
        assert_eq!(el.driver.accumulators.data(conn_index), b"ping");
        if cs.read == ReadHalf::Error {
            let generation = cs.generation;
            assert!(
                el.executor
                    .take_recv_error(conn_index, generation)
                    .is_some(),
                "the reader would not see the reset"
            );
        }
    }

    /// Close a TLS connection with what its peer sent left unread, and run
    /// the close until its `finish_close`.
    fn close_tls_until_finished(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) {
        el.driver.close_connection_graceful(conn_index);
        // The close queued the close_notify; finish once it is sent.
        el.drain_pending_closes();
        pump_until(el, |el| !el.driver.sends_outstanding(conn_index as usize));
        el.drain_pending_closes();
        assert!(!el.driver.pending_closes.contains(&conn_index));
    }

    /// The close of a TLS connection whose peer's close_notify is unread
    /// receives it before its `Close`, so Linux sends a FIN, not the RST Linux
    /// sends when a socket is closed with unread data (RINGLINE-57). The peer
    /// sends no FIN, which would have the connection read to the end before the
    /// close. The drain's buffer holds the peer's close_notify, and the
    /// receive's completion, not the deadline, ends the drain.
    #[test]
    fn a_tls_close_receives_what_the_peer_left_before_its_close() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn_with(&mut el.driver, true);
        let idx = conn_index as usize;
        let mut peer = install_handshaked_tls(&mut el, conn_index);
        let alert = peer.close_notify();
        std::io::Write::write_all(&mut client, &alert).expect("send the alert");
        pump_until(&mut el, |el| el.driver.backend_conns[idx].data_waiting);
        close_tls_until_finished(&mut el, conn_index);
        assert_eq!(el.driver.close_drains.len(), 1, "no drain began");
        assert!(!el.driver.close_drains.first().unwrap().waiting);
        // No deadline fires here: only the receive's completion ends it.
        pump_until(&mut el, |el| el.driver.close_drains.is_empty());
        assert!(
            el.driver.close_drain_buf.starts_with(&alert),
            "the drain did not read the peer's close_notify"
        );
        // The backend runs the `Close`; the peer reads this side's
        // close_notify and the end.
        el.wait_for_io(Some(Duration::ZERO)).expect("wait_for_io");
        let mut rest = Vec::new();
        std::io::Read::read_to_end(&mut client, &mut rest).expect("a clean end");
        assert!(!rest.is_empty(), "no close_notify");
    }

    /// A drain whose connection had a `Hangup` in flight, with nothing
    /// queued, waits for it, and closes the descriptor at its deadline.
    #[test]
    fn a_tls_close_drain_with_nothing_queued_ends_at_its_deadline() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn_with(&mut el.driver, true);
        let idx = conn_index as usize;
        let _peer = install_handshaked_tls(&mut el, conn_index);
        el.driver.queue_recv_idle(conn_index);
        el.wait_for_io(Some(Duration::ZERO)).expect("wait_for_io");
        assert_eq!(el.driver.backend_conns[idx].arm, RecvArm::Hangup);
        close_tls_until_finished(&mut el, conn_index);
        assert_eq!(el.driver.close_drains.len(), 1, "no drain began");
        assert!(el.driver.close_drains.first().unwrap().waiting);
        el.wait_for_io(Some(Duration::ZERO)).expect("wait_for_io");
        assert_eq!(el.driver.close_drains.len(), 1, "ended before its deadline");
        assert_eq!(el.driver.drains_outstanding, 1);
        std::thread::sleep(CLOSE_DRAIN_TIMEOUT);
        el.fire_deadlines();
        assert!(el.driver.close_drains.is_empty());
        // The descriptor counts against the bound until its `Close`
        // completes.
        assert_eq!(el.driver.drains_outstanding, 1);
        pump_until(&mut el, |el| el.driver.drains_outstanding == 0);
        let mut rest = Vec::new();
        std::io::Read::read_to_end(&mut client, &mut rest).expect("a clean end");
    }

    /// An aborted TLS connection, and one whose read half has ended, close
    /// at once.
    #[test]
    fn a_tls_close_drains_only_a_graceful_close_with_the_read_half_open() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (aborted, _c1) = attach_backend_conn_with(&mut el.driver, true);
        let (ended, mut c2) = attach_backend_conn_with(&mut el.driver, true);
        let mut table = crate::tls::TlsTable::with_listener_configs(
            el.driver.connections.max_slots(),
            None,
            None,
            Vec::new(),
        );
        #[cfg(not(feature = "tls-buffered"))]
        let mut peer = {
            let (s1, _p1) = crate::tls::unbuffered::tests::handshaked_pair();
            let (s2, p2) = crate::tls::unbuffered::tests::handshaked_pair();
            table.insert_for_test(aborted, s1);
            table.insert_for_test(ended, s2);
            TlsPeer::Unbuffered(p2)
        };
        #[cfg(feature = "tls-buffered")]
        let mut peer = {
            let (s1, _p1) = crate::tls::buffered::test_support::handshaked();
            let (s2, p2) = crate::tls::buffered::test_support::handshaked();
            table.insert_for_test(aborted, crate::tls::buffered::test_support::wrap_server(s1));
            table.insert_for_test(ended, crate::tls::buffered::test_support::wrap_server(s2));
            TlsPeer::Buffered(p2)
        };
        el.driver.tls_table = Some(table);
        assert!(el.driver.abort(aborted));
        el.drain_pending_closes();
        assert!(el.driver.close_drains.is_empty(), "an abort drained");
        std::io::Write::write_all(&mut c2, &peer.close_notify()).expect("send the alert");
        el.executor.recv_waiters[ended as usize] = true;
        assert!(el.driver.arm_recv(ended, None).is_none());
        pump_until(&mut el, |el| {
            el.driver
                .connections
                .get(ended)
                .is_some_and(|c| c.recv_finished())
        });
        el.executor.recv_waiters[ended as usize] = false;
        close_tls_until_finished(&mut el, ended);
        assert!(el.driver.close_drains.is_empty(), "an ended read drained");
    }

    /// Reset a test's client stream: `SO_LINGER {on, 0}`, then close.
    fn reset_stream(client: std::net::TcpStream) {
        use std::os::fd::AsRawFd;
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: `linger` outlives the call; the descriptor is open.
        let rc = unsafe {
            libc::setsockopt(
                client.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&raw const linger).cast(),
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "SO_LINGER");
        drop(client);
    }

    /// `is_recv_direct` is true for a plaintext connection the backend
    /// receives on, and false for a TLS one, whose bytes go to its TLS
    /// engine, and for a stale handle.
    #[test]
    fn is_recv_direct_follows_the_backend() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (plain, _c1) = attach_backend_conn(&mut el.driver);
        let (tls, _c2) = attach_backend_conn_with(&mut el.driver, true);
        let gen_plain = el.driver.connections.generation(plain);
        let gen_tls = el.driver.connections.generation(tls);
        let (p, t, stale) = in_poll(&mut el, || {
            (
                ConnCtx::new(plain, gen_plain).is_recv_direct(),
                ConnCtx::new(tls, gen_tls).is_recv_direct(),
                ConnCtx::new(plain, gen_plain.wrapping_add(1)).is_recv_direct(),
            )
        });
        assert!(p, "a plaintext backend connection receives directly");
        assert!(!t, "a TLS connection does not");
        assert!(!stale, "a stale handle does not");
    }

    /// A receive that completes after its connection's close was requested,
    /// while the slot is still occupied, delivers nothing.
    #[test]
    fn a_recv_completing_while_its_connection_is_closing_delivers_nothing() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        assert!(el.driver.arm_recv(conn_index, None).is_none());
        let RecvArm::Recv { slot } = el.driver.backend_conns[conn_index as usize].arm else {
            panic!("no Recv armed");
        };
        el.driver.close_connection(conn_index);
        std::io::Write::write_all(&mut client, b"x").expect("peer write");
        pump_until(&mut el, |el| el.driver.recv_slots[slot as usize].is_none());
        assert!(el.driver.pending_closes.contains(&conn_index));
        assert_eq!(el.driver.recv_buffered(conn_index), 0);
        assert_eq!(
            el.driver.backend_conns[conn_index as usize].arm,
            RecvArm::Idle
        );
    }

    /// A TLS connection closed with its `Recv` in flight: the receive's
    /// target moves out of the TLS state, which is released, and the
    /// cancelled completion frees it later.
    #[test]
    fn a_tls_close_with_a_recv_in_flight_keeps_the_target_until_the_completion() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_backend_conn_with(&mut el.driver, true);
        let _peer = install_handshaked_tls(&mut el, conn_index);
        assert!(el.driver.arm_recv(conn_index, None).is_none());
        let RecvArm::Recv { slot } = el.driver.backend_conns[conn_index as usize].arm else {
            panic!("no Recv armed");
        };
        el.driver.close_connection_graceful(conn_index);
        // The close queued the close_notify; finish once it is sent.
        el.drain_pending_closes();
        assert!(el.driver.pending_closes.contains(&conn_index));
        pump_until(&mut el, |el| {
            !el.driver.sends_outstanding(conn_index as usize)
        });
        el.drain_pending_closes();
        assert!(!el.driver.pending_closes.contains(&conn_index));
        assert!(!el.driver.tls_table.as_ref().unwrap().has(conn_index));
        assert!(
            matches!(
                el.driver.recv_slots[slot as usize],
                Some(InFlightRecv {
                    buf: RecvBuf::Tls(Some(_)),
                    ..
                })
            ),
            "the receive owns its target"
        );
        // The close's `CloseDrain` waits on the receive; the peer sends
        // nothing, so its deadline ends it, and the `Close` cancels the
        // receive.
        assert!(
            el.driver.close_drains.len() == 1 && el.driver.close_drains.first().unwrap().waiting
        );
        std::thread::sleep(CLOSE_DRAIN_TIMEOUT);
        el.fire_deadlines();
        pump_until(&mut el, |el| el.driver.recv_slots[slot as usize].is_none());
    }

    /// A TLS connection closed with its `Recv` in flight, whose slot a new
    /// connection takes before the receive completes: the completion carries
    /// the closed connection's generation, so it is not taken for the new
    /// occupant's, and it ends the closed connection's `CloseDrain`, which
    /// was waiting on it, without the drain's deadline.
    #[test]
    fn a_recv_completing_after_its_slot_is_reused_ends_the_old_close_drain() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn_with(&mut el.driver, true);
        let old_generation = el.driver.connections.generation(conn_index);
        let _peer = install_handshaked_tls(&mut el, conn_index);
        assert!(el.driver.arm_recv(conn_index, None).is_none());
        let RecvArm::Recv { slot } = el.driver.backend_conns[conn_index as usize].arm else {
            panic!("no Recv armed");
        };
        el.driver.close_connection_graceful(conn_index);
        el.drain_pending_closes();
        pump_until(&mut el, |el| {
            !el.driver.sends_outstanding(conn_index as usize)
        });
        el.drain_pending_closes();
        assert!(!el.driver.pending_closes.contains(&conn_index));
        assert!(
            el.driver.close_drains.len() == 1 && el.driver.close_drains.first().unwrap().waiting,
            "the close's drain waits on the receive"
        );
        let (reused, _c2) = attach_backend_conn(&mut el.driver);
        assert_eq!(reused, conn_index, "the new connection takes the slot");
        assert_ne!(el.driver.connections.generation(reused), old_generation);
        // The receive in flight reads these bytes and completes.
        std::io::Write::write_all(&mut client, b"x").expect("peer write");
        pump_until(&mut el, |el| el.driver.recv_slots[slot as usize].is_none());
        assert!(
            el.driver.close_drains.is_empty(),
            "the receive's completion did not end the old connection's drain"
        );
        assert!(
            el.driver.connections.get(reused).is_some_and(|c| {
                matches!(c.lifecycle, Lifecycle::Open) && matches!(c.read, ReadHalf::Open)
            }),
            "the completion touched the new connection"
        );
    }

    /// The client end of an already-handshaked TLS session whose server end
    /// is installed on a connection.
    enum TlsPeer {
        #[cfg(not(feature = "tls-buffered"))]
        Unbuffered(crate::tls::TlsConn),
        #[cfg(feature = "tls-buffered")]
        Buffered(crate::tls::buffered::BufferedKind),
    }

    impl TlsPeer {
        /// The ciphertext of this end's close_notify.
        fn close_notify(&mut self) -> Vec<u8> {
            let mut out = Vec::new();
            match self {
                #[cfg(not(feature = "tls-buffered"))]
                TlsPeer::Unbuffered(conn) => {
                    crate::tls::unbuffered::queue_close_notify(conn, &mut out)
                        .expect("queue close_notify");
                }
                #[cfg(feature = "tls-buffered")]
                TlsPeer::Buffered(conn) => {
                    conn.send_close_notify();
                    while conn.wants_write() {
                        conn.write_tls(&mut out).expect("write close_notify");
                    }
                }
            }
            assert!(!out.is_empty(), "close_notify must produce ciphertext");
            out
        }

        /// The ciphertext of `data` sent as application data.
        fn app_data(&mut self, data: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            match self {
                #[cfg(not(feature = "tls-buffered"))]
                TlsPeer::Unbuffered(conn) => {
                    crate::tls::unbuffered::encrypt_to_vec(conn, data, &mut out).expect("encrypt");
                }
                #[cfg(feature = "tls-buffered")]
                TlsPeer::Buffered(conn) => {
                    std::io::Write::write_all(&mut conn.writer(), data).expect("write");
                    while conn.wants_write() {
                        conn.write_tls(&mut out).expect("write_tls");
                    }
                }
            }
            out
        }
    }

    /// Install an already-handshaked TLS server session on `conn_index` and
    /// return its client end.
    fn install_handshaked_tls(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) -> TlsPeer {
        let max = el.driver.connections.max_slots();
        let mut table = crate::tls::TlsTable::with_listener_configs(max, None, None, Vec::new());
        #[cfg(not(feature = "tls-buffered"))]
        let peer = {
            let (server, client) = crate::tls::unbuffered::tests::handshaked_pair();
            table.insert_for_test(conn_index, server);
            TlsPeer::Unbuffered(client)
        };
        #[cfg(feature = "tls-buffered")]
        let peer = {
            let (server, client) = crate::tls::buffered::test_support::handshaked();
            table.insert_for_test(
                conn_index,
                crate::tls::buffered::test_support::wrap_server(server),
            );
            TlsPeer::Buffered(client)
        };
        el.driver.tls_table = Some(table);
        // As the handshake's completion does (`apply_tls_recv_result`).
        el.driver.submit_read_closed(conn_index);
        peer
    }

    /// The peer's close_notify, read by the receive path, finishes the read
    /// half cleanly and requests no close; the TLS state stays for the
    /// task's sends.
    #[test]
    fn the_peers_close_notify_finishes_the_read_half_and_requests_no_close() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn_with(&mut el.driver, true);
        let mut peer = install_handshaked_tls(&mut el, conn_index);
        // A parked reader's receive.
        assert!(el.driver.arm_recv(conn_index, None).is_none());
        std::io::Write::write_all(&mut client, &peer.close_notify()).expect("send the alert");
        pump_until(&mut el, |el| {
            el.driver
                .connections
                .get(conn_index)
                .is_some_and(|c| c.recv_finished())
        });
        assert_half_open(&el, conn_index, false);
        assert!(
            el.driver.tls_table.as_ref().unwrap().has(conn_index),
            "the TLS state stays for the task's sends"
        );
    }

    /// A FIN on a TLS connection without the peer's close_notify finishes the
    /// read half as a truncation and requests no close. Nothing reads: the
    /// `Hangup` reports the end, and the `Recv` it arms reads it.
    #[test]
    fn a_tls_fin_finishes_the_read_half_as_a_truncation_and_requests_no_close() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, client) = attach_backend_conn_with(&mut el.driver, true);
        let _peer = install_handshaked_tls(&mut el, conn_index);
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("peer half-close");
        pump_until(&mut el, |el| {
            el.driver
                .connections
                .get(conn_index)
                .is_some_and(|c| c.recv_finished())
        });
        assert_half_open(&el, conn_index, true);
    }

    /// Deliver a FIN to a TLS connection whose handshake has not completed.
    /// `outbound` registers a connect waiter first, as a parked
    /// `connect(..).tls(..)` does.
    fn fin_before_the_tls_handshake_completes(
        el: &mut AsyncEventLoop<NoopHandler>,
        outbound: bool,
    ) -> u32 {
        let (conn_index, client) = attach_backend_conn_with(&mut el.driver, true);
        let _peer = install_handshaked_tls(el, conn_index);
        let cs = el.driver.connections.get_mut(conn_index).unwrap();
        cs.established = false;
        cs.outbound = outbound;
        if outbound {
            el.executor.connect_waiters[conn_index as usize] = true;
        }
        // The handshake's receive, as `install_accepted` and the connect
        // arm it.
        assert!(el.driver.arm_recv(conn_index, None).is_none());
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("peer half-close");
        pump_until(el, |el| {
            el.driver
                .connections
                .get(conn_index)
                .is_some_and(|c| c.close_requested())
        });
        conn_index
    }

    /// A FIN before the TLS handshake completes closes the connection. No
    /// task holds an inbound connection until its handshake completes, so
    /// nothing else would close it and the slot would be held until the
    /// worker exits.
    #[test]
    fn a_tls_fin_before_the_handshake_completes_closes_the_connection() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let conn_index = fin_before_the_tls_handshake_completes(&mut el, false);
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert_eq!(cs.read, ReadHalf::Eof { truncated: true });
        assert!(cs.close_requested(), "no task holds it to close it");
        assert!(el.driver.pending_closes.contains(&conn_index));
    }

    /// The same FIN on an outbound connection resolves the connect with
    /// `UnexpectedEof` and closes the connection.
    #[test]
    fn a_tls_fin_before_the_handshake_completes_fails_the_connect() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let conn_index = fin_before_the_tls_handshake_completes(&mut el, true);
        assert!(!el.executor.connect_waiters[conn_index as usize]);
        match el.executor.io_results[conn_index as usize].take() {
            Some(crate::runtime::IoResult::Connect(Err(e))) => {
                assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
            }
            _ => panic!("the connect waiter was not given an error"),
        }
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert!(cs.close_requested(), "the failed connect holds no slot");
    }

    /// A send error on a connection whose own task already closed it is not
    /// reported to the reader, as on io_uring (F7 in
    /// `docs/journal/2026-11-send-recv-paradigms-audit.md`): the read half
    /// stays as the close left it and no receive error is recorded.
    #[test]
    fn a_send_error_after_a_local_close_is_not_reported_to_the_reader() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_backend_conn(&mut el.driver);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.close_connection(conn_index);
        el.fail_connection_on_send_error(conn_index, io::Error::from_raw_os_error(libc::EPIPE));
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert_eq!(cs.read, ReadHalf::Open, "the local close set no read error");
        assert!(
            el.executor
                .take_recv_error(conn_index, generation)
                .is_none(),
            "the reader was given the send error of a connection it closed"
        );
    }

    /// A second send error on a connection the first one aborted is not
    /// reported: the reader sees one error, not one per failed send (F7).
    #[test]
    fn a_second_send_error_is_not_reported_again() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_backend_conn(&mut el.driver);
        let generation = el.driver.connections.generation(conn_index);
        el.fail_connection_on_send_error(conn_index, io::Error::from_raw_os_error(libc::EPIPE));
        pump_until(&mut el, |el| !el.driver.abort_drain_pending(conn_index));
        let first = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the first send error is reported");
        assert_eq!(first.kind(), io::ErrorKind::BrokenPipe);
        el.fail_connection_on_send_error(
            conn_index,
            io::Error::from_raw_os_error(libc::ECONNRESET),
        );
        assert!(
            el.executor
                .take_recv_error(conn_index, generation)
                .is_none(),
            "the second send error was reported too"
        );
    }

    /// A send error during an outbound TLS handshake (the ClientHello's
    /// write meeting a reset) resolves the connect with that error and
    /// closes the connection (F23's mio half). Without the wake, the close
    /// recycles the slot and the connect resolves `ConnectionAborted`.
    #[test]
    fn a_send_error_before_the_handshake_completes_fails_the_connect_with_it() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_backend_conn_with(&mut el.driver, true);
        let _peer = install_handshaked_tls(&mut el, conn_index);
        let cs = el.driver.connections.get_mut(conn_index).unwrap();
        cs.established = false;
        cs.outbound = true;
        el.executor.connect_waiters[conn_index as usize] = true;
        el.fail_connection_on_send_error(
            conn_index,
            io::Error::from_raw_os_error(libc::ECONNRESET),
        );
        assert!(!el.executor.connect_waiters[conn_index as usize]);
        match el.executor.io_results[conn_index as usize].take() {
            Some(crate::runtime::IoResult::Connect(Err(e))) => {
                assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
            }
            _ => panic!("the connect waiter was not given the send error"),
        }
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert!(cs.close_requested(), "the failed connect holds no slot");
    }

    /// `on_accept` queues an awaited send, hands the unpolled future to a
    /// spawned task that awaits a timer before polling it, and stays parked
    /// on a timer of its own.
    struct AliveHandoffHandler;

    impl AsyncEventHandler for AliveHandoffHandler {
        #[allow(clippy::manual_async_fn)]
        fn on_accept(&self, conn: crate::Connection) -> impl Future<Output = ()> + 'static {
            async move {
                let (mut tx, _rx) = conn.split();
                let fut = tx.send(b"hello").expect("queued");
                crate::spawn(async move {
                    crate::sleep(std::time::Duration::from_millis(5)).await;
                    let r = fut.await;
                    HANDOFF_RESULT.with(|c| *c.borrow_mut() = Some(r));
                })
                .expect("spawned");
                crate::sleep(std::time::Duration::from_secs(3600)).await;
                drop(tx);
            }
        }

        fn create_for_worker(_worker_id: usize) -> Self {
            AliveHandoffHandler
        }
    }

    /// The peer resets the connection while the connection task is alive, so
    /// the release drops that task with the send half and its timer still
    /// held. The future it handed off, polled after the release, resolves
    /// with the delivered count.
    #[test]
    fn a_send_future_handed_off_by_a_task_alive_at_the_release_resolves_delivered() {
        let config = test_config();
        let (mut el, _wake) = test_loop_with_handler(&config, AliveHandoffHandler, None);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        HANDOFF_RESULT.with(|c| *c.borrow_mut() = None);

        el.spawn_accept_task(conn_index);
        el.poll_ready_tasks();
        pump_until(&mut el, |el| {
            !el.driver.sends_outstanding(conn_index as usize)
        });
        el.drain_send_completions();
        let mut buf = [0u8; 5];
        client.read_exact(&mut buf).expect("the peer got the bytes");
        assert_eq!(&buf, b"hello");

        // The peer's reset closes the connection (a FIN would finish the
        // read half and leave the task in place); the task is parked on its
        // hour-long timer.
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        let rc = unsafe {
            libc::setsockopt(
                std::os::fd::AsRawFd::as_raw_fd(&client),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                &linger as *const libc::linger as *const libc::c_void,
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "setsockopt: {}", io::Error::last_os_error());
        drop(client);
        pump_until(&mut el, |el| el.driver.pending_closes.contains(&conn_index));
        el.drain_pending_closes();
        assert!(
            el.driver.stream_fd(conn_index as usize).is_none(),
            "the reset closed the connection and the close finalized"
        );
        assert!(
            HANDOFF_RESULT.with(|c| c.borrow().is_none()),
            "the spawned task has not polled the send yet"
        );

        std::thread::sleep(std::time::Duration::from_millis(10));
        el.fire_expired_timers();
        el.executor.collect_wakeups();
        el.poll_ready_tasks();
        let result = HANDOFF_RESULT.with(|c| c.borrow_mut().take());
        assert_eq!(
            result.map(|r| r.map_err(|e| e.kind())),
            Some(Ok(5)),
            "the handed-off send resolves with the delivered count"
        );
        assert_eq!(el.executor.send_completions.live(), 0, "the entry is gone");
    }

    thread_local! {
        /// Whether the probe's `Drop` ran with the driver state installed.
        static DROPPED_IN_EXECUTOR: std::cell::Cell<Option<bool>> =
            const { std::cell::Cell::new(None) };
    }

    /// Records, when dropped, whether the executor was reachable.
    struct DropProbe;

    impl Drop for DropProbe {
        fn drop(&mut self) {
            let inside = crate::runtime::io::try_with_state(|_, _| ()).is_some();
            DROPPED_IN_EXECUTOR.with(|c| c.set(Some(inside)));
        }
    }

    /// A connection task dropped at its slot's release is dropped with the
    /// driver state installed, so the futures it holds clean up as they do
    /// inside a poll.
    #[test]
    fn a_connection_task_dropped_at_the_release_is_dropped_inside_the_executor() {
        let config = test_config();
        let (mut el, _wake) = test_loop_with_handler(&config, NoopHandler, None);
        let (conn_index, _client) = attach_conn(&mut el.driver);
        DROPPED_IN_EXECUTOR.with(|c| c.set(None));

        el.executor.task_slab.spawn(
            conn_index,
            Box::pin(async move {
                let _probe = DropProbe;
                std::future::pending::<()>().await;
            }),
        );
        el.executor.ready_queue.push_back(conn_index);
        el.poll_ready_tasks();
        assert!(
            DROPPED_IN_EXECUTOR.with(|c| c.get()).is_none(),
            "the task is parked with the probe alive"
        );

        el.driver.close_connection(conn_index);
        el.drain_pending_closes();
        assert!(
            el.driver.stream_fd(conn_index as usize).is_none(),
            "the close finalized"
        );
        assert_eq!(
            DROPPED_IN_EXECUTOR.with(|c| c.get()),
            Some(true),
            "the task's futures see the executor when they drop"
        );
    }

    /// `on_accept` moves the send half to a spawned task that sends and
    /// awaits at once, then yields once and returns.
    struct WriterTaskHandler;

    impl AsyncEventHandler for WriterTaskHandler {
        #[allow(clippy::manual_async_fn)]
        fn on_accept(&self, conn: crate::Connection) -> impl Future<Output = ()> + 'static {
            async move {
                let (mut tx, _rx) = conn.split();
                crate::spawn(async move {
                    let r = tx.send(b"hello").expect("queued").await;
                    HANDOFF_RESULT.with(|c| *c.borrow_mut() = Some(r));
                })
                .expect("spawned");
                crate::yield_now().await;
            }
        }

        fn create_for_worker(_worker_id: usize) -> Self {
            WriterTaskHandler
        }
    }

    /// An awaited send owned by a live task resolves with the delivered
    /// count when the connection's own task returns while the send is
    /// queued. The task's return closes the connection and drops the task's
    /// own entries; the writer's entry stays queued, and its send delivers
    /// the bytes before the close finalizes.
    #[test]
    fn a_send_another_task_awaits_resolves_delivered_when_the_connection_task_returns() {
        let config = test_config();
        let (mut el, _wake) = test_loop_with_handler(&config, WriterTaskHandler, None);
        let (conn_index, mut client) = attach_conn(&mut el.driver);
        HANDOFF_RESULT.with(|c| *c.borrow_mut() = None);

        el.spawn_accept_task(conn_index);
        // Pass 1: the connection task spawns the writer and yields; the
        // writer queues its send and parks.
        el.poll_ready_tasks();
        assert!(!el.driver.queued_sends[conn_index as usize].is_empty());
        assert!(HANDOFF_RESULT.with(|c| c.borrow().is_none()));
        // Pass 2, before any send: the connection task returns.
        el.executor.collect_wakeups();
        el.poll_ready_tasks();
        let early = HANDOFF_RESULT.with(|c| c.borrow_mut().take());
        // The send writes every byte, then the close finalizes.
        pump_until(&mut el, |el| {
            !el.driver.sends_outstanding(conn_index as usize)
        });
        el.drain_send_completions();
        el.drain_pending_closes();
        el.executor.collect_wakeups();
        el.poll_ready_tasks();
        let mut buf = [0u8; 5];
        client.read_exact(&mut buf).expect("the peer got the bytes");
        assert_eq!(&buf, b"hello");
        let late = HANDOFF_RESULT.with(|c| c.borrow_mut().take());
        let result = early.or(late).expect("the send resolved");
        assert_eq!(
            result.map_err(|e| e.kind()),
            Ok(5),
            "every byte reached the socket, so this is not an abort"
        );
        assert_eq!(el.executor.send_completions.live(), 0);
        assert!(
            el.driver.stream_fd(conn_index as usize).is_none(),
            "the close finalized"
        );
    }

    // ── `SendHalf::writable` ──────────────────────────────────────────

    /// Write to `conn_index`'s socket directly until it takes nothing more,
    /// so that a gate on it waits. The shared `contract::fill_send_buffer`
    /// takes the room a 4096-byte write leaves behind on macOS, which a small
    /// write still takes.
    fn fill_socket(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) {
        let fd = el
            .driver
            .stream_fd(conn_index as usize)
            .expect("an attached stream");
        crate::backend::completion_backend::contract::fill_send_buffer(fd);
    }

    /// What a `writable` task resolved with, as an error kind.
    type GateSeen = std::rc::Rc<std::cell::Cell<Option<Result<(), io::ErrorKind>>>>;

    /// Run `ctx.writable()` in a standalone task until it parks or resolves;
    /// returns its result's cell and the task's id.
    fn gate_task(el: &mut AsyncEventLoop<NoopHandler>, ctx: ConnCtx) -> (GateSeen, u32) {
        let seen: GateSeen = std::rc::Rc::new(std::cell::Cell::new(None));
        let record = seen.clone();
        let idx = el
            .executor
            .standalone_slab
            .spawn(Box::pin(async move {
                let result = ctx.writable().await;
                record.set(Some(result.map_err(|e| e.kind())));
            }))
            .expect("a free standalone slot");
        el.executor.ready_queue.push_back(idx | STANDALONE_BIT);
        el.poll_ready_tasks();
        (seen, idx | STANDALONE_BIT)
    }

    /// `send_buffer_size` reads `SO_SNDBUF` through the backend's `SockOpt`:
    /// the task parks after its first poll, the completion wakes it, and it
    /// resolves with the value the socket reports. A second read after the
    /// option changed returns the new value. Catches a completion that does
    /// not wake the task, keeps no result, or a value cached on the
    /// connection.
    #[test]
    fn send_buffer_size_reads_the_option_through_the_backend() {
        type Seen = std::rc::Rc<std::cell::Cell<Option<io::Result<usize>>>>;
        let read = |el: &mut AsyncEventLoop<NoopHandler>, ctx: ConnCtx| -> usize {
            let seen: Seen = std::rc::Rc::new(std::cell::Cell::new(None));
            let record = seen.clone();
            let idx = el
                .executor
                .standalone_slab
                .spawn(Box::pin(async move {
                    record.set(Some(ctx.send_buffer_size().await));
                }))
                .expect("a free standalone slot");
            el.executor.ready_queue.push_back(idx | STANDALONE_BIT);
            el.poll_ready_tasks();
            let pending = seen.take();
            assert!(
                pending.is_none(),
                "resolved before its completion: {pending:?}"
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                assert!(Instant::now() < deadline, "send_buffer_size never resolved");
                el.wait_for_io(Some(Duration::from_millis(10)))
                    .expect("wait_for_io");
                el.executor.collect_wakeups();
                el.poll_ready_tasks();
                if let Some(result) = seen.take() {
                    return result.expect("send_buffer_size");
                }
            }
        };
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_conn(&mut el.driver);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let fd = el.driver.stream_fd(conn_index as usize).expect("an fd");
        let sndbuf = |fd| {
            let mut value: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: `value` and `len` outlive the call.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&raw mut value).cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0);
            value as usize
        };
        let first = read(&mut el, ctx);
        assert_eq!(first, sndbuf(fd));
        set_socket_buf(fd, libc::SO_SNDBUF, (first / 4 + 4096) as libc::c_int);
        let want = sndbuf(fd);
        assert_ne!(want, first, "the option did not change");
        assert_eq!(read(&mut el, ctx), want);
    }

    /// Run a `set_max_pacing_rate` future on `ctx` to completion, asserting
    /// it parks after its first poll on Linux, where the backend sets the
    /// option.
    fn set_pacing(el: &mut AsyncEventLoop<NoopHandler>, ctx: ConnCtx, rate: u64) -> io::Result<()> {
        type Seen = std::rc::Rc<std::cell::Cell<Option<io::Result<()>>>>;
        let seen: Seen = std::rc::Rc::new(std::cell::Cell::new(None));
        let record = seen.clone();
        let idx = el
            .executor
            .standalone_slab
            .spawn(Box::pin(async move {
                record.set(Some(ctx.set_max_pacing_rate(rate).await));
            }))
            .expect("a free standalone slot");
        el.executor.ready_queue.push_back(idx | STANDALONE_BIT);
        el.poll_ready_tasks();
        if let Some(result) = seen.take() {
            #[cfg(target_os = "linux")]
            panic!("resolved before its completion: {result:?}");
            #[cfg(not(target_os = "linux"))]
            return result;
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(
                Instant::now() < deadline,
                "set_max_pacing_rate never resolved"
            );
            el.wait_for_io(Some(Duration::from_millis(10)))
                .expect("wait_for_io");
            el.executor.collect_wakeups();
            el.poll_ready_tasks();
            if let Some(result) = seen.take() {
                return result;
            }
        }
    }

    /// `set_max_pacing_rate` sets `SO_MAX_PACING_RATE` on the connection's
    /// TCP socket through the backend's `SetSockOpt`: `getsockopt` on the
    /// descriptor reads back each rate set, one above `u32::MAX` included,
    /// and `u64::MAX` restores the value a fresh socket reports.
    #[cfg(target_os = "linux")]
    #[test]
    fn set_max_pacing_rate_sets_the_option_on_the_socket() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_conn(&mut el.driver);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let fd = el.driver.stream_fd(conn_index as usize).expect("an fd");
        let rate = |fd| {
            let mut value: u64 = 0;
            let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
            // SAFETY: `value` and `len` outlive the call.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_MAX_PACING_RATE,
                    (&raw mut value).cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0, "getsockopt: {}", io::Error::last_os_error());
            value
        };
        let unset = rate(fd);
        assert_eq!(unset, u64::MAX, "a fresh socket reports no cap");
        for want in [1_000_000, 5_000_000_000, 125_000_000] {
            set_pacing(&mut el, ctx, want).expect("set_max_pacing_rate");
            assert_eq!(rate(fd), want);
        }
        set_pacing(&mut el, ctx, u64::MAX).expect("set_max_pacing_rate");
        assert_eq!(rate(fd), unset);
    }

    /// A `send_buffer_size` future dropped after its first poll leaves its
    /// `SockOpt` in flight; a `set_max_pacing_rate` started then waits for
    /// that completion and submits its own `SetSockOpt` afterwards. On Linux
    /// it resolves `Ok(())` and the rate reads back; off Linux it fails with
    /// `Unsupported`. Catches a future that takes the stale `SO_SNDBUF`
    /// result as its own, which resolves `Ok(())` with no rate set.
    #[test]
    fn set_max_pacing_rate_waits_for_a_dropped_read() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_conn(&mut el.driver);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let want: u64 = 3_000_000;
        type Seen = std::rc::Rc<std::cell::Cell<Option<io::Result<()>>>>;
        let seen: Seen = std::rc::Rc::new(std::cell::Cell::new(None));
        let record = seen.clone();
        let idx = el
            .executor
            .standalone_slab
            .spawn(Box::pin(async move {
                let mut read = Box::pin(ctx.send_buffer_size());
                let parked = std::future::poll_fn(|cx| {
                    std::task::Poll::Ready(read.as_mut().poll(cx).is_pending())
                })
                .await;
                assert!(parked, "send_buffer_size resolved on its first poll");
                drop(read);
                record.set(Some(ctx.set_max_pacing_rate(want).await));
            }))
            .expect("a free standalone slot");
        el.executor.ready_queue.push_back(idx | STANDALONE_BIT);
        el.poll_ready_tasks();
        assert!(
            el.driver.sock_opts[conn_index as usize].in_flight,
            "the dropped read's SockOpt is not in flight"
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let result = loop {
            if let Some(result) = seen.take() {
                break result;
            }
            assert!(
                Instant::now() < deadline,
                "set_max_pacing_rate never resolved"
            );
            el.wait_for_io(Some(Duration::from_millis(10)))
                .expect("wait_for_io");
            el.executor.collect_wakeups();
            el.poll_ready_tasks();
        };
        #[cfg(target_os = "linux")]
        {
            result.expect("set_max_pacing_rate");
            let fd = el.driver.stream_fd(conn_index as usize).expect("an fd");
            let mut value: u64 = 0;
            let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
            // SAFETY: `value` and `len` outlive the call.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_MAX_PACING_RATE,
                    (&raw mut value).cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0, "getsockopt: {}", io::Error::last_os_error());
            assert_eq!(value, want);
        }
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            result.expect_err("no such option").kind(),
            io::ErrorKind::Unsupported
        );
    }

    /// Off Linux there is no `SO_MAX_PACING_RATE`: the future fails with
    /// `Unsupported` without submitting anything.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn set_max_pacing_rate_is_unsupported_off_linux() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_conn(&mut el.driver);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let err = set_pacing(&mut el, ctx, 1_000_000).expect_err("no such option");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }

    /// A UDP receive the backend refuses is retried after `UDP_RECV_RETRY`,
    /// so the socket does not stop receiving.
    #[test]
    fn udp_recv_the_backend_refuses_is_retried() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .no_fs()
            .udp_bind("127.0.0.1:0".parse().unwrap())
            .tick_timeout_us(0)
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        let fd = el.driver.udp_sockets[0].fd;
        // Fill the backend's in-flight operations. A `SockOpt` completes at
        // submit and stays in flight until a wait collects it; more than one
        // on a descriptor breaks contract 3, which this backend tolerates.
        let mut filled = 0;
        loop {
            let op = Op::SockOpt {
                fd,
                level: libc::SOL_SOCKET,
                name: libc::SO_SNDBUF,
            };
            // SAFETY: the operation names no memory.
            if unsafe {
                el.driver
                    .backend
                    .submit(op, encode_user_data(UD_CLOSE, 0, 0))
            }
            .is_err()
            {
                break;
            }
            filled += 1;
            assert!(filled < 100_000, "the backend never refused");
        }
        el.driver.arm_udp_recv(0);
        let at = el
            .driver
            .next_udp_retry()
            .expect("a refused receive was not retried");
        // Collect the filler; the loop ignores `UD_CLOSE` completions.
        el.wait_for_io(Some(Duration::ZERO)).expect("wait_for_io");
        while Instant::now() < at {
            std::thread::sleep(at - Instant::now());
        }
        el.fire_deadlines();
        assert_eq!(el.driver.next_udp_retry(), None, "not armed when due");
    }

    /// A UDP receive that fails with a one-shot ICMP error arms the next
    /// receive at once; any other error, or a run of more than
    /// `MAX_DRAIN_ERRORS`, delays it by `UDP_RECV_RETRY`, which bounds the
    /// loop's wait, so an error the socket returns on every call does not
    /// spin the worker.
    #[test]
    fn udp_recv_error_delays_the_next_receive_unless_one_shot() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .no_fs()
            .udp_bind("127.0.0.1:0".parse().unwrap())
            // No tick, so only the retry bounds the wait.
            .tick_timeout_us(0)
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        let idle = el.compute_poll_timeout();
        assert!(
            idle.is_none_or(|t| t > UDP_RECV_RETRY),
            "the idle wait is already bounded: {idle:?}"
        );
        el.complete_udp_recv(0, -libc::ECONNREFUSED, 0);
        assert_eq!(el.driver.next_udp_retry(), None, "a one-shot error waited");
        let before = Instant::now();
        el.complete_udp_recv(0, -libc::ENOMEM, 0);
        let at = el.driver.next_udp_retry().expect("ENOMEM re-armed at once");
        assert!(at >= before + UDP_RECV_RETRY, "waited less than the retry");
        let wait = el.compute_poll_timeout();
        assert!(
            wait.is_some_and(|t| t <= UDP_RECV_RETRY),
            "the retry does not bound the wait: {wait:?}"
        );
        el.driver.arm_due_udp_recvs(at - Duration::from_millis(1));
        assert_eq!(el.driver.next_udp_retry(), Some(at), "armed before due");
        while Instant::now() < at {
            std::thread::sleep(at - Instant::now());
        }
        el.fire_deadlines();
        assert_eq!(el.driver.next_udp_retry(), None, "not armed when due");
        for _ in 0..MAX_DRAIN_ERRORS {
            el.complete_udp_recv(0, -libc::ECONNREFUSED, 0);
        }
        assert_eq!(
            el.driver.next_udp_retry(),
            None,
            "fewer than the cap waited"
        );
        el.complete_udp_recv(0, -libc::ECONNREFUSED, 0);
        assert!(
            el.driver.next_udp_retry().is_some(),
            "a run past the cap re-armed at once"
        );
    }

    /// After a receive fails with a `Stop` error, the delayed re-arm
    /// submits a new receive: a datagram sent once the delay has passed
    /// reaches the receiver's queue. The socket first receives a datagram, so
    /// on mio's poll selector, which clears a descriptor's interest when it
    /// fires, the re-arm must re-register it or the socket stays silent.
    #[test]
    fn udp_recv_after_a_stop_error_receives_a_later_datagram() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .no_fs()
            .udp_bind("127.0.0.1:0".parse().unwrap())
            .tick_timeout_us(0)
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        // The kernel chose the port; read it back.
        let fd = el
            .driver
            .backend
            .raw_fd(el.driver.udp_sockets[0].fd)
            .expect("the UDP socket has a descriptor");
        let addr = crate::worker::getsockname_v4_v6(fd).expect("getsockname");
        assert_ne!(addr.port(), 0);
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind sender");

        // On `MioBackend` (including its poll selector, which clears interest
        // when an event fires), first receive one datagram before replacing
        // its completion with a `Stop` error. On `UringBackend`, multishot
        // receives stay armed across datagrams, so inject the `Stop` error
        // directly to test the delayed re-arm without arming a second multishot.
        #[cfg(not(uring_engine_only))]
        {
            el.driver.arm_udp_recv(0);
            sender.send_to(b"before", addr).expect("send_to");
            let ud = encode_user_data(UD_UDP_RECV, 0, 0);
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut out = Vec::new();
            while !out.iter().any(|c: &Completion| c.user_data == ud) {
                assert!(
                    Instant::now() < deadline,
                    "the first receive never completed"
                );
                el.driver
                    .backend
                    .wait(&mut out, Some(Duration::from_millis(10)))
                    .expect("wait");
            }
        }
        el.complete_udp_recv(0, -libc::ENOMEM, 0);

        let at = el
            .driver
            .next_udp_retry()
            .expect("ENOMEM delays the re-arm");
        while Instant::now() < at {
            std::thread::sleep(at - Instant::now());
        }
        el.fire_deadlines();
        assert_eq!(el.driver.next_udp_retry(), None, "not armed when due");

        sender.send_to(b"after-stop", addr).expect("send_to");
        pump_until(&mut el, |el| !el.executor.udp_recv_queues[0].is_empty());
        let datagram = el.executor.udp_recv_queues[0].front().unwrap();
        assert_eq!(datagram.peer, sender.local_addr().unwrap());
    }

    /// Over io_uring with `defer_recv_arm`, a deferred receive stays deferred
    /// while the backend holds a completion, and the wait does not block; once
    /// no completion is pending it is armed before the wait.
    #[cfg(uring_engine_only)]
    #[test]
    fn a_deferred_recv_waits_while_a_completion_is_pending() {
        let mut config = test_config();
        config.defer_recv_arm = true;
        let (mut el, _wake) = test_loop(&config);
        assert!(
            el.driver.defer_recv_arm,
            "the backend reports DEFER_RECV_ARM"
        );
        let (conn_index, _client) = attach_conn(&mut el.driver);
        let idx = conn_index as usize;
        let generation = el.driver.connections.generation(conn_index);
        el.driver.backend_conns[idx].recv_deferred = true;
        el.driver
            .deferred_recv_arms
            .push((conn_index, generation, None));
        el.executor.recv_waiters[idx] = true;
        let mut out = Vec::new();
        el.driver.backend.poll(&mut out).expect("poll");

        // A cancel of nothing completes at submit, so its completion is
        // pending.
        let fd = el.driver.backend_conns[idx].fd.expect("attached");
        let op = Op::Cancel { fd, target: 0 };
        // SAFETY: the operation names no memory.
        unsafe {
            el.driver
                .backend
                .submit(op, encode_user_data(UD_CLOSE, 0, 0))
        }
        .expect("submit");
        let wait = Some(Duration::from_secs(1));
        assert_eq!(
            el.arm_deferred_recvs_before_wait(wait),
            Some(Duration::ZERO),
            "the wait blocks with a receive deferred"
        );
        assert_eq!(el.driver.deferred_recv_arms.len(), 1, "armed early");
        assert!(el.driver.backend_conns[idx].recv_deferred);

        out.clear();
        el.driver.backend.poll(&mut out).expect("poll");
        assert!(!el.driver.backend.completion_pending());
        assert_eq!(el.arm_deferred_recvs_before_wait(wait), wait);
        assert!(el.driver.deferred_recv_arms.is_empty(), "not armed");
        assert!(!el.driver.backend_conns[idx].recv_deferred);
        assert_ne!(el.driver.backend_conns[idx].arm, RecvArm::Idle);
    }

    /// A deferred receive whose reader stopped waiting before it was armed
    /// leaves the connection queued for a `Hangup`, so a peer that leaves is
    /// still seen.
    #[test]
    fn a_dropped_deferred_recv_arms_a_hangup() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_conn(&mut el.driver);
        let idx = conn_index as usize;
        let generation = el.driver.connections.generation(conn_index);
        el.driver.backend_conns[idx].recv_deferred = true;
        el.driver
            .deferred_recv_arms
            .push((conn_index, generation, None));
        // The wait's `arm_hangups` takes the connection off `recv_idle` and
        // arms nothing, since its receive is deferred.
        el.driver.arm_hangups();
        assert_eq!(el.driver.backend_conns[idx].arm, RecvArm::Idle);
        el.executor.recv_waiters[idx] = false;
        el.arm_deferred_recvs();
        assert!(!el.driver.backend_conns[idx].recv_deferred);
        el.driver.arm_hangups();
        assert_eq!(el.driver.backend_conns[idx].arm, RecvArm::Hangup);
    }

    /// A deferred receive on a TLS connection whose `ReadClosed` has
    /// reported the peer's end is armed even when its reader stopped
    /// waiting: `complete_read_closed` left the arm to it, and without it
    /// nothing reads the close_notify, so `peer_closed` never turns true.
    #[test]
    fn a_dropped_deferred_recv_after_the_peer_end_still_reads_tls() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_backend_conn_with(&mut el.driver, true);
        let mut table = crate::tls::TlsTable::with_listener_configs(
            el.driver.connections.max_slots(),
            None,
            None,
            Vec::new(),
        );
        #[cfg(not(feature = "tls-buffered"))]
        let _peer = {
            let (s, p) = crate::tls::unbuffered::tests::handshaked_pair();
            table.insert_for_test(conn_index, s);
            p
        };
        #[cfg(feature = "tls-buffered")]
        let _peer = {
            let (s, p) = crate::tls::buffered::test_support::handshaked();
            table.insert_for_test(
                conn_index,
                crate::tls::buffered::test_support::wrap_server(s),
            );
            p
        };
        el.driver.tls_table = Some(table);
        let idx = conn_index as usize;
        let generation = el.driver.connections.generation(conn_index);
        el.driver.backend_conns[idx].recv_deferred = true;
        el.driver.backend_conns[idx].data_waiting = true;
        el.driver
            .deferred_recv_arms
            .push((conn_index, generation, None));
        // The peer's end arrives while the receive is deferred.
        el.driver.backend_conns[idx].read_closed_armed = true;
        el.complete_read_closed(conn_index, generation, 0);
        assert!(el.driver.tls_rearms(conn_index));
        assert_eq!(el.driver.backend_conns[idx].arm, RecvArm::Idle);
        el.executor.recv_waiters[idx] = false;
        el.arm_deferred_recvs();
        assert!(!el.driver.backend_conns[idx].recv_deferred);
        assert!(
            matches!(el.driver.backend_conns[idx].arm, RecvArm::Recv { .. }),
            "no receive armed after the peer's end"
        );
    }

    /// `abort` wakes a gate waiting in another task: with no event on the
    /// connection and no release yet, its next poll finds the connection
    /// aborted.
    #[test]
    fn an_abort_wakes_a_waiting_writable_gate() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_conn(&mut el.driver);
        fill_socket(&mut el, conn_index);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let (seen, _) = gate_task(&mut el, ctx);
        assert_eq!(seen.get(), None, "the socket is full");
        in_poll(&mut el, || ctx.abort());
        el.poll_ready_tasks();
        assert_eq!(seen.get(), Some(Err(io::ErrorKind::ConnectionAborted)));
    }

    /// A gate dropped while its `Writable` waits on a full socket leaves the
    /// operation in flight, and a `shutdown_write` after it waits behind it.
    /// The close still finishes: its `Close` cancels the `Writable` and
    /// ends the write half, so a due shutdown does not hold it.
    #[test]
    fn a_shutdown_behind_a_dropped_gates_writable_does_not_hold_the_close() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, client) = attach_conn(&mut el.driver);
        let idx = conn_index as usize;
        fill_socket(&mut el, conn_index);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        in_poll(&mut el, || {
            let mut gate = std::pin::pin!(ctx.writable());
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(
                gate.as_mut().poll(&mut cx).is_pending(),
                "the socket is full"
            );
        });
        assert_eq!(el.driver.backend_conns[idx].send, SendSide::Writable);
        in_poll(&mut el, || {
            ctx.shutdown_write();
            ctx.close();
        });
        assert!(el.driver.backend_conns[idx].shutdown_due);
        for _ in 0..50 {
            el.wait_for_io(Some(Duration::from_millis(10)))
                .expect("wait_for_io");
            el.finalize_closes();
            if !el.driver.pending_closes.contains(&conn_index) {
                break;
            }
        }
        assert!(
            !el.driver.pending_closes.contains(&conn_index),
            "the close waited for the shutdown behind the Writable"
        );
        // The backend runs the `Close` in its next wait.
        el.wait_for_io(Some(Duration::ZERO)).expect("wait_for_io");
        // Graceful: the peer reads its bytes and then a FIN, not a reset.
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        let mut sink = vec![0u8; 1 << 16];
        loop {
            match std::io::Read::read(&mut &client, &mut sink) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => panic!("the peer read {e} instead of a FIN"),
            }
        }
    }

    /// A `Writable` completion the gate has not taken yet, followed by a send
    /// queued before the gate polls, came before those bytes. The gate's
    /// next poll waits for the send and drops that event, so the gate then
    /// waits on the socket again instead of resolving from it.
    #[test]
    fn a_writable_event_before_a_queued_send_does_not_resolve_the_gate() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_conn(&mut el.driver);
        let idx = conn_index as usize;
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let (seen, _) = gate_task(&mut el, ctx);
        assert_eq!(seen.get(), None, "the gate waits for its Writable");
        for _ in 0..50 {
            el.wait_for_io(Some(Duration::from_millis(10)))
                .expect("wait_for_io");
            if el.driver.backend_conns[idx].writable_event.is_some() {
                break;
            }
        }
        assert!(
            el.driver.backend_conns[idx].writable_event.is_some(),
            "the Writable completed"
        );
        let _sent = in_poll(&mut el, || ctx.send(b"x")).expect("queued");
        el.poll_ready_tasks();
        assert_eq!(seen.get(), None, "a byte is queued");
        assert!(
            el.driver.backend_conns[idx].writable_event.is_none(),
            "the event from before the send is dropped"
        );
        for _ in 0..50 {
            el.wait_for_io(Some(Duration::from_millis(10)))
                .expect("wait_for_io");
            el.poll_ready_tasks();
            if seen.get().is_some() {
                break;
            }
        }
        assert_eq!(seen.get(), Some(Ok(())), "the socket has room");
        let mut got = [0u8; 1];
        client
            .read_exact(&mut got)
            .expect("the client reads the byte");
        assert_eq!(&got, b"x");
    }

    /// Worker exit writes every queued send the socket has room for, also
    /// when they need more than one `SendV`: 3000 sends of 10 bytes
    /// take three `SendV`s, and their 30000 bytes fit in a loopback socket.
    #[test]
    fn worker_exit_writes_the_queued_sends_that_fit() {
        const SENDS: usize = 3000;
        // In a `ringline_uring_backend` build each send takes a pool slot.
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(SENDS as u16, 64)
            .no_fs()
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_conn(&mut el.driver);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        for i in 0..SENDS {
            let msg = format!("{i:09}\n");
            in_poll(&mut el, || ctx.send(msg.as_bytes())).expect("queued");
        }
        el.send_queued_at_exit();
        let mut got = vec![0u8; SENDS * 10];
        client
            .read_exact(&mut got)
            .expect("the client reads every send");
        for (i, line) in got.chunks(10).enumerate() {
            assert_eq!(line, format!("{i:09}\n").as_bytes());
        }
        assert!(!el.driver.sends_outstanding(conn_index as usize));
    }

    /// Worker exit drains remaining send batches when a mid-pass submit
    /// already took the first batch and cleared `sends_dirty`.
    #[test]
    fn worker_exit_drains_multi_batch_sends_after_mid_pass_submit() {
        const SENDS: usize = 3000;
        // `seal_record` takes one slot at a time; in a
        // `ringline_uring_backend` build each send takes one too.
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(SENDS as u16 + 8, 16448)
            .no_fs()
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_conn(&mut el.driver);
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("read timeout");
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        for task in [
            Box::pin(async move {
                for _ in 0..4 {
                    seal_record(16384);
                }
                for i in 0..SENDS {
                    let msg = format!("{i:09}\n");
                    ctx.send(msg.as_bytes()).expect("queued");
                }
            }) as crate::runtime::task::BoxFuture,
            Box::pin(async move {}),
        ] {
            let idx = el.executor.standalone_slab.spawn(task).expect("free slot");
            el.executor.ready_queue.push_back(idx | STANDALONE_BIT);
        }
        el.poll_ready_tasks();
        assert!(
            el.driver.sends_dirty.is_empty(),
            "mid-pass submit drained sends_dirty"
        );
        assert!(
            !el.driver.sends_submitted.is_empty(),
            "mid-pass submit recorded the in-flight batch"
        );
        el.send_queued_at_exit();
        let mut got = vec![0u8; SENDS * 10];
        client
            .read_exact(&mut got)
            .expect("the client reads every send after mid-pass submit");
        for (i, line) in got.chunks(10).enumerate() {
            assert_eq!(line, format!("{i:09}\n").as_bytes());
        }
        assert!(!el.driver.sends_outstanding(conn_index as usize));
    }

    /// The event loop passes a `Send` completion's `F_WAITED` to the driver:
    /// a send that found the socket full and completed within one backend
    /// wait reports `waited_for_room`. The 1-byte send here completes
    /// without the flag, and the test adds it as the backend would.
    #[test]
    fn a_send_completion_with_f_waited_reports_waited_for_room() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_conn(&mut el.driver);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let sent = in_poll(&mut el, || ctx.send(b"x")).expect("queued");
        el.driver.submit_dirty_sends();
        let mut submitted = std::mem::take(&mut el.driver.sends_submitted);
        let mut completion = None;
        for _ in 0..50 {
            let mut out = Vec::new();
            el.driver
                .backend
                .wait(&mut out, Some(Duration::from_millis(10)))
                .expect("wait");
            completion = out
                .into_iter()
                .find(|c| decode_user_data(c.user_data).0 == UD_SEND);
            if completion.is_some() {
                break;
            }
        }
        let mut completion = completion.expect("the send completed");
        assert_eq!(completion.flags & F_WAITED, 0, "one byte fits");
        completion.flags |= F_WAITED;
        el.handle_completion(completion);
        el.driver.note_sends_waited(&mut submitted);
        el.deliver_settled_sends();
        assert!(
            in_poll(&mut el, || sent.waited_for_room()),
            "marked from the flag"
        );
        let mut got = [0u8; 1];
        client
            .read_exact(&mut got)
            .expect("the client reads the byte");
    }

    /// An event loop with one handshaked TLS connection whose send pool, of
    /// slots that hold a whole TLS record, is fully reserved, so a bounded
    /// send on it waits for capacity. Returns the loop, the connection, its
    /// TCP and TLS client ends, and the reservation, which the caller
    /// releases.
    fn tls_conn_with_a_full_pool() -> (
        AsyncEventLoop<NoopHandler>,
        ConnCtx,
        (std::net::TcpStream, TlsPeer),
        crate::buffer::send_copy::SlotReservation,
    ) {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 16448)
            .no_fs()
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, client) = attach_conn(&mut el.driver);
        let peer = install_handshaked_tls(&mut el, conn_index);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let free = el.driver.send_copy_pool.free_count();
        let held = el
            .driver
            .send_copy_pool
            .reserve_slots(crate::buffer::send_copy::SlotOwner::NONE, free)
            .expect("the free slots");
        (el, ctx, (client, peer), held)
    }

    /// A bounded TLS send made after the close_notify is queued is refused
    /// at once, before it waits for send-pool capacity: with the pool full
    /// it would otherwise wait at the head of the shared queue only to be
    /// refused once it won capacity.
    #[test]
    fn a_bounded_tls_send_after_the_close_notify_is_refused_before_it_waits() {
        let (mut el, ctx, _peer, held) = tls_conn_with_a_full_pool();
        el.driver.close_connection_graceful(ctx.conn_index);
        assert!(el.driver.backend_conns[ctx.conn_index as usize].close_notify_queued);
        let polled = in_poll(&mut el, || {
            let mut send = std::pin::pin!(ctx.send_backpressured(b"after the alert"));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            send.as_mut().poll(&mut cx)
        });
        match polled {
            std::task::Poll::Ready(Err(e)) => {
                assert_eq!(e.kind(), io::ErrorKind::NotConnected, "{e}");
            }
            std::task::Poll::Ready(Ok(_)) => panic!("accepted after the alert"),
            std::task::Poll::Pending => panic!("waited for capacity"),
        }
        el.driver.send_copy_pool.release_reservation(held);
    }

    /// The same for a batch (`submit_batch_admitted`), whose refusal returns
    /// its parts.
    #[test]
    fn a_tls_batch_after_the_close_notify_is_refused_before_it_waits() {
        let (mut el, ctx, _peer, held) = tls_conn_with_a_full_pool();
        el.driver.close_connection_graceful(ctx.conn_index);
        assert!(el.driver.backend_conns[ctx.conn_index as usize].close_notify_queued);
        let polled = in_poll(&mut el, || {
            let parts = vec![crate::handler::SendPart::Copy(b"after the alert")];
            let mut send = std::pin::pin!(ctx.send_parts().submit_batch_admitted(parts));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            send.as_mut().poll(&mut cx)
        });
        match polled {
            std::task::Poll::Ready(Err(refused)) => {
                assert_eq!(refused.error.kind(), io::ErrorKind::NotConnected);
                assert_eq!(refused.parts.len(), 1, "the part comes back");
            }
            std::task::Poll::Ready(Ok(_)) => panic!("accepted after the alert"),
            std::task::Poll::Pending => panic!("waited for capacity"),
        }
        el.driver.send_copy_pool.release_reservation(held);
    }

    /// A bounded TLS send waiting for capacity fails with `NotConnected` when
    /// `close()` runs, and a new bounded TLS send started after `close()` is
    /// refused immediately on its first poll without entering the capacity
    /// queue.
    #[test]
    fn a_bounded_tls_send_waiting_when_the_close_notify_is_queued_fails() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 16448)
            .no_fs()
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_conn(&mut el.driver);
        let _peer = install_handshaked_tls(&mut el, conn_index);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        // Leave one slot free so `close()` places the alert into the send pool
        // on `uring_engine_only`, while a two-slot bounded send waits for
        // capacity.
        let free = el.driver.send_copy_pool.free_count();
        let held = el
            .driver
            .send_copy_pool
            .reserve_slots(crate::buffer::send_copy::SlotOwner::NONE, free - 1)
            .expect("all but one free slot");
        let payload = [b'a'; 20_000];
        let mut send = Box::pin(ctx.send_backpressured(&payload));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            in_poll(&mut el, || send.as_mut().poll(&mut cx)).is_pending(),
            "only one slot is free"
        );
        in_poll(&mut el, || ctx.close());
        assert!(
            el.driver.backend_conns[conn_index as usize].close_notify_queued,
            "the alert is queued immediately by close()"
        );
        match in_poll(&mut el, || send.as_mut().poll(&mut cx)) {
            std::task::Poll::Ready(Err(e)) => {
                assert_eq!(e.kind(), io::ErrorKind::NotConnected, "{e}");
            }
            std::task::Poll::Ready(Ok(_)) => panic!("accepted behind the alert"),
            std::task::Poll::Pending => panic!("still waiting for capacity"),
        }
        // A fresh bounded send started after `close()` is refused on first
        // poll, without waiting for capacity.
        let mut after = Box::pin(ctx.send_backpressured(&payload));
        match in_poll(&mut el, || after.as_mut().poll(&mut cx)) {
            std::task::Poll::Ready(Err(e)) => {
                assert_eq!(e.kind(), io::ErrorKind::NotConnected, "{e}");
            }
            std::task::Poll::Ready(Ok(_)) => panic!("accepted after close()"),
            std::task::Poll::Pending => panic!("waited for capacity after close()"),
        }
        drop(after);
        drop(send);
        el.driver.send_copy_pool.release_reservation(held);
    }

    /// The same when the connection's task returns instead of calling
    /// `close()`: a spawned writer's bounded send, waiting for capacity, fails
    /// with `NotConnected` in the pass that polled the task.
    #[test]
    fn a_bounded_tls_send_waiting_when_the_connection_task_returns_fails() {
        let (mut el, ctx, _peer, held) = tls_conn_with_a_full_pool();
        let idx = ctx.conn_index as usize;
        let mut send = Box::pin(ctx.send_backpressured(b"waiting"));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            in_poll(&mut el, || send.as_mut().poll(&mut cx)).is_pending(),
            "the pool is full"
        );
        el.executor
            .task_slab
            .spawn(ctx.conn_index, Box::pin(std::future::ready(())));
        el.executor.ready_queue.push_back(ctx.conn_index);
        el.poll_ready_tasks();
        assert!(
            el.driver
                .connections
                .get(ctx.conn_index)
                .unwrap()
                .close_requested(),
            "the task's return closes the connection"
        );
        assert!(
            el.driver.backend_conns[idx].close_notify_queued,
            "with a close_notify"
        );
        match in_poll(&mut el, || send.as_mut().poll(&mut cx)) {
            std::task::Poll::Ready(Err(e)) => {
                assert_eq!(e.kind(), io::ErrorKind::NotConnected, "{e}");
            }
            std::task::Poll::Ready(Ok(_)) => panic!("accepted behind the alert"),
            std::task::Poll::Pending => panic!("still waiting for capacity"),
        }
        drop(send);
        el.driver.send_copy_pool.release_reservation(held);
    }

    /// On a plaintext connection the task's return leaves such a send
    /// waiting: no alert is queued ahead of it.
    #[test]
    fn a_bounded_plaintext_send_still_waits_when_the_connection_task_returns() {
        let (mut el, _wake) = test_loop(&test_config());
        let (conn_index, _client) = attach_conn(&mut el.driver);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let free = el.driver.send_copy_pool.free_count();
        let held = el
            .driver
            .send_copy_pool
            .reserve_slots(crate::buffer::send_copy::SlotOwner::NONE, free)
            .expect("the free slots");
        let mut send = Box::pin(ctx.send_backpressured(b"waiting"));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            in_poll(&mut el, || send.as_mut().poll(&mut cx)).is_pending(),
            "the pool is full"
        );
        el.executor
            .task_slab
            .spawn(conn_index, Box::pin(std::future::ready(())));
        el.executor.ready_queue.push_back(conn_index);
        el.poll_ready_tasks();
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .close_requested(),
            "the task's return closes the connection"
        );
        assert!(
            in_poll(&mut el, || send.as_mut().poll(&mut cx)).is_pending(),
            "the return failed a plaintext send"
        );
        in_poll(&mut el, || drop(send));
        el.driver.send_copy_pool.release_reservation(held);
    }

    /// Poll a bounded send until it waits for capacity, run a connection task
    /// that panics, and return what the send resolved with.
    fn bounded_send_after_a_task_panic(
        el: &mut AsyncEventLoop<NoopHandler>,
        ctx: ConnCtx,
    ) -> io::ErrorKind {
        let mut send = Box::pin(ctx.send_backpressured(b"waiting"));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            in_poll(el, || send.as_mut().poll(&mut cx)).is_pending(),
            "the pool is full"
        );
        el.executor.task_slab.spawn(
            ctx.conn_index,
            Box::pin(async { panic!("the connection task panics") }),
        );
        el.executor.ready_queue.push_back(ctx.conn_index);
        el.poll_ready_tasks();
        assert!(
            el.driver
                .connections
                .get(ctx.conn_index)
                .unwrap()
                .close_requested(),
            "the task's panic closes the connection"
        );
        match in_poll(el, || send.as_mut().poll(&mut cx)) {
            std::task::Poll::Ready(Err(e)) => e.kind(),
            std::task::Poll::Ready(Ok(_)) => panic!("accepted after the panic"),
            std::task::Poll::Pending => panic!("still waiting for capacity"),
        }
    }

    /// When the connection's task panics, a spawned writer's bounded TLS send,
    /// waiting for capacity, fails with `NotConnected` in the pass that polled
    /// the task, and no close_notify is queued.
    #[test]
    fn a_bounded_tls_send_waiting_when_the_connection_task_panics_fails() {
        let (mut el, ctx, _peer, held) = tls_conn_with_a_full_pool();
        let kind = bounded_send_after_a_task_panic(&mut el, ctx);
        assert_eq!(kind, io::ErrorKind::NotConnected);
        assert!(
            !el.driver.backend_conns[ctx.conn_index as usize].close_notify_queued,
            "a panic sends no close_notify"
        );
        el.driver.send_copy_pool.release_reservation(held);
    }

    /// The same on a plaintext connection, where a returning task leaves the
    /// send waiting.
    #[test]
    fn a_bounded_plaintext_send_waiting_when_the_connection_task_panics_fails() {
        let (mut el, _wake) = test_loop(&test_config());
        let (conn_index, _client) = attach_conn(&mut el.driver);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let free = el.driver.send_copy_pool.free_count();
        let held = el
            .driver
            .send_copy_pool
            .reserve_slots(crate::buffer::send_copy::SlotOwner::NONE, free)
            .expect("the free slots");
        let kind = bounded_send_after_a_task_panic(&mut el, ctx);
        assert_eq!(kind, io::ErrorKind::NotConnected);
        el.driver.send_copy_pool.release_reservation(held);
    }

    /// Two gates on one connection: the first registers, the second does,
    /// the first registers again, and the second is dropped. The drop leaves
    /// the first's registration, which is not its own.
    #[test]
    fn a_second_writable_gate_dropped_leaves_the_first_registered() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_conn(&mut el.driver);
        fill_socket(&mut el, conn_index);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let (first, first_task) = gate_task(&mut el, ctx);
        let release = std::rc::Rc::new(std::cell::Cell::new(false));
        let released = release.clone();
        let second = el
            .executor
            .standalone_slab
            .spawn(Box::pin(async move {
                let mut gate = Box::pin(ctx.writable());
                std::future::poll_fn(|cx| {
                    if released.get() {
                        return std::task::Poll::Ready(());
                    }
                    let _ = gate.as_mut().poll(cx);
                    std::task::Poll::Pending
                })
                .await;
            }))
            .expect("a free standalone slot")
            | STANDALONE_BIT;
        el.executor.ready_queue.push_back(second);
        el.poll_ready_tasks();
        let state = &el.driver.send_queues[conn_index as usize];
        assert_eq!(
            state.writable_task,
            Some(second),
            "the second registered last"
        );
        assert!(el.executor.wake_task(first_task), "the first is parked");
        el.poll_ready_tasks();
        assert_eq!(
            el.driver.send_queues[conn_index as usize].writable_task,
            Some(first_task)
        );
        release.set(true);
        assert!(el.executor.wake_task(second), "the second is parked");
        el.poll_ready_tasks();
        assert_eq!(
            el.driver.send_queues[conn_index as usize].writable_task,
            Some(first_task),
            "the second gate's drop cleared the first's registration"
        );
        assert_eq!(first.get(), None);
    }

    /// An outbound connection whose `Connect` completes is open, its waiter
    /// woken, its send side free for what was queued during the connect, and
    /// its receive side watched by a `Hangup`.
    #[test]
    fn a_completed_connect_opens_the_connection_and_arms_its_hangup() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let conn = el
            .driver
            .make_ctx()
            .start_connect(listener.local_addr().expect("address"), None)
            .expect("connect");
        let idx = conn.index as usize;
        el.executor.connect_waiters[idx] = true;
        assert!(matches!(
            el.driver.backend_conns[idx].send,
            SendSide::Connect { .. }
        ));
        pump_until(&mut el, |el| {
            el.driver
                .connections
                .get(conn.index)
                .is_some_and(|c| c.established)
        });
        assert_eq!(el.driver.backend_conns[idx].send, SendSide::Idle);
        assert!(
            matches!(
                el.executor.io_results[idx],
                Some(crate::runtime::IoResult::Connect(Ok(())))
            ),
            "the waiter was woken with the connection"
        );
        // The pass before the next wait arms the `Hangup`.
        el.wait_for_io(Some(Duration::ZERO)).expect("wait_for_io");
        assert_eq!(el.driver.backend_conns[idx].arm, RecvArm::Hangup);
        assert!(el.driver.connect_slots.iter().all(Option::is_none));
    }

    /// A connection closed while its `Connect` is in flight: the `Close`
    /// cancels the `Connect`, whose completion gives back its slot and wakes
    /// no one.
    #[test]
    fn a_connect_cancelled_by_its_close_gives_back_its_slot() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let conn = el
            .driver
            .make_ctx()
            .start_connect(listener.local_addr().expect("address"), None)
            .expect("connect");
        let slot = match el.driver.backend_conns[conn.index as usize].send {
            SendSide::Connect { slot } => slot,
            other => panic!("no Connect in flight: {other:?}"),
        };
        el.driver.close_connection(conn.index);
        el.drain_pending_closes();
        assert!(el.driver.connections.get(conn.index).is_none(), "released");
        assert!(
            el.driver.connect_slots[slot as usize].is_some(),
            "in flight"
        );
        el.wait_for_io(Some(Duration::from_millis(10)))
            .expect("wait_for_io");
        assert!(el.driver.connect_slots[slot as usize].is_none());
        assert_eq!(el.driver.connect_slots_free, vec![slot]);
        assert!(el.executor.io_results[conn.index as usize].is_none());
    }

    /// A TLS connect closed while its `Connect` is in flight is released soon
    /// after the `Connect` completes, whether the peer accepts or refuses. Its
    /// queued bytes are submitted (and fail, if the connect did) rather than
    /// holding the close until `CLOSE_NOTIFY_TIMEOUT`.
    #[test]
    fn a_tls_connect_closed_in_flight_is_released_when_the_connect_completes() {
        for refuse in [false, true] {
            let mut config = test_config();
            // Room for the ClientHello, which `UringBackend` seals into pool
            // slots.
            config.send_copy_count = 4;
            config.send_copy_slot_size = 16448;
            let (mut el, _wake) = test_loop(&config);
            let client = ringline_tls::ClientConfig::builder()
                .with_root_certificates(ringline_tls::RootCertStore::empty())
                .with_no_client_auth();
            let max = el.driver.connections.max_slots();
            el.driver.tls_table = Some(crate::tls::TlsTable::with_listener_configs(
                max,
                None,
                Some(Arc::new(client)),
                Vec::new(),
            ));
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("address");
            let _listener = (!refuse).then_some(listener);
            let conn = el
                .driver
                .make_ctx()
                .start_connect_tls(addr, "localhost", None)
                .expect("connect");
            el.driver.close_connection(conn.index);
            let start = Instant::now();
            while el.driver.connections.get(conn.index).is_some() {
                el.drain_pending_closes();
                el.driver.submit_dirty_sends();
                el.wait_for_io(Some(Duration::from_millis(5)))
                    .expect("wait_for_io");
                assert!(
                    start.elapsed() < crate::handler::CLOSE_NOTIFY_TIMEOUT / 2,
                    "refuse={refuse}: the close still holds its slot"
                );
            }
        }
    }

    /// The wait's bound with no tick: none with nothing due, then a connect
    /// deadline, then a close deadline.
    #[test]
    fn the_wait_is_bounded_by_connect_and_close_deadlines_and_not_otherwise() {
        let mut config = test_config();
        config.tick_timeout_us = 0;
        let (mut el, _wake) = test_loop(&config);
        assert_eq!(el.compute_poll_timeout(), None, "no tick and nothing due");

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let conn = el
            .driver
            .make_ctx()
            .start_connect(listener.local_addr().expect("address"), None)
            .expect("connect");
        el.driver.make_ctx().arm_connect_timeout(conn.index, 60_000);
        let bound = el.compute_poll_timeout().expect("the connect deadline");
        assert!(bound > Duration::from_secs(50) && bound <= Duration::from_secs(60));

        // A close before the connect completes has a close deadline
        // (`CLOSE_NOTIFY_TIMEOUT`), which is earlier.
        el.driver.close_connection(conn.index);
        let bound = el.compute_poll_timeout().expect("the close deadline");
        assert!(bound <= crate::handler::CLOSE_NOTIFY_TIMEOUT, "{bound:?}");
    }

    /// When `release_orphans` closes an idle connection into `pending_closes`
    /// with `tick_timeout_us(0)`, `poll_timeout_before_wait` returns
    /// `Some(Duration::ZERO)` so `wait_for_io` does not block before
    /// `finalize_closes` submits its `Close`; a connection waiting on queued
    /// sends does not force a zero timeout.
    #[test]
    fn orphan_close_bounds_wait_to_zero_without_a_tick_while_draining_sends_wait() {
        let mut config = test_config();
        config.tick_timeout_us = 0;
        let (mut el, _wake) = test_loop(&config);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("address");

        let connect_established = |el: &mut AsyncEventLoop<NoopHandler>| {
            let conn = el
                .driver
                .make_ctx()
                .start_connect(addr, None)
                .expect("connect");
            el.executor.connect_waiters[conn.index as usize] = true;
            pump_until(el, |el| {
                el.driver
                    .connections
                    .get(conn.index)
                    .is_some_and(|c| c.established)
            });
            let peer = listener.accept().expect("accept");
            el.executor.ready_queue.clear();
            (conn, peer)
        };

        let (conn1, _peer1) = connect_established(&mut el);
        el.driver.recv_half_taken[conn1.index as usize] = true;
        el.driver.send_half_taken[conn1.index as usize] = true;
        assert_eq!(el.poll_timeout_before_wait(), None);

        // Drop outside any task poll: queues into `defer_release`, then
        // `release_orphans` pushes `conn1` onto `pending_closes`.
        drop(crate::Connection::for_accept(ConnCtx::new(
            conn1.index,
            conn1.generation,
        )));
        crate::fs::release_orphans(&mut el.driver, &mut el.executor);
        assert!(el.driver.pending_closes.contains(&conn1.index));
        assert_eq!(
            el.poll_timeout_before_wait(),
            Some(Duration::ZERO),
            "ready orphan close must not block wait_for_io(None)"
        );

        // Once finalized, the wait is unbounded again.
        el.finalize_closes();
        assert!(!el.driver.pending_closes.contains(&conn1.index));
        assert_eq!(el.poll_timeout_before_wait(), None);

        // A connection in `pending_closes` that still has queued sends must
        // NOT force a zero timeout (no busy-spin while sends drain).
        let (conn2, _peer2) = connect_established(&mut el);
        el.driver
            .queue_send(conn2.index as usize, PendingSend::plain(vec![0u8; 64]));
        el.driver.close_connection(conn2.index);
        assert!(el.driver.pending_closes.contains(&conn2.index));
        assert_eq!(
            el.poll_timeout_before_wait(),
            None,
            "close waiting on queued sends must not busy-spin"
        );
    }

    /// When a connect with the earliest deadline completes, the next pass's
    /// scan raises the cached minimum to the earliest deadline still armed,
    /// so the wait is not bounded by a deadline that no longer exists.
    #[test]
    fn a_completed_connect_no_longer_bounds_the_wait() {
        let mut config = test_config();
        config.tick_timeout_us = 0;
        let (mut el, _wake) = test_loop(&config);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let conn = el
            .driver
            .make_ctx()
            .start_connect(listener.local_addr().expect("address"), None)
            .expect("connect");
        el.driver.make_ctx().arm_connect_timeout(conn.index, 100);
        // A later deadline on a slot with no connect stands for a connect
        // still in flight: no completion clears it.
        let other = conn.index + 1;
        el.driver.make_ctx().arm_connect_timeout(other, 60_000);
        assert_eq!(el.driver.connect_pending, 2);
        let start = Instant::now();
        while el.driver.connect_pending == 2 {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "the connect did not complete"
            );
            el.wait_for_io(Some(Duration::from_millis(10)))
                .expect("wait");
        }
        el.fire_expired_timers();
        // The connection has no task, so it is closing and its close
        // deadline bounds the wait; the connect term is checked alone.
        let until = el
            .driver
            .next_connect_deadline()
            .expect("the other deadline")
            .saturating_duration_since(Instant::now());
        assert!(until > Duration::from_secs(50), "{until:?}");
    }

    /// The configured tick bounds the wait, whatever its length.
    #[test]
    fn the_wait_is_bounded_by_the_configured_tick() {
        let mut config = test_config();
        config.tick_timeout_us = 250_000;
        let (mut el, _wake) = test_loop(&config);
        assert_eq!(el.compute_poll_timeout(), Some(Duration::from_millis(250)));
    }

    /// `shutdown_write` defers behind waiting `SealedOutput`, submitting
    /// `ShutdownWrite` only after the sealed records are placed and drained.
    #[cfg(uring_engine_only)]
    #[test]
    fn shutdown_write_waits_for_held_sealed_output() {
        use crate::connection::WriteHalf;
        let (mut el, ctx, _peer, held) = tls_conn_with_a_full_pool();
        let conn_index = ctx.conn_index;
        let conn = token(&el.driver, conn_index);
        assert!(
            el.driver
                .hold_sealed(conn_index, b"sealed-record", false, true)
        );
        el.driver.sync_sealed(&mut el.executor);

        el.driver.make_ctx().shutdown_write(conn);
        assert_eq!(
            el.driver.connections.get(conn_index).unwrap().write,
            WriteHalf::ShutdownPending,
            "must defer FIN while sealed output waits"
        );
        assert!(!el.driver.backend_conns[conn_index as usize].shutdown_due);

        el.driver.submit_dirty_sends();
        assert_eq!(
            el.driver.connections.get(conn_index).unwrap().write,
            WriteHalf::ShutdownPending,
            "must not submit ShutdownWrite while sealed output still waits"
        );

        el.driver.send_copy_pool.release_reservation(held);
        el.driver.capacity_released = true;
        el.wake_capacity_if_released();
        assert!(!el.driver.sealed_waiting(conn_index));
        assert!(!el.executor.send_waiting_on(conn_index));
        el.driver.submit_dirty_sends();
        pump_until(&mut el, |el| {
            el.driver
                .connections
                .get(conn_index)
                .is_some_and(|c| matches!(c.write, WriteHalf::Shutdown))
        });
    }

    /// Keeping an established TLS connection open for unread plaintext in
    /// `abort_connection` drops any waiting `SealedOutput` and removes its
    /// ticket, so returning pool slots do not queue onto the dead socket.
    #[cfg(uring_engine_only)]
    #[test]
    fn abort_connection_with_unread_plaintext_drops_held_sealed_output() {
        use metriken::CounterGroupMetric;
        let (mut el, ctx, _peer, held) = tls_conn_with_a_full_pool();
        let conn_index = ctx.conn_index;
        {
            let cs = el.driver.connections.get_mut(conn_index).unwrap();
            cs.read = ReadHalf::Eof { truncated: false };
        }
        assert!(el.driver.accumulators.append(conn_index, b"unread"));
        assert!(el.driver.hold_sealed(conn_index, b"alert", true, false));
        el.driver.sync_sealed(&mut el.executor);
        assert!(el.executor.send_waiting_on(conn_index));

        let dropped_before = crate::metrics::POOL
            .counter_value(crate::metrics::pool::CLOSE_NOTIFY_DROPPED)
            .unwrap_or(0);
        el.abort_connection(conn_index, io::Error::from_raw_os_error(libc::EPIPE));

        assert!(el.driver.connections.get(conn_index).is_some());
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .failed_after_eof
        );
        assert!(!el.driver.sealed_waiting(conn_index));
        assert!(!el.executor.send_waiting_on(conn_index));
        assert!(
            crate::metrics::POOL
                .counter_value(crate::metrics::pool::CLOSE_NOTIFY_DROPPED)
                .unwrap_or(0)
                > dropped_before
        );
        el.driver.send_copy_pool.release_reservation(held);
    }

    /// When a closing TLS connection has no free send-pool slot at the close
    /// drain, a single `drain_pending_closes` drops the held output behind a
    /// bare FIN, counts `bare_fin_closes` and `CLOSE_NOTIFY_DROPPED`, clears
    /// `close_notify_queued`, and removes the ticket.
    #[cfg(uring_engine_only)]
    #[test]
    fn held_tls_output_without_a_slot_at_the_close_drain_ends_with_a_bare_fin() {
        use metriken::CounterGroupMetric;
        let (mut el, ctx, _peer, held) = tls_conn_with_a_full_pool();
        let conn_index = ctx.conn_index;
        assert!(el.driver.hold_sealed(conn_index, b"sealed", false, true));
        el.driver.sync_sealed(&mut el.executor);
        el.driver.close_connection_graceful(conn_index);

        let dropped_before = crate::metrics::POOL
            .counter_value(crate::metrics::pool::CLOSE_NOTIFY_DROPPED)
            .unwrap_or(0);
        el.drain_pending_closes();

        assert!(el.driver.pending_closes.is_empty());
        assert!(!el.driver.sealed_waiting(conn_index));
        assert_eq!(el.driver.bare_fin_closes, 1);
        assert!(!el.driver.backend_conns[conn_index as usize].close_notify_queued);
        assert!(
            crate::metrics::POOL
                .counter_value(crate::metrics::pool::CLOSE_NOTIFY_DROPPED)
                .unwrap_or(0)
                > dropped_before
        );
        assert!(!el.executor.send_waiting_on(conn_index));
        el.driver.send_copy_pool.release_reservation(held);
    }

    /// A send error with waiting `SealedOutput` and no unread plaintext drops
    /// the sealed output immediately without re-queueing it onto the failed
    /// socket during `drain_pending_closes` or counting `bare_fin_closes`.
    #[cfg(uring_engine_only)]
    #[test]
    fn fail_connection_on_send_error_drops_held_sealed_output_without_bare_fin() {
        use metriken::CounterGroupMetric;
        let (mut el, ctx, _peer, held) = tls_conn_with_a_full_pool();
        let conn_index = ctx.conn_index;
        el.driver.backend_conns[conn_index as usize].send_failed = true;
        assert!(el.driver.hold_sealed(conn_index, b"alert", true, false));
        el.driver.sync_sealed(&mut el.executor);
        assert!(el.executor.send_waiting_on(conn_index));

        let dropped_before = crate::metrics::POOL
            .counter_value(crate::metrics::pool::CLOSE_NOTIFY_DROPPED)
            .unwrap_or(0);
        el.fail_connection_on_send_error(conn_index, io::Error::from_raw_os_error(libc::EPIPE));

        assert!(!el.driver.sealed_waiting(conn_index));
        assert!(!el.executor.send_waiting_on(conn_index));
        assert_eq!(el.driver.bare_fin_closes, 0);
        assert!(!el.driver.backend_conns[conn_index as usize].close_notify_queued);
        assert!(
            crate::metrics::POOL
                .counter_value(crate::metrics::pool::CLOSE_NOTIFY_DROPPED)
                .unwrap_or(0)
                > dropped_before
        );

        // Even if a late receive places sealed output on a send_failed closing
        // connection once slots free up, drain_pending_closes drops it without
        // re-queueing or incrementing bare_fin_closes.
        el.driver.send_copy_pool.release_reservation(held);
        assert!(el.driver.hold_sealed(conn_index, b"late", false, false));
        el.driver.sync_sealed(&mut el.executor);
        el.drain_pending_closes();

        assert!(el.driver.pending_closes.is_empty());
        assert!(!el.driver.sealed_waiting(conn_index));
        assert!(!el.executor.send_waiting_on(conn_index));
        assert_eq!(el.driver.bare_fin_closes, 0);
    }

    /// Seals `len` bytes into one send-pool slot through `set_filled`, as
    /// TLS sealing does for a record, then frees the slot.
    fn seal_record(len: u32) {
        crate::runtime::io::with_state(|d, _| seal_into(&mut d.send_copy_pool, len));
    }

    fn seal_into(pool: &mut crate::buffer::send_copy::SendCopyPool, len: u32) {
        let mut r = pool
            .reserve_slots(crate::buffer::send_copy::SlotOwner::NONE, 1)
            .expect("a free slot");
        let (slot, _, _) = pool.alloc_raw_reserved(&mut r).expect("reserved slot");
        pool.set_filled(slot, len);
        pool.release_reservation(r);
        pool.release(slot);
    }

    /// What one task pass did, from `pass_sealing`.
    struct SealingPass {
        /// The sealed count left after the pass.
        left: usize,
        /// Whether the send queued by the first task was submitted to the
        /// backend before the second task ran.
        send_submitted: bool,
        /// How far `ring::SUBMIT_MID_PASS` rose.
        #[cfg(uring_engine_only)]
        counted: u64,
        /// Whether an enter was made during the pass: the first task's send
        /// queues an SQE once `submit_dirty_sends` runs, and the next enter
        /// that submits is forced to fail with `EAGAIN`, which
        /// `submit_refused` records.
        #[cfg(uring_engine_only)]
        entered: bool,
    }

    /// Seals `before` outside any task, then polls two standalone tasks in
    /// one pass: the first seals `first` (one record per entry) and queues a
    /// send on an open stream; the second observes whether that send is
    /// already in flight and seals `second`.
    fn pass_sealing(before: u32, first: &'static [u32], second: u32) -> SealingPass {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(8, 16448)
            .no_fs()
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _peer) = attach_backend_conn(&mut el.driver);
        el.driver.backend.flush().expect("flush initial SQEs");
        #[cfg(uring_engine_only)]
        el.driver.backend.force_enter_eagain(1);
        if before > 0 {
            seal_into(&mut el.driver.send_copy_pool, before);
        }
        #[cfg(uring_engine_only)]
        let counted_before = metrics::RING
            .value(metrics::ring::SUBMIT_MID_PASS)
            .unwrap_or(0);
        let observed_submitted = Arc::new(AtomicBool::new(false));
        let observed_clone = observed_submitted.clone();
        for task in [
            Box::pin(async move {
                first.iter().for_each(|&len| seal_record(len));
                crate::runtime::io::with_state(|d, _| {
                    d.queue_send(conn_index as usize, PendingSend::plain(b"x".to_vec()));
                });
            }) as crate::runtime::task::BoxFuture,
            Box::pin(async move {
                let submitted = crate::runtime::io::with_state(|d, _| {
                    d.backend_conns[conn_index as usize].send != SendSide::Idle
                        && d.sends_dirty.is_empty()
                });
                observed_clone.store(submitted, Ordering::Relaxed);
                seal_record(second);
            }),
        ] {
            let idx = el.executor.standalone_slab.spawn(task).expect("free slot");
            el.executor.ready_queue.push_back(idx | STANDALONE_BIT);
        }
        el.poll_ready_tasks();
        let pass = SealingPass {
            left: el.driver.send_copy_pool.sealed_bytes(),
            send_submitted: observed_submitted.load(Ordering::Relaxed),
            #[cfg(uring_engine_only)]
            counted: metrics::RING
                .value(metrics::ring::SUBMIT_MID_PASS)
                .unwrap_or(0)
                - counted_before,
            #[cfg(uring_engine_only)]
            entered: el.driver.backend.submit_refused(),
        };
        #[cfg(uring_engine_only)]
        el.driver.backend.force_enter_eagain(0);
        pass
    }

    /// Once the tasks polled so far have sealed `SUBMIT_AFTER_SEALED` bytes,
    /// the pass submits dirty sends, flushes the backend, and counts it
    /// before polling the next task, so only the next task's bytes are left
    /// in the sealed count.
    #[test]
    fn a_pass_submits_mid_pass_after_64_kib_of_sealed_records() {
        const RECORDS: &[u32] = &[16384; 4];
        assert_eq!(RECORDS.iter().sum::<u32>() as usize, SUBMIT_AFTER_SEALED);
        let pass = pass_sealing(0, RECORDS, 100);
        assert_eq!(pass.left, 100, "the count was reset before the second task");
        assert!(
            pass.send_submitted,
            "the pass did not submit dirty sends before the second task"
        );
        #[cfg(uring_engine_only)]
        {
            // The counter is process-global: under `cargo test` this check can
            // pass on another test's increment; it is reliable only under
            // nextest (one process per test), as CI runs it.
            assert!(pass.counted >= 1, "the mid-pass submit was not counted");
            assert!(pass.entered, "the pass did not submit the ring");
        }
    }

    /// One byte short of `SUBMIT_AFTER_SEALED`, the pass does not submit
    /// before the second task, and the count holds both tasks' bytes. Bytes
    /// sealed before the pass do not count towards it.
    #[test]
    fn a_pass_below_64_kib_of_sealed_records_does_not_submit_mid_pass() {
        const RECORDS: &[u32] = &[16384, 16384, 16384, 16383];
        let pass = pass_sealing(16384, RECORDS, 100);
        assert_eq!(pass.left, SUBMIT_AFTER_SEALED - 1 + 100);
        assert!(
            !pass.send_submitted,
            "the pass submitted dirty sends below the threshold"
        );
        #[cfg(uring_engine_only)]
        assert!(!pass.entered, "the pass entered the kernel");
    }

    /// With `flush_interval_us` set, a batch of 16 completions dispatched
    /// once the interval has passed submits the queued sends and enters the
    /// ring before the batch ends. With the interval 0, or 15 completions,
    /// nothing is submitted until the next wait.
    #[cfg(uring_engine_only)]
    #[test]
    fn a_long_completion_batch_flushes_after_flush_interval() {
        fn run(interval_us: u64, n: usize) -> (bool, bool) {
            let config = ConfigBuilder::new()
                .workers(1)
                .pin_to_core(false)
                .max_connections(16)
                .send_pool(8, 16448)
                .no_fs()
                .flush_interval_us(interval_us)
                .build()
                .expect("valid test config");
            let (mut el, _wake) = test_loop(&config);
            let (conn_index, _peer) = attach_backend_conn(&mut el.driver);
            el.driver.backend.flush().expect("flush initial SQEs");
            // The next enter that submits fails with `EAGAIN`, which
            // `submit_refused` records.
            el.driver.backend.force_enter_eagain(1);
            el.driver
                .queue_send(conn_index as usize, PendingSend::plain(b"x".to_vec()));
            assert!(!el.driver.sends_dirty.is_empty());
            let mut batch: Vec<Completion> = (0..n)
                .map(|_| Completion {
                    user_data: super::super::driver::encode_user_data(UD_CANCEL, 0, 0),
                    result: 0,
                    flags: 0,
                })
                .collect();
            el.dispatch_completions(&mut batch, Some(Instant::now() - Duration::from_secs(1)));
            let submitted = el.driver.sends_dirty.is_empty();
            let entered = el.driver.backend.submit_refused();
            el.driver.backend.force_enter_eagain(0);
            (submitted, entered)
        }
        assert_eq!(run(100, 16), (true, true), "16 completions, 100 us");
        assert_eq!(run(0, 16), (false, false), "flush_interval_us(0)");
        assert_eq!(run(100, 15), (false, false), "15 completions");
    }

    /// `flush_interval_us` is off under SQPOLL and at 0, and on `MioBackend`.
    #[test]
    fn flush_interval_follows_the_config() {
        let at = |b: ConfigBuilder| flush_interval(&b.build().expect("valid config"));
        let on = cfg!(uring_engine_only).then(|| Duration::from_micros(100));
        assert_eq!(at(ConfigBuilder::new()), on);
        assert_eq!(at(ConfigBuilder::new().flush_interval_us(0)), None);
        assert_eq!(at(ConfigBuilder::new().sqpoll(true)), None);
    }

    /// A `WaitFuture` dropped before the child exits cancels its pidfd poll
    /// on `UringBackend`; a subsequent `WaitFuture` resolves when the child
    /// exits and leaves no waiter or result behind.
    #[cfg(uring_engine_only)]
    #[test]
    fn child_wait_cancels_poll_on_drop_and_resolves_on_exit() {
        use std::os::fd::{FromRawFd, OwnedFd};
        use std::task::{Context, Poll};

        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        #[allow(clippy::zombie_processes)]
        let mut sleeper = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = sleeper.id();
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
        assert!(raw >= 0, "pidfd_open: {}", io::Error::last_os_error());
        let child =
            crate::process::Child::from_parts(pid, unsafe { OwnedFd::from_raw_fd(raw as i32) });
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);

        let with_state_in = |el: &mut AsyncEventLoop<NoopHandler>, f: &mut dyn FnMut()| {
            let mut ds = DriverState {
                driver: NonNull::from(&mut el.driver),
                executor: NonNull::from(&mut el.executor),
            };
            let _guard = unsafe { set_driver_state_guarded(&mut ds) };
            f();
        };

        // Create and drop a WaitFuture while the child is still running.
        with_state_in(&mut el, &mut || {
            let mut fut = Box::pin(child.wait().expect("wait"));
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            drop(fut);
        });
        assert!(el.executor.pidfd_waiters.is_empty());
        assert!(el.executor.pidfd_results.is_empty());
        // Flush and drain the cancelled poll completion.
        let _ = el.wait_for_io(Some(Duration::from_millis(20)));
        assert!(el.executor.pidfd_results.is_empty());

        // Now kill the child and wait on it to completion.
        sleeper.kill().expect("kill");
        let mut fut = None;
        with_state_in(&mut el, &mut || {
            fut = Some(Box::pin(child.wait().expect("wait")));
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let _ = el.wait_for_io(Some(Duration::from_millis(10)));
            let mut done = None;
            with_state_in(&mut el, &mut || {
                if let Poll::Ready(status) = fut.as_mut().unwrap().as_mut().poll(&mut cx) {
                    done = Some(status);
                }
            });
            if let Some(status) = done {
                assert!(!status.expect("exit status").success(), "killed");
                break;
            }
            assert!(Instant::now() < deadline, "WaitFuture never resolved");
        }
        with_state_in(&mut el, &mut || {
            drop(fut.take());
        });
        assert!(el.executor.pidfd_waiters.is_empty());
        assert!(el.executor.pidfd_results.is_empty());
    }

    /// `fs_mkdir`, `fs_open`, `fs_write`, held `fs_fsync` followed by
    /// `file_close`, `fs_stat`, `fs_rename`, and `fs_unlink` all execute on
    /// `UringBackend` (checked via `last_pushed_op`).
    #[cfg(uring_engine_only)]
    #[test]
    fn fs_metadata_and_held_fsync_close_run_on_uring_backend() {
        use crate::backend::uring::sqe;

        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .disk_io_threads(1)
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        let dir =
            std::env::temp_dir().join(format!("ringline-uring-meta-el-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        // mkdir on ring
        let k = el.executor.begin_disk_io(0);
        el.driver.backend.clear_last_pushed_op();
        el.driver
            .make_ctx()
            .fs_mkdir(&dir, 0o755, k)
            .expect("mkdir");
        assert!(matches!(
            el.driver.backend.last_pushed_op(),
            Some(sqe::Op::MkDirAt { .. })
        ));
        assert_eq!(drain_until_result(&mut el, k), 0);

        // open on ring
        let path_a = dir.join("a.txt");
        let k = el.executor.begin_disk_io(0);
        el.driver.backend.clear_last_pushed_op();
        let (idx, generation) = el
            .driver
            .make_ctx()
            .fs_open(
                &path_a,
                crate::fs::OpenFlags::READ_WRITE
                    | crate::fs::OpenFlags::CREATE
                    | crate::fs::OpenFlags::TRUNCATE,
                0o600,
                k,
            )
            .expect("open");
        assert!(matches!(
            el.driver.backend.last_pushed_op(),
            Some(sqe::Op::OpenAt { .. })
        ));
        assert_eq!(drain_until_result(&mut el, k), 0);
        let file = crate::fs::File::new(idx, generation);

        // write + two held fsyncs + close in the same poll: close defers until
        // every held fsync in the released batch is submitted onto the ring, so
        // the write and both fsyncs all succeed.
        static DATA: &[u8] = b"ring-fsync-close";
        let w_key = el.executor.begin_disk_io(0);
        let s1_key = el.executor.begin_disk_io(0);
        let s2_key = el.executor.begin_disk_io(0);
        {
            let mut ctx = el.driver.make_ctx();
            unsafe {
                ctx.file_write(
                    crate::fs::FileKind::Fs,
                    file.index,
                    file.generation,
                    0,
                    DATA.as_ptr(),
                    DATA.len() as u32,
                    crate::buffer::fixed::RegionId::UNREGISTERED,
                    w_key,
                )
            }
            .expect("write");
            ctx.file_fsync(crate::fs::FileKind::Fs, file.index, file.generation, s1_key)
                .expect("fsync 1");
            ctx.file_fsync(crate::fs::FileKind::Fs, file.index, file.generation, s2_key)
                .expect("fsync 2");
            assert_eq!(ctx.write_orders.held(), 2, "both fsyncs held behind write");
            ctx.file_close(crate::fs::FileKind::Fs, file.index, file.generation)
                .expect("close");
        }
        assert_eq!(
            el.driver.deferred_file_closes.len(),
            1,
            "close deferred while fsyncs are held"
        );
        assert_eq!(drain_until_result(&mut el, w_key), DATA.len() as i32);
        assert_eq!(drain_until_result(&mut el, s1_key), 0);
        assert_eq!(drain_until_result(&mut el, s2_key), 0);
        assert!(
            el.driver.deferred_file_closes.is_empty(),
            "deferred close submitted once all held fsyncs released"
        );
        assert_eq!(std::fs::read(&path_a).unwrap(), DATA);

        // stat on ring
        let k = el.executor.begin_disk_io(0);
        el.driver.backend.clear_last_pushed_op();
        el.driver
            .make_ctx()
            .fs_stat(&path_a, false, k)
            .expect("stat");
        assert!(matches!(
            el.driver.backend.last_pushed_op(),
            Some(sqe::Op::Statx { .. })
        ));
        assert_eq!(drain_until_result(&mut el, k), 0);

        // rename on ring
        let path_b = dir.join("b.txt");
        let k = el.executor.begin_disk_io(0);
        el.driver.backend.clear_last_pushed_op();
        el.driver
            .make_ctx()
            .fs_rename(&path_a, &path_b, k)
            .expect("rename");
        assert!(matches!(
            el.driver.backend.last_pushed_op(),
            Some(sqe::Op::RenameAt { .. })
        ));
        assert_eq!(drain_until_result(&mut el, k), 0);
        assert!(!path_a.exists() && path_b.exists());

        // unlink on ring
        let k = el.executor.begin_disk_io(0);
        el.driver.backend.clear_last_pushed_op();
        el.driver.make_ctx().fs_unlink(&path_b, k).expect("unlink");
        assert!(matches!(
            el.driver.backend.last_pushed_op(),
            Some(sqe::Op::UnlinkAt { .. })
        ));
        assert_eq!(drain_until_result(&mut el, k), 0);
        assert!(!path_b.exists());

        drop(el);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An abandoned `fs_stat` on `UringBackend` does not deliver its late
    /// completion to the next operation reusing the same `DiskIoTable` slot.
    #[cfg(uring_engine_only)]
    #[test]
    fn a_late_uring_statx_does_not_reach_the_slot_s_next_operation() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .disk_io_threads(1)
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        let dir =
            std::env::temp_dir().join(format!("ringline-uring-late-statx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let old = el.executor.begin_disk_io(0);
        el.driver
            .make_ctx()
            .fs_stat(&dir.join("missing"), false, old)
            .expect("submit stat");
        el.executor.abandon_disk_io(old);
        let new = el.executor.begin_disk_io(0);
        assert_eq!(old as u32, new as u32, "the free slot is reused");
        assert_ne!(old, new);

        let deadline = Instant::now() + Duration::from_secs(5);
        while el.driver.disk_io_in_flight.contains_key(&old) {
            assert!(Instant::now() < deadline, "abandoned stat never completed");
            let _ = el.wait_for_io(Some(Duration::from_millis(10)));
        }
        assert_eq!(
            el.executor.take_disk_io_result(new),
            None,
            "the abandoned statx reached the slot's next operation"
        );
        el.driver
            .make_ctx()
            .fs_stat(&dir, false, new)
            .expect("submit new stat");
        assert_eq!(drain_until_result(&mut el, new), 0);

        drop(el);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// On `UringBackend`, an error completion on `UD_UDP_RECV` that carries a
    /// provided buffer returns that buffer on `return_udp_buffers()`, and
    /// `ENOBUFS` holds the socket in `udp_awaiting_buffers` until a buffer
    /// returns.
    #[cfg(uring_engine_only)]
    #[test]
    fn udp_uring_error_returns_buffer_and_enobufs_waits_for_replenish() {
        use crate::backend::completion_backend::encode_buffer_flag;

        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .no_fs()
            .udp_bind("127.0.0.1:0".parse().unwrap())
            .udp_recv_buffer(4, 256)
            .tick_timeout_us(0)
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        let free = el.driver.udp_provided_bufs[0].free();
        assert_eq!(free, 4);

        // An error carrying a selected buffer accounts the handout and returns
        // it when `return_udp_buffers()` runs.
        el.complete_udp_recv(0, -libc::ECANCELED, encode_buffer_flag(2));
        assert_eq!(el.driver.udp_pending_replenish, vec![(0, 2)]);
        assert_eq!(el.driver.udp_provided_bufs[0].free(), free - 1);
        el.driver.return_udp_buffers();
        assert_eq!(el.driver.udp_provided_bufs[0].free(), free);

        // Exhaust all 4 buffers, then simulate `ENOBUFS`: socket waits without
        // re-arming until a buffer is replenished.
        for _ in 0..4 {
            el.driver.udp_provided_bufs[0].on_handout();
        }
        assert_eq!(el.driver.udp_provided_bufs[0].free(), 0);
        el.driver.udp_sockets[0].armed = true;
        el.complete_udp_recv(0, -libc::ENOBUFS, 0);
        assert!(!el.driver.udp_sockets[0].armed);
        assert_eq!(el.driver.udp_awaiting_buffers, vec![0]);

        el.driver.return_udp_buffers();
        assert!(
            !el.driver.udp_sockets[0].armed,
            "must not re-arm with 0 free buffers"
        );
        assert_eq!(el.driver.udp_awaiting_buffers, vec![0]);

        // Returning one buffer replenishes the ring and re-arms the socket.
        el.driver.udp_pending_replenish.push((0, 0));
        el.driver.return_udp_buffers();
        assert!(
            el.driver.udp_sockets[0].armed,
            "should re-arm once free > 0"
        );
        assert!(el.driver.udp_awaiting_buffers.is_empty());
        // Clean up the 3 synthetic handouts before drop.
        el.driver.udp_provided_bufs[0].replenish_batch(&[1, 2, 3]);
    }

    /// On `UringBackend`, `wait_for_io` returns a consumed UDP buffer to its
    /// ring before it waits, and re-arms a socket that waited for one.
    #[cfg(uring_engine_only)]
    #[test]
    fn udp_uring_wait_for_io_returns_buffers_and_rearms() {
        use crate::backend::completion_backend::encode_buffer_flag;

        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .no_fs()
            .udp_bind("127.0.0.1:0".parse().unwrap())
            .udp_recv_buffer(4, 256)
            .tick_timeout_us(0)
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        let free = el.driver.udp_provided_bufs[0].free();

        el.complete_udp_recv(0, -libc::ECANCELED, encode_buffer_flag(2));
        assert_eq!(el.driver.udp_provided_bufs[0].free(), free - 1);
        el.wait_for_io(Some(Duration::ZERO)).expect("wait_for_io");
        assert_eq!(
            el.driver.udp_provided_bufs[0].free(),
            free,
            "the buffer was not returned"
        );
        assert!(el.driver.udp_pending_replenish.is_empty());

        // A socket left waiting for a buffer, while its ring has one free, is
        // re-armed by the next wait.
        assert!(!el.driver.udp_sockets[0].armed, "ECANCELED re-armed");
        el.driver.udp_awaiting_buffers.push(0);
        el.wait_for_io(Some(Duration::ZERO)).expect("wait_for_io");
        assert!(
            el.driver.udp_sockets[0].armed,
            "the socket was not re-armed"
        );
        assert!(el.driver.udp_awaiting_buffers.is_empty());
    }

    /// On `UringBackend`, a connected UDP send that fails with `-ECONNREFUSED`
    /// is retried once without storing an error; a second failure releases the
    /// slots and records the error for the next `send_to` or `take_error`.
    /// Oversized payloads are refused with `EMSGSIZE`.
    #[cfg(uring_engine_only)]
    #[test]
    fn udp_uring_send_retry_error_reporting_and_emsgsize() {
        let peer: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 65_536)
            .no_fs()
            .udp_bind_connected("127.0.0.1:0".parse().unwrap(), peer)
            .udp_send_slots(2)
            .tick_timeout_us(0)
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);

        // Oversized IPv4 payload is refused immediately with EMSGSIZE.
        match el.driver.udp_send_to(0, peer, &vec![0u8; 65_508], None) {
            Err(crate::error::UdpSendError::Io(e)) => {
                assert_eq!(e.raw_os_error(), Some(libc::EMSGSIZE));
            }
            other => panic!("expected EMSGSIZE, got {other:?}"),
        }

        // Submit one fast-path connected send, then simulate `-ECONNREFUSED`.
        let free_slots_before = el.driver.send_copy_pool.free_count();
        el.driver.udp_send_to(0, peer, b"hello", None).unwrap();
        assert_eq!(el.driver.udp_sockets[0].sends_in_flight(), 1);
        assert_eq!(el.driver.send_copy_pool.free_count(), free_slots_before - 1);

        // Slot 0 and the allocated pool slot: find the in-flight slot (index 0).
        let slot_idx = 0u16;
        let pool_slot = (0..4u16)
            .find(|&s| el.driver.send_copy_pool.in_use(s))
            .expect("allocated pool slot");
        let payload =
            crate::backend::portable::driver::encode_udp_send_payload(slot_idx, pool_slot);

        // First `-ECONNREFUSED`: retried once, slots stay held, no error stored.
        el.complete_udp_send(0, payload, -libc::ECONNREFUSED);
        assert!(el.driver.udp_sockets[0].send_slots[0].resent);
        assert_eq!(el.driver.udp_sockets[0].sends_in_flight(), 1);
        assert!(el.driver.take_udp_send_error(0).is_none());

        // Second `-ECONNREFUSED`: slots released, error stored for next call.
        el.complete_udp_send(0, payload, -libc::ECONNREFUSED);
        assert_eq!(el.driver.udp_sockets[0].sends_in_flight(), 0);
        assert_eq!(el.driver.send_copy_pool.free_count(), free_slots_before);
        match el.driver.udp_send_to(0, peer, b"next", None) {
            Err(crate::error::UdpSendError::Io(e)) => {
                assert_eq!(e.raw_os_error(), Some(libc::ECONNREFUSED));
            }
            other => panic!("expected stored ECONNREFUSED, got {other:?}"),
        }
        assert!(el.driver.take_udp_send_error(0).is_none(), "error cleared");
    }

    /// On `UringBackend`, `UdpSendHalf::send_ready` wakes when a copy-pool slot
    /// is released through `wake_capacity_if_released`.
    #[cfg(uring_engine_only)]
    #[test]
    fn udp_uring_send_ready_waits_for_copy_pool_slot() {
        use std::future::Future;
        use std::task::Context;

        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(2, 64)
            .no_fs()
            .udp_bind("127.0.0.1:0".parse().unwrap())
            .udp_send_slots(4)
            .tick_timeout_us(0)
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);

        // Exhaust the send copy pool while socket send slots remain free.
        let mut held = Vec::new();
        while let Some((slot, _, _)) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"x")
        {
            held.push(slot);
        }
        assert_eq!(el.driver.send_copy_pool.free_count(), 0);

        let mut sock = UdpSocket::new(0);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut fut = std::pin::pin!(sock.send_ready());
        let polled = {
            let mut ds = DriverState {
                driver: NonNull::from(&mut el.driver),
                executor: NonNull::from(&mut el.executor),
            };
            let _guard = unsafe { set_driver_state_guarded(&mut ds) };
            fut.as_mut().poll(&mut cx)
        };
        assert!(polled.is_pending(), "no copy-pool slot is free");
        assert!(el.executor.udp_send_ready_waiters[0].is_some());

        el.driver.send_copy_pool.release(held.pop().unwrap());
        el.driver.capacity_released = true;
        el.wake_capacity_if_released();
        assert!(
            el.executor.udp_send_ready_waiters[0].is_none(),
            "a pool release wakes the send_ready waiter"
        );

        let polled = {
            let mut ds = DriverState {
                driver: NonNull::from(&mut el.driver),
                executor: NonNull::from(&mut el.executor),
            };
            let _guard = unsafe { set_driver_state_guarded(&mut ds) };
            fut.as_mut().poll(&mut cx)
        };
        assert!(polled.is_ready(), "a pool slot is now free");

        for s in held {
            el.driver.send_copy_pool.release(s);
        }
    }

    /// On `UringBackend`, `nvme_read` and `nvme_write` push `Op::UringCmd80`
    /// with `buf_index: Some(id)` when the buffer names a registered region,
    /// `buf_index: None` when unregistered, and reject a buffer outside the
    /// named region with `InvalidInput` without taking a command slab slot.
    #[cfg(uring_engine_only)]
    #[test]
    fn nvme_command_from_registered_region_sets_fixed_index() {
        use crate::backend::uring::sqe;
        use crate::buffer::fixed::{MemoryRegion, RegionId};

        let backing: &'static mut crate::buf::AlignedBuf =
            Box::leak(Box::new(crate::buf::AlignedBuf::zeroed(8192, 4096)));
        let base = backing.as_mut_ptr();
        // SAFETY: `backing` is leaked and unmoved for the test's life.
        let region = unsafe { MemoryRegion::new(base, 8192) };
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(8)
            .send_pool(4, 4096)
            .no_fs()
            .nvme(crate::nvme::NvmeConfig::default())
            .registered_regions(vec![region])
            .max_registered_regions(4)
            .tick_timeout_us(0)
            .build()
            .expect("valid config");
        let (mut el, _wake) = test_loop(&config);

        let path = std::env::temp_dir().join(format!(
            "ringline_portable_nvme_fixed_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, [0u8; 4096]).expect("write temp file");
        let device = el
            .driver
            .make_ctx()
            .open_nvme_device(path.to_str().unwrap(), 1)
            .expect("open_nvme_device");
        let _ = std::fs::remove_file(&path);

        let rid = RegionId(0);
        let cases: [(bool, RegionId, Option<u16>); 4] = [
            (false, rid, Some(0)),
            (true, rid, Some(0)),
            (false, RegionId::UNREGISTERED, None),
            (true, RegionId::UNREGISTERED, None),
        ];
        for (write, region, want) in cases {
            el.driver.backend.clear_last_pushed_op();
            let key = el.executor.begin_disk_io(0);
            let mut ctx = el.driver.make_ctx();
            // SAFETY: `base..base + 8192` is the leaked region.
            let submitted = unsafe {
                if write {
                    ctx.nvme_write(device, 0, 1, base as u64, 4096, region, key)
                } else {
                    ctx.nvme_read(device, 0, 1, base as u64, 4096, region, key)
                }
            };
            submitted.expect("submit NVMe command");
            match el.driver.backend.last_pushed_op() {
                Some(sqe::Op::UringCmd80 { buf_index, .. }) => assert_eq!(
                    buf_index, want,
                    "write {write}, region {region:?}: buf_index"
                ),
                other => panic!("expected sqe::Op::UringCmd80, got {other:?}"),
            }
            // Wait for the kernel completion on the regular file.
            let deadline = Instant::now() + Duration::from_secs(5);
            while el.executor.poll_disk_io(key, 0).is_none() {
                assert!(Instant::now() < deadline, "timed out waiting for NVMe CQE");
                el.wait_for_io(Some(Duration::from_millis(50)))
                    .expect("wait_for_io");
            }
        }

        // Buffer outside the named region is refused before taking a slab slot.
        let outside = crate::buf::AlignedBuf::zeroed(4096, 4096);
        for write in [false, true] {
            el.driver.backend.clear_last_pushed_op();
            let key = el.executor.begin_disk_io(0);
            let mut ctx = el.driver.make_ctx();
            // SAFETY: refused before anything is pushed.
            let refused = unsafe {
                if write {
                    ctx.nvme_write(device, 0, 1, outside.as_ptr() as u64, 4096, rid, key)
                } else {
                    ctx.nvme_read(device, 0, 1, outside.as_ptr() as u64, 4096, rid, key)
                }
            }
            .expect_err("buffer outside region must fail");
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "write {write}");
            assert!(
                el.driver.backend.last_pushed_op().is_none(),
                "write {write}: nothing pushed"
            );
            assert!(
                !el.driver.nvme_cmd_slab.as_ref().unwrap().has_in_flight(),
                "write {write}: no command slot taken"
            );
            el.executor.abandon_disk_io(key);
        }

        el.driver
            .make_ctx()
            .close_nvme_device(device)
            .expect("close_nvme_device");
        let deadline = Instant::now() + Duration::from_secs(5);
        while el
            .driver
            .nvme_devices
            .as_ref()
            .unwrap()
            .get(device.index)
            .is_some()
        {
            assert!(Instant::now() < deadline, "timed out waiting for close");
            el.wait_for_io(Some(Duration::from_millis(50)))
                .expect("wait_for_io");
        }
    }

    /// A positive NVMe CQE result (device status word) travels through
    /// `complete_nvme` and decodes to an `io::Error` carrying `NvmeStatus`.
    #[cfg(uring_engine_only)]
    #[test]
    fn nvme_positive_cqe_result_completes_as_nvme_status() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(8)
            .send_pool(4, 4096)
            .no_fs()
            .nvme(crate::nvme::NvmeConfig::default())
            .tick_timeout_us(0)
            .build()
            .expect("valid config");
        let (mut el, _wake) = test_loop(&config);

        let key = el.executor.begin_disk_io(0);
        let slab = el.driver.nvme_cmd_slab.as_mut().expect("NVMe configured");
        let slab_idx = slab.allocate(0, key).expect("slab slot");
        let payload = (1u32 << 16) | u32::from(slab_idx);
        let ud = encode_user_data(UD_NVME, 0, payload);
        slab.set_user_data(slab_idx, ud);

        el.complete_nvme(ud, payload, 0x281);

        assert!(
            !el.driver.nvme_cmd_slab.as_ref().unwrap().has_in_flight(),
            "slab slot released"
        );
        let (encoded, _) = el
            .executor
            .poll_disk_io(key, 0)
            .expect("disk I/O result delivered");
        let err = crate::runtime::io::disk_io_error(true, encoded);
        assert_eq!(err.kind(), io::ErrorKind::Other);
        let status = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<crate::NvmeStatus>())
            .copied()
            .expect("inner error is NvmeStatus");
        assert_eq!(status.word(), 0x281);
        assert_eq!(status.code_type(), 2);
        assert_eq!(status.code(), 0x81);
    }

    // ── Send-error recv drain & plaintext recv error preservation ────

    /// Whether `conn_index`'s close has been requested.
    fn cs_closing(el: &AsyncEventLoop<NoopHandler>, conn_index: u32) -> bool {
        el.driver.pending_closes.contains(&conn_index)
            || el
                .driver
                .connections
                .get(conn_index)
                .is_some_and(|c| c.close_requested())
    }

    /// A failed send's connection has its write half shut, so later sends
    /// fail, but its read half stays open, no error is recorded, and no close
    /// is requested until the reading ends.
    fn assert_abort_draining(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) {
        let idx = conn_index as usize;
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert_eq!(
            cs.write,
            crate::connection::WriteHalf::Shutdown,
            "later sends fail"
        );
        assert!(!cs.close_requested(), "the close waits for the reading");
        assert_eq!(
            cs.read,
            ReadHalf::Open,
            "the read half waits for the receive"
        );
        assert!(
            !cs.recv_finished(),
            "a reader parks while the abort drain runs"
        );
        assert!(matches!(
            el.driver.backend_conns[idx].arm,
            RecvArm::Recv { .. } | RecvArm::Hangup
        ));
        assert!(el.driver.abort_drain_pending(conn_index));
        assert!(
            el.executor.recv_errors[idx].is_none(),
            "the error waits for the receive"
        );
        el.drain_pending_closes();
        assert!(
            el.driver.connections.get(conn_index).is_some(),
            "the slot stays occupied while draining"
        );
    }

    /// The same for a connection a `forward_to_conn` reads: the bytes the
    /// abort drain read go to the sink before the forward settles, and the
    /// forward counts them.
    #[test]
    fn a_send_error_forwards_the_bytes_queued_in_the_socket_first() {
        use std::io::{Read, Write};
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, mut client) = attach_backend_conn(&mut el.driver);
        let (sink, mut sink_client) = attach_backend_conn(&mut el.driver);
        let generation = el.driver.connections.generation(source);
        el.driver.forward_conn[source as usize] =
            Some(crate::backend::portable::driver::MioForwardState {
                sink_index: sink,
                sink_generation: el.driver.connections.generation(sink),
                len: 1 << 20,
                taken: 0,
            });
        el.driver.forward_feeder[sink as usize] = Some(source);
        client.write_all(b"ping").expect("client write");
        wait_for_bytes(&el, source, 4);

        el.fail_connection_on_send_error(source, io::Error::from_raw_os_error(libc::ECONNRESET));
        assert_abort_draining(&mut el, source);
        pump_until(&mut el, |el| !el.driver.abort_drain_pending(source));

        assert!(
            el.driver.accumulators.data(source).is_empty(),
            "the drained bytes went to the sink"
        );
        assert!(el.driver.forward_conn[source as usize].is_none());
        assert!(
            matches!(
                el.driver.forward_done[source as usize],
                Some((g, crate::backend::portable::driver::ForwardDone::SourceClosed, _))
                    if g == generation
            ),
            "the forward settles with the drained bytes counted"
        );
        assert!(el.executor.take_recv_error(source, generation).is_some());

        sink_client
            .set_read_timeout(Some(Duration::from_millis(10)))
            .unwrap();
        let mut got = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while got.len() < 4 {
            assert!(Instant::now() < deadline, "the sink's peer got {got:?}");
            el.wait_for_io(Some(Duration::from_millis(10)))
                .expect("wait_for_io");
            let mut buf = [0u8; 16];
            if let Ok(n) = sink_client.read(&mut buf) {
                got.extend_from_slice(&buf[..n]);
            }
        }
        assert_eq!(got, b"ping");
    }

    /// A failed send on a connection whose accumulator is full of bytes no
    /// task has read cannot read the socket (`begin_abort_drain` finds no
    /// room). The read half ends with the send's error at once, the write
    /// half shuts, and the connection stays open for its task.
    #[test]
    fn a_send_error_with_no_room_to_read_keeps_the_unread_bytes() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .recv_accumulator_max(6)
            .no_fs()
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_backend_conn(&mut el.driver);
        let generation = el.driver.connections.generation(conn_index);
        assert!(el.driver.accumulators.append(conn_index, b"unread"));

        el.fail_connection_on_send_error(
            conn_index,
            io::Error::from_raw_os_error(libc::ECONNRESET),
        );

        assert!(
            !el.driver.abort_drain_pending(conn_index),
            "precondition: no reading starts"
        );
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert!(!cs.close_requested(), "the bytes are unread");
        assert_eq!(cs.read, ReadHalf::Error);
        assert_eq!(cs.write, crate::connection::WriteHalf::Shutdown);
        assert_eq!(el.driver.accumulators.data(conn_index), b"unread");
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed the send's error");
        assert_eq!(err.raw_os_error(), Some(libc::ECONNRESET));
    }

    /// A connection with a forward running from it closes when a send on it
    /// fails, though it holds bytes no task has read: the forward takes them
    /// and settles. Whether the read half was still open (and the socket
    /// could not be read: the accumulator is full) or ended with the peer's
    /// FIN.
    #[test]
    fn a_send_error_closes_a_connection_a_forward_reads() {
        for read in [ReadHalf::Open, ReadHalf::Eof { truncated: false }] {
            let config = ConfigBuilder::new()
                .workers(1)
                .pin_to_core(false)
                .max_connections(16)
                .send_pool(4, 64)
                .recv_accumulator_max(6)
                .no_fs()
                .build()
                .expect("valid test config");
            let (mut el, _wake) = test_loop(&config);
            let (source, _client) = attach_backend_conn(&mut el.driver);
            let (sink, _sink_client) = attach_backend_conn(&mut el.driver);
            assert!(el.driver.accumulators.append(source, b"unread"));
            el.driver.connections.get_mut(source).unwrap().read = read;
            el.driver.forward_conn[source as usize] =
                Some(crate::backend::portable::driver::MioForwardState {
                    sink_index: sink,
                    sink_generation: el.driver.connections.generation(sink),
                    len: 1 << 20,
                    taken: 0,
                });
            el.driver.forward_feeder[sink as usize] = Some(source);

            el.fail_connection_on_send_error(
                source,
                io::Error::from_raw_os_error(libc::ECONNRESET),
            );

            assert!(
                !el.driver.abort_drain_pending(source),
                "{read:?}: precondition: no reading starts"
            );
            let cs = el.driver.connections.get(source).unwrap();
            assert!(cs.close_requested(), "{read:?}: the connection closes");
            assert!(!cs.failed_after_eof, "{read:?}");
        }
    }

    /// While the socket is read after a failed send, a second send error
    /// changes nothing: the reader gets the first one. The connection
    /// reports itself dead (`is_alive`), and a `writable` gate fails with
    /// the first error, not the shut write half's `EPIPE`.
    #[test]
    fn during_the_abort_drain_the_first_send_error_is_the_connections() {
        use std::io::Write;
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        let generation = el.driver.connections.generation(conn_index);
        client.write_all(b"ping").expect("client write");
        wait_for_bytes(&el, conn_index, 4);
        el.fail_connection_on_send_error(
            conn_index,
            io::Error::from_raw_os_error(libc::ECONNRESET),
        );
        assert_abort_draining(&mut el, conn_index);

        let ctx = ConnCtx::new(conn_index, generation);
        assert!(
            !in_poll(&mut el, || ctx.is_alive()),
            "dead from the failed send on"
        );
        let mut gate = Box::pin(in_poll(&mut el, || ctx.writable()));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match in_poll(&mut el, || gate.as_mut().poll(&mut cx)) {
            std::task::Poll::Ready(Err(e)) => {
                assert_eq!(e.raw_os_error(), Some(libc::ECONNRESET), "{e}")
            }
            other => panic!("the gate did not fail with the send's error: {other:?}"),
        }
        in_poll(&mut el, || drop(gate));

        el.fail_connection_on_send_error(conn_index, io::Error::from_raw_os_error(libc::EPIPE));
        pump_until(&mut el, |el| !el.driver.abort_drain_pending(conn_index));

        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed an error");
        assert_eq!(err.raw_os_error(), Some(libc::ECONNRESET), "the first one");
    }

    /// A close the task requests while the socket is read after a failed
    /// send, with bytes unread, is not lost: the connection closes when the
    /// reading ends, though it holds bytes no task has read.
    #[test]
    fn a_close_during_the_abort_drain_goes_ahead_after_it() {
        use std::io::Write;
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        let generation = el.driver.connections.generation(conn_index);
        client.write_all(b"ping").expect("client write");
        wait_for_bytes(&el, conn_index, 4);
        el.fail_connection_on_send_error(
            conn_index,
            io::Error::from_raw_os_error(libc::ECONNRESET),
        );
        assert_abort_draining(&mut el, conn_index);

        in_poll(&mut el, || ConnCtx::new(conn_index, generation).close());
        assert!(
            el.driver.abort_drain_pending(conn_index),
            "the close waits for the reading"
        );
        pump_until(&mut el, |el| !el.driver.abort_drain_pending(conn_index));

        assert_eq!(el.driver.accumulators.data(conn_index), b"ping");
        assert!(cs_closing(&el, conn_index), "the task's close goes ahead");
        let deadline = Instant::now() + Duration::from_secs(5);
        while el.driver.connections.generation(conn_index) == generation
            && el.driver.connections.get(conn_index).is_some()
        {
            assert!(Instant::now() < deadline, "the close never finished");
            el.wait_for_io(Some(Duration::from_millis(10)))
                .expect("wait_for_io");
            el.drain_pending_closes();
        }
    }

    /// A `shutdown_write` while the socket is read after a failed send, with
    /// bytes unread, changes nothing: the write half is already shut, and
    /// the connection stays open for its task when the reading ends.
    #[test]
    fn a_shutdown_write_during_the_abort_drain_keeps_the_connection_open() {
        use std::io::Write;
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        let generation = el.driver.connections.generation(conn_index);
        client.write_all(b"ping").expect("client write");
        wait_for_bytes(&el, conn_index, 4);
        el.fail_connection_on_send_error(
            conn_index,
            io::Error::from_raw_os_error(libc::ECONNRESET),
        );
        assert_abort_draining(&mut el, conn_index);

        in_poll(&mut el, || {
            ConnCtx::new(conn_index, generation).shutdown_write()
        });
        pump_until(&mut el, |el| !el.driver.abort_drain_pending(conn_index));

        assert_eq!(el.driver.accumulators.data(conn_index), b"ping");
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert_eq!(cs.write, crate::connection::WriteHalf::Shutdown);
        assert!(!cs_closing(&el, conn_index), "the bytes are unread");
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed the send's error");
        assert_eq!(err.raw_os_error(), Some(libc::ECONNRESET));
    }

    /// Bytes the peer sent before it reset, still queued in the socket when
    /// a send fails, reach the reader before the send's error.
    #[test]
    fn a_send_error_delivers_the_bytes_queued_in_the_socket_first() {
        use std::io::Write;
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        let generation = el.driver.connections.generation(conn_index);
        client.write_all(b"ping").expect("client write");
        wait_for_bytes(&el, conn_index, 4);

        el.fail_connection_on_send_error(
            conn_index,
            io::Error::from_raw_os_error(libc::ECONNRESET),
        );
        assert_abort_draining(&mut el, conn_index);

        pump_until(&mut el, |el| !el.driver.abort_drain_pending(conn_index));

        assert_eq!(el.driver.accumulators.data(conn_index), b"ping");
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert_eq!(cs.read, ReadHalf::Error);
        assert!(!el.driver.abort_drain_pending(conn_index));
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed the send's error");
        assert_eq!(err.raw_os_error(), Some(libc::ECONNRESET));
        assert!(
            !cs_closing(&el, conn_index),
            "the connection stays open while the bytes are unread"
        );
        assert_eq!(
            el.driver.connections.get(conn_index).unwrap().write,
            crate::connection::WriteHalf::Shutdown
        );
    }

    /// A send that fails leaves no gap in the stream, here with `ENOBUFS`,
    /// which a zero-copy send can return: the send queued behind it fails
    /// without reaching the socket, and a later send is refused at once with
    /// `EPIPE`, while the connection stays open for the bytes its task has
    /// not read. The peer receives only the bytes of the failed send, which
    /// the backend wrote before the test replaced its completion's result.
    #[test]
    fn a_send_error_leaves_no_gap_in_the_stream() {
        use std::io::{Read, Write};
        // Small rings: on `UringBackend` a default-sized ring's setup can
        // fail with `ENOMEM` on a host short of memory (#1091).
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .sq_entries(64)
            .cq_entries(256)
            .max_connections(16)
            .send_pool(4, 64)
            .no_fs()
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        let generation = el.driver.connections.generation(conn_index);
        client.write_all(b"ping").expect("client write");
        wait_for_bytes(&el, conn_index, 4);
        let ctx = ConnCtx::new(conn_index, generation);
        let mut failed = in_poll(&mut el, || ctx.send(b"failed")).expect("queued");
        el.driver.submit_dirty_sends();
        let mut behind = in_poll(&mut el, || ctx.send(b"behind")).expect("queued");
        el.driver.submit_dirty_sends();

        let mut completion = None;
        for _ in 0..50 {
            let mut out = Vec::new();
            el.driver
                .backend
                .wait(&mut out, Some(Duration::from_millis(10)))
                .expect("wait");
            for c in out {
                if completion.is_none() && decode_user_data(c.user_data).0 == UD_SEND {
                    completion = Some(c);
                } else {
                    el.handle_completion(c);
                }
            }
            if completion.is_some() {
                break;
            }
        }
        let mut completion = completion.expect("the send completed");
        completion.result = -libc::ENOBUFS;
        el.handle_completion(completion);
        pump_until(&mut el, |el| !el.driver.abort_drain_pending(conn_index));
        el.deliver_settled_sends();

        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        for (name, send, errno) in [
            ("failed", &mut failed, Some(libc::ENOBUFS)),
            ("behind", &mut behind, Some(libc::ENOBUFS)),
        ] {
            match in_poll(&mut el, || std::pin::Pin::new(&mut *send).poll(&mut cx)) {
                std::task::Poll::Ready(Err(e)) => {
                    assert_eq!(e.raw_os_error(), errno, "{name}: {e}")
                }
                other => panic!("{name}: {other:?}"),
            }
        }
        let late = in_poll(&mut el, || ctx.send(b"late"));
        assert_eq!(
            late.err().and_then(|e| e.raw_os_error()),
            Some(libc::EPIPE),
            "a later send fails at once"
        );
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert_eq!(cs.write, crate::connection::WriteHalf::Shutdown);
        assert!(!cs_closing(&el, conn_index), "the bytes are unread");
        assert_eq!(el.driver.accumulators.data(conn_index), b"ping");

        for _ in 0..10 {
            el.driver.submit_dirty_sends();
            el.wait_for_io(Some(Duration::from_millis(10)))
                .expect("wait_for_io");
        }
        client
            .set_read_timeout(Some(Duration::from_millis(200)))
            .expect("read timeout");
        let mut got = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            match client.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::TimedOut => break,
                Err(e) => panic!("client read: {e}"),
            }
        }
        assert_eq!(got, b"failed", "nothing follows the failed send");
    }

    /// A receive that returns bytes is followed by another non-blocking
    /// receive until one finds the socket empty (`-EAGAIN`), delivering every
    /// queued chunk before the send's error.
    #[test]
    fn a_send_error_reads_the_socket_until_a_receive_finds_it_empty() {
        use std::io::Write;
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .recv_direct_region(2)
            .no_fs()
            .build()
            .expect("valid config");
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        let generation = el.driver.connections.generation(conn_index);
        client.write_all(b"abcd").expect("client write");
        wait_for_bytes(&el, conn_index, 4);

        el.fail_connection_on_send_error(
            conn_index,
            io::Error::from_raw_os_error(libc::ECONNRESET),
        );
        assert_abort_draining(&mut el, conn_index);

        let mut drained_steps = 0usize;
        let mut done = Vec::new();
        while el.driver.abort_drain_pending(conn_index) {
            done.clear();
            el.driver
                .backend
                .wait(&mut done, Some(Duration::from_millis(50)))
                .expect("wait");
            for c in done.drain(..) {
                let (tag, ci, _) = decode_user_data(c.user_data);
                if tag == UD_RECV && ci == conn_index {
                    drained_steps += 1;
                }
                el.handle_completion(c);
            }
            assert!(drained_steps < 32, "the reading did not end");
        }

        // With a 2-byte direct region and 4 bytes queued, at least three
        // receives run: 2 bytes, 2 bytes, then `-EAGAIN`.
        assert!(
            drained_steps >= 3,
            "expected multiple non-blocking receives, saw {drained_steps}"
        );
        assert_eq!(el.driver.accumulators.data(conn_index), b"abcd");
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed the send's error");
        assert_eq!(err.raw_os_error(), Some(libc::ECONNRESET));
    }

    /// A receive in flight when the send fails is cancelled, since it may
    /// wait for bytes that never come. Bytes queued for or read by it reach
    /// the reader before the send's error.
    #[test]
    fn a_send_error_cancels_the_receive_in_flight_and_keeps_its_bytes() {
        use std::io::Write;
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        let generation = el.driver.connections.generation(conn_index);
        assert!(el.driver.arm_recv(conn_index, None).is_none());
        assert!(matches!(
            el.driver.backend_conns[conn_index as usize].arm,
            RecvArm::Recv { .. }
        ));
        // Push the receive into the backend while the socket is still empty.
        let mut done = Vec::new();
        el.driver
            .backend
            .wait(&mut done, Some(Duration::ZERO))
            .expect("wait");
        for c in done.drain(..) {
            el.handle_completion(c);
        }
        client.write_all(b"ping").expect("client write");
        wait_for_bytes(&el, conn_index, 4);

        el.fail_connection_on_send_error(
            conn_index,
            io::Error::from_raw_os_error(libc::ECONNRESET),
        );
        assert_abort_draining(&mut el, conn_index);
        assert!(
            !el.driver.abort_drains[conn_index as usize]
                .as_ref()
                .unwrap()
                .dontwait_armed,
            "the in-flight receive was cancelled rather than arming a second receive"
        );

        pump_until(&mut el, |el| !el.driver.abort_drain_pending(conn_index));

        assert_eq!(el.driver.accumulators.data(conn_index), b"ping");
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed the send's error");
        assert_eq!(err.raw_os_error(), Some(libc::ECONNRESET));
    }

    /// A receive the cancel ended before it read is followed by one
    /// non-blocking receive (`Op::RecvDontWait`), for bytes that arrived with
    /// the reset. When the socket is empty, that receive completes with
    /// `-EAGAIN` without waiting and ends the read half.
    #[test]
    fn a_cancelled_receive_is_followed_by_one_receive_that_does_not_wait() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_backend_conn(&mut el.driver);
        let generation = el.driver.connections.generation(conn_index);
        assert!(el.driver.arm_recv(conn_index, None).is_none());
        let mut done = Vec::new();
        el.driver
            .backend
            .wait(&mut done, Some(Duration::ZERO))
            .expect("wait");
        for c in done.drain(..) {
            el.handle_completion(c);
        }

        el.fail_connection_on_send_error(conn_index, io::Error::from_raw_os_error(libc::EPIPE));
        assert_abort_draining(&mut el, conn_index);
        assert!(
            !el.driver.abort_drains[conn_index as usize]
                .as_ref()
                .unwrap()
                .dontwait_armed
        );

        let mut recv_completions = 0usize;
        let mut saw_dontwait_armed = false;
        while el.driver.abort_drain_pending(conn_index) {
            done.clear();
            el.driver
                .backend
                .wait(&mut done, Some(Duration::from_millis(50)))
                .expect("wait");
            for c in done.drain(..) {
                let (tag, ci, _) = decode_user_data(c.user_data);
                if tag == UD_RECV && ci == conn_index {
                    recv_completions += 1;
                }
                el.handle_completion(c);
                if el.driver.abort_drains[conn_index as usize]
                    .as_ref()
                    .is_some_and(|d| d.dontwait_armed)
                {
                    saw_dontwait_armed = true;
                }
            }
            assert!(recv_completions < 10, "the reading did not end");
        }

        assert!(
            saw_dontwait_armed,
            "the cancelled receive was followed by a non-blocking receive"
        );
        assert_eq!(
            recv_completions, 2,
            "the cancelled receive plus one non-blocking receive"
        );
        assert!(
            el.driver.pending_closes.contains(&conn_index),
            "with nothing read, the close goes ahead"
        );
        assert_eq!(
            el.driver.backend_conns[conn_index as usize].arm,
            RecvArm::Idle,
            "no third receive"
        );
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed the send's error");
        assert_eq!(err.raw_os_error(), Some(libc::EPIPE));
    }

    /// A peer that is still sending fills every receive; the reading ends
    /// once the budget (`ABORT_DRAIN_BUDGET` at the abort) has been read, and
    /// the close goes ahead.
    #[test]
    fn a_send_error_reads_at_most_the_budget() {
        use std::io::Write;
        let region = 4096usize;
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .recv_direct_region(region)
            .recv_accumulator_max(64 << 20)
            .no_fs()
            .build()
            .expect("valid config");
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        let generation = el.driver.connections.generation(conn_index);
        let queued = vec![0x5au8; 96 * 1024];
        client.write_all(&queued).expect("client write");
        wait_for_bytes(&el, conn_index, queued.len());

        el.fail_connection_on_send_error(conn_index, io::Error::from_raw_os_error(libc::EPIPE));
        let drain = el.driver.abort_drains[conn_index as usize]
            .as_mut()
            .expect("abort drain active");
        assert_eq!(
            drain.remaining,
            crate::backend::portable::driver::ABORT_DRAIN_BUDGET
        );
        // Cap the budget below the bytes already queued in the socket so the
        // drain stops on the budget rather than on `-EAGAIN`.
        let budget = region * 2;
        drain.remaining = budget;

        let mut largest = 0usize;
        let mut receives = 0usize;
        let mut done = Vec::new();
        while el.driver.abort_drain_pending(conn_index) {
            if let RecvArm::Recv { slot } = el.driver.backend_conns[conn_index as usize].arm
                && let Some(inflight) = el.driver.recv_slots[slot as usize].as_ref()
            {
                let acc = inflight.buf.accumulator();
                largest = largest.max(acc.capacity() - acc.len());
            }
            done.clear();
            el.driver
                .backend
                .wait(&mut done, Some(Duration::from_millis(50)))
                .expect("wait");
            for c in done.drain(..) {
                let (tag, ci, _) = decode_user_data(c.user_data);
                if tag == UD_RECV && ci == conn_index {
                    receives += 1;
                }
                el.handle_completion(c);
            }
            assert!(receives < 1_000, "the reading did not end");
        }

        let read = el.driver.accumulators.data(conn_index).len();
        assert!(read >= budget, "read {read} of a {budget} budget");
        assert!(
            read < budget + largest,
            "read {read}: the receive that crossed the {budget} budget was not the last (largest {largest})"
        );
        assert!(
            read < queued.len(),
            "stopped at the budget while bytes remained queued ({read} < {})",
            queued.len()
        );
        assert_eq!(
            el.driver.backend_conns[conn_index as usize].arm,
            RecvArm::Idle,
            "nothing more is armed"
        );
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed the send's error");
        assert_eq!(err.raw_os_error(), Some(libc::EPIPE));
        assert!(
            !cs_closing(&el, conn_index),
            "the connection stays open while the bytes are unread"
        );
    }

    /// An abort during the reading ends it: the drain receive that completes
    /// afterwards is stale, arms nothing and records nothing over the abort's
    /// error.
    #[test]
    fn an_abort_during_the_reading_ends_it() {
        use std::io::Write;
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        let generation = el.driver.connections.generation(conn_index);
        client.write_all(b"ping").expect("client write");
        wait_for_bytes(&el, conn_index, 4);

        el.fail_connection_on_send_error(
            conn_index,
            io::Error::from_raw_os_error(libc::ECONNRESET),
        );
        assert_abort_draining(&mut el, conn_index);

        el.driver.abort(conn_index);
        assert!(!el.driver.abort_drain_pending(conn_index));
        assert!(el.driver.abort_drains[conn_index as usize].is_none());

        let mut done = Vec::new();
        el.driver
            .backend
            .wait(&mut done, Some(Duration::from_millis(50)))
            .expect("wait");
        for c in done.drain(..) {
            el.handle_completion(c);
        }

        assert_eq!(
            el.driver.backend_conns[conn_index as usize].arm,
            RecvArm::Idle,
            "no receive follows the abort"
        );
        assert!(
            el.executor
                .take_recv_error(conn_index, generation)
                .is_none(),
            "the send's error is not recorded over the abort"
        );
    }

    /// A connection whose read half has finished has nothing queued to read:
    /// the send's error ends it at once.
    #[test]
    fn a_send_error_after_the_peer_fin_aborts_at_once() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_backend_conn(&mut el.driver);
        let generation = el.driver.connections.generation(conn_index);
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .note_eof(false);

        el.fail_connection_on_send_error(conn_index, io::Error::from_raw_os_error(libc::EPIPE));

        assert_eq!(
            el.driver.backend_conns[conn_index as usize].arm,
            RecvArm::Idle,
            "nothing is armed"
        );
        assert!(!el.driver.abort_drain_pending(conn_index));
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed the send's error");
        assert_eq!(err.raw_os_error(), Some(libc::EPIPE));
    }

    /// A send error after a requested close is not a failure of the
    /// connection: the read half stays as the requested close left it, and no
    /// error is recorded for the reader.
    #[test]
    fn a_send_error_after_a_requested_close_does_not_mark_the_read_as_an_error() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_backend_conn(&mut el.driver);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.close_connection(conn_index);

        el.fail_connection_on_send_error(conn_index, io::Error::from_raw_os_error(libc::ECANCELED));

        let cs = el
            .driver
            .connections
            .get(conn_index)
            .expect("the slot stays occupied until the close finalizes");
        assert_eq!(
            cs.read,
            ReadHalf::Open,
            "a requested close is not a read failure"
        );
        assert!(!el.driver.abort_drain_pending(conn_index));
        assert!(
            el.executor
                .take_recv_error(conn_index, generation)
                .is_none(),
            "nothing is recorded for the reader"
        );
    }

    /// An idle plaintext connection with a `Hangup` in flight cancels it on a
    /// send error, drains queued bytes without waiting, and delivers the send
    /// error afterwards.
    #[test]
    fn a_send_error_cancels_the_hangup_in_flight_and_drains_bytes() {
        use std::io::Write;
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, mut client) = attach_backend_conn(&mut el.driver);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.queue_recv_idle(conn_index);
        el.driver.arm_hangups();
        assert_eq!(
            el.driver.backend_conns[conn_index as usize].arm,
            RecvArm::Hangup
        );
        client.write_all(b"ping").expect("client write");
        wait_for_bytes(&el, conn_index, 4);

        el.fail_connection_on_send_error(
            conn_index,
            io::Error::from_raw_os_error(libc::ECONNRESET),
        );
        assert_abort_draining(&mut el, conn_index);

        pump_until(&mut el, |el| !el.driver.abort_drain_pending(conn_index));

        assert_eq!(el.driver.accumulators.data(conn_index), b"ping");
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed the send's error");
        assert_eq!(err.raw_os_error(), Some(libc::ECONNRESET));
    }

    /// A plaintext receive error while unread bytes remain in the accumulator
    /// ends the read half with the error without closing the connection, so
    /// the reader sees the buffered bytes first and then the error.
    #[test]
    fn a_plaintext_recv_error_preserves_unread_buffered_bytes() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_backend_conn(&mut el.driver);
        let generation = el.driver.connections.generation(conn_index);
        assert!(el.driver.accumulators.append(conn_index, b"buffered"));

        el.fail_read(conn_index, libc::ECONNRESET);

        let cs = el
            .driver
            .connections
            .get(conn_index)
            .expect("connection stays open while bytes remain buffered");
        assert_eq!(cs.read, ReadHalf::Error);
        assert!(!cs.close_requested());
        assert!(!el.driver.pending_closes.contains(&conn_index));
        assert_eq!(el.driver.accumulators.data(conn_index), b"buffered");
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed the receive error");
        assert_eq!(err.raw_os_error(), Some(libc::ECONNRESET));
    }

    /// A forward started on an established plaintext connection after
    /// `fail_read` ended its read half with unread bytes buffered forwards
    /// those bytes and settles immediately with the receive error rather than
    /// parking with no receive armed.
    #[test]
    fn a_forward_after_a_plaintext_recv_error_with_buffered_bytes_settles_with_the_error() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (source, _src_client) = attach_backend_conn(&mut el.driver);
        let (sink, _sink_client) = attach_backend_conn(&mut el.driver);
        let src_gen = el.driver.connections.generation(source);
        let sink_gen = el.driver.connections.generation(sink);
        assert!(el.driver.accumulators.append(source, b"hello"));

        el.fail_read(source, libc::ECONNRESET);

        let mut fut = in_poll(&mut el, || {
            ConnCtx::new(source, src_gen).forward_to(sink, sink_gen, 100)
        });
        match poll_forward_to_end(&mut el, &mut fut) {
            Err(e) => {
                assert_eq!(e.forwarded(), 5);
                assert_eq!(e.error().raw_os_error(), Some(libc::ECONNRESET));
            }
            other => panic!("expected Err(ECONNRESET) after 5 bytes, got {other:?}"),
        }
    }

    /// Place a connecting outbound socket in `el` with an in-flight
    /// `InFlightConnect` (not yet submitted to the backend), returning
    /// `(conn_index, generation, connect_slot)`.
    fn setup_connecting_slot(
        el: &mut AsyncEventLoop<NoopHandler>,
        fd: std::os::fd::OwnedFd,
        storage: Box<libc::sockaddr_storage>,
        addr_len: u32,
        peer_addr: crate::connection::PeerAddr,
        timeout: Option<Duration>,
    ) -> (u32, u32, u32) {
        let conn_index = el
            .driver
            .connections
            .allocate_outbound()
            .expect("allocate outbound");
        let generation = el.driver.connections.generation(conn_index);
        let registered = el
            .driver
            .backend
            .register(fd, crate::backend::completion_backend::FdKind::Stream)
            .expect("register stream");
        let slot = match el.driver.connect_slots_free.pop() {
            Some(slot) => slot,
            None => {
                el.driver.connect_slots.push(None);
                (el.driver.connect_slots.len() - 1) as u32
            }
        };
        el.driver.connect_slots[slot as usize] =
            Some(crate::backend::portable::driver::InFlightConnect {
                conn_index,
                generation,
                addr: storage,
                addr_len,
            });
        let idx = conn_index as usize;
        el.driver.backend_conns[idx] = crate::backend::portable::driver::BackendConn {
            fd: Some(registered),
            send: SendSide::Connect { slot },
            ..crate::backend::portable::driver::BackendConn::default()
        };
        if let Some(cs) = el.driver.connections.get_mut(conn_index) {
            cs.peer_addr = Some(peer_addr);
        }
        el.executor.connect_waiters[idx] = true;
        if let Some(timeout) = timeout {
            let ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
            el.driver.make_ctx().arm_connect_timeout(conn_index, ms);
        }
        (conn_index, generation, slot)
    }

    fn setup_unix_connecting_slot(
        el: &mut AsyncEventLoop<NoopHandler>,
        addr: &crate::backend::UnixAddr,
        timeout: Option<Duration>,
    ) -> (u32, u32, u32, u32) {
        // SAFETY: plain data.
        let mut storage: Box<libc::sockaddr_storage> = Box::new(unsafe { std::mem::zeroed() });
        let addr_len = addr.to_sockaddr(&mut storage).expect("valid unix addr");
        let fd = crate::backend::portable::driver::connect_unix_socket().expect("unix socket");
        let (ci, generation, slot) =
            setup_connecting_slot(el, fd, storage, addr_len, addr.peer_addr(), timeout);
        (ci, generation, slot, addr_len)
    }

    fn connect_error_kind(
        el: &AsyncEventLoop<NoopHandler>,
        conn_index: u32,
    ) -> Option<io::ErrorKind> {
        match &el.executor.io_results[conn_index as usize] {
            Some(crate::runtime::IoResult::Connect(Err(e))) => Some(e.kind()),
            _ => None,
        }
    }

    /// Reap the backend completion for a Connect submitted on `(conn_index, slot)`
    /// so `connect_slots[slot]`'s boxed address stays alive until the backend is
    /// done with it.
    fn reap_connect_completion(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32, slot: u32) {
        let want = encode_user_data(UD_CONNECT, conn_index, slot);
        let mut completions = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            completions.clear();
            el.driver
                .backend
                .wait(&mut completions, Some(Duration::from_millis(50)))
                .expect("wait");
            if completions.iter().any(|c| c.user_data == want) {
                return;
            }
        }
        panic!("backend did not complete Connect for conn {conn_index} slot {slot}");
    }

    /// A Unix connect with a timeout that a full backlog refuses with EAGAIN
    /// is not resolved: it is scheduled for a resubmit that bounds the
    /// worker's wait, and once due `retry_connects` submits a Connect for the
    /// same slot and generation, with the address's length, for a path and
    /// (on Linux) for an abstract name. A second EAGAIN doubles the wait.
    #[test]
    fn a_unix_connect_with_a_timeout_retries_eagain() {
        use crate::backend::UnixAddr;
        let pid = std::process::id();
        let addrs: Vec<UnixAddr> = vec![
            UnixAddr::Path(std::path::PathBuf::from(format!(
                "/tmp/ringline-retry-unit-{pid}.sock"
            ))),
            #[cfg(target_os = "linux")]
            UnixAddr::Abstract(format!("ringline-retry-unit-{pid}\0abstract").into_bytes()),
        ];
        for addr in &addrs {
            unix_connect_with_a_timeout_retries_eagain(addr);
        }
    }

    /// `fire_deadlines` resubmits a Unix connect whose retry after a
    /// full-backlog EAGAIN has come.
    #[test]
    fn fire_deadlines_retries_a_due_connect() {
        let addr = crate::backend::UnixAddr::Path(std::path::PathBuf::from(format!(
            "/tmp/ringline-fire-retry-{}.sock",
            std::process::id()
        )));
        let mut config = test_config();
        config.tick_timeout_us = 0;
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _generation, slot, _len) =
            setup_unix_connecting_slot(&mut el, &addr, Some(Duration::from_secs(60)));
        let idx = conn_index as usize;
        el.complete_connect(conn_index, slot, -libc::EAGAIN);
        let due = el.driver.connect_retries[0].next_at.expect("scheduled");
        while Instant::now() < due {
            std::thread::sleep(due - Instant::now());
        }
        el.fire_deadlines();
        assert!(
            matches!(el.driver.backend_conns[idx].send, SendSide::Connect { .. }),
            "not resubmitted when due"
        );
    }

    fn unix_connect_with_a_timeout_retries_eagain(addr: &crate::backend::UnixAddr) {
        use crate::backend::portable::driver::CONNECT_RETRY_BACKOFF_MIN;
        let mut config = test_config();
        config.tick_timeout_us = 0;
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, generation, slot, expected_len) =
            setup_unix_connecting_slot(&mut el, addr, Some(Duration::from_secs(60)));
        let idx = conn_index as usize;

        let before = Instant::now();
        el.complete_connect(conn_index, slot, -libc::EAGAIN);
        assert!(el.executor.connect_waiters[idx]);
        assert!(el.executor.io_results[idx].is_none());
        let conn = el.driver.connections.get(conn_index).unwrap();
        assert!(matches!(conn.lifecycle, Lifecycle::Connecting));
        assert_eq!(el.driver.connect_retries.len(), 1);
        let due = el.driver.connect_retries[0].next_at.expect("scheduled");
        assert!(due >= before + CONNECT_RETRY_BACKOFF_MIN);
        assert!(
            el.driver.next_connect_retry().is_some_and(|d| d <= due),
            "the retry bounds the wait"
        );
        let poll_timeout = el.compute_poll_timeout().expect("retry wait bound");
        assert!(
            poll_timeout <= Duration::from_secs(1),
            "poll timeout must be bounded by the retry, not the 60s connect timeout: {poll_timeout:?}"
        );

        // Not yet due: nothing is resubmitted.
        el.retry_connects(before);
        assert_eq!(el.driver.backend_conns[idx].send, SendSide::Idle);
        assert_eq!(el.driver.connect_retries[0].next_at, Some(due));

        // Due: a Connect is resubmitted with the same conn_index, generation,
        // and address length.
        el.retry_connects(due);
        let retry_slot = match el.driver.backend_conns[idx].send {
            SendSide::Connect { slot } => slot,
            other => panic!("expected Connect in flight, got {other:?}"),
        };
        let in_flight = el.driver.connect_slots[retry_slot as usize]
            .as_ref()
            .expect("connect slot occupied");
        assert_eq!(in_flight.conn_index, conn_index);
        assert_eq!(in_flight.generation, generation);
        assert_eq!(
            in_flight.addr_len, expected_len,
            "{addr:?}: expected addr_len {expected_len}, got {}",
            in_flight.addr_len
        );
        assert!(el.driver.connect_retries[0].next_at.is_none());
        reap_connect_completion(&mut el, conn_index, retry_slot);

        // A second EAGAIN waits twice as long.
        let again = Instant::now();
        el.complete_connect(conn_index, retry_slot, -libc::EAGAIN);
        let due2 = el.driver.connect_retries[0].next_at.expect("scheduled");
        assert!(due2 >= again + 2 * CONNECT_RETRY_BACKOFF_MIN);

        // Resubmit once more, then succeed: resolves the connect and drops the
        // retry entry.
        el.retry_connects(due2);
        let final_slot = match el.driver.backend_conns[idx].send {
            SendSide::Connect { slot } => slot,
            other => panic!("expected Connect in flight, got {other:?}"),
        };
        reap_connect_completion(&mut el, conn_index, final_slot);
        el.complete_connect(conn_index, final_slot, 0);
        assert!(!el.executor.connect_waiters[idx]);
        assert!(matches!(
            el.executor.io_results[idx],
            Some(crate::runtime::IoResult::Connect(Ok(())))
        ));
        el.retry_connects(Instant::now());
        assert!(el.driver.connect_retries.is_empty());
    }

    /// The wait between retries doubles up to `CONNECT_RETRY_BACKOFF_MAX` and
    /// stays there.
    #[test]
    fn the_connect_retry_backoff_is_capped() {
        use crate::backend::portable::driver::CONNECT_RETRY_BACKOFF_MAX;
        let (mut el, _wake) = test_loop(&test_config());
        let now = Instant::now();
        let mut wait = Duration::ZERO;
        for _ in 0..12 {
            // SAFETY: plain data.
            let addr = Box::new(unsafe { std::mem::zeroed() });
            el.driver.schedule_connect_retry(0, 0, addr, 0, now);
            wait = el.driver.connect_retries[0].next_at.expect("scheduled") - now;
            assert!(wait <= CONNECT_RETRY_BACKOFF_MAX, "{wait:?}");
        }
        assert_eq!(wait, CONNECT_RETRY_BACKOFF_MAX);
    }

    /// Without a timeout, or on a TCP connect, EAGAIN resolves the connect
    /// with `WouldBlock` at once and schedules nothing.
    #[test]
    fn a_connect_eagain_resolves_would_block_without_a_timeout_or_on_tcp() {
        use crate::backend::UnixAddr;
        for (unix, timeout) in [(true, false), (false, true)] {
            let config = test_config();
            let (mut el, _wake) = test_loop(&config);
            let deadline = timeout.then_some(Duration::from_secs(60));
            let (conn_index, slot) = if unix {
                let addr = UnixAddr::Path(std::path::PathBuf::from("/tmp/ringline-eagain.sock"));
                let (ci, _gen, slot, _len) = setup_unix_connecting_slot(&mut el, &addr, deadline);
                (ci, slot)
            } else {
                let tcp_addr: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
                // SAFETY: plain data.
                let mut storage: Box<libc::sockaddr_storage> =
                    Box::new(unsafe { std::mem::zeroed() });
                let addr_len = crate::backend::socket_addr_to_sockaddr(tcp_addr, &mut storage);
                let fd = crate::backend::portable::driver::connect_socket(&tcp_addr, false)
                    .expect("tcp socket");
                let (ci, _gen, slot) = setup_connecting_slot(
                    &mut el,
                    fd,
                    storage,
                    addr_len,
                    crate::connection::PeerAddr::Tcp(tcp_addr),
                    deadline,
                );
                (ci, slot)
            };
            el.complete_connect(conn_index, slot, -libc::EAGAIN);
            assert_eq!(
                connect_error_kind(&el, conn_index),
                Some(io::ErrorKind::WouldBlock),
                "unix={unix} timeout={timeout}"
            );
            assert!(el.driver.connect_retries.is_empty());
        }
    }

    /// A retrying Unix connect whose deadline passes is not resubmitted;
    /// `fire_expired_timers` drops it from the retry list and resolves it
    /// `TimedOut`. One whose `ConnectFuture` was dropped closes its
    /// connection.
    #[test]
    fn a_retrying_unix_connect_stops_at_its_deadline_or_when_abandoned() {
        use crate::backend::UnixAddr;
        let addr = UnixAddr::Path(std::path::PathBuf::from("/tmp/ringline-retry-stop.sock"));

        // Past deadline: not resubmitted, then timed out cleanly.
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _gen, slot, _len) =
            setup_unix_connecting_slot(&mut el, &addr, Some(Duration::ZERO));
        el.complete_connect(conn_index, slot, -libc::EAGAIN);
        assert_eq!(el.driver.connect_retries.len(), 1);
        el.retry_connects(Instant::now() + Duration::from_secs(1));
        assert_eq!(
            el.driver.backend_conns[conn_index as usize].send,
            SendSide::Idle,
            "resubmitted past the deadline"
        );
        el.fire_expired_timers();
        assert!(el.driver.connect_retries.is_empty());
        assert_eq!(
            connect_error_kind(&el, conn_index),
            Some(io::ErrorKind::TimedOut)
        );

        // Abandoned (`ConnectFuture` dropped): closed and removed from retry list.
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _gen, slot, _len) =
            setup_unix_connecting_slot(&mut el, &addr, Some(Duration::from_secs(60)));
        el.complete_connect(conn_index, slot, -libc::EAGAIN);
        assert_eq!(el.driver.connect_retries.len(), 1);
        el.executor.connect_waiters[conn_index as usize] = false;
        el.retry_connects(Instant::now());
        assert!(el.driver.connect_retries.is_empty());
        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_none_or(|c| c.close_requested()),
            "an abandoned retrying connect is closed"
        );
    }

    /// Dropping the last half closes gracefully, with a close_notify on TLS. An
    /// unwinding handler passes `abrupt`, so the peer sees a truncated stream.
    #[test]
    fn the_last_half_sends_close_notify_unless_unwinding() {
        use crate::runtime::io::{Half, release_half};
        for abrupt in [false, true] {
            let config = test_config();
            let (mut el, _wake) = test_loop(&config);
            let (conn_index, _client) = attach_backend_conn_with(&mut el.driver, true);
            let generation = el.driver.connections.generation(conn_index);
            let _peer = install_handshaked_tls(&mut el, conn_index);
            el.driver.send_half_taken[conn_index as usize] = true;
            el.driver.recv_half_taken[conn_index as usize] = true;

            release_half(&mut el.driver, conn_index, generation, Half::Send, abrupt);
            assert!(
                !el.driver
                    .connections
                    .get(conn_index)
                    .unwrap()
                    .close_requested(),
                "a half is still alive"
            );
            release_half(&mut el.driver, conn_index, generation, Half::Recv, abrupt);

            assert!(
                el.driver
                    .connections
                    .get(conn_index)
                    .unwrap()
                    .close_requested(),
                "the last half closes"
            );
            assert_eq!(
                el.driver.sends_outstanding(conn_index as usize),
                !abrupt,
                "close_notify went out unless unwinding"
            );
            assert_eq!(
                el.driver.backend_conns[conn_index as usize].close_notify_queued, !abrupt,
                "close_notify_queued matches abruptness"
            );
        }
    }

    /// `DriverCtx::close`, the fatal-encrypt close, bounds a TLS drain and
    /// queues the close_notify immediately.
    #[test]
    fn ctx_close_arms_a_close_notify_deadline_on_tls() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_backend_conn_with(&mut el.driver, true);
        let generation = el.driver.connections.generation(conn_index);
        let _peer = install_handshaked_tls(&mut el, conn_index);

        el.driver
            .make_ctx()
            .close(crate::handler::ConnId::new(conn_index, generation));

        assert!(
            el.driver.send_queues[conn_index as usize]
                .close_notify_deadline
                .is_some()
        );
        assert!(
            el.driver.sends_outstanding(conn_index as usize),
            "the close_notify went out"
        );
        assert!(
            el.driver.backend_conns[conn_index as usize].close_notify_queued,
            "the alert is marked queued"
        );
    }

    /// `DriverCtx::close` after a write shutdown queues no close_notify: the
    /// FIN has been issued, and `queue_close_notify` applies the same rule to
    /// the application's close. The deadline is still armed.
    #[test]
    fn ctx_close_after_a_write_shutdown_queues_no_close_notify() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_backend_conn_with(&mut el.driver, true);
        let generation = el.driver.connections.generation(conn_index);
        let _peer = install_handshaked_tls(&mut el, conn_index);
        el.driver.connections.get_mut(conn_index).unwrap().write =
            crate::connection::WriteHalf::Shutdown;

        el.driver
            .make_ctx()
            .close(crate::handler::ConnId::new(conn_index, generation));

        let idx = conn_index as usize;
        let state = &el.driver.send_queues[idx];
        assert!(state.close_pending, "the close was requested");
        assert!(
            !el.driver.sends_outstanding(idx),
            "no alert was queued behind the FIN"
        );
        #[cfg(uring_engine_only)]
        assert!(state.sealed.is_none());
        assert!(
            state.close_notify_deadline.is_some(),
            "the drain is still bounded"
        );
        assert!(
            !el.driver.backend_conns[idx].close_notify_queued,
            "no alert is marked queued"
        );
        assert!(
            !el.driver
                .tls_table
                .as_ref()
                .unwrap()
                .close_notify_sent(conn_index),
            "no alert is recorded as sent"
        );
    }

    /// The application's close arms no deadline: a TLS drain takes as long as
    /// the peer takes, as a plaintext one does.
    #[test]
    fn graceful_close_arms_no_close_notify_deadline() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_backend_conn_with(&mut el.driver, true);
        let _peer = install_handshaked_tls(&mut el, conn_index);

        el.driver.close_connection_graceful(conn_index);

        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .close_requested(),
            "the close was requested"
        );
        assert!(
            el.driver.send_queues[conn_index as usize]
                .close_notify_deadline
                .is_none()
        );
        assert!(
            el.driver.sends_outstanding(conn_index as usize),
            "the close_notify went out"
        );
    }

    /// Take every free slot of the send pool and return them, so a test can
    /// make a close find the pool exhausted and then hand slots back.
    #[cfg(uring_engine_only)]
    fn exhaust_send_pool(el: &mut AsyncEventLoop<NoopHandler>) -> Vec<u16> {
        let mut held = Vec::new();
        while let Some((slot, _, _)) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"x")
        {
            held.push(slot);
        }
        assert_eq!(el.driver.send_copy_pool.free_count(), 0);
        held
    }

    /// A TLS close that finds the send pool exhausted keeps the close_notify
    /// and queues it once a slot is free, when the close drain next runs,
    /// instead of dropping it and committing the Close behind a bare FIN.
    #[cfg(uring_engine_only)]
    #[test]
    fn close_notify_waits_for_a_pool_slot_when_the_pool_is_exhausted_at_close() {
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_backend_conn_with(&mut el.driver, true);
        let idx = conn_index as usize;
        let _peer = install_handshaked_tls(&mut el, conn_index);
        let mut held = exhaust_send_pool(&mut el);

        el.driver.close_connection_graceful(conn_index);
        assert!(
            !el.driver.sends_outstanding(idx),
            "test premise: nothing could be queued with the pool exhausted"
        );
        assert!(el.driver.send_queues[idx].close_pending);
        assert!(el.driver.sealed_waiting(conn_index));

        // A slot comes back (another connection's send completed), and the
        // end-of-iteration drain runs.
        el.driver.send_copy_pool.release(held.pop().unwrap());
        el.drain_pending_closes();
        assert!(
            el.driver.sends_outstanding(idx),
            "the close_notify went out once a slot was free"
        );
        assert!(
            el.driver.send_queues[idx].close_pending
                && el.driver.pending_closes.contains(&conn_index),
            "the Close waits behind the alert"
        );
        assert!(
            el.driver
                .tls_table
                .as_ref()
                .unwrap()
                .close_notify_sent(conn_index),
            "the alert is recorded as sent"
        );
        for slot in held {
            el.driver.send_copy_pool.release(slot);
        }
    }

    /// A close_notify that still finds no slot when the close drain runs is
    /// dropped, and the connection does not record it as sent: the peer gets
    /// a bare FIN and reads the stream as truncated, and the flag must say so.
    #[cfg(uring_engine_only)]
    #[test]
    fn close_notify_dropped_for_lack_of_a_slot_is_not_recorded_as_sent() {
        use metriken::CounterGroupMetric;
        let config = test_config();
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_backend_conn_with(&mut el.driver, true);
        let idx = conn_index as usize;
        let _peer = install_handshaked_tls(&mut el, conn_index);
        let held = exhaust_send_pool(&mut el);

        el.driver.close_connection_graceful(conn_index);
        let dropped_before = crate::metrics::POOL
            .counter_value(crate::metrics::pool::CLOSE_NOTIFY_DROPPED)
            .unwrap_or(0);
        el.drain_pending_closes();
        assert!(
            !el.driver.pending_closes.contains(&conn_index),
            "the Close is committed without the alert"
        );
        assert!(!el.driver.sends_outstanding(idx));
        assert_eq!(el.driver.bare_fin_closes, 1);
        assert!(
            !el.driver.backend_conns[idx].close_notify_queued,
            "no alert is marked queued"
        );
        assert!(
            !el.driver
                .tls_table
                .as_ref()
                .unwrap()
                .close_notify_sent(conn_index),
            "a dropped close_notify must not remain recorded as sent"
        );
        assert!(
            crate::metrics::POOL
                .counter_value(crate::metrics::pool::CLOSE_NOTIFY_DROPPED)
                .unwrap_or(0)
                > dropped_before
        );
        for slot in held {
            el.driver.send_copy_pool.release(slot);
        }
    }

    /// TLS `send_parts` (`build`, `submit_batch`, `submit_batch_admitted`) are
    /// refused with `NotConnected` immediately after `close()`, before
    /// `drain_pending_closes` runs.
    #[test]
    fn a_tls_send_parts_after_close_is_refused() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 16448)
            .no_fs()
            .build()
            .expect("valid test config");
        let (mut el, _wake) = test_loop(&config);
        let (conn_index, _client) = attach_backend_conn_with(&mut el.driver, true);
        let _peer = install_handshaked_tls(&mut el, conn_index);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));

        in_poll(&mut el, || {
            ctx.send(b"before").expect("send before close");
            ctx.close();

            let built = ctx.send_parts().build(|b| b.copy(b"late").submit());
            assert_eq!(
                built.expect_err("build after close").kind(),
                io::ErrorKind::NotConnected
            );

            let batch = ctx
                .send_parts()
                .submit_batch(vec![crate::handler::SendPart::Copy(b"late")]);
            assert_eq!(
                batch.expect_err("submit_batch after close").kind(),
                io::ErrorKind::NotConnected
            );

            let mut admitted = std::pin::pin!(
                ctx.send_parts()
                    .submit_batch_admitted(vec![crate::handler::SendPart::Copy(b"late")])
            );
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            match admitted.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(Err(refused)) => {
                    assert_eq!(refused.error.kind(), io::ErrorKind::NotConnected);
                    assert_eq!(refused.parts.len(), 1);
                }
                other => panic!("expected Ready(Err(NotConnected)), got {other:?}"),
            }
        });
    }

    // ── Zero-copy forward_recv_buf (UringBackend) ───────────────────

    /// The io_uring driver's `forward_recv_buf` and reader-callback tests,
    /// for the same code on `UringBackend`.
    #[cfg(uring_engine_only)]
    mod forward_recv_buf_zero_copy {
        use super::*;
        use crate::runtime::io::{ParseResult, as_reader_callback, in_reader_callback};
        use std::sync::atomic::Ordering;

        /// Send-pool slots that hold a whole TLS record and a 99-byte copied
        /// forward, and a small send slab.
        fn zc_config() -> Config {
            ConfigBuilder::new()
                .workers(1)
                .pin_to_core(false)
                .max_connections(16)
                .send_pool(8, 16448)
                .send_slab_slots(8)
                .forward_hold_cap(2)
                .no_fs()
                .build()
                .expect("valid test config")
        }

        fn zc_loop() -> AsyncEventLoop<NoopHandler> {
            let (el, wake) = test_loop(&zc_config());
            // The loop's wake handle must stay bound for its lifetime.
            std::mem::forget(wake);
            el
        }

        /// A view of the accumulator's bytes that does not borrow the loop.
        fn view(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) -> &'static [u8] {
            let data = el.driver.accumulators.data(conn_index);
            // SAFETY: each caller leaves the accumulator alone until the call
            // that takes the view returns, except for the forward under test,
            // which detaches it or puts it back.
            unsafe { std::slice::from_raw_parts(data.as_ptr(), data.len()) }
        }

        /// A reader callback on another connection, run from inside A's
        /// callback, restores A as the running callback when it returns, so a
        /// `forward_recv_buf` that A makes after B's callback can still
        /// detach A's accumulator (`in_reader_callback`).
        #[test]
        fn a_nested_reader_callback_restores_the_outer_connection() {
            let mut el = zc_loop();
            let (conn_a, _ca) = attach_conn(&mut el.driver);
            let (conn_b, _cb) = attach_conn(&mut el.driver);
            el.driver.accumulators.append(conn_a, b"GET a");
            el.driver.accumulators.append(conn_b, b"GET b");
            let ctx_a = ConnCtx::new(conn_a, el.driver.connections.generation(conn_a));
            let ctx_b = ConnCtx::new(conn_b, el.driver.connections.generation(conn_b));
            let mut fut = std::pin::pin!(ctx_a.with_bytes(|b| {
                assert!(in_reader_callback(conn_a), "A's callback is recorded");
                let inner = ctx_b.try_with_data(|d| {
                    assert!(in_reader_callback(conn_b) && !in_reader_callback(conn_a));
                    ParseResult::Consumed(d.len())
                });
                assert!(inner.is_some(), "B's callback ran");
                assert!(
                    in_reader_callback(conn_a),
                    "A's callback is the running one again once B's returns"
                );
                ParseResult::Consumed(b.len())
            }));
            let consumed = in_poll(&mut el, || {
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                fut.as_mut().poll(&mut cx)
            });
            assert!(matches!(consumed, std::task::Poll::Ready(5)));
            assert!(!in_reader_callback(conn_a), "and none once A's returns");
        }

        /// A stale handle's `forward_recv_buf` must not detach the slot's new
        /// occupant's accumulator, which would drop its buffered bytes
        /// (#544). The current handle still forwards it.
        #[test]
        fn forward_recv_buf_refuses_a_stale_handle_on_the_accumulator() {
            let mut el = zc_loop();
            let (conn_index, _client) = attach_conn(&mut el.driver);
            let generation = el.driver.connections.generation(conn_index);
            let stale = ConnCtx::new(conn_index, generation.wrapping_add(1));
            assert!(el.driver.accumulators.append(conn_index, b"buffered bytes"));
            let view = view(&mut el, conn_index);
            let len = view.len();

            let err = in_poll(&mut el, || {
                as_reader_callback(conn_index, || stale.forward_recv_buf(view))
            })
            .expect_err("a stale handle must be refused");
            assert_eq!(err.kind(), io::ErrorKind::NotConnected);
            assert_eq!(
                el.driver.accumulators.data(conn_index),
                b"buffered bytes",
                "a stale handle detached the new occupant's accumulator"
            );
            assert_eq!(el.driver.forward_zc_consumed[conn_index as usize], 0);

            let current = ConnCtx::new(conn_index, generation);
            in_poll(&mut el, || {
                as_reader_callback(conn_index, || current.forward_recv_buf(view).map(drop))
            })
            .expect("the current handle forwards its accumulator");
            assert!(el.driver.accumulators.data(conn_index).is_empty());
            assert_eq!(
                el.driver.forward_zc_consumed[conn_index as usize],
                len as u32
            );
        }

        /// After `abort`, `forward_recv_buf` on the current handle is refused
        /// without committing anything: the accumulator keeps its bytes. (The
        /// io_uring test sets `close_submitted`, which this driver never
        /// sets; `abort` is the refusal it has.)
        #[test]
        fn forward_recv_buf_on_an_aborted_connection_commits_nothing() {
            let mut el = zc_loop();
            let (conn_index, _client) = attach_conn(&mut el.driver);
            let current = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
            el.driver.send_queues[conn_index as usize].aborted = true;

            assert!(el.driver.accumulators.append(conn_index, b"buffered bytes"));
            let view = view(&mut el, conn_index);
            let err = in_poll(&mut el, || {
                as_reader_callback(conn_index, || current.forward_recv_buf(view).map(drop))
            })
            .expect_err("an aborted connection refuses the forward");
            assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
            assert_eq!(
                el.driver.accumulators.data(conn_index),
                b"buffered bytes",
                "a refused forward dropped the accumulator's bytes"
            );
            assert_eq!(el.driver.forward_zc_consumed[conn_index as usize], 0);
            el.driver.send_queues[conn_index as usize].aborted = false;
        }

        /// When the zero-copy send slab is full, a whole-accumulator forward
        /// on the current handle fails, and the accumulator keeps its bytes.
        #[test]
        fn forward_recv_buf_with_a_full_send_slab_keeps_the_accumulator() {
            let mut el = zc_loop();
            let (conn_index, _client) = attach_conn(&mut el.driver);
            let current = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
            // Above `send_zc_threshold`, so each forward takes a slab entry.
            let message = vec![9u8; 5000];
            let mut refused = None;
            for attempt in 0..64 {
                assert!(el.driver.accumulators.append(conn_index, &message));
                let view = view(&mut el, conn_index);
                if let Err(e) = in_poll(&mut el, || {
                    as_reader_callback(conn_index, || current.forward_recv_buf(view).map(drop))
                }) {
                    refused = Some((attempt, e));
                    break;
                }
            }
            let (attempt, err) = refused.expect("the send slab never filled");
            assert!(attempt > 0, "the first forward was refused: {err}");
            assert_eq!(
                el.driver.accumulators.data(conn_index),
                &message[..],
                "the refused forward dropped the accumulator's bytes ({err})"
            );
            assert_eq!(el.driver.forward_zc_consumed[conn_index as usize], 0);
        }

        /// `len` bytes of `9` whose allocation sets the returned flag when it
        /// is freed.
        fn drop_flagged_bytes(
            len: usize,
        ) -> (bytes::Bytes, std::sync::Arc<std::sync::atomic::AtomicBool>) {
            use std::sync::atomic::AtomicBool;
            struct Owner(Vec<u8>, Arc<AtomicBool>);
            impl AsRef<[u8]> for Owner {
                fn as_ref(&self) -> &[u8] {
                    &self.0
                }
            }
            impl Drop for Owner {
                fn drop(&mut self) {
                    self.1.store(true, Ordering::SeqCst);
                }
            }
            let freed = Arc::new(AtomicBool::new(false));
            let bytes = bytes::Bytes::from_owner(Owner(vec![9u8; len], Arc::clone(&freed)));
            (bytes, freed)
        }

        /// `try_with_data` on a connection whose accumulator is a `len`-byte
        /// remainder put back by `with_bytes`, with a closure that forwards
        /// the slice it is given. Returns whether the remainder's allocation
        /// had been freed when `forward_recv_buf` returned, while the closure
        /// still held the slice, and whether it had been freed when
        /// `try_with_data` returned.
        fn forward_a_put_back_remainder(len: usize, tls: bool) -> (bool, bool) {
            let mut el = zc_loop();
            let (conn_index, _client) = attach_backend_conn_with(&mut el.driver, tls);
            let _peer = tls.then(|| install_handshaked_tls(&mut el, conn_index));
            let current = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
            let (remainder, freed) = drop_flagged_bytes(len);
            el.driver.accumulators.put_back(conn_index, remainder);
            let mut freed_in_closure = None;
            let result = in_poll(&mut el, || {
                current.try_with_data(|data| {
                    assert_eq!(data.len(), len);
                    current.forward_recv_buf(data).expect("forward");
                    freed_in_closure = Some(freed.load(Ordering::SeqCst));
                    ParseResult::Consumed(data.len())
                })
            });
            assert_eq!(result, Some(ParseResult::Consumed(len)));
            assert!(el.driver.accumulators.data(conn_index).is_empty());
            (
                freed_in_closure.expect("the closure ran"),
                freed.load(Ordering::SeqCst),
            )
        }

        /// A forward below `send_zc_threshold` copies the bytes and drops its
        /// guard inside `forward_recv_buf`. The bytes stay allocated until
        /// the reader closure that holds a slice of them returns, and are
        /// freed then.
        #[test]
        fn a_copied_forward_keeps_the_readers_slice_allocated_until_the_closure_returns() {
            assert_eq!(forward_a_put_back_remainder(99, false), (false, true));
        }

        /// A TLS forward encrypts the bytes and drops its guard inside
        /// `forward_recv_buf`, at any size.
        #[test]
        fn a_tls_forward_keeps_the_readers_slice_allocated_until_the_closure_returns() {
            assert_eq!(forward_a_put_back_remainder(5000, true), (false, true));
        }

        /// Control: at `send_zc_threshold` and above the send slab holds the
        /// guard until the zero-copy notification, so the bytes outlive the
        /// closure.
        #[test]
        fn a_zero_copy_forward_holds_the_bytes_past_the_closure() {
            assert_eq!(forward_a_put_back_remainder(5000, false), (false, false));
        }

        /// `forward_to_conn` of a chunk at or above `send_zc_threshold`
        /// detaches it from the source's accumulator and queues it on the
        /// sink as a zero-copy send that holds the received allocation, so
        /// the bytes are not copied; the forward resolves with the count once
        /// the send completes, and the peer reads the bytes.
        #[test]
        fn a_forward_to_conn_at_the_threshold_is_sent_zero_copy() {
            let mut el = zc_loop();
            let len = el.driver.send_zc_threshold as usize * 2;
            let (source, _src_client) = attach_backend_conn(&mut el.driver);
            let (sink, mut sink_client) = attach_backend_conn(&mut el.driver);
            let src_gen = el.driver.connections.generation(source);
            let sink_gen = el.driver.connections.generation(sink);
            let (received, freed) = drop_flagged_bytes(len);
            el.driver.accumulators.put_back(source, received);
            let mut fut = in_poll(&mut el, || {
                ConnCtx::new(source, src_gen).forward_to(sink, sink_gen, len)
            });
            assert!(el.driver.accumulators.data(source).is_empty());
            let entry = el.driver.queued_sends[sink as usize]
                .back()
                .expect("a send queued on the sink");
            assert!(
                matches!(
                    entry.extra,
                    Some(crate::backend::portable::driver::SendExtra::ZeroCopy { total, .. })
                        if total == len
                ),
                "the chunk is queued as a zero-copy send"
            );
            assert!(entry.data.is_empty(), "no copy of the chunk is queued");
            assert!(
                !freed.load(Ordering::SeqCst),
                "the send holds the received allocation"
            );
            assert_eq!(
                poll_forward_to_end(&mut el, &mut fut).expect("forward"),
                len
            );
            let mut got = vec![0u8; len];
            sink_client.read_exact(&mut got).expect("sink peer read");
            assert!(got.iter().all(|&b| b == 9));
        }

        /// Control: below `send_zc_threshold` the chunk is copied into the
        /// queued send, and the received allocation is released.
        #[test]
        fn a_forward_to_conn_below_the_threshold_is_copied() {
            let mut el = zc_loop();
            let len = el.driver.send_zc_threshold as usize - 1;
            let (source, _src_client) = attach_backend_conn(&mut el.driver);
            let (sink, _sink_client) = attach_backend_conn(&mut el.driver);
            let src_gen = el.driver.connections.generation(source);
            let sink_gen = el.driver.connections.generation(sink);
            let (received, freed) = drop_flagged_bytes(len);
            el.driver.accumulators.put_back(source, received);
            let mut fut = in_poll(&mut el, || {
                ConnCtx::new(source, src_gen).forward_to(sink, sink_gen, len)
            });
            let entry = el.driver.queued_sends[sink as usize]
                .back()
                .expect("a send queued on the sink");
            assert!(entry.extra.is_none());
            assert_eq!(entry.data.len(), len);
            assert!(freed.load(Ordering::SeqCst));
            assert_eq!(
                poll_forward_to_end(&mut el, &mut fut).expect("forward"),
                len
            );
        }

        /// A forward to a connection whose zero-copy sends the kernel
        /// reported copying is copied into the queued send, whatever the
        /// chunk's size, and takes no pool slot.
        #[test]
        fn a_forward_to_a_zc_copied_conn_is_copied() {
            let mut el = zc_loop();
            let len = el.driver.send_zc_threshold as usize + 1;
            let (source, _src_client) = attach_backend_conn(&mut el.driver);
            let (sink, _sink_client) = attach_backend_conn(&mut el.driver);
            let src_gen = el.driver.connections.generation(source);
            let sink_gen = el.driver.connections.generation(sink);
            el.driver.send_queues[sink as usize].zc_copied = true;
            let free_slots = el.driver.send_copy_pool.free_count();
            let (received, freed) = drop_flagged_bytes(len);
            el.driver.accumulators.put_back(source, received);
            let mut fut = in_poll(&mut el, || {
                ConnCtx::new(source, src_gen).forward_to(sink, sink_gen, len)
            });
            let entry = el.driver.queued_sends[sink as usize]
                .back()
                .expect("a send queued on the sink");
            assert!(entry.extra.is_none(), "queued zero-copy on a copied conn");
            assert_eq!(entry.data.len(), len);
            assert!(freed.load(Ordering::SeqCst));
            assert_eq!(
                el.driver.send_copy_pool.free_count(),
                free_slots,
                "the queued copy took a pool slot"
            );
            assert_eq!(
                poll_forward_to_end(&mut el, &mut fut).expect("forward"),
                len
            );
        }

        /// A closure that forwards the whole accumulator, then closes or
        /// aborts the connection, then reports consuming what it forwarded.
        /// The forwarded count survives the close, so the delivery path
        /// consumes nothing more from the empty accumulator. The bytes stay
        /// allocated while the closure holds the slice and are freed when it
        /// returns (the forward is below `send_zc_threshold`, so it copied
        /// them).
        fn forward_then_end_in_the_closure(abort: bool) {
            let mut el = zc_loop();
            let (conn_index, _client) = attach_conn(&mut el.driver);
            let current = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
            let (remainder, freed) = drop_flagged_bytes(99);
            el.driver.accumulators.put_back(conn_index, remainder);
            let mut freed_in_closure = None;
            let result = in_poll(&mut el, || {
                current.try_with_data(|data| {
                    current.forward_recv_buf(data).expect("forward");
                    if abort {
                        current.abort();
                    } else {
                        current.close();
                    }
                    freed_in_closure = Some(freed.load(Ordering::SeqCst));
                    ParseResult::Consumed(data.len())
                })
            });
            assert_eq!(result, Some(ParseResult::Consumed(99)));
            assert!(el.driver.accumulators.data(conn_index).is_empty());
            assert_eq!(el.driver.forward_zc_consumed[conn_index as usize], 0);
            assert_eq!(freed_in_closure, Some(false));
            assert!(freed.load(Ordering::SeqCst));
        }

        #[test]
        fn a_forward_then_close_in_the_closure_consumes_only_what_it_forwarded() {
            forward_then_end_in_the_closure(false);
        }

        #[test]
        fn a_forward_then_abort_in_the_closure_consumes_only_what_it_forwarded() {
            forward_then_end_in_the_closure(true);
        }

        /// A slice kept from a `with_bytes` callback has the range `put_back`
        /// gave the accumulator. Forwarding it after the callback returned
        /// copies it and leaves the accumulator and the forwarded count
        /// alone, so the next read consumes what it reports and delivers no
        /// byte twice.
        #[test]
        fn a_forward_outside_a_reader_closure_copies_and_leaves_no_count() {
            let mut el = zc_loop();
            let (conn_index, _client) = attach_conn(&mut el.driver);
            let current = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
            let message: Vec<u8> = (0..100u8).collect();
            let frozen = bytes::Bytes::from(message.clone());
            let rest = frozen.slice(1..);
            el.driver
                .accumulators
                .put_back(conn_index, frozen.slice(1..));
            assert_eq!(
                el.driver.accumulators.data(conn_index).as_ptr(),
                rest.as_ptr(),
                "the test needs the kept slice to match the accumulator"
            );

            in_poll(&mut el, || current.forward_recv_buf(&rest).map(drop)).expect("forward");
            assert_eq!(el.driver.forward_zc_consumed[conn_index as usize], 0);
            assert_eq!(el.driver.accumulators.data(conn_index), &message[1..]);

            let result = in_poll(&mut el, || {
                current.try_with_data(|_| ParseResult::Consumed(6))
            });
            assert_eq!(result, Some(ParseResult::Consumed(6)));
            assert_eq!(el.driver.accumulators.data(conn_index), &message[7..]);
        }

        /// A handle made stale by real teardown and the slot's reuse must not
        /// detach the new occupant's accumulator (#544).
        #[test]
        fn forward_recv_buf_refuses_a_handle_made_stale_by_teardown() {
            let mut el = zc_loop();
            let (conn_index, _client) = attach_conn(&mut el.driver);
            let old = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));

            el.driver.close_connection(conn_index);
            el.drain_pending_closes();
            assert!(el.driver.connections.get(conn_index).is_none(), "released");
            let (new_index, _new_client) = attach_conn(&mut el.driver);
            assert_eq!(new_index, conn_index, "the test needs the slot reused");

            assert!(el.driver.accumulators.append(conn_index, b"new occupant"));
            let view = view(&mut el, conn_index);
            let err = in_poll(&mut el, || {
                as_reader_callback(conn_index, || old.forward_recv_buf(view))
            })
            .expect_err("a stale handle must be refused");
            assert_eq!(err.kind(), io::ErrorKind::NotConnected);
            assert_eq!(
                el.driver.accumulators.data(conn_index),
                b"new occupant",
                "the stale handle dropped the new occupant's buffered bytes"
            );
        }

        /// `forward_recv_buf` of the whole accumulator behind a waiting
        /// bounded send is refused, and the accumulator keeps its bytes.
        #[test]
        fn forward_recv_buf_behind_a_ticket_is_refused_with_the_bytes_kept() {
            let mut el = zc_loop();
            let (conn_index, _client) = attach_conn(&mut el.driver);
            let conn = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
            let task_id = parked_standalone(&mut el.executor);
            el.executor
                .enqueue_send_capacity(conn_index, conn.generation, 1, task_id);
            assert!(el.driver.accumulators.append(conn_index, b"message"));
            let view = view(&mut el, conn_index);
            let refused = in_poll(&mut el, || {
                as_reader_callback(conn_index, || conn.forward_recv_buf(view).map(drop))
            });
            assert!(
                matches!(&refused, Err(e) if e.kind() == io::ErrorKind::Other
                    && e.to_string() == crate::handler::TICKET_WAITING_REFUSAL),
                "{refused:?}"
            );
            assert_eq!(el.driver.accumulators.data(conn_index), b"message");
            assert_eq!(el.driver.forward_zc_consumed[conn_index as usize], 0);
        }

        /// A connection whose `forward_recv_buf` sends hold `forward_hold_cap`
        /// slab entries, with the slab over half used, arms no `Recv`; once
        /// the entries are released, `resume_forward_recvs` arms it for the
        /// parked reader.
        #[test]
        fn a_forward_recv_buf_at_the_hold_cap_holds_its_recv() {
            let mut el = zc_loop();
            let (conn_index, _client) = attach_conn(&mut el.driver);
            let ci = conn_index as usize;
            let current = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
            let message = vec![9u8; 5000];
            // Five of eight entries: over half used, and over the cap of 2.
            for _ in 0..5 {
                assert!(el.driver.accumulators.append(conn_index, &message));
                let view = view(&mut el, conn_index);
                in_poll(&mut el, || {
                    current.try_with_data(|d| {
                        assert_eq!(d.len(), view.len());
                        current.forward_recv_buf(d).expect("forward");
                        ParseResult::Consumed(d.len())
                    })
                });
            }
            assert!(el.driver.forwards_recv_buf[ci]);
            assert!(el.driver.forward_recv_over_cap(conn_index));
            el.executor.recv_waiters[ci] = true;
            assert!(el.driver.arm_recv(conn_index, None).is_none());
            assert_eq!(
                el.driver.backend_conns[ci].arm,
                RecvArm::Idle,
                "a held connection arms no Recv"
            );
            assert!(el.driver.forward_recv_held[ci]);
            el.resume_forward_recvs();
            assert_eq!(el.driver.backend_conns[ci].arm, RecvArm::Idle, "still held");

            el.driver.clear_pending_sends(ci, || {
                io::Error::new(io::ErrorKind::ConnectionAborted, "test")
            });
            assert!(!el.driver.forward_recv_over_cap(conn_index));
            el.resume_forward_recvs();
            assert!(!el.driver.forward_recv_held[ci]);
            assert!(matches!(
                el.driver.backend_conns[ci].arm,
                RecvArm::Recv { .. }
            ));
        }

        /// Put `conn_index` over the hold cap, as `forward_recv_buf` sends
        /// its peer has not read do, without queueing a send. Returns the
        /// slab entries for [`release_hold`].
        fn hold(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) -> Vec<u16> {
            let generation = el.driver.connections.generation(conn_index);
            let iov = [libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            }];
            let entries = (0..5)
                .map(|_| {
                    el.driver
                        .send_slab
                        .allocate(
                            conn_index,
                            generation,
                            &iov,
                            u16::MAX,
                            [const { None }; crate::buffer::send_slab::MAX_GUARDS],
                            0,
                            4,
                        )
                        .expect("a free entry")
                        .0
                })
                .collect();
            el.driver.forwards_recv_buf[conn_index as usize] = true;
            assert!(el.driver.forward_recv_over_cap(conn_index));
            entries
        }

        /// Release [`hold`]'s entries and run the resume step.
        fn release_hold(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32, entries: Vec<u16>) {
            for idx in entries {
                let _ = el.driver.send_slab.release(idx);
            }
            assert!(!el.driver.forward_recv_over_cap(conn_index));
            el.resume_forward_recvs();
            assert!(!el.driver.forward_recv_held[conn_index as usize]);
        }

        /// Hold a connection with a `Hangup` in flight and no reader, have
        /// its peer do `act`, and run the loop until the `Hangup` has
        /// completed.
        fn hold_while_the_peer_acts(
            el: &mut AsyncEventLoop<NoopHandler>,
            conn_index: u32,
            act: impl FnOnce(),
        ) -> Vec<u16> {
            let ci = conn_index as usize;
            let entries = hold(el, conn_index);
            el.driver.queue_recv_idle(conn_index);
            el.wait_for_io(Some(Duration::ZERO)).expect("wait_for_io");
            assert_eq!(el.driver.backend_conns[ci].arm, RecvArm::Hangup);
            act();
            pump_until(el, |el| el.driver.backend_conns[ci].arm == RecvArm::Idle);
            entries
        }

        /// The peer's FIN arrives while the connection is held and no read is
        /// parked: the end is seen once the hold is released.
        #[test]
        fn a_fin_during_a_hold_with_no_reader_is_seen_at_the_release() {
            let mut el = zc_loop();
            let (conn_index, client) = attach_conn(&mut el.driver);
            let entries = hold_while_the_peer_acts(&mut el, conn_index, || {
                client
                    .shutdown(std::net::Shutdown::Write)
                    .expect("client FIN");
            });
            assert!(el.driver.forward_recv_held[conn_index as usize]);
            release_hold(&mut el, conn_index, entries);
            pump_until(&mut el, |el| {
                el.driver
                    .connections
                    .get(conn_index)
                    .is_some_and(|c| c.recv_finished())
            });
        }

        /// The same for a reset, which closes the connection.
        #[test]
        fn a_reset_during_a_hold_with_no_reader_closes_by_the_release() {
            let mut el = zc_loop();
            let (conn_index, client) = attach_conn(&mut el.driver);
            let entries = hold_while_the_peer_acts(&mut el, conn_index, || reset_stream(client));
            release_hold(&mut el, conn_index, entries);
            pump_until(&mut el, |el| {
                el.driver
                    .connections
                    .get(conn_index)
                    .is_none_or(|c| c.close_requested())
            });
        }

        /// A `forward_to_conn` made while its source is held, after the
        /// source's `Hangup` reported waiting bytes, and whose future has not
        /// been polled, so no waiter is registered: the release arms the
        /// source's receive.
        #[test]
        fn a_forward_made_during_a_hold_receives_after_the_release() {
            use std::io::{Read, Write};
            let mut el = zc_loop();
            let (source, mut client) = attach_conn(&mut el.driver);
            let (sink, mut sink_client) = attach_conn(&mut el.driver);
            let entries = hold_while_the_peer_acts(&mut el, source, || {
                client.write_all(b"ping").expect("client write");
            });
            el.driver.forward_conn[source as usize] =
                Some(crate::backend::portable::driver::MioForwardState {
                    sink_index: sink,
                    sink_generation: el.driver.connections.generation(sink),
                    len: 4,
                    taken: 0,
                });
            el.driver.forward_feeder[sink as usize] = Some(source);
            assert!(el.driver.arm_recv(source, None).is_none());
            assert_eq!(el.driver.backend_conns[source as usize].arm, RecvArm::Idle);
            assert!(!el.executor.recv_waiters[source as usize]);
            release_hold(&mut el, source, entries);
            assert!(
                matches!(
                    el.driver.backend_conns[source as usize].arm,
                    RecvArm::Recv { .. }
                ),
                "the release arms the forward's receive"
            );
            pump_until(&mut el, |el| {
                el.driver.forward_conn[source as usize].is_none()
                    && !el.driver.sends_outstanding(sink as usize)
            });
            let mut got = [0u8; 4];
            sink_client.read_exact(&mut got).expect("the sink's peer");
            assert_eq!(&got, b"ping");
        }

        /// A TLS connection that reads to the peer's end with no reader
        /// (`Driver::tls_rearms`) and was held: the release arms its receive.
        #[test]
        fn a_held_tls_connection_past_the_peers_end_receives_after_the_release() {
            let mut el = zc_loop();
            let (conn_index, _client) = attach_backend_conn_with(&mut el.driver, true);
            let ci = conn_index as usize;
            let _peer = install_handshaked_tls(&mut el, conn_index);
            let entries = hold(&mut el, conn_index);
            el.driver.backend_conns[ci].peer_end = true;
            assert!(el.driver.tls_rearms(conn_index));
            assert!(el.driver.arm_recv(conn_index, None).is_none());
            assert_eq!(el.driver.backend_conns[ci].arm, RecvArm::Idle);
            release_hold(&mut el, conn_index, entries);
            assert!(matches!(
                el.driver.backend_conns[ci].arm,
                RecvArm::Recv { .. }
            ));
        }
    }
}
