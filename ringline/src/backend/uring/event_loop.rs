use std::io;
use std::ptr::NonNull;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::time::Instant;

use crate::backend::uring::abi::cqueue;
#[cfg(test)]
use crate::driver_ops::DriverOps;
use crate::handler::{Disconnect, SendPoll, SendProbe, WritableEvent};

use super::driver::Driver;
use crate::backend::sockaddr_to_socket_addr;
use crate::completion::{OpTag, UserData};
use crate::connection::{Lifecycle, ReadHalf};
use crate::metrics;
use crate::runtime::handler::AsyncEventHandler;
use crate::runtime::io::{ConnCtx, DriverState, UdpSocket, set_driver_state_guarded};
use crate::runtime::send_completion::SendId;
use crate::runtime::task::Park;
use crate::runtime::waker::{STANDALONE_BIT, conn_waker, standalone_waker};
use crate::runtime::{CURRENT_TASK_ID, Executor};

/// Async event loop that reuses `Driver` infrastructure with an `Executor`
/// for polling connection futures instead of push-based callbacks.
pub(crate) struct AsyncEventLoop<A: AsyncEventHandler> {
    driver: Driver,
    handler: A,
    executor: Executor,
}

/// Hand off only on a real imbalance. A margin of one would ping-pong
/// connections between workers that differ by a single connection, and every
/// handoff costs a channel send and a wake on the far side.
const HANDOFF_MARGIN: u32 = 2;

/// The errno a `writable` future reports for a poll's error or hangup when
/// the connection has recorded no error of its own: `ECONNRESET` for
/// `POLLERR`, and `EPIPE` for `POLLHUP` alone, which TCP reports once both
/// halves are shut or the socket is closed, when a send fails `EPIPE`.
fn writable_errno(mask: u32) -> i32 {
    if mask & libc::POLLERR as u32 != 0 {
        libc::ECONNRESET
    } else {
        libc::EPIPE
    }
}

/// Where a newly accepted connection should be served: `None` for "here",
/// otherwise the index of a peer far enough below this worker to be worth the
/// handoff.
///
/// Pure so it can be tested directly. The emergent distribution this produces
/// is a property of a heuristic under real timing and belongs in the rack A/B
/// (`docs/listeners-and-accept-design.md`, "Measurement"), not in an assertion
/// here — an earlier version of this test asserted a spread bound and was
/// flaky in both directions.
fn choose_placement(loads: &[u32], accepting: &[bool], me: usize, mine: u32) -> Option<usize> {
    // Only consider workers still in the accept rotation. A worker steered out
    // (tier 2) stops receiving from the kernel, so its load falls — and without
    // this filter that drop would make it the *most* attractive handoff target,
    // so placement would put back exactly what steering took out.
    let (min_idx, min_load) = loads
        .iter()
        .copied()
        .enumerate()
        .filter(|&(i, _)| accepting.get(i).copied().unwrap_or(true))
        .min_by_key(|&(_, l)| l)?;
    // An idle worker is qualitatively different from a merely quiet one:
    // handing it this connection cannot make anything worse, and refusing to
    // is how tier 1 came to do nothing at all in the case it exists for.
    //
    // `mine` is this worker's count *before* installing the arrival, so a
    // margin of 2 means a worker first sheds on its **third** connection. When
    // a pooled client opens about as many connections as there are workers,
    // almost nobody receives a third — so placement never fired, and the rack
    // measured 2 of 8 workers left idle in 3 of 3 reps (#457, #456). Dropping
    // the margin to 1 against an idle worker lets a worker shed its *second*
    // connection, which is the one that matters at that scale.
    //
    // The margin of 2 still applies between two non-empty workers, so the
    // ping-pong it exists to prevent is unaffected.
    let margin = if min_load == 0 { 1 } else { HANDOFF_MARGIN };
    if min_idx != me && mine >= min_load.saturating_add(margin) {
        Some(min_idx)
    } else {
        None
    }
}

/// The error a connection fails with when TLS output cannot wait for
/// send-pool slots: the connection's sealed output would be over its bound
/// or need more slots than the pool has, or the worker's would be over its
/// bound (`handler::hold_sealed`).
fn sealed_output_too_large() -> io::Error {
    io::Error::other("TLS output waiting for send-pool slots is over its limit")
}

impl<A: AsyncEventHandler> AsyncEventLoop<A> {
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

    /// Report that this worker's drain has ended.
    pub(crate) fn report_worker_drained(&self, worker: usize) {
        self.driver.panic_reporter.report_worker_drained(worker);
    }

    /// Close connections and wait for the kernel to finish with their memory,
    /// after `run` ended with an error or a panic.
    pub(crate) fn drain_after_failure(&mut self) {
        #[cfg(test)]
        if let Some(fault) = &self.driver.test_fault
            && fault
                .panic_in_drain
                .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            panic!("injected drain panic");
        }
        self.driver.run_shutdown();
    }

    /// Whether the drain ended with an fs, direct I/O or NVMe command still in
    /// flight.
    /// The kernel can still use memory the event loop and its tasks own, so
    /// the caller must leak it, through [`close_ring`](Self::close_ring)
    /// (#824).
    pub(crate) fn memory_in_use_at_exit(&self) -> bool {
        self.driver.disk_io_outstanding
    }

    /// Tear the ring down after
    /// [`drain_after_failure`](Self::drain_after_failure) panicked, or after a
    /// drain that left a command in flight
    /// ([`memory_in_use_at_exit`](Self::memory_in_use_at_exit)). The kernel
    /// ends the ring's operations and closes its sockets. Those operations can
    /// use the heap memory this event loop owns until they end, so the caller
    /// leaks it. What other threads are waiting on is released here, and the
    /// fds delivered by completions this loop never handled are closed: an
    /// accepted connection and the fd a `SockOptFuture` install carries
    /// (a second reference to a connection's socket) are ordinary fds, which
    /// closing the ring leaves open.
    ///
    /// # Safety
    /// The ring is dropped here, so the caller must leak this event loop.
    pub(crate) unsafe fn close_ring(&mut self) {
        self.driver.close_fds_in_unhandled_completions();
        self.driver.release_shared();
        self.executor.wakes.deregister();
        // The blocking, resolver and spawner pools are shared by the workers
        // and their threads exit when the last reference goes. The kernel uses
        // none of their memory, so release this loop's references now rather
        // than keep the threads for the life of the process.
        self.driver.blocking_pool = None;
        self.driver.resolver = None;
        self.driver.spawner = None;
        self.driver.blocking_tx = None;
        self.driver.resolve_tx = None;
        self.driver.spawn_tx = None;
        // Safety: the caller's contract.
        unsafe { std::ptr::drop_in_place(&mut self.driver.ring) };
    }

    /// The first task panic recorded under `TaskPanicPolicy::Shutdown`.
    pub(crate) fn take_task_panic(&mut self) -> Option<crate::JoinError> {
        self.driver.panic_reporter.take()
    }

    /// Create a new async event loop for a worker thread.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        config: &crate::config::Config,
        handler: A,
        accept_rx: Option<crate::handoff::Receiver<crate::acceptor::AcceptedConn>>,
        eventfd: std::os::fd::RawFd,
        shutdown_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
        resolve_rx: Option<crossbeam_channel::Receiver<crate::resolver::ResolveResponse>>,
        resolve_tx: Option<crossbeam_channel::Sender<crate::resolver::ResolveResponse>>,
        resolver: Option<std::sync::Arc<crate::resolver::ResolverPool>>,
        spawn_rx: Option<crossbeam_channel::Receiver<crate::spawner::SpawnResponse>>,
        spawn_tx: Option<crossbeam_channel::Sender<crate::spawner::SpawnResponse>>,
        spawner: Option<std::sync::Arc<crate::spawner::SpawnerPool>>,
        blocking_rx: Option<crossbeam_channel::Receiver<crate::blocking::BlockingResponse>>,
        blocking_tx: Option<crossbeam_channel::Sender<crate::blocking::BlockingResponse>>,
        blocking_pool: Option<std::sync::Arc<crate::blocking::BlockingPool>>,
        region_rx: crate::region_registry::RegionControlRx,
    ) -> Result<Self, crate::error::Error> {
        let driver = Driver::new(
            config,
            accept_rx,
            eventfd,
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
            region_rx,
        )?;
        // On io_uring the recv queue holds kernel ring buffer bids
        // (`PendingUdpBuf::Kernel`), so each queued datagram except a
        // connected socket's empty one pins one buffer of its socket's
        // provided ring until the task consumes it.
        // Capacity beyond the ring size is unusable: the ring runs out first.
        // (The mio backend copies into owned buffers and keeps the full
        // configured depth.)
        let udp_queue_capacity = config
            .udp_recv_queue_capacity
            .min(config.udp_recv_buffer.ring_size as usize);
        let mut executor = Executor::new(
            config.max_connections,
            config.standalone_task_capacity,
            crate::runtime::TIMER_SLOTS,
            config.udp_bind.len() as u32,
            udp_queue_capacity,
        );
        executor.set_send_admission_order(config.send_admission_order);
        // A waker woken off this thread rings the worker's own wake fd.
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
        })
    }

    /// Complete the fallible backend setup known before the runtime is ready.
    ///
    /// The eventfd-read SQE points into this event loop, so the caller must not
    /// move it between this method and `run()`. `run()` can still return an
    /// error after the listener becomes live.
    pub(crate) fn prepare_run(&mut self) -> Result<(), crate::error::Error> {
        // Always arm eventfd read — needed for shutdown wakeup even in client-only mode.
        self.driver
            .ring
            .submit_eventfd_read(self.driver.eventfd, self.driver.eventfd_buf.as_mut_ptr())?;
        self.driver.eventfd_armed = true;

        // Kick the eventfd so the first submit_and_wait(1) returns immediately.
        let kick: u64 = 1;
        unsafe {
            libc::write(
                self.driver.eventfd,
                &kick as *const u64 as *const libc::c_void,
                8,
            );
        }

        Ok(())
    }

    /// Run the async event loop. Blocks the current thread.
    pub(crate) fn run(&mut self) -> Result<(), crate::error::Error> {
        // Merged accept mode arms here rather than at construction: the
        // listener sockets are bound but not listening until every worker has
        // reported ready, and an accept on a non-listening socket is EINVAL.
        self.arm_merged_accepts();

        // Spawn UDP handler tasks for each bound UDP socket.
        for udp_idx in 0..self.driver.udp_sockets.len() {
            let udp_socket = UdpSocket::new(udp_idx as u32);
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

        // Event-loop diagnostics are opt-in via `Config::loop_diag`. When
        // enabled, the wall-clock stall instrumentation (~4 clock reads per
        // iteration) records wait/work stall buckets, and both the
        // `[ringline diag]` iteration-mix line and the `[ringline stall]`
        // line print at shutdown. The iteration-mix counters below are
        // always maintained (a few u64 adds per iteration); only the
        // clock reads and the output are gated.
        let loop_diag = self.driver.loop_diag;

        // ── Diagnostic counters (logged at shutdown) ───────────────────────────
        // These measure the event-loop iteration mix to help diagnose client
        // throughput deficits.
        let mut diag_iters: u64 = 0;
        let mut diag_dead_iters: u64 = 0; // iters where no tasks were polled in first poll_ready_tasks
        let mut diag_cqes_1st: u64 = 0; // CQEs from first drain_completions (after submit_and_wait)
        let mut diag_cqes_2nd: u64 = 0; // CQEs from second drain_completions (after flush)
        let mut diag_tasks_1st: u64 = 0; // tasks polled in first poll_ready_tasks
        let mut diag_tasks_fp: u64 = 0; // tasks polled in fast-path poll_ready_tasks

        // ── Latency stall counters ─────────────────────────────────────────────
        // "wait"  = time blocked inside submit_and_wait (kernel side).
        // "work"  = rest of the iteration (drain, tasks, flush, on_tick).
        // Buckets count iterations where that phase exceeded the threshold.
        // max values record the single worst observation.
        let mut diag_wait_ge_1ms: u64 = 0;
        let mut diag_wait_ge_5ms: u64 = 0;
        let mut diag_wait_ge_10ms: u64 = 0;
        let mut diag_wait_ns_max: u64 = 0;
        let mut diag_work_ge_1ms: u64 = 0;
        let mut diag_work_ge_5ms: u64 = 0;
        let mut diag_work_ge_10ms: u64 = 0;
        let mut diag_work_ns_max: u64 = 0;
        // When the next `metrics::send_admission` sample is due.
        let mut admission_sample_at = std::time::Instant::now();

        loop {
            // Only read the clock when stall instrumentation is enabled.
            let iter_start = if loop_diag {
                Some(std::time::Instant::now())
            } else {
                None
            };

            // Retry eventfd re-arm if a previous attempt failed (SQ was full).
            if !self.driver.eventfd_armed && !self.driver.shutdown_flag.load(Ordering::Relaxed) {
                self.driver.eventfd_armed = self
                    .driver
                    .ring
                    .submit_eventfd_read(self.driver.eventfd, self.driver.eventfd_buf.as_mut_ptr())
                    .is_ok();
            }

            // A send waiting for room arms the backstop's next run, which
            // bounds the wait below.
            self.arm_send_backstop();

            // Arm a merged listener's accept that is unarmed: its re-arm's
            // push failed, or its backoff has passed (#915, #826).
            self.arm_merged_accepts();

            // The blocking wait itself is always performed; only the timing
            // around it is gated on `loop_diag`.
            let wait_start = if loop_diag {
                Some(std::time::Instant::now())
            } else {
                None
            };
            #[cfg(test)]
            if let Some(fault) = &self.driver.test_fault {
                fault.check()?;
                if fault
                    .error_on_worker
                    .compare_exchange(
                        self.driver.worker_index as u32 + 1,
                        0,
                        std::sync::atomic::Ordering::AcqRel,
                        std::sync::atomic::Ordering::Acquire,
                    )
                    .is_ok()
                {
                    return Err(crate::error::Error::Io(std::io::Error::other(
                        "injected event loop error",
                    )));
                }
            }
            // Don't block while tasks are already runnable (self-wakes
            // collected after the last poll pass, tasks woken from
            // on_tick): submit SQEs but return immediately so the ready
            // queue is polled now instead of after the next CQE or the end
            // of the wait's bound (indefinitely, with no bound).
            //
            // First release what futures dropped at a close since the last
            // poll pass queued, so an idle worker does not hold it until its
            // next completion, and a released timer no longer bounds the wait.
            crate::fs::release_orphans(&mut self.driver, &mut self.executor);
            self.complete_cancelled_disk();
            self.executor.collect_wakeups();
            // Tasks have read what they will read in this pass. The wait below
            // submits any re-arm, so a socket that ran out of buffers receives
            // again without another completion to wake the worker.
            self.driver.return_udp_buffers();
            self.driver.rearm_delayed_udp();
            self.resume_forward_recvs();
            // A task polled in the second pass may have consumed the bytes
            // ahead of a hangup; peek before blocking rather than at the next
            // completion.
            self.recheck_hangups();
            // Under `defer_recv_arm`, a wait with no completion pending would
            // block, and arming the deferred receives after it would take a
            // second, non-blocking pass. Arm them now instead; this enter
            // submits them.
            if self.driver.defer_recv_arm
                && !self.driver.deferred_recv_arms.is_empty()
                && !self.driver.ring.completion_pending()
            {
                self.arm_deferred_recvs();
            }
            // Declining to block still has to reap: under DEFER_TASKRUN the
            // kernel runs task_work only on a GETEVENTS enter, and
            // `submit_and_wait(0)` carries no such flag. Going through
            // `submit_and_get_events` (same single syscall) keeps completions
            // flowing while a task is runnable — otherwise a task that stays
            // runnable without queueing SQEs (so `flush()` takes its empty-SQ
            // shortcut) starves the whole worker of completions.
            //
            // A blocking wait ends by the next tick, the earliest timer, and
            // the earliest deadline from `Driver::next_deadline` (a
            // handshake, close or connect deadline, the send backstop's next
            // run, the end of a merged accept's backoff, the next retry of
            // what the ring refused, or a UDP re-arm delayed after a receive
            // error). The bound is
            // read here, after every task poll and orphan release of the
            // iteration, so a timer armed in this iteration bounds this wait.
            //
            // A zero bound (a deadline has passed) takes the non-blocking
            // enter: there is nothing to wait for.
            if self.may_block() {
                match self.wait_bound() {
                    Some(bound) if bound.is_zero() => {
                        self.driver.ring.submit_and_get_events()?;
                    }
                    Some(bound) => self.driver.ring.submit_and_wait_timeout(1, bound)?,
                    None => self.driver.ring.submit_and_wait(1)?,
                }
            } else {
                self.driver.ring.submit_and_get_events()?;
            }
            let mut wait_ns: u64 = 0;
            if let Some(start) = wait_start {
                wait_ns = start.elapsed().as_nanos() as u64;
                if wait_ns >= 1_000_000 {
                    diag_wait_ge_1ms += 1;
                }
                if wait_ns >= 5_000_000 {
                    diag_wait_ge_5ms += 1;
                }
                if wait_ns >= 10_000_000 {
                    diag_wait_ge_10ms += 1;
                }
                if wait_ns > diag_wait_ns_max {
                    diag_wait_ns_max = wait_ns;
                }
            }

            self.drain_completions();
            diag_cqes_1st += self.driver.cqe_batch.len() as u64;
            self.arm_deferred_recvs();

            // Check for shutdown after processing completions.
            if self.driver.shutdown_local || self.driver.shutdown_flag.load(Ordering::Relaxed) {
                // Log per-worker diagnostics before exiting.
                if loop_diag {
                    let dead_pct = if diag_iters > 0 {
                        100.0 * diag_dead_iters as f64 / diag_iters as f64
                    } else {
                        0.0
                    };
                    log::info!(
                        "[ringline diag] iters={diag_iters} dead={diag_dead_iters} ({dead_pct:.1}%) \
                         cqes_1st_avg={:.2} cqes_2nd_avg={:.2} \
                         tasks_1st_avg={:.2} tasks_fp_avg={:.2}",
                        diag_cqes_1st as f64 / diag_iters.max(1) as f64,
                        diag_cqes_2nd as f64 / diag_iters.max(1) as f64,
                        diag_tasks_1st as f64 / diag_iters.max(1) as f64,
                        diag_tasks_fp as f64 / diag_iters.max(1) as f64,
                    );
                    log::info!(
                        "[ringline stall] \
                         wait_ge_1ms={diag_wait_ge_1ms} wait_ge_5ms={diag_wait_ge_5ms} \
                         wait_ge_10ms={diag_wait_ge_10ms} wait_max={:.1}ms | \
                         work_ge_1ms={diag_work_ge_1ms} work_ge_5ms={diag_work_ge_5ms} \
                         work_ge_10ms={diag_work_ge_10ms} work_max={:.1}ms",
                        diag_wait_ns_max as f64 / 1_000_000.0,
                        diag_work_ns_max as f64 / 1_000_000.0,
                    );
                }
                self.driver.run_shutdown();
                return Ok(());
            }

            // Drain pending region-registry updates dispatched from
            // `Runtime::register_region` / `unregister_region`. Each
            // message is applied to this worker's ring + registry and then
            // acknowledged so the registrar can return to its caller.
            self.drain_region_control();
            // Retry send/close submissions that failed on a previous tick
            // (SQ was full). The SQ has been flushed by submit_and_wait above.
            self.drain_resubmit_retries();
            self.drain_send_retries();
            self.drain_close_retries();
            self.drain_shutdown_retries();
            self.drain_disconnect_retries();
            self.drain_send_pollout_retries();
            self.retry_recv_arms();
            self.retry_udp_resends();
            self.driver.ring.retry_disk_pushes();
            self.retry_connects(std::time::Instant::now());
            // Set the wait before the next retry of what the ring refused
            // again, or reset it once nothing is owed.
            let now = std::time::Instant::now();
            self.driver.after_push_retries(now);
            self.driver.tick_count += 1;
            if now >= admission_sample_at {
                admission_sample_at = now + std::time::Duration::from_millis(1);
                self.sample_send_admission();
            }

            // Wake the tasks whose timers have expired, and publish the load
            // if a tick is due.
            self.executor.fire_expired_timers();
            self.tick_if_due();
            // Resubmit the sends waiting for room if the backstop is due, and
            // time out the connects whose deadline has passed.
            self.run_send_backstop_if_due();
            self.rearm_deferred_hangups_if_due();
            self.check_connect_deadlines();

            // Check close_notify deadlines: force-close a TLS connection whose
            // close requested a close_notify and whose Close is still not
            // committed (`close_pending`) when the deadline elapses.
            self.check_close_notify_deadlines();
            self.check_handshake_deadlines();

            // Drain waker-based ready queue (from wakers fired during poll).
            self.executor.collect_wakeups();

            // Poll all ready tasks.
            let tasks_before = self.executor.ready_queue.len();
            self.poll_ready_tasks();
            // Release what futures dropped outside the executor left behind
            // (timer slots, spawns, pidfd waits, connects, blocking and resolve
            // entries, abandoned operations' results, abandoned opens' files,
            // abandoned reads' and writes' buffers). Before the drain below
            // dispatches this pass's completions, so an open whose future was
            // dropped during the pass is marked abandoned before its
            // completion is handled.
            crate::fs::release_orphans(&mut self.driver, &mut self.executor);
            self.complete_cancelled_disk();
            self.recheck_hangups();
            diag_tasks_1st += tasks_before as u64;
            if tasks_before == 0 {
                diag_dead_iters += 1;
            }

            // Flush any SQEs enqueued by poll_ready_tasks (e.g., client sends).
            // flush() does two things:
            //   1. submit() — delivers the SQEs to the kernel.
            //   2. enter(GETEVENTS, min=0) — triggers DEFER_TASKRUN task_work
            //      so deferred CQEs (send completions, recv arrivals) are
            //      posted to the CQ ring *before* flush() returns.
            // This means the drain_completions() below sees those CQEs
            // inline, eliminating the "dead" submit_and_wait(1) iteration
            // that would otherwise burn a full event-loop cycle just to
            // process send CQEs that wake no tasks (a send whose
            // `SendCompletion` was dropped wakes nothing).
            let _ = self.driver.ring.flush();

            // Non-blocking drain: consume the CQEs (primarily send completions)
            // that flush()'s GETEVENTS step posted to the CQ ring.
            // For a send whose completion was dropped, the pool slot and
            // the abandoned table entry are freed here. Draining inline
            // collapses the two-iteration pattern (dead send-CQE iter + live
            // recv-CQE iter) down to one.
            self.drain_completions();
            diag_cqes_2nd += self.driver.cqe_batch.len() as u64;

            // If the drain woke any tasks (recv CQEs that arrived while we
            // were running tasks and were flushed by the GETEVENTS enter),
            // run them now so their sends land in the SQ before we block.
            if !self.executor.ready_queue.is_empty() {
                diag_tasks_fp += self.executor.ready_queue.len() as u64;
                self.poll_ready_tasks();
                let _ = self.driver.ring.flush();
            }

            // on_tick callback (synchronous). Set the executor's
            // driver_state thread-local so user code that calls
            // `ringline::spawn()` / wakers / `with_state` works from
            // inside the handler.
            let handler = &mut self.handler;
            let driver_ptr = &mut self.driver as *mut Driver;
            let executor_ptr = &mut self.executor as *mut crate::runtime::Executor;
            let mut driver_state = DriverState {
                driver: unsafe { NonNull::new_unchecked(driver_ptr) },
                executor: unsafe { NonNull::new_unchecked(executor_ptr) },
            };
            let guard = unsafe { set_driver_state_guarded(&mut driver_state) };
            // catch_unwind keeps a panic in user tick code from unwinding past
            // the guard's scope with futures observing a dangling
            // CURRENT_DRIVER, and from killing the worker.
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

            self.finalize_pending_closes();

            // Hand the executor every send result that no CQE carried. Two
            // producers fill this queue and both of them have run by now:
            // the awaited send APIs, from `poll_ready_tasks`
            // and from `on_tick` (a message that queued no SQE at all), and
            // teardown, from any `drain_conn_send_queue` /
            // `force_finalize_close` / `reset_send_state` above — including
            // the `try_finalize_close` pass immediately preceding. Draining
            // once, here, is therefore the single point that covers all of
            // them, and nothing waits on it: `complete_send` wakes
            // the owner straight onto `Executor::ready_queue`, which the top
            // of the next iteration collects *before* deciding whether to
            // block, so a settled send is polled without a `submit_and_wait`
            // in between.
            self.drain_settled_sends();
            self.report_drop_panics();

            // One send-capacity wake per iteration, last — same placement,
            // and for the same reason, as the mio loop (#381). Copy-pool
            // slots come back at many points above (every send-family CQE
            // handler, the retry drains, `drain_conn_send_queue`, the
            // teardown inside `pending_finalize_closes`), and each of those
            // sets `capacity_released` rather than touching the executor.
            // Waking from inside `drain_completions` instead would leave the
            // slots that teardown released here unsignalled until after the
            // next `submit_and_wait`, which can block indefinitely — and a
            // parked bounded send would stall behind it.
            self.wake_capacity_if_released();

            // Record work-phase (everything except the blocking wait) duration.
            if let Some(start) = iter_start {
                // wait_ns was filled by the wait_start guard above — iter_start
                // and wait_start are Some iff loop_diag, so it is never stale
                // here. saturating_sub guards the (monotonic-clock-impossible)
                // elapsed < wait_ns edge so a skew can't produce a huge bucket.
                let work_ns = (start.elapsed().as_nanos() as u64).saturating_sub(wait_ns);
                if work_ns >= 1_000_000 {
                    diag_work_ge_1ms += 1;
                }
                if work_ns >= 5_000_000 {
                    diag_work_ge_5ms += 1;
                }
                if work_ns >= 10_000_000 {
                    diag_work_ge_10ms += 1;
                }
                if work_ns > diag_work_ns_max {
                    diag_work_ns_max = work_ns;
                }
            }

            diag_iters += 1;
        }
    }

    /// Apply any pending region register/unregister messages from the
    /// runtime registrar. Each message is acked individually; the registrar
    /// blocks on its caller until every worker reports.
    fn drain_region_control(&mut self) {
        use crate::region_registry::RegionControlMsg;
        // try_iter returns immediately when the channel is empty.
        loop {
            let msg = match self.driver.region_rx.try_recv() {
                Ok(m) => m,
                Err(_) => break,
            };
            match msg {
                RegionControlMsg::Register { slot, region, ack } => {
                    let result = match self.driver.fixed_buffers.set_slot(slot, &region) {
                        Err(e) => Err(io::Error::new(io::ErrorKind::InvalidInput, e.to_string())),
                        Ok(()) => {
                            let iov = libc::iovec {
                                iov_base: region.ptr() as *mut _,
                                iov_len: region.len(),
                            };
                            // Safety: caller of `register_region` guarantees the
                            // region outlives the registration.
                            let r =
                                unsafe { self.driver.ring.register_buffers_update_one(slot, iov) };
                            if r.is_err() {
                                // IORING_REGISTER_BUFFERS_UPDATE does not
                                // change the kernel slot when it fails, so the
                                // kernel slot is still empty. Clear the table
                                // entry that set_slot just wrote.
                                let _ = self.driver.fixed_buffers.clear_slot(slot);
                            }
                            r
                        }
                    };
                    let _ = ack.send(result);
                }
                RegionControlMsg::Unregister { slot, ack } => {
                    let _ = ack.send(self.clear_region_slot(slot));
                }
                RegionControlMsg::Release { slot, ack } => {
                    let result = if self.driver.fixed_buffers.is_occupied(slot) {
                        self.clear_region_slot(slot)
                    } else {
                        Ok(())
                    };
                    let _ = ack.send(result);
                }
            }
        }
    }

    /// Clear the table entry, then the kernel slot. Returns `InvalidInput` if
    /// the table slot is already empty. If the kernel call fails, the table
    /// slot stays empty and the kernel slot keeps the region; the registrar
    /// then does not reuse the slot.
    fn clear_region_slot(&mut self, slot: u16) -> io::Result<()> {
        self.driver
            .fixed_buffers
            .clear_slot(slot)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
            .and_then(|()| {
                let iov = libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0,
                };
                // Safety: clearing a slot does not reference any user
                // memory; iov is null/zero.
                unsafe { self.driver.ring.register_buffers_update_one(slot, iov) }
            })
    }

    /// Poll all tasks in the ready queue (both connection and standalone tasks).
    fn poll_ready_tasks(&mut self) {
        // First release what futures dropped outside the executor left
        // behind (for example, a closed connection's timer slot), so tasks
        // polled in this pass can reuse it.
        crate::fs::release_orphans(&mut self.driver, &mut self.executor);
        self.wake_writable_on_close();
        // Form raw pointers once and access driver/executor exclusively through
        // them for the duration of this method. This avoids Stacked Borrows
        // violations: accessing self.driver or self.executor directly after
        // forming these pointers would invalidate them, but futures dereference
        // them via with_state() during poll.
        let driver = &mut self.driver as *mut Driver;
        let executor = &mut self.executor as *mut Executor;

        // Safety: NonNull::new_unchecked is safe because we have valid pointers
        // from &mut self.driver and &mut self.executor above.
        let mut driver_state = DriverState {
            driver: unsafe { NonNull::new_unchecked(driver) },
            executor: unsafe { NonNull::new_unchecked(executor) },
        };
        let driver_state_guard = unsafe { set_driver_state_guarded(&mut driver_state) };

        // Safety: we have exclusive access to driver/executor via self, and
        // only access them through these raw pointers until the guard drops.
        let driver = unsafe { &mut *driver };
        let executor = unsafe { &mut *executor };

        // Per-batch dedup: collapse duplicate ready-queue entries that were
        // present at the START of this poll_ready_tasks call. N CQEs for the
        // same connection landing in one drain_completions batch push N copies
        // of the same id; without dedup, the second through Nth entries each
        // build a waker, set CURRENT_TASK_ID, and call take_ready → None —
        // pure overhead.
        //
        // Safety argument for lost-wakeup freedom:
        //
        // Dedup applies ONLY to entries at indices < initial_len (captured
        // before the loop). Entries appended to ready_queue *during* this call
        // have i >= initial_len and bypass the dedup check entirely — they are
        // processed unconditionally.
        //
        // Only the *internal* wake path appends mid-pass: executor.wake_task()
        // pushes straight onto executor.ready_queue (and, for the task being
        // polled right now, records the wake in its slot, so the poll loop
        // re-queues it after parking). A std::task::Waker does NOT — what a
        // future gets from its Context pushes onto the thread-local queue (or,
        // from another thread, the worker's inbox) in runtime/waker.rs, which
        // only reaches executor.ready_queue via
        // collect_wakeups() once this pass has ended. So a future that wakes
        // itself through its Context (the usual "yield to the executor"
        // pattern, `yield_now`) is not polled again within this pass. It is
        // polled in the next pass: the fast path after flush() and
        // drain_completions() in this iteration, or the next iteration.
        // tests/ready_queue_fairness.rs pins that it does not starve the
        // worker.
        //
        // This boundary is essential: without it, a future that parks itself
        // and then is immediately re-woken by another task in the same batch
        // (e.g. A wakes B, B's continuation wakes A) would be suppressed by
        // the dedup bit set for A's first occurrence, causing a lost wakeup.
        // With the boundary, only the initial-batch duplicates (from the drain)
        // are collapsed; in-flight wakeups from the futures themselves are
        // always honored.
        //
        // STANDALONE_BIT separates the two dedup arrays so a standalone task
        // and a connection task with the same low-bit index are never confused.
        // Arrays are pre-allocated in Executor (zero per-call heap allocation).
        // Bits are reset by scanning only the initial-batch slice.

        let initial_len = executor.ready_queue.len();

        // Bytes sealed before this pass (by the previous pass's last tasks,
        // or while completions were drained) do not count towards a flush
        // inside it.
        driver.send_copy_pool.take_sealed_bytes();

        let mut i = 0;
        while i < executor.ready_queue.len() {
            // Once the tasks polled so far have sealed `SUBMIT_AFTER_SEALED`
            // bytes of TLS records, flush the ring before polling the next
            // one. The SQEs pushed so far are submitted now, before the next
            // task seals its records, instead of after every ready task has
            // sealed (docs/journal/2026-12-tls-large-reply-copy-cost.md).
            if driver.send_copy_pool.sealed_bytes() >= SUBMIT_AFTER_SEALED {
                driver.send_copy_pool.take_sealed_bytes();
                metrics::RING.increment(metrics::ring::SUBMIT_MID_PASS);
                // A refused submit leaves the SQEs queued for the flush after
                // the pass, as it does there.
                let _ = driver.ring.flush();
            }
            let raw_id = executor.ready_queue[i];
            let in_initial_batch = i < initial_len;
            i += 1;

            if raw_id & STANDALONE_BIT != 0 {
                // Standalone task.
                let task_idx = (raw_id & !STANDALONE_BIT) as usize;
                if in_initial_batch && task_idx < executor.poll_dedup_standalone.len() {
                    if executor.poll_dedup_standalone[task_idx] {
                        // Duplicate in initial batch — skip.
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
                            // Drop the future, free the slot, and hand the
                            // panic to `panic_reporter`, which decides under
                            // the policy whether the worker keeps running. An
                            // uncaught panic here would end the worker thread
                            // and every connection on it.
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
                        // Duplicate in initial batch — skip.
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
                            driver.close_connection_graceful(conn_index);
                            // A bounded send waiting for capacity on a TLS
                            // connection would be refused once admitted (its
                            // record would follow the close_notify): fail it
                            // now.
                            if driver
                                .tls_table
                                .as_ref()
                                .is_some_and(|t| t.close_notify_sent(conn_index))
                            {
                                let generation = driver.connections.generation(conn_index);
                                executor.fail_waiting_bounded_sends(
                                    conn_index,
                                    generation,
                                    io::ErrorKind::NotConnected,
                                    "connection is closing",
                                );
                            }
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
                            // A panicking connection handler tears down the
                            // connection but must not take the worker
                            // thread with it.
                            // Close first: a half owned by a top-level `Select`
                            // drops below, after `catch_unwind`
                            // returned, and would otherwise send close_notify.
                            driver.close_connection(conn_index);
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

        // Reset dedup bits for the initial-batch entries only (those are the
        // only ones whose bits could have been set). Zero extra allocation —
        // we index into the ready_queue we already hold.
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

    fn drain_completions(&mut self) {
        // One arrival timestamp per batch for queued UDP datagrams (a vDSO
        // clock call per packet showed up on the hot path).
        if !self.driver.udp_sockets.is_empty() {
            self.driver.udp_batch_recv_at = std::time::Instant::now();
        }
        self.driver.cqe_batch.clear();
        self.driver.cqe_cursor = 0;

        self.driver.ring.reap(&mut self.driver.cqe_batch);
        // The completions just reaped are one batch: the receives among them
        // share one arrival time, read by the first.
        self.driver.recv_batch.begin();

        if let Some(interval) = self.driver.flush_interval {
            let mut last_flush = Instant::now();
            for i in 0..self.driver.cqe_batch.len() {
                let (user_data_raw, result, flags) = self.driver.cqe_batch[i];
                #[cfg(test)]
                if let Some(fault) = &self.driver.test_fault {
                    fault.check_cqe(user_data_raw);
                }
                self.driver.cqe_cursor = i + 1;
                self.dispatch_cqe(user_data_raw, result, flags);
                // Check the clock every 16 CQEs to amortise Instant::now() cost.
                if (i & 0xF) == 0xF {
                    let now = Instant::now();
                    if now.duration_since(last_flush) >= interval {
                        // Best effort latency optimization; SQEs submitted by next submit_and_wait.
                        let _ = self.driver.ring.flush();
                        last_flush = now;
                    }
                }
            }
        } else {
            for i in 0..self.driver.cqe_batch.len() {
                let (user_data_raw, result, flags) = self.driver.cqe_batch[i];
                #[cfg(test)]
                if let Some(fault) = &self.driver.test_fault {
                    fault.check_cqe(user_data_raw);
                }
                self.driver.cqe_cursor = i + 1;
                self.dispatch_cqe(user_data_raw, result, flags);
            }
        }
        // A completion in this batch can close a connection whose own task
        // waits in `writable`. Wake it now: after the loop's second drain
        // tasks are polled only if one is ready, and the Close's CQE drops
        // the connection's task.
        self.wake_writable_on_close();
    }

    /// Commit every close registered on `pending_finalize_closes` this
    /// iteration: by `close_connection` from a CQE handler or the task-exit
    /// arm, by `DriverCtx::close` from a task, or by `defer_finalize_close`
    /// from the completion that drained the connection's sends or
    /// `Shutdown`. Runs after `poll_ready_tasks`, so a task woken by a read
    /// error is polled, and a send it queues drains, before the Close is
    /// committed (#371). `try_finalize_close` is guarded: a connection with
    /// sends or a `Shutdown` still outstanding is dropped from the
    /// list here and registered again by the completion that drains it.
    fn finalize_pending_closes(&mut self) {
        if self.driver.pending_finalize_closes.is_empty() {
            return;
        }
        let mut pending = std::mem::take(&mut self.driver.pending_finalize_closes);
        for conn_index in pending.drain(..) {
            self.driver.try_finalize_close(conn_index);
        }
        self.driver.pending_finalize_closes = pending;
    }

    /// How long a blocking wait may last: until the next tick
    /// (`Driver::next_tick`), the earliest timer, or the earliest deadline
    /// from `Driver::next_deadline` (a handshake, close or connect deadline,
    /// the send backstop's next run, the deferred hangup poll re-arms
    /// (`hangup_rearm_at`), the end of a merged accept's backoff, the next
    /// retry of what the ring refused, or a UDP re-arm delayed after a
    /// receive error), whichever is first.
    /// Zero when that has passed. `None` when there is no tick and no
    /// deadline: the wait then lasts until a completion.
    fn wait_bound(&mut self) -> Option<std::time::Duration> {
        let earliest = [
            self.driver.next_tick,
            self.executor.timer_pool.next_deadline(),
            self.driver.next_deadline(),
        ]
        .into_iter()
        .flatten()
        .min()?;
        Some(earliest.saturating_duration_since(std::time::Instant::now()))
    }

    /// If the tick is due, publish the worker's load and set the next tick
    /// one interval from now. Connections closing is the other way the
    /// worker's count moves, and without this a worker that shed all its
    /// work would still look busy to its peers.
    fn tick_if_due(&mut self) {
        let (Some(due), Some(interval)) = (self.driver.next_tick, self.driver.tick_interval) else {
            return;
        };
        let now = std::time::Instant::now();
        if now >= due {
            self.driver.next_tick = Some(now + interval);
            self.publish_load();
        }
    }

    /// Whether the run loop may block waiting for a completion. It may not while a
    /// task is runnable, while a close released by the orphan drain awaits the
    /// end-of-iteration drain, while a deferred receive is unarmed, or once
    /// shutdown is pending.
    ///
    /// Pending closes: `release_orphans` at the top of the iteration can push to
    /// `pending_finalize_closes`, and only the drain at the end of the iteration
    /// submits the Close. With no tick timeout, a blocking wait would hold that
    /// Close until the next completion.
    ///
    /// Shutdown: the shutdown check in the run loop runs only after the wait.
    /// `request_shutdown()` sets `shutdown_local` without writing the eventfd.
    /// A `Runtime::shutdown` wake can already have been reaped by the drain
    /// after `flush()`, and the eventfd read is not re-armed once
    /// `shutdown_flag` is set. With no tick timeout, a blocking wait would
    /// never return in either case.
    ///
    /// Deferred receives: the pre-wait arm skips them when
    /// `completion_pending()` is true, which can mean task work that posts no
    /// completion, so a blocking wait could hold an unarmed deferred receive
    /// until an unrelated completion arrives.
    ///
    /// What the ring refused does not keep the worker from blocking: a
    /// receive arm, send, hangup poll, UDP re-arm, UDP resend, merged accept
    /// arm or disk-I/O command the ring could not take, or a submit the kernel refused with SQEs left queued, is
    /// retried after every wait, and the wait is bounded by its next retry
    /// (`Driver::push_retries_pending`, `Driver::push_retry`, part of
    /// `Driver::next_deadline`).
    fn may_block(&self) -> bool {
        let shutting_down =
            self.driver.shutdown_local || self.driver.shutdown_flag.load(Ordering::Relaxed);
        self.executor.ready_queue.is_empty()
            && self.driver.writable_close_wakes.is_empty()
            && self.driver.pending_finalize_closes.is_empty()
            && self.driver.deferred_recv_arms.is_empty()
            && !shutting_down
    }

    /// Arm the receives `park_recv` deferred (`Config::defer_recv_arm`), for
    /// connections still in the slot they were deferred in whose reader is
    /// still parked. An arm that closes the connection wakes the reader.
    fn arm_deferred_recvs(&mut self) {
        if self.driver.deferred_recv_arms.is_empty() {
            return;
        }
        let mut arms = std::mem::take(&mut self.driver.deferred_recv_arms);
        // Newest first: a reader that parked twice arms with its latest
        // `need`, and the older entry finds the receive armed.
        for &(conn_index, generation, need) in arms.iter().rev() {
            if self.driver.connections.generation(conn_index) != generation
                || !self.executor.recv_waiters[conn_index as usize]
            {
                continue;
            }
            if self.arm_direct_recv(conn_index, need) {
                self.executor.wake_recv(conn_index);
            }
        }
        arms.clear();
        if self.driver.deferred_recv_arms.is_empty() {
            self.driver.deferred_recv_arms = arms;
        }
    }

    /// Completion of a direct receive (`OpTag::RecvDirect`).
    ///
    /// The payload is the `direct_recvs` entry holding the accumulator
    /// buffer the kernel wrote into. The entry is removed here and only
    /// here. A completion whose connection closed, or whose slot now holds
    /// another connection, passes the buffer to `recycle_direct`: a buffer
    /// of at least 64 KiB for which `DirectPool::put` finds room stays in
    /// the pool, and any other is freed. For a live connection, the buffer
    /// goes back into the accumulator with the received bytes behind its
    /// contents, including on EOF and errors, so the bytes received before
    /// stay readable. The arrival is recorded before the bytes are placed,
    /// while `recv_direct_held` still counts the bytes the buffer held.
    fn handle_recv_direct(&mut self, ud: UserData, result: i32, flags: u32) {
        let slot = ud.payload() as usize;
        let Some(entry) = self
            .driver
            .direct_recvs
            .get_mut(slot)
            .and_then(Option::take)
        else {
            return;
        };
        self.driver.direct_recv_free.push(slot as u32);
        let conn_index = entry.conn_index;
        // A connection reading its socket after a failed send takes the bytes of
        // the receives that read its socket (`abort_connection`).
        let draining = self.driver.abort_drain_pending(conn_index);
        let live = self.driver.connections.get(conn_index).is_some_and(|c| {
            c.generation == entry.generation && (matches!(c.lifecycle, Lifecycle::Open) || draining)
        });
        if let Some(cs) = self.driver.connections.get_mut(conn_index)
            && cs.generation == entry.generation
        {
            cs.recv_direct_armed = false;
            cs.recv_direct_drained = result > 0 && !cqueue::sock_nonempty(flags);
        }
        let buf = match entry.buf {
            crate::backend::uring::driver::DirectRecvBuf::Accumulator(buf) => buf,
            crate::backend::uring::driver::DirectRecvBuf::Tls(buf) => {
                if !live {
                    metrics::RECV_DIRECT.increment(metrics::recv_direct::STALE);
                    // A closing connection still has its TLS state: end the
                    // receive there (`tls_recv_cancel`) so `release_tls_state`
                    // finds none in flight. Once the state is gone, `buf`
                    // holds whatever the receive owned and drops here.
                    let same = self.driver.connections.generation(conn_index) == entry.generation;
                    if same
                        && let Some(t) =
                            self.driver.tls_table.as_mut().filter(|t| t.has(conn_index))
                    {
                        crate::tls::tls_recv_cancel(t, conn_index, buf);
                    }
                    return;
                }
                self.handle_tls_recv_direct(conn_index, entry.generation, buf, result);
                return;
            }
        };
        if !live {
            if let Some(cs) = self.driver.connections.get_mut(conn_index)
                && cs.generation == entry.generation
            {
                cs.recv_direct_held = 0;
            }
            metrics::RECV_DIRECT.increment(metrics::recv_direct::STALE);
            self.driver.accumulators.recycle_direct(buf);
            return;
        }
        let received = result.max(0) as usize;
        if result > 0 {
            self.driver.record_arrival(conn_index, received);
        }
        // SAFETY: a non-negative result is the number of bytes the kernel
        // wrote at the buffer's length; a negative one wrote none.
        unsafe {
            self.driver
                .accumulators
                .attach_received(conn_index, buf, received);
        }
        if let Some(cs) = self.driver.connections.get_mut(conn_index) {
            cs.recv_direct_held = 0;
        }
        if draining {
            if result > 0 {
                metrics::BYTES.add(metrics::bytes::RECEIVED, received as u64);
                metrics::RECV_DIRECT.add(metrics::recv_direct::BYTES, received as u64);
            }
            // Receive again, without waiting, after a receive that returned
            // bytes, until one returns `-EAGAIN`, the end or an error, or
            // `ABORT_DRAIN_BUDGET` bytes have been read. `SOCK_NONEMPTY` is
            // not used: a Unix-domain socket does not report it before Linux
            // 6.17. After a failure of the receive in flight at the abort (its
            // cancel, or a `POLL_FIRST` receive's `-EAGAIN`), which read
            // nothing, receive once more.
            let (dontwait_armed, remaining) =
                match self.driver.abort_drains[conn_index as usize].as_mut() {
                    Some(d) => {
                        d.remaining = d.remaining.saturating_sub(received);
                        (d.dontwait_armed, d.remaining)
                    }
                    None => (true, 0),
                };
            let again = !self.close_submitted(conn_index)
                && remaining > 0
                && (result > 0 || (result < 0 && !dontwait_armed));
            if again && self.driver.begin_abort_drain(conn_index) {
                if let Some(d) = self.driver.abort_drains[conn_index as usize].as_mut() {
                    d.dontwait_armed = true;
                }
                return;
            }
            self.finish_abort_drain(conn_index);
            return;
        }
        if result > 0 {
            metrics::BYTES.add(metrics::bytes::RECEIVED, received as u64);
            metrics::RECV_DIRECT.add(metrics::recv_direct::BYTES, received as u64);
            if let Some(cs) = self.driver.connections.get_mut(conn_index)
                && cs.hangup_recheck
            {
                cs.hangup_recheck_due = true;
            }
            self.executor.wake_recv(conn_index);
            return;
        }
        // A hangup peek took the socket's pending error: this end of the
        // stream is that error, not a FIN.
        let result = match self.driver.connections.get(conn_index) {
            Some(cs) if result == 0 && cs.hangup_error != 0 => -cs.hangup_error,
            _ => result,
        };
        if result == 0 {
            // Peer FIN: the read half is finished and the connection stays
            // open for its task (`docs/half-close-design.md`). `truncated`
            // is the TLS case, which a direct connection is not.
            if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                cs.note_eof(false);
            }
            self.executor.wake_recv(conn_index);
            return;
        }
        if -result == libc::ECANCELED || -result == libc::EAGAIN {
            // Cancelled with the connection open, or a `POLL_FIRST` receive
            // the kernel could not arm a poll for, which io-wq completes with
            // `-EAGAIN` instead of receiving: the task re-arms when it parks
            // again, without `POLL_FIRST` (`recv_direct_drained` is clear).
            self.executor.wake_recv(conn_index);
            return;
        }
        // A connection holding bytes no task has read stays open, as behind
        // a hangup peek's error (`handle_hangup_peek`) and mio's `fail_read`:
        // the reader gets the bytes, then this error, and the task closes the
        // connection. A receive left armed by a read that stopped waiting
        // (a `timeout` around `with_data`) can fail this way while the task
        // is parked on something else.
        let keep_open = self.keeps_unread_bytes(conn_index);
        if let Some(cs) = self.driver.connections.get_mut(conn_index) {
            cs.read = ReadHalf::Error;
        }
        self.executor.fail_recv(
            conn_index,
            entry.generation,
            io::Error::from_raw_os_error(-result),
        );
        if !keep_open {
            self.driver.close_connection(conn_index);
        }
    }

    /// Act on what feeding received ciphertext to a TLS connection
    /// produced: finish the handshake (wake the connect waiter or spawn the
    /// accept task), wake the reader, record the peer's close_notify as the
    /// end of the read half, or close the connection on an error.
    fn apply_tls_recv_result(&mut self, conn_index: u32, result: crate::tls::TlsRecvResult) {
        match result {
            crate::tls::TlsRecvResult::HandshakeJustCompleted { peer_closed } => {
                let is_outbound = self
                    .driver
                    .connections
                    .get(conn_index)
                    .map(|c| c.outbound)
                    .unwrap_or(false);

                if is_outbound {
                    if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                        cs.established = true;
                    }
                    // Counted in with `established`; `handle_close` counts out.
                    metrics::CONNECTIONS_ACTIVE.increment();
                    // Wake connect waiter.
                    self.executor.wake_connect(conn_index, Ok(()));
                } else {
                    if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                        cs.established = true;
                    }
                    metrics::CONNECTIONS.increment(metrics::conn::ACCEPTED);
                    metrics::CONNECTIONS_ACTIVE.increment();
                    // Spawn async task for accepted connection.
                    self.spawn_accept_task(conn_index);
                }

                // Wake recv waiter if data accumulated during handshake.
                self.executor.wake_recv(conn_index);

                // The peer's close_notify came in the same feed as its
                // last handshake flight. Handle it as the `Closed` arm
                // does: the task reads what arrived, then EOF.
                if peer_closed && let Some(cs) = self.driver.connections.get_mut(conn_index) {
                    cs.note_eof(false);
                }
            }
            crate::tls::TlsRecvResult::Ok => {
                self.executor.wake_recv(conn_index);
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
                // The peer's close_notify ends the read half; the
                // connection stays open for its task.
                if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                    cs.note_eof(false);
                }
                self.executor.wake_recv(conn_index);
            }
        }
    }

    /// Completion of a live TLS connection's direct receive
    /// (`tls_recv_arm`): `buf` is what the receive owned, and `result` the
    /// bytes the kernel wrote, or an error. The bytes are fed to the engine,
    /// and the receive is re-armed while the handshake runs or after a hangup
    /// (`rearms_after_completion`); otherwise the next parked read arms it.
    /// Every path ends the receive in the engine.
    fn handle_tls_recv_direct(
        &mut self,
        conn_index: u32,
        generation: u32,
        buf: Option<Vec<u8>>,
        result: i32,
    ) {
        if result <= 0 {
            if let Some(t) = self.driver.tls_table.as_mut() {
                crate::tls::tls_recv_cancel(t, conn_index, buf);
            }
            if result == 0 {
                // TCP FIN. A clean end of stream if the peer's close_notify
                // was processed first; otherwise a truncation: reads resolve
                // `0` and `eof_truncated()` returns true.
                let close_notify_seen = self
                    .driver
                    .tls_table
                    .as_mut()
                    .and_then(|t| t.get_mut(conn_index))
                    .map(|tc| tc.peer_sent_close_notify);
                if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                    cs.note_eof(close_notify_seen == Some(false));
                }
                let established = self
                    .driver
                    .connections
                    .get(conn_index)
                    .is_some_and(|c| c.established);
                if !established {
                    // The handshake has not completed, so no task holds the
                    // connection and nothing else would close it. Close it
                    // here. An outbound connect resolves with
                    // `handshake_eof()`; an inbound connection has no task to
                    // report to.
                    self.executor
                        .wake_connect(conn_index, Err(crate::tls::handshake_eof()));
                    self.driver.close_connection(conn_index);
                    return;
                }
                self.executor.wake_recv(conn_index);
                return;
            }
            if -result == libc::ECANCELED {
                // Cancelled with the connection open: the task re-arms when it
                // parks again.
                self.executor.wake_recv(conn_index);
                return;
            }
            if -result == libc::EAGAIN {
                // A `POLL_FIRST` receive the kernel could not arm a poll for
                // (io-wq completes it with `-EAGAIN`). Receive again without
                // `POLL_FIRST`: now, while the handshake runs or after a
                // hangup, when no task parks to arm it; otherwise when the
                // task parks again.
                if self.driver.rearms_after_completion(conn_index) {
                    let _ = self.arm_direct_recv(conn_index, None);
                }
                self.executor.wake_recv(conn_index);
                return;
            }
            if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                cs.read = ReadHalf::Error;
            }
            let established = self
                .driver
                .connections
                .get(conn_index)
                .is_some_and(|c| c.established);
            if !established {
                self.executor
                    .wake_connect(conn_index, Err(io::Error::from_raw_os_error(-result)));
            }
            self.executor.fail_recv(
                conn_index,
                generation,
                io::Error::from_raw_os_error(-result),
            );
            // Plaintext no task has read yet stays readable: the read half
            // ends with the error, which a reader gets after the plaintext,
            // and the connection stays open until its task closes it. A
            // receive armed with no reader after the hangup can decrypt
            // records ahead of a reset (RINGLINE-57).
            if established && self.driver.recv_buffered(conn_index) > 0 {
                return;
            }
            self.driver.close_connection(conn_index);
            return;
        }
        let received = result as usize;
        metrics::BYTES.add(metrics::bytes::RECEIVED, received as u64);
        metrics::RECV_DIRECT.add(metrics::recv_direct::BYTES, received as u64);
        // The feed's plaintext is recorded as the growth of `recv_buffered`,
        // all at this batch's time.
        let buffered_before_feed = self.driver.arrival_feed_start(conn_index);
        let hold = self.driver.sealed_waiting(conn_index);
        let Some(tls_table) = self.driver.tls_table.as_mut() else {
            return;
        };
        let mut out = crate::tls::backend_uring::TlsOutput {
            sends: &mut self.driver.tls_out_scratch,
            held: &mut self.driver.tls_held_scratch,
            hold,
        };
        // SAFETY: the receive came from `tls_recv_arm` for this connection,
        // and the kernel wrote `received` bytes at its target, within the
        // length it was armed with.
        let mut tls_result = unsafe {
            crate::tls::backend_uring::feed_tls_received(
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
        // TLS output (handshake responses, alerts) goes through the send
        // queue, including on the error path, where an alert should still go
        // out before the close.
        if !self.place_tls_output(conn_index) {
            tls_result = crate::tls::TlsRecvResult::Error(sealed_output_too_large());
        }
        self.apply_tls_recv_result(conn_index, tls_result);
        if self.driver.rearms_after_completion(conn_index) && self.arm_direct_recv(conn_index, None)
        {
            self.executor.wake_recv(conn_index);
        }
    }

    /// Queue the TLS output a feed or flush placed in the driver's scratch:
    /// its sends through the connection's send queue, and its held bytes into
    /// the connection's sealed output (`Driver::hold_sealed`), whose ticket
    /// the admission queue gets now (`Driver::sync_sealed`), so that no send
    /// polled before the end of the iteration is encrypted ahead of it.
    /// Returns `false`, discarding the held bytes, when `Driver::hold_sealed`
    /// refuses them (see `handler::hold_sealed`).
    fn place_tls_output(&mut self, conn_index: u32) -> bool {
        if !self.driver.tls_out_scratch.is_empty() {
            let mut sends = std::mem::take(&mut self.driver.tls_out_scratch);
            self.driver.queue_built_sends(conn_index, &mut sends);
            self.driver.tls_out_scratch = sends;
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

    /// [`Driver::arm_direct_recv_or_close`], then hand any abort it recorded
    /// to the executor, so the reader it woke finds the error when polled.
    /// Every arm from the event loop goes through here; the one from a task
    /// poll (`park_recv`) drains the aborts itself.
    fn arm_direct_recv(&mut self, conn_index: u32, need: Option<usize>) -> bool {
        let closed = self.driver.arm_direct_recv_or_close(conn_index, need);
        if closed {
            for (index, generation, err) in self.driver.take_recv_aborts() {
                self.executor.fail_recv(index, generation, err);
            }
        }
        closed
    }

    /// Completion of a direct or TLS connection's hangup poll
    /// (`OpTag::HangupPoll`): the peer sent a FIN or a reset, or the socket
    /// has an error. On a TLS connection it sets `hangup_seen` and arms a
    /// receive, which is then re-armed after each completion until the end
    /// is read. On a direct connection: with a receive in flight, that
    /// receive sees it, and the
    /// connection goes on `hangup_rechecks` in case the receive returns bytes
    /// queued ahead of the end. With none, the hangup peek finds out whether
    /// bytes are queued ahead of it.
    /// `-ECANCELED` comes from the close's cancel lead or worker shutdown and
    /// changes nothing.
    fn handle_hangup_poll(&mut self, ud: UserData, result: i32) {
        let conn_index = ud.conn_index();
        let Some(cs) = self.driver.connections.get_mut(conn_index) else {
            return;
        };
        if cs.generation != ud.payload() {
            return;
        }
        cs.hangup_poll_armed = false;
        // A connection reading its socket after a failed send
        // (`abort_draining`) learns the end from those receives.
        if result < 0
            || !matches!(cs.lifecycle, Lifecycle::Open)
            || cs.recv_finished()
            || cs.abort_draining
        {
            return;
        }
        if !cs.recv_direct {
            // A TLS connection reads the rest of the stream through its
            // receive: re-armed after every completion from here until it reads
            // the close_notify, returns 0 at the FIN, or fails.
            cs.hangup_seen = true;
            if self.arm_direct_recv(conn_index, None) {
                self.executor.wake_recv(conn_index);
            }
            return;
        }
        if cs.hangup_peek_armed {
            return;
        }
        if cs.recv_direct_armed {
            // The receive returns the queued bytes or the end. If it returns
            // bytes, the recheck peeks once they are read and nothing is
            // armed, whether or not a read parks again.
            cs.hangup_recheck_due = true;
            if !cs.hangup_recheck {
                cs.hangup_recheck = true;
                let generation = cs.generation;
                self.driver.hangup_rechecks.push((conn_index, generation));
            }
            return;
        }
        // A peek that cannot be pushed is submitted again by the recheck.
        if !self.driver.submit_hangup_peek(conn_index)
            && let Some(cs) = self.driver.connections.get_mut(conn_index)
        {
            cs.hangup_recheck_due = true;
            if !cs.hangup_recheck {
                cs.hangup_recheck = true;
                let generation = cs.generation;
                self.driver.hangup_rechecks.push((conn_index, generation));
            }
        }
    }

    /// Completion of a hangup peek (`OpTag::HangupPeek`). A positive result
    /// means bytes are queued ahead of the end of the stream: they stay in
    /// the socket with it, the connection goes on `hangup_rechecks`, and a
    /// reader's receives deliver the bytes and then the end. Otherwise (0,
    /// the FIN alone, or an error) the stream has ended with nothing left in
    /// the socket. If no receive is in flight and nothing is buffered, the
    /// end is recorded on the read half, as a parked read would record it,
    /// and an error also closes the connection. Otherwise the connection
    /// goes on `hangup_rechecks`: buffered bytes stay readable, and once
    /// they are read the recheck peeks again. A peek error is kept in
    /// `hangup_error`, because the peek cleared the socket's pending error
    /// and whatever later finds the end has to report it.
    ///
    /// `-EAGAIN` (or `-EINTR`) means the socket has nothing queued, has not
    /// ended and has no pending error, so the hangup poll is armed again
    /// (`rearm_hangup_after_eagain`). `-ECANCELED` comes only from the close's
    /// cancel lead, which has made the connection `Closing`, and from worker
    /// shutdown, and changes nothing.
    fn handle_hangup_peek(&mut self, ud: UserData, result: i32) {
        let conn_index = ud.conn_index();
        let Some(cs) = self.driver.connections.get_mut(conn_index) else {
            return;
        };
        if cs.generation != ud.payload() {
            return;
        }
        cs.hangup_peek_armed = false;
        if !matches!(cs.lifecycle, Lifecycle::Open)
            || cs.recv_finished()
            || cs.abort_draining
            || result == -libc::ECANCELED
        {
            return;
        }
        if matches!(-result, libc::EAGAIN | libc::EINTR) {
            self.rearm_hangup_after_eagain(conn_index);
            return;
        }
        cs.hangup_peek_eagain = false;
        if result > 0 {
            cs.hangup_recheck_due = false;
            if !cs.hangup_recheck {
                cs.hangup_recheck = true;
                let generation = cs.generation;
                self.driver.hangup_rechecks.push((conn_index, generation));
            }
            return;
        }
        if cs.recv_direct_armed || self.driver.recv_buffered(conn_index) > 0 {
            // The end stays unseen until the buffered bytes are read; the
            // recheck peeks again then, whether or not a read parks.
            if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                if result < 0 {
                    cs.hangup_error = -result;
                }
                cs.hangup_recheck_due = true;
                if !cs.hangup_recheck {
                    cs.hangup_recheck = true;
                    let generation = cs.generation;
                    self.driver.hangup_rechecks.push((conn_index, generation));
                }
            }
            return;
        }
        // An earlier peek may have taken the socket's error.
        let result = match self.driver.connections.get(conn_index) {
            Some(cs) if result == 0 && cs.hangup_error != 0 => -cs.hangup_error,
            _ => result,
        };
        metrics::RECV_DIRECT.increment(metrics::recv_direct::HANGUP);
        if let Some(cs) = self.driver.connections.get_mut(conn_index) {
            if result == 0 {
                cs.note_eof(false);
            } else {
                cs.read = ReadHalf::Error;
            }
        }
        if result < 0 {
            self.executor.fail_recv(
                conn_index,
                ud.payload(),
                io::Error::from_raw_os_error(-result),
            );
            self.driver.close_connection(conn_index);
        }
        self.executor.wake_recv(conn_index);
    }

    /// Arm the hangup poll of an open connection whose hangup peek returned
    /// `-EAGAIN` or `-EINTR`. The peek is a `MSG_PEEK | MSG_DONTWAIT` receive,
    /// which completes with `-EAGAIN` when nothing is queued (recv(2)). A peek
    /// that returns `-EAGAIN` sees no data, no FIN and no pending socket error.
    /// After a hangup poll completion, the poll may have fired on something the
    /// peek does not see: a socket error that a send took first, or `EPOLLERR`
    /// for a non-empty error queue, which a receive without `MSG_ERRQUEUE` does
    /// not read. Without a poll, nothing would see a later FIN or reset while
    /// no read parks (PL1). A recheck peek that finds the poll still armed
    /// needs nothing.
    ///
    /// The first such peek re-arms the poll at once. A poll on a socket whose
    /// error queue stays non-empty completes at once (`EPOLLERR` cannot be
    /// masked), so after a second peek in a row returns `-EAGAIN` the re-arm
    /// waits `HANGUP_REARM_DELAY` (`rearm_deferred_hangups_if_due`) instead of
    /// spinning the worker. A peek that returns anything else resets this.
    fn rearm_hangup_after_eagain(&mut self, conn_index: u32) {
        let Some(cs) = self.driver.connections.get_mut(conn_index) else {
            return;
        };
        if cs.hangup_poll_armed {
            return;
        }
        if !cs.hangup_peek_eagain {
            cs.hangup_peek_eagain = true;
            self.driver.arm_hangup_poll(conn_index);
            return;
        }
        let generation = cs.generation;
        self.driver.hangup_rearms.push((conn_index, generation));
        if self.driver.hangup_rearm_at.is_none() {
            self.driver.hangup_rearm_at =
                Some(std::time::Instant::now() + super::driver::HANGUP_REARM_DELAY);
        }
    }

    /// Arm the hangup polls `rearm_hangup_after_eagain` deferred, once
    /// `Driver::hangup_rearm_at` has passed. Skips connections that closed,
    /// were recycled, finished reading, or have a poll or peek armed.
    fn rearm_deferred_hangups_if_due(&mut self) {
        match self.driver.hangup_rearm_at {
            Some(at) if std::time::Instant::now() >= at => {}
            _ => return,
        }
        self.driver.hangup_rearm_at = None;
        let list = std::mem::take(&mut self.driver.hangup_rearms);
        for &(conn_index, generation) in &list {
            let Some(cs) = self.driver.connections.get(conn_index) else {
                continue;
            };
            if cs.generation != generation
                || !matches!(cs.lifecycle, Lifecycle::Open)
                || cs.recv_finished()
                || cs.abort_draining
                || cs.hangup_poll_armed
                || cs.hangup_peek_armed
            {
                continue;
            }
            self.driver.arm_hangup_poll(conn_index);
        }
    }

    /// Submit the hangup polls that could not be submitted
    /// (`Driver::hangup_poll_retries`). Drops entries whose poll is armed and connections that
    /// closed, were recycled or finished reading.
    fn retry_hangup_polls(&mut self) {
        if self.driver.hangup_poll_retries.is_empty() {
            return;
        }
        let mut list = std::mem::take(&mut self.driver.hangup_poll_retries);
        list.retain(|&(conn_index, generation)| {
            let Some(cs) = self.driver.connections.get(conn_index) else {
                return false;
            };
            if cs.generation != generation || !cs.hangup_poll_retry {
                return false;
            }
            if !matches!(cs.lifecycle, Lifecycle::Open) || cs.recv_finished() || cs.abort_draining {
                if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                    cs.hangup_poll_retry = false;
                }
                return false;
            }
            // Clears `hangup_poll_retry` once the poll is armed; a failed
            // push leaves the entry, and pushes no second one.
            self.driver.arm_hangup_poll(conn_index);
            self.driver
                .connections
                .get(conn_index)
                .is_some_and(|cs| cs.hangup_poll_retry)
        });
        list.append(&mut self.driver.hangup_poll_retries);
        self.driver.hangup_poll_retries = list;
    }

    /// Push the UDP resends the ring refused (`Driver::udp_resend_retries`).
    /// A push refused again stays on the list.
    fn retry_udp_resends(&mut self) {
        if self.driver.udp_resend_retries.is_empty() {
            return;
        }
        let list = std::mem::take(&mut self.driver.udp_resend_retries);
        for ud in list {
            if !self.driver.push_udp_send(ud) {
                self.driver.udp_resend_retries.push(ud);
            }
        }
    }

    /// Arm the receives the ring refused (`Driver::recv_arm_retries`, #830).
    /// An entry is dropped if its connection was recycled, or if no receive
    /// is owed: no reader is parked and the connection is not a TLS one that
    /// re-arms after each completion (`rearms_after_completion`).
    /// `arm_direct_recv` drops the rest of the stale cases: a connection
    /// closing or finished reading, a receive already armed, and a hold by `forward_recv_over_cap` (`resume_forward_recvs` arms it). A push
    /// refused again puts the entry back, and an arm that closes the
    /// connection wakes the reader.
    fn retry_recv_arms(&mut self) {
        if self.driver.recv_arm_retries.is_empty() {
            return;
        }
        let mut list = std::mem::take(&mut self.driver.recv_arm_retries);
        for &(conn_index, generation, need) in &list {
            let Some(cs) = self.driver.connections.get_mut(conn_index) else {
                continue;
            };
            if cs.generation != generation || !cs.recv_arm_retry {
                continue;
            }
            cs.recv_arm_retry = false;
            if !self.executor.recv_waiters[conn_index as usize]
                && !self.driver.rearms_after_completion(conn_index)
            {
                continue;
            }
            if self.arm_direct_recv(conn_index, need) {
                self.executor.wake_recv(conn_index);
            }
        }
        list.clear();
        if self.driver.recv_arm_retries.is_empty() {
            self.driver.recv_arm_retries = list;
        }
    }

    /// Submit owed hangup polls (`retry_hangup_polls`), then peek again on
    /// the connections in `hangup_rechecks` whose `hangup_recheck_due` is
    /// set, once nothing is buffered or armed. The end of the
    /// stream behind bytes already delivered is then recorded on the read
    /// half even if no read parks after they are consumed. Drops connections
    /// that closed, were recycled or finished reading.
    fn recheck_hangups(&mut self) {
        self.retry_hangup_polls();
        if self.driver.hangup_rechecks.is_empty() {
            return;
        }
        let mut list = std::mem::take(&mut self.driver.hangup_rechecks);
        list.retain(|&(conn_index, generation)| {
            let Some(cs) = self.driver.connections.get(conn_index) else {
                return false;
            };
            if cs.generation != generation {
                return false;
            }
            if !matches!(cs.lifecycle, Lifecycle::Open) || cs.recv_finished() {
                if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                    cs.hangup_recheck = false;
                    cs.hangup_recheck_due = false;
                }
                return false;
            }
            if cs.hangup_recheck_due
                && !cs.recv_direct_armed
                && !cs.hangup_peek_armed
                && self.driver.recv_buffered(conn_index) == 0
                && self.driver.submit_hangup_peek(conn_index)
                && let Some(cs) = self.driver.connections.get_mut(conn_index)
            {
                cs.hangup_recheck_due = false;
            }
            true
        });
        // Entries added while this ran went onto the list swapped in.
        list.append(&mut self.driver.hangup_rechecks);
        self.driver.hangup_rechecks = list;
    }

    /// Complete with `-ECANCELED` the disk-I/O operations whose cancel
    /// found them still queued for a push (`Ring::submit_async_cancel`), as
    /// the kernel would have completed them. These go through `dispatch_cqe`,
    /// so `ring/cqe_processed` and `CQE_BY_TAG` count them although the
    /// kernel posted no CQE.
    fn complete_cancelled_disk(&mut self) {
        for ud in self.driver.ring.take_cancelled_disk() {
            self.dispatch_cqe(ud, -libc::ECANCELED, 0);
        }
    }

    fn dispatch_cqe(&mut self, user_data_raw: u64, result: i32, flags: u32) {
        metrics::RING.increment(metrics::ring::CQE_PROCESSED);
        let ud = UserData(user_data_raw);
        let tag = match ud.tag() {
            Some(t) => t,
            None => {
                // Unknown OpTag — most likely a future enum reorder or a
                // corrupted CQE. In debug builds, panic so the bug surfaces;
                // in release, swallow but increment the metric so it's at
                // least observable.
                debug_assert!(
                    false,
                    "dispatch_cqe: unknown OpTag {:#x} in user_data {:#x}",
                    (user_data_raw >> 56) & 0xFF,
                    user_data_raw,
                );
                metrics::RING.increment(metrics::ring::CQE_UNKNOWN_TAG);
                return;
            }
        };
        // Split the total by operation, because every question about
        // per-operation cost is really "which completions". The slot is the
        // discriminant; an unknown tag returned above and is counted by
        // CQE_UNKNOWN_TAG instead, so this and that counter partition
        // CQE_PROCESSED exactly.
        metrics::CQE_BY_TAG.increment(tag as usize);

        match tag {
            OpTag::AcceptMulti => self.handle_accept_multi(ud, result, flags),
            OpTag::RecvDirect => self.handle_recv_direct(ud, result, flags),
            OpTag::HangupPoll => self.handle_hangup_poll(ud, result),
            OpTag::HangupPeek => self.handle_hangup_peek(ud, result),
            OpTag::Send => self.handle_send(ud, result),
            OpTag::SendMsgZc => self.handle_send_msg_zc(ud, result, flags),
            OpTag::Close => self.handle_close(ud),
            OpTag::Shutdown => self.handle_shutdown(ud, result),
            // The `Close` CQE releases the slot. A failure of this lead
            // changes nothing and is not counted: `ENOTCONN` when the socket
            // is not connected (reset, failed connect, or both FINs
            // exchanged).
            OpTag::CloseShutdown => {}
            // Ignored likewise: the `Close` CQE releases the slot. The
            // cancelled requests' own CQEs arrive with `-ECANCELED`, usually
            // before the Close CQE, and take each handler's
            // `close_submitted` or closing-connection path.
            OpTag::CloseCancel => {}
            // Ignored likewise: what it read is discarded, and `-EAGAIN`
            // (nothing queued) or an error changes nothing.
            OpTag::CloseDrain => {}
            OpTag::Disconnect => self.handle_disconnect(ud),
            OpTag::EventFdRead => self.handle_eventfd_read(),
            OpTag::TlsSend => self.handle_send(ud, result),
            OpTag::Connect => self.handle_connect(ud, result),
            OpTag::Cancel => {}
            OpTag::RecvMsgUdp => {
                self.driver.note_udp_recv_cqe(ud.conn_index(), flags);
                self.handle_recv_msg_udp(ud, result, flags)
            }
            OpTag::SendMsgUdp => self.handle_send_msg_udp(ud, result),
            OpTag::SendUdp => self.handle_send_udp(ud, result),
            OpTag::NvmeCmd => self.handle_nvme_cmd(ud, result),
            OpTag::FileClose => self.handle_file_close(ud),
            OpTag::Fs => self.handle_file(crate::fs::FileKind::Fs, ud, result),
            OpTag::DirectIo => self.handle_file(crate::fs::FileKind::DirectIo, ud, result),
            OpTag::PidfdPoll => self.handle_pidfd_poll(ud, result),
            OpTag::SendPollOut => self.handle_send_pollout(ud, result, flags),
            OpTag::SendPollProbe => self.handle_send_poll_probe(ud, result),
            OpTag::SockOptInstall => self.handle_sockopt_install(ud, result),
            OpTag::SendMsgCoalesced => self.handle_send_msg_coalesced(ud, result),
            // No notification follows a plain `send`.
            OpTag::SendMsgZcDrain => self.handle_send_msg_zc(ud, result, 0),
        }
    }

    /// The `FixedFdInstall` CQE of a `SockOptFuture`: read or write the
    /// requested option on the fd (`apply_sock_opt`), close it, and wake the
    /// future. `result` is a real fd on success, a second reference to the
    /// socket, so every path closes it.
    fn handle_sockopt_install(&mut self, ud: crate::completion::UserData, result: i32) {
        let conn_index = ud.conn_index();
        let fd = (result >= 0).then(|| {
            use std::os::fd::FromRawFd;
            // SAFETY: a non-negative `FixedFdInstall` result is a fresh fd
            // owned by this process; nothing else holds it.
            unsafe { std::os::fd::OwnedFd::from_raw_fd(result) }
        });
        // The slot may have been recycled while the install was in flight;
        // its release woke the future (`handle_close`).
        if self.driver.connections.generation(conn_index) != ud.payload() {
            return; // `fd` drops.
        }
        let Some(req) = self.driver.send_queues[conn_index as usize].sockopt_req else {
            // Nothing requested: a dropped future left this install in
            // flight, or the future took an earlier install's result.
            return; // `fd` drops.
        };
        let read = match &fd {
            Some(fd) => {
                use std::os::fd::AsRawFd;
                apply_sock_opt(fd.as_raw_fd(), req)
            }
            None => Err(-result),
        };
        drop(fd);
        let state = &mut self.driver.send_queues[conn_index as usize];
        state.sockopt_result = Some(read);
        if let Some(task) = state.sockopt_task.take() {
            self.executor.wake_task(task);
        }
    }

    /// Install an accepted fd into a connection slot and start serving it.
    ///
    /// Shared by the two ways a connection arrives: the acceptor channel (pool
    /// mode) and a multishot accept CQE (merged mode). Consumes `raw_fd` — it
    /// is registered into the fixed-file table and then closed, or closed on
    /// any failure along the way.
    fn install_accepted(
        &mut self,
        raw_fd: std::os::fd::RawFd,
        listener: crate::ListenerId,
        peer_addr: crate::connection::PeerAddr,
    ) {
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

        if let Some(cs) = self.driver.connections.get_mut(conn_index) {
            cs.peer_addr = Some(peer_addr);
            cs.listener = Some(listener);
        }

        if self
            .driver
            .ring
            .register_files_update(conn_index, &[raw_fd])
            .is_err()
        {
            metrics::CONNECTIONS.increment(metrics::conn::ACCEPT_REGISTER_FAILED);
            self.driver.connections.release(conn_index);
            unsafe {
                libc::close(raw_fd);
            }
            return;
        }
        unsafe {
            libc::close(raw_fd);
        }

        self.driver.accumulators.reset(conn_index);
        self.driver.arrival[conn_index as usize].clear();
        self.driver.reset_send_state(conn_index);
        let tls_listener = self
            .driver
            .tls_table
            .as_ref()
            .is_some_and(|t| t.has_server_config_for(Some(listener)));
        // A TLS connection's receive and hangup poll are armed below, once its
        // TLS state exists.
        if !tls_listener && let Some(cs) = self.driver.connections.get_mut(conn_index) {
            // A plaintext connection receives directly into its accumulator.
            // Its receive is armed by its first parked read, and its hangup
            // poll below, once it is open.
            cs.recv_direct = true;
        }

        // TLS path: defer accept until handshake completes.
        if let Some(ref mut tls_table) = self.driver.tls_table
            && tls_table.has_server_config_for(Some(listener))
        {
            if tls_table.create(conn_index, Some(listener)).is_err() {
                self.driver.close_connection(conn_index);
                return;
            }
            let generation = self.driver.connections.generation(conn_index);
            let driver = &mut self.driver;
            driver
                .handshake_deadlines
                .arm(conn_index, generation, |i, g| {
                    crate::tls::handshake_deadline::in_progress(&driver.connections, i, g)
                });
            // The handshake's receives are armed after each completion; once
            // it is done, a parked read arms them. The hangup poll covers a
            // peer close while nothing reads.
            let _ = self.arm_direct_recv(conn_index, None);
            self.driver.arm_hangup_poll(conn_index);
            return;
        }

        // Plaintext path: mark established and spawn async task.
        if let Some(cs) = self.driver.connections.get_mut(conn_index) {
            cs.established = true;
        }
        self.driver.arm_hangup_poll(conn_index);
        metrics::CONNECTIONS.increment(metrics::conn::ACCEPTED);
        metrics::CONNECTIONS_ACTIVE.increment();
        self.spawn_accept_task(conn_index);
    }

    /// Arm this worker's multishot accept on each merged listener whose
    /// accept is unarmed, once `launch()` has listened and any backoff has
    /// passed.
    ///
    /// The run loop calls it at the start of every iteration; with every
    /// listener armed it returns after scanning `merged_accept_arms`. A push
    /// that fails (the submission queue is full, Domain Invariant 7) leaves
    /// that listener and the ones after it unarmed for the next iteration,
    /// and `may_block` keeps the worker from waiting on them.
    fn arm_merged_accepts(&mut self) {
        if let Some(at) = self.driver.merged_accept_retry_at {
            if std::time::Instant::now() < at {
                return;
            }
            self.driver.merged_accept_retry_at = None;
        }
        if !self
            .driver
            .merged_accept_arms
            .contains(&crate::backend::uring::driver::AcceptArm::Unarmed)
        {
            return;
        }
        if !self.driver.merged_accept_due() {
            return;
        }
        for i in 0..self.driver.merged_listeners.len() {
            if self.driver.merged_accept_arms[i]
                != crate::backend::uring::driver::AcceptArm::Unarmed
            {
                continue;
            }
            let (listener_index, ref sockets) = self.driver.merged_listeners[i];
            let fd = sockets.fd(self.driver.worker_index);
            if self
                .driver
                .ring
                .submit_accept_multi(listener_index, fd)
                .is_err()
            {
                return;
            }
            #[cfg(test)]
            {
                self.driver.merged_accept_pushes += 1;
            }
            self.driver.merged_accept_arms[i] = crate::backend::uring::driver::AcceptArm::Armed;
        }
    }

    /// Publish this worker's live connection count for its peers to read.
    ///
    /// One relaxed store of a value the table already tracks, so a peer
    /// choosing where to place a connection is not reading a stale number.
    fn publish_load(&self) {
        if let Some(ref loads) = self.driver.worker_loads {
            let n = self.driver.connections.active_count() as u32;
            loads[self.driver.worker_index].store(n, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Where a just-accepted connection should be served. `None` means here.
    ///
    /// Tier 1 of the rebalancing design: place while the connection is still
    /// nothing but an integer. The kernel's 4-tuple hash chose this worker, and
    /// for a client opening a pool of connections that hash is uneven — at N
    /// connections over N workers roughly 1/e of workers get none. Moving the
    /// fd now costs a channel send; moving it later is impossible, because
    /// everything a live connection owns is thread-local.
    fn placement_target(&self) -> Option<usize> {
        let loads = self.driver.worker_loads.as_ref()?;
        if self.driver.peer_accept.len() != loads.len() {
            return None;
        }
        let snapshot: Vec<u32> = loads
            .iter()
            .map(|l| l.load(std::sync::atomic::Ordering::Relaxed))
            .collect();
        let accepting: Vec<bool> = match self.driver.worker_accepting {
            Some(ref flags) => flags
                .iter()
                .map(|f| f.load(std::sync::atomic::Ordering::Relaxed))
                .collect(),
            None => vec![true; snapshot.len()],
        };
        choose_placement(
            &snapshot,
            &accepting,
            self.driver.worker_index,
            self.driver.connections.active_count() as u32,
        )
    }

    /// Hand a raw accepted fd to another worker.
    ///
    /// Returns it on failure so the caller serves it here instead — dropping it
    /// would be a connection the peer silently never sees.
    fn hand_off_accepted(
        &self,
        raw_fd: std::os::fd::RawFd,
        listener: crate::ListenerId,
        peer_addr: crate::connection::PeerAddr,
        target: usize,
    ) -> Result<(), (std::os::fd::RawFd, crate::connection::PeerAddr)> {
        let Some((tx, wake)) = self.driver.peer_accept.get(target) else {
            return Err((raw_fd, peer_addr));
        };
        // SAFETY: the caller owns `raw_fd` and gives it up here; a failed send
        // returns it below.
        let conn = crate::acceptor::AcceptedConn {
            fd: unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(raw_fd) },
            listener,
            peer: peer_addr,
        };
        match tx.try_send(conn) {
            Ok(()) => {
                if let Some(ref accept) = self.driver.accept_state {
                    accept.placed(target);
                }
                // Claim the slot on the target's behalf straight away. The
                // target only republishes once it drains, and a burst of
                // accepts all read the table before that happens — so without
                // this every worker in the burst picks the same "least loaded"
                // peer and herds onto it. The target's own publish corrects the
                // count a moment later.
                if let Some(ref loads) = self.driver.worker_loads {
                    loads[target].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                wake.wake();
                Ok(())
            }
            // Full or gone: keep it here rather than drop it.
            Err(
                crate::handoff::TrySendError::Full(conn)
                | crate::handoff::TrySendError::Disconnected(conn),
            ) => Err((std::os::fd::IntoRawFd::into_raw_fd(conn.fd), conn.peer)),
        }
    }

    /// A multishot accept completed (merged accept mode): it produced a
    /// connection, or it failed and the error is classified, and without
    /// `IORING_CQE_F_MORE` it ended and its listener is re-armed or stopped.
    ///
    /// `ud`'s conn_index field carries the listener index — there is no
    /// connection yet. Multishot accept delivers no `sockaddr`, so the peer
    /// comes from `getpeername(2)` on the accepted fd.
    fn handle_accept_multi(&mut self, ud: UserData, result: i32, flags: u32) {
        use crate::acceptor::AcceptErrorAction;
        use crate::backend::uring::driver::AcceptArm;
        let listener_index = ud.conn_index();
        let arm = self
            .driver
            .merged_listeners
            .iter()
            .position(|&(index, _)| index == listener_index);

        if result < 0 {
            let err = -result;
            // ECANCELED and EINVAL are what shutdown produces:
            // `ListenerSockets::shut_down` took the socket out of the
            // listening state. EBADF and ENOTSOCK are terminal too. EMFILE,
            // ENFILE, ENOBUFS and ENOMEM clear only when something else frees
            // an fd or memory, and an errno the acceptor does not list is
            // treated the same way. The kernel allocates the fd and the new
            // socket before it takes a connection off the accept queue, so an
            // accept re-armed at once fails again at once; the re-arm waits
            // `ACCEPT_ERROR_BACKOFF`, as the pool acceptor does (#826). Any
            // other error is transient (a signal, a connection that went away,
            // an error passed through from the new socket), and the accept is
            // re-armed at once.
            let action = if err == libc::ECANCELED {
                AcceptErrorAction::Stop
            } else {
                crate::acceptor::classify_accept_error(err)
            };
            match action {
                AcceptErrorAction::Stop => {
                    // Shutdown and `Runtime::stop_accepting` stop the listener
                    // on purpose; only an unrequested stop is counted.
                    let requested = self
                        .driver
                        .shutdown_flag
                        .load(std::sync::atomic::Ordering::Acquire)
                        || self
                            .driver
                            .accept_state
                            .as_ref()
                            .is_some_and(|accept| accept.is_stopping());
                    if !requested {
                        metrics::CONNECTIONS.increment(metrics::conn::ACCEPTOR_STOPPED);
                    }
                    if let Some(i) = arm {
                        self.driver.merged_accept_arms[i] = AcceptArm::Stopped;
                    }
                    return;
                }
                AcceptErrorAction::Backoff if !cqueue::more(flags) && arm.is_some() => {
                    metrics::CONNECTIONS.increment(metrics::conn::ACCEPT_ERROR_BACKOFF);
                    self.driver.merged_accept_retry_at =
                        Some(std::time::Instant::now() + crate::acceptor::ACCEPT_ERROR_BACKOFF);
                }
                AcceptErrorAction::Backoff | AcceptErrorAction::Retry => {}
            }
        } else {
            let raw_fd = result;
            // Merged mode has no acceptor thread, so this is the only place the
            // accepted socket's options get applied. Leaving it out is how
            // `tcp_nodelay(true)` came to be silently ignored here, costing 29x
            // under TLS when Nagle met the peer's delayed ACK (#460).
            //
            // TCP only: a merged listener is never a Unix socket
            // (SO_REUSEPORT does not apply to one), so there is no is_unix case
            // to consider as there is in the acceptor.
            crate::acceptor::apply_accepted_sockopts(raw_fd, self.driver.tcp_nodelay);
            let peer = crate::backend::sockaddr::getpeername_peer_addr(raw_fd).unwrap_or(
                crate::connection::PeerAddr::Tcp(std::net::SocketAddr::from(([0, 0, 0, 0], 0))),
            );
            let listener = crate::ListenerId::from_index(listener_index);
            match self.placement_target() {
                Some(target) => {
                    if let Err((fd, peer)) = self.hand_off_accepted(raw_fd, listener, peer, target)
                    {
                        self.install_accepted(fd, listener, peer);
                    }
                }
                None => self.install_accepted(raw_fd, listener, peer),
            }
            self.publish_load();
        }

        // Without IORING_CQE_F_MORE the kernel has dropped this listener's
        // arm; re-arm it or this worker silently stops accepting on it. The
        // other listeners' arms are unaffected (#827).
        if !cqueue::more(flags) {
            if let Some(i) = arm {
                self.driver.merged_accept_arms[i] = AcceptArm::Unarmed;
            }
            self.arm_merged_accepts();
        }
    }

    /// A deferred `shutdown(SHUT_WR)` has completed.
    ///
    /// It releases the hold on the Close: `Shutdown` names its socket as the
    /// registered-file slot `Fixed(conn_index)`, so `try_finalize_close` holds
    /// the `Close` that frees the slot until this CQE lands. Without that, the
    /// `Close` could complete first, the next accept could register the slot,
    /// and the kernel could then run the FIN against *that* connection — a live
    /// peer whose next send fails with `EPIPE` (#518). A failed result is
    /// counted (`connections{op="shutdown_failed"}`) and changes nothing else:
    /// the socket refused the FIN because it is already closed, and the Close
    /// goes ahead.
    ///
    /// The generation in the payload is checked for form's sake and for the
    /// counter: because the close now waits on this flag, a stale one should be
    /// unreachable, and `shutdown_stale` existing at all would mean the gate
    /// leaked somewhere.
    fn handle_shutdown(&mut self, ud: UserData, result: i32) {
        let conn_index = ud.conn_index();
        let idx = conn_index as usize;
        if idx >= self.driver.send_queues.len() {
            return;
        }
        if self.driver.connections.generation(conn_index) != ud.payload() {
            crate::metrics::RING.increment(crate::metrics::ring::SHUTDOWN_STALE);
            return;
        }
        if result < 0 {
            metrics::CONNECTIONS.increment(metrics::conn::SHUTDOWN_FAILED);
        }
        self.driver.send_queues[idx].shutdown_inflight = false;
        self.driver.defer_finalize_close(conn_index);
    }

    /// `abort`'s disconnect has completed. Its result is ignored, as a close
    /// lead's is: the `Close` runs whatever the disconnect returned. A lone
    /// one (`Disconnect::Alone`) held the `Close`, which frees the slot it
    /// names, so this releases the hold and registers the connection for the
    /// end-of-iteration drain, as `handle_shutdown` does. One chained ahead
    /// of a `Close` changes nothing here, and neither does one whose slot has
    /// been released (its generation changed).
    fn handle_disconnect(&mut self, ud: UserData) {
        let conn_index = ud.conn_index();
        let idx = conn_index as usize;
        if idx >= self.driver.send_queues.len()
            || self.driver.connections.generation(conn_index) != ud.payload()
        {
            return;
        }
        let state = &mut self.driver.send_queues[idx];
        if state.disconnect == Disconnect::Alone {
            state.disconnect = Disconnect::None;
            self.driver.defer_finalize_close(conn_index);
        }
    }

    fn handle_eventfd_read(&mut self) {
        // `launch()` wakes every worker right after it listens on the merged
        // sockets, so this is where the arm actually happens — the call in
        // `run()` runs before the gate is up and is only for a worker that
        // starts late enough to find it already set.
        self.arm_merged_accepts();

        // Drain accept channel (server mode only).
        {
            loop {
                let item = match self.driver.accept_rx {
                    Some(ref rx) => rx.try_recv().ok(),
                    None => None,
                };
                let Some(crate::acceptor::AcceptedConn {
                    fd,
                    listener,
                    peer: peer_addr,
                }) = item
                else {
                    break;
                };
                let raw_fd = std::os::fd::IntoRawFd::into_raw_fd(fd);
                self.install_accepted(raw_fd, listener, peer_addr);
                // After the install, so `Runtime::stop_accepting` returns
                // only once the connection has a task or is closed.
                if let Some(ref accept) = self.driver.accept_state {
                    accept.handled(self.driver.worker_index);
                }
            }
        }
        self.publish_load();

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

        // on_notify (synchronous). Set the executor's driver_state
        // thread-local so user code that calls `ringline::spawn()` /
        // wakers / `with_state` works from inside the handler.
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

        // Re-arm eventfd read. Track whether the re-arm succeeded so the
        // event loop can retry on the next tick if the SQ was full.
        if !self.driver.shutdown_flag.load(Ordering::Relaxed) {
            self.driver.eventfd_armed = self
                .driver
                .ring
                .submit_eventfd_read(self.driver.eventfd, self.driver.eventfd_buf.as_mut_ptr())
                .is_ok();
        }
    }

    /// Complete a copy send from a pool slot: `OpTag::Send`, and
    /// `OpTag::TlsSend` for a TLS connection's handshake and alert records
    /// and the ciphertext chunks of an application send before its last.
    fn handle_send(&mut self, ud: UserData, result: i32) {
        let conn_index = ud.conn_index();
        let payload = ud.payload();
        let pool_slot = UserData::send_payload_slot(payload);

        // Slot-liveness guard: the slot was already released on a
        // pre-submission error path (no CQE was expected) — nothing to do.
        if !self.driver.send_copy_pool.in_use(pool_slot) {
            return;
        }

        // Identity guard: a Send CQE can outlive its connection slot (a close
        // submitted while this send was still in flight). The slot is still
        // in_use — owned by the orphaned send — so liveness alone would let
        // this CQE be misattributed to whatever connection now occupies the
        // reused index (resubmitting the dead connection's bytes onto the new
        // occupant's socket, draining its queue, or failing its send). The
        // payload carries the submitting connection's truncated generation;
        // on mismatch this CQE is the kernel's last reference to the slot:
        // release it and touch nothing else.
        if self.driver.connections.generation(conn_index) & 0xFFFF
            != u32::from(UserData::send_payload_gen(payload))
        {
            // The slot may still name an awaited send, and `release`
            // debug-asserts rather than drop a live id — so take it. It is
            // deliberately *not* settled: this completion belongs to the
            // connection the CQE outlived, and `Executor::remove_connection`
            // already recorded a provisional `Aborted` for that operation
            // when the connection went away. Per #381 a driver result
            // overrides that abort, which is exactly what must not happen
            // here — the result describes a dead occupant's send.
            if let Some((id, _len)) = self.driver.send_copy_pool.take_send_id(pool_slot) {
                self.executor.forget_send(id);
            }
            self.release_pool_slot(pool_slot);
            return;
        }

        if result > 0 {
            if self
                .driver
                .send_copy_pool
                .try_advance(pool_slot, result as u32)
                .is_some()
            {
                if self.close_submitted(conn_index) {
                    let settles = self.driver.send_copy_pool.take_send_id(pool_slot);
                    self.release_pool_slot(pool_slot);
                    if let Some((id, _logical_len)) = settles {
                        self.settle_send(id, Err(io::Error::from_raw_os_error(libc::ECANCELED)));
                    }
                    return;
                }
                self.wait_for_room(conn_index, ud, false);
                return;
            }
            let total = self.driver.send_copy_pool.original_len(pool_slot);
            // Take the send this slot settles before releasing it: the slot
            // is about to be recycled, and `release` debug-asserts rather
            // than let a live id go with it.
            let settles = self.driver.send_copy_pool.take_send_id(pool_slot);
            metrics::BYTES.add(metrics::bytes::SENT, total as u64);
            self.release_pool_slot(pool_slot);

            // Pop the next queued send (if any) into the kernel, then
            // register a deferred close for the end-of-iteration drain:
            // submit_next_queued may have just emptied the queue and
            // cleared `in_flight`, which is when a close_pending connection
            // is ready to close.
            self.driver.submit_next_queued(conn_index);
            self.wake_writable_if_unblocked(conn_index);
            self.driver.defer_finalize_close(conn_index);

            // Only a send's final slot carries its id, so the send
            // settles once, when its final chunk completes, with the
            // *logical* (plaintext) length its caller passed. The wire bytes
            // differ under TLS.
            if let Some((id, logical_len)) = settles {
                self.driver.end_logical_send(conn_index);
                self.settle_send(id, Ok(logical_len));
            }
            return;
        }

        // The socket send buffer is full. The pool slot still holds the unsent
        // bytes, so don't release it, don't drain the queue and don't settle
        // the send.
        let errno = -result;
        if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK {
            if self.close_submitted(conn_index) {
                let settles = self.driver.send_copy_pool.take_send_id(pool_slot);
                self.release_pool_slot(pool_slot);
                if let Some((id, _logical_len)) = settles {
                    self.settle_send(id, Err(io::Error::from_raw_os_error(libc::ECANCELED)));
                }
                return;
            }
            self.wait_for_room(conn_index, ud, true);
            metrics::POOL.increment(metrics::pool::SEND_EAGAIN);
            return;
        }

        let settles = self.driver.send_copy_pool.take_send_id(pool_slot);
        self.release_pool_slot(pool_slot);
        self.driver.drain_conn_send_queue(conn_index);
        // A failed send ends the connection: the queue behind it is gone, so
        // a later send would reach the peer after a gap, and the reader is
        // told why. On a TLS connection whose read half already ended with a
        // receive error behind unread plaintext, it ends only the write half
        // (`abort_connection`).
        self.abort_connection(conn_index, Self::send_error(result));
        self.driver.defer_finalize_close(conn_index);

        if let Some((id, _logical_len)) = settles {
            self.settle_send(id, Err(Self::send_error(result)));
        }
    }

    /// Wait for room for the rest of send `ud`, after it came back short or
    /// (`eagain`) with `-EAGAIN`. Resubmitting now would return `-EAGAIN`.
    ///
    /// A `POLLOUT` poll usually ends the wait. Once the peer has half-closed, a
    /// one-shot poll completes at once with `POLLRDHUP` and no `POLLOUT`, so it
    /// cannot wait. `handle_send_pollout` then arms a multishot poll, which is
    /// edge-triggered: it reports `POLLRDHUP` once, and then `POLLOUT` when room
    /// appears. A multishot poll stays armed until the connection closes.
    ///
    /// `-EAGAIN` from a send made on a `POLLOUT` arms the multishot poll too. A
    /// socket reporting both would otherwise repeat a poll and a send forever.
    ///
    /// A `SendHalf::writable` future waits on the same poll, once nothing is
    /// queued or waiting on the connection: it arms it one shot when none is
    /// armed, and `handle_send_pollout` wakes it on the `POLLOUT` or error
    /// that ends the wait. Once the poll is multishot (after the peer
    /// half-closes, or after a send made on a `POLLOUT` got `EAGAIN`), it
    /// reports only changes, so the future also arms a one-shot
    /// `SendPollProbe` (`handle_send_poll_probe`). After the peer half-closes
    /// the probe completes at once, with `POLLOUT` if the socket is writable
    /// then; otherwise it completes when the socket becomes writable.
    ///
    /// Every call marks the awaited sends in flight on the connection as
    /// having waited for room (`SendCompletion::waited_for_room`).
    fn wait_for_room(&mut self, conn_index: u32, ud: UserData, eagain: bool) {
        self.executor.mark_sends_waited_for_room(conn_index);
        let generation = self.driver.connections.generation(conn_index);
        let state = &mut self.driver.send_queues[conn_index as usize];
        state.waiting_send = Some(ud.raw());
        // Under `SendAdmissionOrder::Budget` this send, and so the
        // connection's most recent one, waited for room
        // (`ConnSendState::room_waited`).
        if self.driver.track_room_waits {
            state.room_waited = true;
            state.send_waited = true;
        }
        if !state.on_send_backstop {
            state.on_send_backstop = true;
            self.driver
                .send_backstop_list
                .push((conn_index, generation));
        }
        if std::mem::take(&mut state.pollout_seen) {
            self.resubmit_waiting_send(conn_index, true);
            return;
        }
        if state.send_poll == SendPoll::None {
            let multi = eagain && state.resubmitted_on_pollout;
            self.arm_send_poll(conn_index, multi);
        }
    }

    /// Arm the connection's `SendPollOut`, or queue it if the SQ is full.
    fn arm_send_poll(&mut self, conn_index: u32, multi: bool) {
        self.driver.arm_send_poll(conn_index, multi);
    }

    /// End a `writable` future's wait on `conn_index` with `event`, and wake
    /// its task. Does nothing when no future waits.
    fn end_writable_wait(&mut self, conn_index: u32, event: WritableEvent) {
        let state = &mut self.driver.send_queues[conn_index as usize];
        let Some(task) = state.writable_task.take() else {
            return;
        };
        state.writable_event = Some((task, event));
        self.executor.wake_task(task);
    }

    /// Wake a `writable` future that waits for `conn_index`'s queued and
    /// waiting sends, once there are none: it then starts its wait on the
    /// socket. A future already waiting on the socket is left to the poll's
    /// completion.
    fn wake_writable_if_unblocked(&mut self, conn_index: u32) {
        self.unblock_writable(conn_index, None);
    }

    /// As `wake_writable_if_unblocked`, when what unblocked the future is a
    /// send that waited for room, or one parked on a retry list, going into
    /// the kernel: that send may take the room, so the future gets
    /// `Recheck`, as on the `POLLOUT` of a poll it waits on, and waits for
    /// the send to leave the kernel before it arms.
    fn recheck_writable_if_unblocked(&mut self, conn_index: u32) {
        self.unblock_writable(conn_index, Some(WritableEvent::Recheck));
    }

    fn unblock_writable(&mut self, conn_index: u32, event: Option<WritableEvent>) {
        let state = &mut self.driver.send_queues[conn_index as usize];
        if state.writable_blocked
            && state.queue.is_empty()
            && state.waiting_send.is_none()
            && !state.resubmit_queued
            && let Some(task) = state.writable_task.take()
        {
            state.writable_blocked = false;
            if let Some(event) = event {
                state.writable_event = Some((task, event));
            }
            self.executor.wake_task(task);
        }
    }

    /// A send of `conn_index` parked on a retry list went through: clear
    /// `resubmit_queued`, and wake a `writable` future that waited for it.
    fn resubmit_pushed(&mut self, conn_index: u32) {
        if std::mem::take(&mut self.driver.send_queues[conn_index as usize].resubmit_queued) {
            self.recheck_writable_if_unblocked(conn_index);
        }
    }

    /// Wake the `writable` futures on connections whose close was requested
    /// since the last pass (`Driver::writable_close_wakes`). Each finds the
    /// close requested when polled and fails with the error its connection
    /// recorded, or `NotConnected`.
    fn wake_writable_on_close(&mut self) {
        while let Some((conn_index, generation)) = self.driver.writable_close_wakes.pop() {
            if self.driver.connections.generation(conn_index) != generation {
                continue;
            }
            let state = &mut self.driver.send_queues[conn_index as usize];
            if let Some(task) = state.writable_task.take() {
                state.writable_blocked = false;
                self.executor.wake_task(task);
            }
        }
    }

    /// Whether a `writable` future waits on `conn_index`.
    fn writable_waits(&self, conn_index: u32) -> bool {
        self.driver.send_queues[conn_index as usize]
            .writable_task
            .is_some()
    }

    /// Resubmit the rest of the connection's waiting send, if it has one. With
    /// the SQ full, the send moves to `pending_resubmit_retries`.
    fn resubmit_waiting_send(&mut self, conn_index: u32, on_pollout: bool) {
        let state = &mut self.driver.send_queues[conn_index as usize];
        let Some(raw) = state.waiting_send.take() else {
            return;
        };
        state.resubmitted_on_pollout = on_pollout;
        let generation = self.driver.connections.generation(conn_index);
        // A `writable` future waiting for this send goes on only once it is
        // in the kernel, and then waits for it to leave; until a retry
        // pushes it, it counts as queued.
        if self.resubmit_send(conn_index, generation, UserData(raw)) {
            self.recheck_writable_if_unblocked(conn_index);
        } else {
            self.driver
                .pending_resubmit_retries
                .push((conn_index, generation, raw));
            self.driver.send_queues[conn_index as usize].resubmit_queued = true;
        }
    }

    /// Push the rest of send `ud` again, by its kind: a copy send from a pool
    /// slot (`Send`, `TlsSend`, resubmitted with the tag it was submitted
    /// with), a coalesced `sendmsg`, or a send slab entry. Returns whether the
    /// ring took it.
    fn resubmit_send(&mut self, conn_index: u32, generation: u32, ud: UserData) -> bool {
        match ud.tag() {
            Some(tag @ (OpTag::Send | OpTag::TlsSend)) => {
                let pool_slot = UserData::send_payload_slot(ud.payload());
                let (ptr, remaining) = self.driver.send_copy_pool.current_ptr_remaining(pool_slot);
                if tag == OpTag::TlsSend {
                    self.driver
                        .ring
                        .submit_tls_send(conn_index, generation, ptr, remaining, pool_slot)
                        .is_ok()
                } else {
                    self.driver
                        .ring
                        .submit_send_copied(conn_index, generation, ptr, remaining, pool_slot)
                        .is_ok()
                }
            }
            Some(OpTag::SendMsgCoalesced) => {
                let slab_idx = ud.payload() as u16;
                let msg_ptr = self.driver.send_slab.msghdr_ptr(slab_idx);
                self.driver
                    .ring
                    .submit_send_msg_coalesced(conn_index, msg_ptr, slab_idx)
                    .is_ok()
            }
            _ => {
                let slab_idx = ud.payload() as u16;
                let msg_ptr = self.driver.send_slab.msghdr_ptr(slab_idx);
                if self.driver.send_slab.plain_send(slab_idx) {
                    self.submit_slab_drain(OpTag::SendMsgZcDrain, conn_index, slab_idx)
                        .is_ok()
                } else if self.driver.send_slab.plain_msg(slab_idx) {
                    self.driver
                        .ring
                        .submit_send_msg(conn_index, msg_ptr, slab_idx)
                        .is_ok()
                } else if let Some(buf_index) = self.driver.send_slab.fixed_buf(slab_idx) {
                    // A zero-copy run from the registered send pool
                    // (RINGLINE-64): the rest still lies in the pool's buffer.
                    self.driver
                        .ring
                        .submit_send_msg_zc_fixed(conn_index, msg_ptr, buf_index, slab_idx)
                        .is_ok()
                } else {
                    self.driver
                        .ring
                        .submit_send_msg_zc(conn_index, msg_ptr, slab_idx)
                        .is_ok()
                }
            }
        }
    }

    /// Fail the send `ud` names, through the completion path it would have
    /// taken, and so with what that path does: on a connection whose close is
    /// not yet requested, the connection closes and the reader is handed the
    /// error (`abort_connection`), except an established TLS connection whose
    /// read half already ended with a receive error behind unread plaintext,
    /// which stays open with its write half shut; on one already closing,
    /// nothing is recorded; a zero-copy entry stays for its notifications.
    fn fail_waiting_send(&mut self, ud: UserData, result: i32) {
        match ud.tag() {
            Some(OpTag::Send) => self.handle_send(ud, result),
            Some(OpTag::TlsSend) => self.handle_send(ud, result),
            Some(OpTag::SendMsgCoalesced) => self.handle_send_msg_coalesced(ud, result),
            _ => self.handle_send_msg_zc(ud, result, 0),
        }
    }

    /// Handle a `SendPollOut` CQE. See [`Self::wait_for_room`].
    fn handle_send_pollout(&mut self, ud: UserData, result: i32, flags: u32) {
        let conn_index = ud.conn_index();
        // The poll outlived its connection. `handle_close` dealt with the send.
        if self.driver.connections.generation(conn_index) != ud.payload() {
            return;
        }
        let close_submitted = self.close_submitted(conn_index);
        let state = &mut self.driver.send_queues[conn_index as usize];
        let multi = state.send_poll == SendPoll::Multi;
        let more = cqueue::more(flags);
        if !more {
            state.send_poll = SendPoll::None;
        }

        let error = if result < 0 {
            Some(result)
        } else if close_submitted {
            Some(-libc::ECANCELED)
        } else {
            None
        };
        if let Some(error) = error {
            // With nothing waiting, this is the cancel the `Close` came with,
            // or a poll that outlived its send.
            if let Some(raw) = state.waiting_send.take() {
                self.fail_waiting_send(UserData(raw), error);
            }
            self.end_writable_wait(conn_index, WritableEvent::Failed(-error));
            return;
        }

        let mask = result as u32;
        let pollout = mask & libc::POLLOUT as u32 != 0;
        let hangup = mask & (libc::POLLERR | libc::POLLHUP) as u32 != 0;
        // A `writable` future ends its wait on a `POLLOUT`, an error or a
        // hangup, after any waiting send is resubmitted. A poll that reports
        // none of them and has ended is armed again, as for a waiting send:
        // a one-shot poll that reports `POLLRDHUP` alone is followed by a
        // multishot poll.
        let writable = self.writable_waits(conn_index);
        let state = &mut self.driver.send_queues[conn_index as usize];
        if state.waiting_send.is_none() {
            state.pollout_seen = pollout && state.in_flight;
            if writable {
                if hangup {
                    let errno = writable_errno(mask);
                    self.end_writable_wait(conn_index, WritableEvent::Failed(errno));
                } else if pollout {
                    self.end_writable_wait(conn_index, WritableEvent::Room);
                } else if !more {
                    self.arm_send_poll(conn_index, !multi);
                }
            }
            return;
        }
        // A hangup ends a waiting future's wait before the resubmit, whose
        // wake would otherwise take the future's task with a `Recheck`.
        if writable && hangup {
            self.end_writable_wait(conn_index, WritableEvent::Failed(writable_errno(mask)));
        }
        // On an error or a hangup, the resubmit returns the socket's error. A
        // multishot poll's edge does not fire again, so this cannot spin.
        if pollout || (multi && hangup) {
            self.resubmit_waiting_send(conn_index, true);
        } else if !more {
            self.arm_send_poll(conn_index, !multi);
        }
        // The send just resubmitted on this POLLOUT may take the room, so a
        // future waiting on the socket looks again rather than resolve.
        if writable && pollout && !hangup {
            self.end_writable_wait(conn_index, WritableEvent::Recheck);
        }
    }

    /// Handle a `SendPollProbe` CQE: the one-shot poll a `writable` future
    /// arms while the connection's `SendPollOut` is multishot. After the peer
    /// half-closes it completes at once, with `POLLOUT` if the socket is
    /// writable then; otherwise it completes when the socket becomes
    /// writable. A `POLLOUT`, an error or a hangup resubmits a send waiting
    /// for room and ends the future's wait; without them the future waits for
    /// the multishot poll's next `POLLOUT`, and a multishot poll that has
    /// ended meanwhile is armed again.
    fn handle_send_poll_probe(&mut self, ud: UserData, result: i32) {
        let conn_index = ud.conn_index();
        if self.driver.connections.generation(conn_index) != ud.payload() {
            return;
        }
        let close_submitted = self.close_submitted(conn_index);
        let state = &mut self.driver.send_queues[conn_index as usize];
        if state.send_probe == SendProbe::Armed {
            state.send_probe = SendProbe::None;
        }
        if result < 0 || close_submitted {
            let errno = if result < 0 { -result } else { libc::ECANCELED };
            self.end_writable_wait(conn_index, WritableEvent::Failed(errno));
            return;
        }
        let mask = result as u32;
        let pollout = mask & libc::POLLOUT as u32 != 0;
        let hangup = mask & (libc::POLLERR | libc::POLLHUP) as u32 != 0;
        // A send that waits for room goes first, as on the connection's own
        // poll: the probe's report is as good as a multishot poll's edge.
        let resubmitted = (pollout || hangup)
            && self.driver.send_queues[conn_index as usize]
                .waiting_send
                .is_some();
        // A hangup ends the wait first, as on the connection's poll.
        if hangup {
            self.end_writable_wait(conn_index, WritableEvent::Failed(writable_errno(mask)));
        }
        if resubmitted {
            self.resubmit_waiting_send(conn_index, true);
        }
        if hangup || !self.writable_waits(conn_index) {
            return;
        }
        if pollout {
            // As on the connection's poll: a send just resubmitted may take
            // the room.
            let event = if resubmitted {
                WritableEvent::Recheck
            } else {
                WritableEvent::Room
            };
            self.end_writable_wait(conn_index, event);
        } else if self.driver.send_queues[conn_index as usize].send_poll == SendPoll::None {
            self.arm_send_poll(conn_index, true);
        }
    }

    /// Set the backstop's next run `SEND_BACKSTOP_INTERVAL` from now if a send
    /// waits for room and no run is set.
    fn arm_send_backstop(&mut self) {
        if self.driver.send_backstop_at.is_none() && !self.driver.send_backstop_list.is_empty() {
            self.driver.send_backstop_at =
                Some(std::time::Instant::now() + super::driver::SEND_BACKSTOP_INTERVAL);
        }
    }

    /// Run the backstop if its time has come. The next loop iteration arms
    /// the next run if a send still waits.
    fn run_send_backstop_if_due(&mut self) {
        if let Some(at) = self.driver.send_backstop_at
            && std::time::Instant::now() >= at
        {
            self.driver.send_backstop_at = None;
            self.handle_send_backstop();
        }
    }

    /// Resubmit every waiting send, once a second. A send can wait with no
    /// `POLLOUT` to end it: a multishot poll's edge can be lost, and a poll does
    /// not report a Unix peer's `SHUT_RD`, where a send fails `EPIPE`. The
    /// interval is a guess, and the retry is unmeasured.
    fn handle_send_backstop(&mut self) {
        std::mem::swap(
            &mut self.driver.send_backstop_list,
            &mut self.driver.send_backstop_scratch,
        );
        for idx in 0..self.driver.send_backstop_scratch.len() {
            let (conn_index, generation) = self.driver.send_backstop_scratch[idx];
            // A dead occupant's entry: `on_send_backstop` is the new occupant's.
            if self.driver.connections.generation(conn_index) != generation {
                continue;
            }
            let state = &mut self.driver.send_queues[conn_index as usize];
            let Some(raw) = state.waiting_send else {
                state.on_send_backstop = false;
                continue;
            };
            if state.close_submitted {
                state.waiting_send = None;
                state.on_send_backstop = false;
                self.fail_waiting_send(UserData(raw), -libc::ECANCELED);
                continue;
            }
            self.driver
                .send_backstop_list
                .push((conn_index, generation));
            self.resubmit_waiting_send(conn_index, false);
        }
        self.driver.send_backstop_scratch.clear();
    }

    /// True when a send-family CQE's slab entry still belongs to the live
    /// occupant of `conn_index`. False means the CQE outlived its connection
    /// slot (closed with the send in flight, index possibly reused) — the
    /// caller must release the entry's resources and touch no per-connection
    /// state. Mirrors the generation check in `handle_send`.
    fn slab_identity_ok(&self, conn_index: u32, slab_idx: u16) -> bool {
        self.driver.send_slab.conn_index(slab_idx) == conn_index
            && self.driver.send_slab.generation(slab_idx)
                == self.driver.connections.generation(conn_index)
    }

    /// True when the Close SQE for this connection's current occupant has
    /// been submitted (deferred close finalized, or force-finalized). Late
    /// send CQEs must not push new SQEs (partial resubmits, POLLOUT arms)
    /// after this point — they would race the in-flight Close. The queue is
    /// already drained by then, so the caller just releases its resources
    /// and fails the send it carries.
    fn close_submitted(&self, conn_index: u32) -> bool {
        self.driver.send_queues[conn_index as usize].close_submitted
    }

    /// Settle one awaited send.
    ///
    /// Every site that resolves an awaited send goes through here so that no
    /// handler open-codes the rule: an id is settled exactly once, is routed
    /// by id rather than by connection, and carries the *logical* length on
    /// success. `Executor::complete_send` wakes the owning task and
    /// overrides a provisional teardown `Aborted` with this result (#381).
    fn settle_send(&mut self, id: SendId, result: io::Result<u32>) {
        self.executor.complete_send(id, result);
    }

    /// The failure an awaited send reports for a terminal send CQE.
    ///
    /// `result == 0` on a stream send means no bytes reached the wire and the
    /// handler is tearing the send down. A send must never resolve with a
    /// truncated count (it would look like a short write of the caller's
    /// message), so it reports `WriteZero` — the same shape mio's flush
    /// reports for a zero-length write.
    fn send_error(result: i32) -> io::Error {
        if result == 0 {
            io::Error::new(io::ErrorKind::WriteZero, "send made no progress")
        } else {
            io::Error::from_raw_os_error(-result)
        }
    }

    /// Close `conn_index` because a send on it failed or the TLS engine
    /// rejected a received record, and report `err` to a
    /// reader parked on `with_data_result`, as a failed socket read is
    /// reported (mio's `abort_connection` is the same step). `read` is set
    /// first, so the close reads as a failure and not as the peer's close.
    ///
    /// A connection whose close is already requested is left as that close
    /// left it: the close's lead cancelled this send, or the receive that
    /// took the socket's error recorded it first.
    ///
    /// A connection that is not yet established (an outbound TLS handshake
    /// in progress) has no reader: its connect waiter, if any, takes `err`.
    ///
    /// For a plaintext connection whose read half is open, the socket is
    /// read first: a receive arms only when a read parks, so bytes the peer
    /// sent before it reset may still be queued there. The write half shuts
    /// now, so later sends fail with `EPIPE`, and `begin_abort_drain`
    /// cancels the receive in flight or arms a `MSG_DONTWAIT` one; more
    /// `MSG_DONTWAIT` receives follow while they return bytes, up to
    /// `ABORT_DRAIN_BUDGET` bytes in all. The read half
    /// ends with `err` when the reading ends (`finish_abort_drain`), and a
    /// Close waits for that. The read half ends at once if no receive can be
    /// cancelled or armed. The connection then closes unless it holds bytes
    /// no task has read (`keeps_unread_bytes`): it stays open for its task
    /// to read them and then `err`, and closes when the task drops it. The
    /// same holds for a connection whose read half ended with the peer's FIN,
    /// whose reader gets the bytes and then `0`.
    ///
    /// An established connection whose read half already ended with an
    /// error and that is not closing (a TLS receive error behind unread
    /// plaintext) stays open: `err` is not reported to the reader and the
    /// task closes the connection.
    fn abort_connection(&mut self, conn_index: u32, err: io::Error) {
        let Some(cs) = self.driver.connections.get(conn_index) else {
            return;
        };
        // A connection already reading its socket after a failed send keeps
        // that send's error: the first one is the reader's.
        if cs.close_requested() || cs.abort_draining {
            return;
        }
        // The read half already ended with a receive error behind plaintext
        // no task has read (`handle_tls_recv_direct`), and the connection
        // stays open so its task reads that plaintext and then that error.
        // A later error, such as a send to the reset socket, fails only the
        // sends, and shuts the write half: later sends fail at once with
        // `EPIPE` (`write_shutdown_refusal`) instead of each being queued to
        // fail on the socket. No Shutdown SQE is submitted; a pending one is
        // dropped with the queue. A `writable` future is woken to resolve
        // with that `EPIPE`, as the close path wakes it
        // (`wake_writable_on_close`).
        if cs.established && matches!(cs.read, ReadHalf::Error) {
            self.shut_write_after_failure(conn_index);
            return;
        }
        // The read half already ended with the peer's FIN or close_notify, so
        // the hangup poll no longer reports a reset that came after it
        // (`handle_hangup_poll`), and this error, a send's in practice, is the
        // first to report it (RINGLINE-60). Plaintext received before the end
        // that no task has read stays readable, as behind a receive error: the
        // write half shuts as above, `failed_after_eof` turns `is_alive` false, and
        // the reader gets the plaintext and then the end it already had (`0`),
        // not this error.
        // A plaintext connection with a forward running from it closes
        // instead, as it does after a receive error; a TLS connection's
        // forward delivers the rest.
        if cs.established
            && matches!(cs.read, ReadHalf::Eof { .. })
            && self.driver.recv_buffered(conn_index) > 0
            && (!cs.direct_forwarding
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
            return;
        }
        if !cs.established {
            // No task holds the connection until its connect or TLS
            // handshake completes, so there is no reader to tell. A pending
            // connect takes the error; without this, the close recycles
            // the slot and the connect resolves `ConnectionAborted` (F23).
            if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                cs.read = ReadHalf::Error;
            }
            self.executor.wake_connect(conn_index, Err(err));
            self.driver.close_connection(conn_index);
            return;
        }
        let generation = cs.generation;
        // A hangup peek that took the socket's error behind bytes no task
        // had read kept it in `hangup_error`; it came first, so the reader
        // gets it rather than the send's error.
        let err = if cs.hangup_error != 0 {
            io::Error::from_raw_os_error(cs.hangup_error)
        } else {
            err
        };
        // With no receive in flight, `begin_abort_drain` arms a
        // `MSG_DONTWAIT` one.
        let dontwait_armed = !cs.recv_direct_armed;
        if cs.recv_direct && !cs.recv_finished() && self.driver.begin_abort_drain(conn_index) {
            self.driver.abort_drains[conn_index as usize] =
                Some(crate::backend::uring::driver::AbortDrain {
                    generation,
                    err,
                    dontwait_armed,
                    remaining: crate::backend::uring::driver::ABORT_DRAIN_BUDGET,
                });
            // The write half shuts now, so later sends fail at once with
            // `EPIPE`; whether the connection closes is decided when the
            // reading ends (`finish_abort_drain`).
            if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                cs.abort_draining = true;
            }
            self.shut_write_after_failure(conn_index);
            return;
        }
        let keep_open = self.keeps_unread_bytes(conn_index);
        if let Some(cs) = self.driver.connections.get_mut(conn_index) {
            cs.read = ReadHalf::Error;
        }
        self.executor.fail_recv(conn_index, generation, err);
        if keep_open {
            self.shut_write_after_failure(conn_index);
        } else {
            self.driver.close_connection(conn_index);
        }
    }

    /// Whether an established plaintext connection whose read half is
    /// ending with an error (a send's, or a failed receive's) holds received
    /// bytes no task has read, and no forward takes them. Such a connection
    /// stays open, so its task reads the bytes and then the error, and it
    /// closes when the task drops it. After a send's error its write half is
    /// shut.
    fn keeps_unread_bytes(&self, conn_index: u32) -> bool {
        self.driver
            .connections
            .get(conn_index)
            .is_some_and(|c| c.established && !c.direct_forwarding)
            && !self
                .driver
                .tls_table
                .as_ref()
                .is_some_and(|t| t.has(conn_index))
            && self.driver.recv_buffered(conn_index) > 0
    }

    /// Shut `conn_index`'s write half after the runtime saw a send fail,
    /// without a Shutdown SQE: later sends fail at once with `EPIPE`
    /// (`write_shutdown_refusal`). A `writable` future is woken to resolve
    /// with that `EPIPE`, as the close path wakes it
    /// (`wake_writable_on_close`). As `SendHalf::shutdown_write` does, a
    /// bounded send waiting for send-pool capacity fails with `BrokenPipe`.
    /// A `forward_to_conn` into this connection is woken, since it may be
    /// parked on its source, and fails with `EPIPE` when polled.
    fn shut_write_after_failure(&mut self, conn_index: u32) {
        let Some(cs) = self.driver.connections.get_mut(conn_index) else {
            return;
        };
        cs.write = crate::connection::WriteHalf::Shutdown;
        let generation = cs.generation;
        let state = &mut self.driver.send_queues[conn_index as usize];
        if let Some(task) = state.writable_task.take() {
            state.writable_blocked = false;
            self.executor.wake_task(task);
        }
        self.executor.fail_waiting_bounded_sends(
            conn_index,
            generation,
            io::ErrorKind::BrokenPipe,
            "write half shut: a send on this connection failed",
        );
        if let Some((source, source_generation)) =
            self.driver.forward_feeder[conn_index as usize].take()
            && self.driver.connections.generation(source) == source_generation
        {
            self.executor.wake_recv(source);
        }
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
            self.driver.defer_finalize_close(conn_index);
            return;
        };
        let (generation, err) = (drain.generation, drain.err);
        let keep_open = self.keeps_unread_bytes(conn_index);
        self.executor.fail_recv(conn_index, generation, err);
        if !keep_open {
            self.driver.close_connection(conn_index);
        }
        // A close the task requested during the reading waited for it.
        self.driver.defer_finalize_close(conn_index);
    }

    /// Return a copy-pool slot and note that send capacity came back.
    ///
    /// Every copy-pool release in this file goes through here. The
    /// bounded-send admission FIFO parks its head until the pool can take a
    /// whole message, and `wake_capacity_if_released` at the end of the run
    /// loop is the only thing that unparks it — so a release that forgets the
    /// flag strands a parked send until some unrelated release happens to set
    /// it. The driver sets the same flag on its own teardown paths.
    fn release_pool_slot(&mut self, slot: u16) {
        self.driver.send_copy_pool.release(slot);
        self.driver.capacity_released = true;
    }

    /// One `metrics::send_admission` sample: the send pool's slots in use
    /// and the connections waiting in the admission FIFO.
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

    /// Wake the send-capacity FIFO head if any copy-pool slot came back this
    /// iteration, and clear the flag. Called once, as the last thing in the
    /// run loop; see the call site for why that point.
    ///
    /// Separate from the loop body so tests can drive it directly.
    ///
    /// It first brings the admission queue's sealed tickets up to date
    /// (`Driver::sync_sealed`). It also runs when the admission queue asks
    /// for it (`Executor::send_scan_due`): under
    /// `SendAdmissionOrder::Budget` a waiter can become able to pass the head
    /// without any slot coming back, and a sealed ticket may have been pushed
    /// or become the head.
    ///
    /// The sealed tickets the wake finds servable are placed here, oldest
    /// first. One served behind the head under `Budget` is a passing send:
    /// its slots are marked in B (`SendCopyPool::begin_passing`) and the pass
    /// is counted. When one was the head, the head has moved, so the wake
    /// runs again for the new head.
    ///
    /// It also wakes every task parked in `UdpSendHalf::send_ready`, which
    /// may now find a pool slot.
    fn wake_capacity_if_released(&mut self) {
        self.driver.sync_sealed(&mut self.executor);
        if !(self.driver.capacity_released || self.executor.send_scan_due()) {
            return;
        }
        self.driver.capacity_released = false;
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

    /// Hand the executor the send results that no CQE will carry: the
    /// synchronous settles of `DriverCtx::send_awaited` and `send_bounded` (a
    /// message that queued no SQE) and teardown's destroyed queue entries.
    /// Mirrors mio's `drain_send_completions`. A completion handler settles
    /// its own send directly, through `settle_send`.
    fn drain_settled_sends(&mut self) {
        while let Some((id, result)) = self.driver.settled_sends.pop_front() {
            self.settle_send(id, result);
        }
    }

    /// Release the backing pool slots of a coalesced send, then the slab entry.
    ///
    /// Callers that mean to settle the run's awaited send must take it with
    /// `InFlightSendSlab::take_sends` *before* calling this:
    /// the slab release clears the entry's id silently (no tripwire, unlike
    /// the copy pool's).
    fn release_coalesced(&mut self, slab_idx: u16) {
        for s in self.driver.send_slab.release(slab_idx) {
            self.release_pool_slot(s);
        }
    }

    /// Handle completion of a coalesced copy `sendmsg` of plaintext or TLS
    /// ciphertext (OpTag::SendMsgCoalesced).
    /// Mirrors `handle_send` but the backing is a slab entry holding several
    /// pool slots; partial sends advance the iovec array via `try_advance`.
    fn handle_send_msg_coalesced(&mut self, ud: UserData, result: i32) {
        let conn_index = ud.conn_index();
        let slab_idx = ud.payload() as u16;

        // Guard against a stale CQE for an already-released slab entry.
        if !self.driver.send_slab.in_use(slab_idx) {
            return;
        }
        // Identity: the CQE outlived its connection slot — release resources
        // only (plain sendmsg, no notification coming; no resubmit either
        // way, the connection is gone).
        if !self.slab_identity_ok(conn_index, slab_idx) {
            // The entry may still name awaited sends lifted off the run's pool
            // slots. Take them so nothing can claim them twice,
            // and settle nothing: the operation belonged to the connection
            // this CQE outlived, whose teardown already recorded the abort,
            // and a driver result would override that abort (#381) with a
            // dead occupant's outcome.
            for (id, _len) in self.driver.send_slab.take_sends(slab_idx) {
                self.executor.forget_send(id);
            }
            self.release_coalesced(slab_idx);
            return;
        }

        if result > 0 {
            // Partial send: advance the iovec array and resubmit the remainder.
            if self
                .driver
                .send_slab
                .try_advance(slab_idx, result as u32)
                .is_some()
            {
                // A run can span several sends (#628). Those whose bytes are
                // all on the wire settle now with their own length; only the
                // rest wait for, or fail with, the remainder.
                // One completion ends one wait, however many sends it
                // settles: a second `end_logical_send` would clear what the
                // first recorded.
                let mut ended = false;
                for (id, len) in self.driver.send_slab.take_sent_sends(slab_idx) {
                    if !std::mem::replace(&mut ended, true) {
                        self.driver.end_logical_send(conn_index);
                    }
                    self.settle_send(id, Ok(len));
                }
                if self.close_submitted(conn_index) {
                    let settles = self.driver.send_slab.take_sends(slab_idx);
                    self.release_coalesced(slab_idx);
                    for (id, _logical_len) in settles {
                        self.settle_send(id, Err(io::Error::from_raw_os_error(libc::ECANCELED)));
                    }
                    return;
                }
                self.wait_for_room(conn_index, ud, false);
                return;
            }
            // Fully sent.
            let total = self.driver.send_slab.total_len(slab_idx);
            // Take the sends this entry still carries before releasing it.
            let settles = self.driver.send_slab.take_sends(slab_idx);
            metrics::BYTES.add(metrics::bytes::SENT, total as u64);
            self.release_coalesced(slab_idx);

            self.driver.submit_next_queued(conn_index);
            self.wake_writable_if_unblocked(conn_index);
            self.driver.defer_finalize_close(conn_index);
            // The carried logical (plaintext) length, not `acked` — see
            // `handle_send`'s success path.
            let mut ended = false;
            for (id, logical_len) in settles {
                if !std::mem::replace(&mut ended, true) {
                    self.driver.end_logical_send(conn_index);
                }
                self.settle_send(id, Ok(logical_len));
            }
            return;
        }

        // EAGAIN/EWOULDBLOCK: socket buffer full. Keep the slab entry (and its
        // data) alive.
        let errno = -result;
        if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK {
            if self.close_submitted(conn_index) {
                let settles = self.driver.send_slab.take_sends(slab_idx);
                self.release_coalesced(slab_idx);
                for (id, _logical_len) in settles {
                    self.settle_send(id, Err(io::Error::from_raw_os_error(libc::ECANCELED)));
                }
                return;
            }
            self.wait_for_room(conn_index, ud, true);
            metrics::POOL.increment(metrics::pool::SEND_EAGAIN);
            return;
        }

        // Real error: release everything, drain the connection's queue, and
        // end the connection, as `handle_send` does.
        let settles = self.driver.send_slab.take_sends(slab_idx);
        self.release_coalesced(slab_idx);
        self.driver.drain_conn_send_queue(conn_index);
        self.abort_connection(conn_index, Self::send_error(result));
        self.driver.defer_finalize_close(conn_index);
        for (id, _logical_len) in settles {
            self.settle_send(id, Err(Self::send_error(result)));
        }
    }

    /// Submit a plain `send` of the first non-empty unsent iovec of slab entry
    /// `slab_idx`, tagged `tag`, after its `SendMsgZc` returned `-ENOMEM`, or
    /// to continue an entry marked `plain_send`. A plain `send` pins no memory
    /// (#642). The tag's handler takes the result as a partial write of the
    /// entry.
    fn submit_slab_drain(&mut self, tag: OpTag, conn_index: u32, slab_idx: u16) -> io::Result<()> {
        // An entry drained here has bytes left to send.
        let (ptr, len) = self
            .driver
            .send_slab
            .first_unsent(slab_idx)
            .ok_or_else(|| io::Error::other("drain of an entry with no bytes left"))?;
        let ud = UserData::encode(tag, conn_index, slab_idx as u32);
        // SAFETY: the bytes belong to the slab entry, which is released only
        // by a completion handler, so they outlive this CQE.
        unsafe {
            self.driver
                .ring
                .submit_drain_send_fixed(conn_index, ptr, len, ud)
        }
    }

    /// Settle the awaited send slab entry `slab_idx` carries, if any, with
    /// the length it carries, which ends the logical send on `conn_index`
    /// (`Driver::end_logical_send`). Call before releasing the entry, which
    /// clears the id.
    fn settle_slab_ok(&mut self, conn_index: u32, slab_idx: u16) {
        let mut ended = false;
        for (id, len) in self.driver.send_slab.take_sends(slab_idx) {
            if !std::mem::replace(&mut ended, true) {
                self.driver.end_logical_send(conn_index);
            }
            self.settle_send(id, Ok(len));
        }
    }

    /// Settle the awaited send slab entry `slab_idx` carries, if any, with
    /// `err`. Call before releasing the entry, which clears the id.
    fn settle_slab_err(&mut self, slab_idx: u16, err: io::Error) {
        for (id, _len) in self.driver.send_slab.take_sends(slab_idx) {
            let copy = match err.raw_os_error() {
                Some(errno) => io::Error::from_raw_os_error(errno),
                None => io::Error::new(err.kind(), err.to_string()),
            };
            self.settle_send(id, Err(copy));
        }
    }

    /// A slab retry dropped because its connection is closing or gone: the
    /// send the entry carries fails `ECANCELED` while the connection is still
    /// the one that submitted it (`identity_ok`). Called by
    /// `abandon_resubmit`. A dead occupant's send is not settled:
    /// teardown recorded its abort, and a driver result would override it
    /// (#381). Call before releasing the entry.
    fn settle_abandoned_retry(&mut self, slab_idx: u16, identity_ok: bool) {
        for (id, _len) in self.driver.send_slab.take_sends(slab_idx) {
            if identity_ok {
                self.settle_send(id, Err(io::Error::from_raw_os_error(libc::ECANCELED)));
            } else {
                self.executor.forget_send(id);
            }
        }
    }

    /// Arm the receives that `forward_recv_over_cap` held back, for reads still
    /// parked on connections it no longer applies to.
    fn resume_forward_recvs(&mut self) {
        if self.driver.forward_recv_held_conns.is_empty() {
            return;
        }
        for conn_index in std::mem::take(&mut self.driver.forward_recv_held_conns) {
            let ci = conn_index as usize;
            // Its slot was reset.
            if !self.driver.forward_recv_held[ci] {
                continue;
            }
            if self.driver.forward_recv_over_cap(conn_index) {
                self.driver.forward_recv_held_conns.push(conn_index);
                continue;
            }
            self.driver.forward_recv_held[ci] = false;
            if self.executor.recv_waiters[ci] && self.arm_direct_recv(conn_index, None) {
                self.executor.wake_recv(conn_index);
            }
        }
    }

    fn handle_send_msg_zc(&mut self, ud: UserData, result: i32, flags: u32) {
        let conn_index = ud.conn_index();
        let slab_idx = ud.payload() as u16;

        if !self.driver.send_slab.in_use(slab_idx) {
            return;
        }

        // Identity: the CQE outlived its connection slot. Resource-only
        // handling, mirroring the normal completion minus all per-connection
        // state: a notification CQE decrements and releases when done; a main
        // CQE with IORING_CQE_F_MORE still has its notification in flight
        // (count it, never resubmit the partial remainder — the connection is
        // gone); otherwise no notification is coming and the entry releases now.
        if !self.slab_identity_ok(conn_index, slab_idx) {
            if cqueue::notif(flags) {
                self.driver.send_slab.dec_pending_notifs(slab_idx);
            } else {
                // Main CQE: the entry is now final for this op — a stale
                // partial is never resubmitted. Mark awaiting only here
                // (not on notif CQEs, which for a resubmitted partial can
                // precede the remainder's main CQE), matching run_shutdown.
                // Its send settles nothing: teardown recorded the abort.
                for (id, _len) in self.driver.send_slab.take_sends(slab_idx) {
                    self.executor.forget_send(id);
                }
                if cqueue::more(flags) {
                    self.driver.send_slab.inc_pending_notifs(slab_idx);
                }
                self.driver.send_slab.mark_awaiting_notifications(slab_idx);
            }
            if self.driver.send_slab.should_release(slab_idx) {
                for ps in self.driver.send_slab.release(slab_idx) {
                    self.release_pool_slot(ps);
                }
            }
            return;
        }

        if cqueue::notif(flags) {
            self.driver.send_slab.dec_pending_notifs(slab_idx);
            if self.driver.send_slab.should_release(slab_idx) {
                for pool_slot in self.driver.send_slab.release(slab_idx) {
                    self.release_pool_slot(pool_slot);
                }
            }
            return;
        }

        // Count a pending notification exactly when the kernel says one is
        // coming: IORING_CQE_F_MORE on the main CQE. #488 found that a main
        // CQE with an error or a zero result can carry F_MORE; keying on
        // `result > 0` released the entry then, and a late notification
        // decremented whichever send reused it (#487's notification-underflow
        // panic). Without F_MORE no notification follows, and counting one
        // would leak the entry.
        if cqueue::more(flags) {
            self.driver.send_slab.inc_pending_notifs(slab_idx);
        }

        // EAGAIN/EWOULDBLOCK: socket buffer full. Keep the entry (and its
        // guards) alive.
        if (result == -libc::EAGAIN || result == -libc::EWOULDBLOCK)
            && !self.close_submitted(conn_index)
        {
            self.wait_for_room(conn_index, ud, true);
            metrics::POOL.increment(metrics::pool::SEND_EAGAIN);
            return;
        }

        // ENOMEM from a `SendMsgZc` (not from its drain): the pages the send
        // would pin do not fit under `RLIMIT_MEMLOCK`, or, for a `plain_msg`
        // entry's plain `sendmsg`, an allocation failed. Nothing was sent. The
        // entry's bytes stay valid until it is released, so send them with
        // plain `send`s, which pin nothing, through the drain; the rest of the
        // entry is sent the same way rather than retried zero-copy (#642).
        if result == -libc::ENOMEM
            && ud.tag() == Some(OpTag::SendMsgZc)
            && !self.close_submitted(conn_index)
        {
            // A plain `sendmsg` (`plain_msg`) pins nothing, so its `-ENOMEM`
            // is not the memlock refusal the counter reports.
            if !self.driver.send_slab.plain_msg(slab_idx) {
                metrics::POOL.increment(metrics::pool::SEND_ZC_ENOMEM);
            }
            // A coalesced run of TLS ciphertext (RINGLINE-62) is sent with a
            // copying `sendmsg` of its remaining iovecs, the path of a
            // Unix-domain connection (#829), resubmitted the same way after a
            // short result, with no per-slot wait for room. Other entries, and an entry whose plain `sendmsg`
            // already failed with `ENOMEM`, go through plain `send`s.
            let resubmitted = if self.driver.send_slab.is_pool_run(slab_idx)
                && !self.driver.send_slab.plain_msg(slab_idx)
            {
                self.driver.send_slab.set_plain_msg(slab_idx);
                let msg_ptr = self.driver.send_slab.msghdr_ptr(slab_idx);
                self.driver
                    .ring
                    .submit_send_msg(conn_index, msg_ptr, slab_idx)
            } else {
                self.driver.send_slab.set_plain_send(slab_idx);
                self.submit_slab_drain(OpTag::SendMsgZcDrain, conn_index, slab_idx)
            };
            if resubmitted.is_err() {
                // SQ full: retry next tick (`drain_resubmit_retries`), as for
                // a partial. Until it goes, a `writable` future counts it as
                // queued.
                let generation = self.driver.connections.generation(conn_index);
                self.driver
                    .pending_resubmit_retries
                    .push((conn_index, generation, ud.raw()));
                self.driver.send_queues[conn_index as usize].resubmit_queued = true;
            }
            return;
        }

        #[allow(clippy::collapsible_if)]
        if result > 0 {
            if self
                .driver
                .send_slab
                .try_advance(slab_idx, result as u32)
                .is_some()
            {
                // A coalesced run of TLS slots sent zero-copy can carry
                // several sends: those whose bytes are all on the wire settle
                // now, as in `handle_send_msg_coalesced`. A `send_parts`
                // entry carries at most one, which ends with the entry.
                let mut ended = false;
                for (id, len) in self.driver.send_slab.take_sent_sends(slab_idx) {
                    if !std::mem::replace(&mut ended, true) {
                        self.driver.end_logical_send(conn_index);
                    }
                    self.settle_send(id, Ok(len));
                }
                // Never resubmit a partial past a submitted Close: mirror the
                // completion path's notification accounting minus the queue
                // bookkeeping (the notification for the sent prefix
                // is still in flight).
                if self.close_submitted(conn_index) {
                    self.settle_slab_err(slab_idx, io::Error::from_raw_os_error(libc::ECANCELED));
                    self.driver.send_slab.mark_awaiting_notifications(slab_idx);
                    if self.driver.send_slab.should_release(slab_idx) {
                        for ps in self.driver.send_slab.release(slab_idx) {
                            self.release_pool_slot(ps);
                        }
                    }
                    return;
                }
                self.wait_for_room(conn_index, ud, false);
                return;
            }
        }

        // Send complete (all bytes sent) or error (result <= 0). The awaited
        // send settles now; the entry, and the guards it holds, stay until
        // the notification lands.
        let errno = -result;
        if result > 0 {
            self.settle_slab_ok(conn_index, slab_idx);
        } else if self.close_submitted(conn_index)
            && (errno == libc::EAGAIN || errno == libc::EWOULDBLOCK || errno == libc::ENOMEM)
        {
            // Backpressure, or `ENOMEM` from a zero-copy send (a memlock
            // refusal) or its drain, after the Close was submitted: the send
            // is not retried (the arms above skip it), so it settles as the
            // plain, coalesced and TLS handlers settle a send the close cut
            // short.
            self.settle_slab_err(slab_idx, io::Error::from_raw_os_error(libc::ECANCELED));
        } else {
            self.settle_slab_err(slab_idx, Self::send_error(result));
        }
        self.driver.send_slab.mark_awaiting_notifications(slab_idx);

        let total_len = self.driver.send_slab.total_len(slab_idx);
        let should_release = self.driver.send_slab.should_release(slab_idx);

        if should_release {
            for pool_slot in self.driver.send_slab.release(slab_idx) {
                self.release_pool_slot(pool_slot);
            }
        }

        // A result of 0 sent nothing of a non-empty send, so the queued sends
        // behind it must not go out after the gap: it fails the connection
        // with `WriteZero`, as `handle_send` does.
        if result > 0 {
            metrics::BYTES.add(metrics::bytes::SENT, total_len as u64);
            self.driver.submit_next_queued(conn_index);
            self.wake_writable_if_unblocked(conn_index);
        } else {
            self.driver.drain_conn_send_queue(conn_index);
            self.abort_connection(conn_index, Self::send_error(result));
        }
    }

    fn handle_connect(&mut self, ud: UserData, result: i32) {
        let conn_index = ud.conn_index();

        // The payload is the generation of the connection the Connect was
        // submitted for. The connect timeout's close is committed by the
        // end-of-iteration drain without waiting for this CQE, so it can
        // arrive after the slot was freed and reused and must not touch the
        // new occupant.
        match self.driver.connections.get(conn_index) {
            Some(conn) if conn.generation == ud.payload() => {}
            _ => return,
        }
        // The connect timeout fired: it cancelled this Connect, woke the
        // connect with `TimedOut` and closed the connection. A completion
        // that raced it, cancelled or not, changes nothing.
        if self
            .driver
            .connections
            .get(conn_index)
            .is_some_and(|c| c.connect_timed_out)
        {
            return;
        }

        if result < 0 {
            let errno = -result;

            // A Unix listener whose backlog is full refuses with EAGAIN at
            // once, and a freed slot completes nothing (L17.1). With a
            // connect timeout, try again until it passes; without one,
            // resolve WouldBlock below.
            if errno == libc::EAGAIN
                && self.driver.connections.get(conn_index).is_some_and(|c| {
                    c.connect_deadline.is_some()
                        && matches!(c.peer_addr, Some(crate::connection::PeerAddr::Unix(_)))
                })
            {
                self.driver.schedule_connect_retry(
                    conn_index,
                    ud.payload(),
                    std::time::Instant::now(),
                );
                return;
            }

            if errno == libc::ECANCELED {
                let err = io::Error::from_raw_os_error(errno);
                self.executor.wake_connect(conn_index, Err(err));
                // Don't call remove_connection here — it would clear io_results
                // before the owning task can read the error via ConnectFuture.
                // handle_close (triggered by close_connection) will clean up.
                self.driver.close_connection(conn_index);
                return;
            }

            if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                cs.connect_deadline = None;
            }

            if let Some(ref mut tls_table) = self.driver.tls_table {
                tls_table.remove(conn_index);
            }

            let err = io::Error::from_raw_os_error(errno);
            self.executor.wake_connect(conn_index, Err(err));
            // Don't call remove_connection here — it would clear io_results
            // before the owning task can read the error via ConnectFuture.
            // handle_close (triggered by close_connection) will clean up.
            self.driver.close_connection(conn_index);
            return;
        }

        // Connect succeeded: its deadline, if any, is dead from here on.
        if let Some(cs) = self.driver.connections.get_mut(conn_index) {
            cs.connect_deadline = None;
        }

        self.driver.arrival[conn_index as usize].clear();

        // Orphaned-future guard: if the ConnectFuture was dropped while the
        // SQE was in flight (e.g. `select!` with a timeout that won), no
        // task will pick up this connection — and we don't have an
        // `on_accept` path for outbound connects. Letting the slot go
        // "established" would leak it until the peer closes (which may be
        // never). Close it now instead.
        if !self.executor.connect_waiters[conn_index as usize] {
            self.driver.accumulators.reset(conn_index);
            if let Some(ref mut tls_table) = self.driver.tls_table {
                tls_table.remove(conn_index);
            }
            self.driver.close_connection(conn_index);
            return;
        }

        self.driver.accumulators.reset(conn_index);
        self.driver.reset_send_state(conn_index);

        // TLS client path
        if let Some(ref mut tls_table) = self.driver.tls_table
            && tls_table.get_mut(conn_index).is_some()
        {
            let mut out = crate::tls::backend_uring::TlsOutput {
                sends: &mut self.driver.tls_out_scratch,
                held: &mut self.driver.tls_held_scratch,
                hold: false,
            };
            let flushed = crate::tls::backend_uring::flush_tls_output(
                tls_table,
                &mut self.driver.send_copy_pool,
                conn_index,
                self.driver.connections.generation(conn_index),
                &mut out,
            );
            let placed = self.place_tls_output(conn_index);
            if !(placed && flushed) {
                let err = if flushed {
                    sealed_output_too_large()
                } else {
                    std::io::Error::other("TLS output could not be written")
                };
                self.executor.wake_connect(conn_index, Err(err));
                self.driver.close_connection(conn_index);
                return;
            }
            if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                cs.mark_connected();
            }
            if self.arm_direct_recv(conn_index, None) {
                let err = std::io::Error::other("TLS receive could not be armed");
                self.executor.wake_connect(conn_index, Err(err));
                return;
            }
            self.driver.arm_hangup_poll(conn_index);
            let generation = self.driver.connections.generation(conn_index);
            let driver = &mut self.driver;
            driver
                .handshake_deadlines
                .arm(conn_index, generation, |i, g| {
                    crate::tls::handshake_deadline::in_progress(&driver.connections, i, g)
                });
            return;
        }

        // Plaintext path
        if let Some(cs) = self.driver.connections.get_mut(conn_index) {
            cs.established = true;
            cs.mark_connected();
        }
        // Counted in with `established`; `handle_close` counts out.
        metrics::CONNECTIONS_ACTIVE.increment();
        // The connection receives directly: its receive is armed by its first
        // parked read, and its hangup poll now.
        debug_assert!(
            self.driver
                .connections
                .get(conn_index)
                .is_some_and(|c| c.recv_direct),
            "a plaintext connect is marked direct when it is submitted"
        );
        self.driver.arm_hangup_poll(conn_index);

        self.executor.wake_connect(conn_index, Ok(()));
    }

    /// Time out every connect whose deadline has passed: cancel its Connect
    /// if one is in the kernel, drop its TLS state, wake the connect with
    /// `TimedOut` and close the connection, which releases the slot and its
    /// fixed file. A cancel the SQ has no room for is retried on the next
    /// iteration.
    fn check_connect_deadlines(&mut self) {
        self.retry_connect_cancels();
        let now = std::time::Instant::now();
        while let Some((conn_index, generation)) = self
            .driver
            .connect_deadlines
            .pop_expired(now, &self.driver.connections)
        {
            if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                cs.connect_deadline = None;
                cs.connect_timed_out = true;
            }
            // A connect waiting for its next push (`connect_retries`, with
            // `next_at` set) has no Connect in the kernel, so there is
            // nothing to cancel.
            let retry = self
                .driver
                .connect_retries
                .iter()
                .position(|r| r.conn_index == conn_index && r.generation == generation);
            let in_kernel = match retry {
                Some(pos) => {
                    let entry = self.driver.connect_retries.swap_remove(pos);
                    entry.next_at.is_none()
                }
                None => true,
            };
            let connect_ud = UserData::encode(OpTag::Connect, conn_index, generation);
            if in_kernel
                && self
                    .driver
                    .ring
                    .submit_async_cancel(connect_ud.raw(), conn_index)
                    .is_err()
            {
                self.driver
                    .pending_connect_cancels
                    .push((conn_index, generation));
            }

            if let Some(ref mut tls_table) = self.driver.tls_table {
                tls_table.remove(conn_index);
            }

            let err = io::Error::new(io::ErrorKind::TimedOut, "connect timed out");
            self.executor.wake_connect(conn_index, Err(err));
            // Don't call remove_connection here — handle_close will clean up.
            self.driver.close_connection(conn_index);
        }
    }

    /// Push again the Connects whose retry is due (`Driver::connect_retries`):
    /// those the ring refused to take, and Unix connects a full backlog
    /// refused.
    ///
    /// An entry is dropped when its slot no longer holds the connect (a
    /// later generation, a completed or closed connect, a fired timeout).
    /// One whose deadline has passed is not pushed: `check_connect_deadlines`
    /// removes it and resolves the connect `TimedOut` in the same iteration.
    /// An entry whose
    /// `ConnectFuture` was dropped closes its connection, as the completion
    /// handler does for an orphaned connect, since no completion is coming.
    /// A push the ring refuses again waits twice as long for the next retry.
    pub(crate) fn retry_connects(&mut self, now: std::time::Instant) {
        let mut i = 0;
        while i < self.driver.connect_retries.len() {
            let entry = self.driver.connect_retries[i];
            let ci = entry.conn_index;
            let live = self.driver.connections.get(ci).is_some_and(|c| {
                c.generation == entry.generation
                    && matches!(c.lifecycle, Lifecycle::Connecting)
                    && !c.connect_timed_out
            });
            if !live {
                self.driver.connect_retries.swap_remove(i);
                continue;
            }
            if !self.executor.connect_waiters[ci as usize] {
                self.driver.connect_retries.swap_remove(i);
                self.driver.close_connection(ci);
                continue;
            }
            // A deadline past what `Instant` holds is not armed
            // (`arm_connect_timeout`); such a connect retries until it is
            // pushed.
            let expired = self
                .driver
                .connections
                .get(ci)
                .and_then(|c| c.connect_deadline)
                .is_some_and(|d| d <= now);
            if expired {
                // Left for `check_connect_deadlines`, which removes it and
                // sees from it whether a Connect is in the kernel to cancel.
                i += 1;
                continue;
            }
            match entry.next_at {
                Some(at) if at <= now => {}
                _ => {
                    i += 1;
                    continue;
                }
            }
            // The start function filled `connect_addrs[ci]` and
            // `push_connect` recorded its length; neither changes until the
            // slot is released.
            let addrlen = self.driver.connect_addr_lens[ci as usize];
            let pushed = self.driver.ring.submit_connect(
                ci,
                entry.generation,
                &self.driver.connect_addrs[ci as usize] as *const _ as *const libc::sockaddr,
                addrlen,
            );
            if pushed.is_ok() {
                self.driver.connect_retries[i].next_at = None;
            } else {
                self.driver
                    .schedule_connect_retry(ci, entry.generation, now);
            }
            i += 1;
        }
    }

    /// Push the connect cancels the SQ had no room for, for connections
    /// still in the slot they timed out in.
    fn retry_connect_cancels(&mut self) {
        if self.driver.pending_connect_cancels.is_empty() {
            return;
        }
        let pending = std::mem::take(&mut self.driver.pending_connect_cancels);
        for (conn_index, generation) in pending {
            if self.driver.connections.generation(conn_index) != generation {
                continue;
            }
            let connect_ud = UserData::encode(OpTag::Connect, conn_index, generation);
            if self
                .driver
                .ring
                .submit_async_cancel(connect_ud.raw(), conn_index)
                .is_err()
            {
                self.driver
                    .pending_connect_cancels
                    .push((conn_index, generation));
            }
        }
    }

    fn handle_close(&mut self, ud: UserData) {
        let conn_index = ud.conn_index();

        // The payload carries the generation the Close was submitted for
        // (`Ring::submit_close`). A Close CQE for another occupant of the slot
        // must not tear this one down.
        match self.driver.connections.get(conn_index) {
            Some(conn) if conn.generation == ud.payload() => {}
            _ => return,
        }

        // A forced close leaves a send waiting for room, and the poll's CQE can
        // arrive after this one, when its generation no longer matches.
        if let Some(raw) = self.driver.send_queues[conn_index as usize]
            .waiting_send
            .take()
        {
            self.fail_waiting_send(UserData(raw), -libc::ECANCELED);
        }
        // A `writable` future on another task than the connection's, which
        // `remove_connection` drops, polls again and finds the slot released.
        self.end_writable_wait(conn_index, WritableEvent::Failed(libc::ECANCELED));
        // So does a `SockOptFuture` whose install is in flight.
        if let Some(task) = self.driver.send_queues[conn_index as usize]
            .sockopt_task
            .take()
        {
            self.executor.wake_task(task);
        }

        let was_established = self
            .driver
            .connections
            .get(conn_index)
            .map(|c| c.established)
            .unwrap_or(false);

        self.driver.release_tls_state(conn_index);
        // Sealed output still waiting never reached the peer, which read a
        // bare FIN.
        self.driver.drop_sealed(conn_index);

        if was_established {
            metrics::CONNECTIONS.increment(metrics::conn::CLOSED);
            metrics::CONNECTIONS_ACTIVE.decrement();
        }

        // Remove the async task (drops the future), with the driver state
        // installed so the futures it holds clean up as inside a poll.
        crate::runtime::io::with_driver_state(
            &mut self.driver,
            &mut self.executor,
            |_, executor| {
                executor.remove_connection(conn_index);
            },
        );
        // The future just dropped may have owned a half, whose `Drop` finds
        // the close already requested. Clear the claim flags before the slot
        // is reused, or the next occupant inherits them.
        self.driver.clear_conn_claims(conn_index);
        self.driver.accumulators.release(conn_index);
        self.driver.forward_zc_consumed[conn_index as usize] = 0;
        self.driver.forward_zc_held[conn_index as usize] = None;
        self.driver.arrival[conn_index as usize].release();
        self.driver.connections.release(conn_index);
    }

    fn handle_recv_msg_udp(&mut self, ud: UserData, result: i32, flags: u32) {
        let batch_recv_at = self.driver.udp_batch_recv_at;
        /// Parse the `name` region from a multishot `recvmsg` output into a
        /// `SocketAddr`. The region is a `sockaddr_in` or `sockaddr_in6`
        /// depending on `ss_family`; we copy it into an aligned
        /// `sockaddr_storage` before decoding.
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
            sockaddr_to_socket_addr(&storage, copy_len as u32)
        }

        let udp_index = ud.conn_index();
        let idx = udp_index as usize;
        let has_more = cqueue::more(flags);

        if idx >= self.driver.udp_sockets.len() {
            return;
        }

        if result <= 0 {
            // A multishot `recvmsg` result counts the header length, so an
            // empty datagram does not complete with 0
            // (`udp_echo_zero_byte_datagram` in `tests/udp.rs` receives one;
            // docs/journal/2026-11-send-recv-paradigms-audit.md, PL2). An
            // error completion is not expected to carry a buffer (not
            // verified by a run). A buffer reported anyway is returned
            // here, so that no completion can shrink the socket's ring.
            if let Some(bid) = cqueue::buffer_select(flags) {
                self.driver.udp_provided_bufs[idx].on_handout();
                self.driver.udp_pending_replenish.push((udp_index, bid));
            }
            if !has_more {
                self.driver.on_udp_recv_ended(udp_index, -result);
            }
            return;
        }

        // A datagram ends a run of errors (`on_udp_recv_ended`).
        self.driver.udp_sockets[idx].recv_errors = 0;
        let bid = match cqueue::buffer_select(flags) {
            Some(b) => b,
            None => {
                if !has_more {
                    self.driver.rearm_udp_recvmsg(udp_index);
                }
                return;
            }
        };
        // The bid is checked out of the UDP ring; account it against occupancy so
        // `free()` and the double-replenish tripwire stay accurate. It is
        // replenished exactly once — queued below on a parse/drop, or when
        // the consumer reads the queued datagram.
        self.driver.udp_provided_bufs[idx].on_handout();

        // SAFETY: The buffer pointer belongs to the UDP provided buffer ring
        // and remains valid until we replenish the bid below.
        let buf_len = result as u32;
        let buf = {
            let udp_bufs = &self.driver.udp_provided_bufs[idx];
            let (buf_ptr, _) = udp_bufs.get_buffer(bid);
            unsafe { std::slice::from_raw_parts(buf_ptr, buf_len as usize) }
        };

        // Parse the recvmsg header out of the kernel buffer. If parsing fails
        // (or the datagram is truncated, or the queue is full) the bid is
        // queued for return at once. Otherwise the bid travels with the queue
        // entry and is replenished when the consumer reads it — that's what
        // makes the recv path zero-copy.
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
                if self.executor.udp_recv_queues[idx].len() >= self.executor.udp_recv_queue_capacity
                {
                    // The handler isn't draining fast enough (or has
                    // exited). Drop on the floor so we don't grow without
                    // bound. UDP is lossy by definition; the metric flags
                    // it for operators.
                    metrics::UDP.increment(metrics::udp::DATAGRAMS_DROPPED);
                } else {
                    let payload = msg_out.payload_data();
                    // When GRO is on, the kernel may have coalesced several
                    // datagrams into this payload; the UDP_GRO cmsg carries
                    // the per-segment size used to split them back apart at
                    // drain time. `is_control_data_truncated()` (MSG_CTRUNC)
                    // means we lost the cmsg but the payload is intact —
                    // treat it as a single datagram (segment_size 0) rather
                    // than dropping it.
                    let segment_size = if self.driver.udp_sockets[idx].gro
                        && !msg_out.is_control_data_truncated()
                    {
                        crate::backend::udp_gro::parse_segment_size(msg_out.control_data())
                            .unwrap_or(0)
                    } else {
                        0
                    };
                    // SAFETY: `payload` is a slice borrowed from the kernel
                    // buffer at `(buf_ptr, buf_len)`. The buffer remains valid
                    // until `bid` is pushed to `udp_pending_replenish` (which
                    // happens when the consumer reads the queue entry).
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
                            recv_at: batch_recv_at,
                            segment_size,
                            consumed: 0,
                        },
                    );
                    handed_to_queue = true;
                    self.executor.wake_udp_recv(udp_index);
                }
            }
        }

        if !handed_to_queue {
            self.driver.udp_pending_replenish.push((udp_index, bid));
        }

        if !has_more {
            self.driver.rearm_udp_recvmsg(udp_index);
        }
    }

    fn handle_send_msg_udp(&mut self, ud: UserData, result: i32) {
        let udp_index = ud.conn_index();
        let (slot_idx, pool_slot) =
            crate::backend::uring::driver::decode_udp_send_payload(ud.payload());
        let idx = udp_index as usize;

        // A connected socket reports an earlier datagram's ICMP
        // port-unreachable once, to the next send (to any address) or
        // receive on the socket; a send that takes it sends nothing. A send
        // to the connected peer is sent again from its slot, once, as the
        // mio backend retries its `send`; a send to another address is not. The slot and its pool memory
        // stay held until the second attempt completes, and a second
        // failure is counted below. The resent datagram can follow sends
        // made after it.
        if result == -libc::ECONNREFUSED
            && let Some(slot) = self
                .driver
                .udp_sockets
                .get_mut(idx)
                .and_then(|sock| sock.send_slots.get_mut(slot_idx as usize))
            && slot.to_connected_peer
            && !slot.resent
        {
            slot.resent = true;
            if !self.driver.push_udp_send(ud) {
                self.driver.udp_resend_retries.push(ud);
            }
            return;
        }

        self.release_pool_slot(pool_slot);

        let mut slot_returned = false;
        if idx < self.driver.udp_sockets.len() {
            let sock = &mut self.driver.udp_sockets[idx];
            if (slot_idx as usize) < sock.send_slots.len() {
                sock.send_freelist.push(slot_idx);
                slot_returned = true;
            }
        }

        // A freed slot may unblock a task awaiting `UdpSendHalf::send_ready`.
        if slot_returned {
            self.executor.wake_udp_send_ready(udp_index);
        }

        // A failure is reported on a later call (`send_to`, `take_error`),
        // since `send_to` returned at submission.
        if result < 0 {
            metrics::UDP.increment(metrics::udp::SEND_ERRORS);
            self.driver.store_udp_send_error(udp_index, -result);
        } else {
            metrics::UDP.increment(metrics::udp::DATAGRAMS_SENT);
        }
    }

    /// Handle a CQE for a `Send` issued on a connected UDP socket (the
    /// fast path beside `SendMsgUdp`). Same bookkeeping as
    /// `handle_send_msg_udp`: release the pool slot and per-socket send
    /// slot, wake any task awaiting `send_ready`.
    fn handle_send_udp(&mut self, ud: UserData, result: i32) {
        // Send completion bookkeeping is identical to the sendmsg path —
        // only the SQE opcode differed. Delegate.
        self.handle_send_msg_udp(ud, result);
    }

    fn handle_nvme_cmd(&mut self, ud: UserData, result: i32) {
        let slab_idx = ud.payload() as u16;

        let nvme_cmd_slab = match self.driver.nvme_cmd_slab {
            Some(ref mut s) => s,
            None => return,
        };

        let Some(key) = nvme_cmd_slab.key_for(slab_idx, ud.raw()) else {
            return;
        };

        let device_index = nvme_cmd_slab.release(slab_idx);

        // Decrement in-flight count, and finish a close that waited for it.
        if let Some(ref mut devices) = self.driver.nvme_devices
            && let Some(dev) = devices.get_mut(device_index)
        {
            dev.in_flight = dev.in_flight.saturating_sub(1);
            if dev.closing && dev.in_flight == 0 {
                self.driver.ring.submit_fixed_close(
                    dev.fd_index,
                    UserData::encode(
                        OpTag::FileClose,
                        device_index as u32,
                        crate::completion::FILE_CLOSE_NVME,
                    ),
                );
            }
        }

        // NVMe passthrough puts the device's status word (positive, e.g.
        // 0x281 for a media error) in cqe->res when the device fails the
        // command; 0 is success and negative is a transport errno. The word
        // travels to the future as a negative result at or below -0x1_0000,
        // past every errno.
        let result = crate::nvme::status_result(result);

        // Wake the async task waiting for this NVMe completion.
        self.executor.wake_disk_io(key, result);
    }

    /// Push the fsyncs held until the write under disk-I/O key `key` and the
    /// writes before it completed (#905). A push the ring refuses is queued
    /// (`Ring::push_disk_sqe`), so none is lost.
    fn submit_released_fsyncs(&mut self, key: crate::runtime::DiskIoKey) {
        for (fd_index, ud) in self.driver.write_orders.end_write(key) {
            let _ = self.driver.ring.submit_direct_fsync(fd_index, UserData(ud));
        }
    }

    /// An `IORING_OP_CLOSE` of an fs file's, direct I/O file's or NVMe
    /// device's fixed-file slot completed: free its table slot. A failed close frees it too; an open
    /// into the slot replaces whatever it still holds.
    fn handle_file_close(&mut self, ud: UserData) {
        let index = ud.conn_index() as u16;
        match ud.payload() {
            crate::completion::FILE_CLOSE_FS => {
                if let Some(files) = self.driver.fs_files.as_mut() {
                    files.release(index);
                }
            }
            crate::completion::FILE_CLOSE_DIRECT_IO => {
                if let Some(files) = self.driver.direct_io_files.as_mut() {
                    files.release(index);
                }
            }
            crate::completion::FILE_CLOSE_NVME => {
                if let Some(devices) = self.driver.nvme_devices.as_mut() {
                    devices.release(index);
                }
            }
            _ => {}
        }
    }

    /// The completion of an fs or direct I/O command; `kind` names the
    /// table and slab it used.
    fn handle_file(&mut self, kind: crate::fs::FileKind, ud: UserData, result: i32) {
        let slab_idx = ud.payload() as u16;
        let file_index = ud.conn_index() as u16;
        let close_payload = kind.file_close_payload();

        let driver = &mut self.driver;
        let (cmd_slab, files, fd_base) = match kind {
            crate::fs::FileKind::Fs => (
                &mut driver.fs_cmd_slab,
                &mut driver.fs_files,
                driver.fs_fd_base,
            ),
            crate::fs::FileKind::DirectIo => (
                &mut driver.direct_io_cmd_slab,
                &mut driver.direct_io_files,
                driver.direct_io_fd_base,
            ),
        };
        let Some(cmd_slab) = cmd_slab.as_mut() else {
            return;
        };

        let Some(key) = cmd_slab.key_for(slab_idx, ud.raw()) else {
            return;
        };

        let op = cmd_slab.get(slab_idx).map(|e| e.op);

        // For Statx ops, convert the statx buffer to Metadata before releasing
        // the slab; it travels to the future with the result.
        let metadata = match cmd_slab.get(slab_idx) {
            Some(entry) if op == Some(crate::fs::FsOp::Statx) && result >= 0 => {
                Some(crate::fs::Metadata::from_statx(&entry.statx_buf))
            }
            _ => None,
        };

        // An open whose `OpenFuture` was dropped: nothing holds a handle to
        // the file, so close it, free the slot and deliver nothing.
        if op == Some(crate::fs::FsOp::Open) && self.executor.take_abandoned_open(key) {
            cmd_slab.release(slab_idx);
            if result >= 0 {
                // The slot is free once the close completes.
                let fd_index = fd_base + file_index as u32;
                driver.ring.submit_fixed_close(
                    fd_index,
                    UserData::encode(OpTag::FileClose, file_index as u32, close_payload),
                );
            } else if let Some(files) = files.as_mut() {
                files.release(file_index);
            }
            return;
        }

        // For Open ops, handle success/failure of the file slot.
        if op == Some(crate::fs::FsOp::Open) && result < 0 {
            // Open failed — release the pre-allocated file slot.
            if let Some(files) = files.as_mut() {
                files.release(file_index);
            }
        }

        let (released_file_index, released_op) = cmd_slab.release(slab_idx);

        // Decrement in-flight count for file-bound ops.
        match released_op {
            crate::fs::FsOp::Read | crate::fs::FsOp::Write | crate::fs::FsOp::Fsync => {
                if let Some(files) = files.as_mut()
                    && let Some(f) = files.get_mut(released_file_index)
                {
                    f.in_flight = f.in_flight.saturating_sub(1);
                    // A close deferred by `file_close` is submitted after the
                    // last operation on the file (#859).
                    if f.closing && f.in_flight == 0 {
                        driver.ring.submit_fixed_close(
                            f.fd_index,
                            UserData::encode(
                                OpTag::FileClose,
                                released_file_index as u32,
                                close_payload,
                            ),
                        );
                    }
                }
            }
            _ => {}
        }

        self.submit_released_fsyncs(key);

        // Wake the async task waiting for this completion.
        self.executor.wake_disk_io_with(key, result, metadata);
    }

    fn handle_pidfd_poll(&mut self, ud: UserData, result: i32) {
        let seq = ud.payload();
        self.executor.wake_pidfd(seq, result);
    }

    /// Spawn an async task for a newly accepted connection.
    ///
    /// The handler's `on_accept` future *constructor* (everything before
    /// the first `.await`, including any async-block initializer code) runs
    /// synchronously inside this method. `poll_ready_tasks` catches panics
    /// from the future's `poll`, but a panic during construction would
    /// otherwise tear down the worker thread along with every other
    /// connection on it. We wrap construction in `catch_unwind` and close
    /// the connection on panic instead.
    fn spawn_accept_task(&mut self, conn_index: u32) {
        let generation = self.driver.connections.generation(conn_index);
        let conn_ctx = ConnCtx::new(conn_index, generation);
        // The handler owns the read side for the connection's lifetime; record
        // the claim here, since `Connection::for_accept` cannot reach the
        // driver from outside a task poll.
        self.driver.recv_half_taken[conn_index as usize] = true;
        self.driver.send_half_taken[conn_index as usize] = true;
        let conn = crate::Connection::for_accept(conn_ctx);
        // SAFETY: `AssertUnwindSafe` is required because `self.handler` is
        // not `UnwindSafe`. A panic here closes the connection and goes to
        // `panic_reporter`, which decides under the policy whether the worker
        // keeps running.
        let future_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Box::pin(self.handler.on_accept(conn))
                as std::pin::Pin<Box<dyn std::future::Future<Output = ()> + 'static>>
        }));
        let future = match future_result {
            Ok(f) => f,
            Err(payload) => {
                // Handler panicked during async-block construction.
                // Close the connection and skip task setup.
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

    /// Test-only: expose dispatch_cqe for synthetic CQE testing.
    #[cfg(test)]
    pub(crate) fn test_dispatch_cqe(&mut self, user_data_raw: u64, result: i32, flags: u32) {
        self.dispatch_cqe(user_data_raw, result, flags);
    }

    /// Test-only: submit a NOP with injected result through the real io_uring
    /// pipeline, then drain and dispatch all completions.
    ///
    /// This exercises the full submit_and_wait → drain_completions → dispatch_cqe
    /// path, unlike test_dispatch_cqe which bypasses SQE submission.
    ///
    /// Below Linux 6.10, which lacks `IORING_NOP_INJECT_RESULT`, the completion
    /// starts at `reap` instead.
    #[cfg(test)]
    pub(crate) fn inject_and_dispatch(&mut self, user_data_raw: u64, result: i32) {
        self.driver
            .ring
            .submit_nop_inject(user_data_raw, result)
            .expect("submit_nop_inject failed");
        self.driver
            .ring
            .submit_and_wait(1)
            .expect("submit_and_wait failed");
        self.drain_completions();
    }

    /// Retry send resubmissions the SQ had no room for. An entry stays until
    /// its push goes through or its connection goes (Domain Invariant 7):
    /// the pool slot or slab entry keeps the send's memory, and `in_flight`
    /// keeps the connection's later sends behind it (#830).
    fn drain_resubmit_retries(&mut self) {
        if self.driver.pending_resubmit_retries.is_empty() {
            return;
        }
        std::mem::swap(
            &mut self.driver.pending_resubmit_retries,
            &mut self.driver.resubmit_retry_scratch,
        );
        for idx in 0..self.driver.resubmit_retry_scratch.len() {
            let (conn_index, generation, raw) = self.driver.resubmit_retry_scratch[idx];
            let ud = UserData(raw);
            let copy = matches!(ud.tag(), Some(OpTag::Send | OpTag::TlsSend));
            let live = if copy {
                self.driver
                    .send_copy_pool
                    .in_use(UserData::send_payload_slot(ud.payload()))
            } else {
                self.driver.send_slab.in_use(ud.payload() as u16)
            };
            if !live {
                continue; // released in the meantime
            }
            // Connection closed or reused, or its Close already submitted (no
            // new SQEs may be pushed for it): release the send's memory and
            // touch nothing else, since the slot may already belong to a new
            // connection.
            let identity_ok = self.driver.connections.get(conn_index).is_some()
                && self.driver.connections.generation(conn_index) == generation;
            if !identity_ok || self.close_submitted(conn_index) {
                self.abandon_resubmit(ud, identity_ok);
                continue;
            }
            if !self.resubmit_send(conn_index, generation, ud) {
                self.driver
                    .pending_resubmit_retries
                    .push((conn_index, generation, raw));
            } else {
                self.resubmit_pushed(conn_index);
            }
        }
        self.driver.resubmit_retry_scratch.clear();
    }

    /// Release the memory of send `ud`, whose resubmission will not be made.
    /// The send it carries is taken either way, but settled (`ECANCELED`)
    /// only when the connection is still the one that submitted it
    /// (`identity_ok`): for a dead occupant's entry, teardown already
    /// recorded the operation's abort, and a driver result would override it
    /// (#381).
    fn abandon_resubmit(&mut self, ud: UserData, identity_ok: bool) {
        match ud.tag() {
            Some(OpTag::Send | OpTag::TlsSend) => {
                let pool_slot = UserData::send_payload_slot(ud.payload());
                let settles = self.driver.send_copy_pool.take_send_id(pool_slot);
                self.release_pool_slot(pool_slot);
                if identity_ok && let Some((id, _logical_len)) = settles {
                    self.settle_send(id, Err(io::Error::from_raw_os_error(libc::ECANCELED)));
                }
            }
            Some(OpTag::SendMsgCoalesced) => {
                let slab_idx = ud.payload() as u16;
                self.settle_abandoned_retry(slab_idx, identity_ok);
                self.release_coalesced(slab_idx);
            }
            _ => {
                let slab_idx = ud.payload() as u16;
                self.settle_abandoned_retry(slab_idx, identity_ok);
                self.release_zc_slab(slab_idx);
            }
        }
    }

    /// Release a ZC slab entry (and its paired pool slot) that will never
    /// get a completion CQE because its resubmission was abandoned.
    fn release_zc_slab(&mut self, slab_idx: u16) {
        self.driver.send_slab.mark_awaiting_notifications(slab_idx);
        if self.driver.send_slab.should_release(slab_idx) {
            for pool_slot in self.driver.send_slab.release(slab_idx) {
                self.release_pool_slot(pool_slot);
            }
        }
    }

    /// Re-push queued sends whose head could not be submitted (SQ full).
    ///
    /// The entry waited at its queue head with `in_flight = true`, so the
    /// connection's stream order is intact and a requested close stays
    /// deferred behind it. A push refused again parks it again; there is no
    /// cap, because a full SQ is backpressure and not a connection error
    /// (Domain Invariant 7, #830).
    fn drain_send_retries(&mut self) {
        if self.driver.pending_send_retries.is_empty() {
            return;
        }
        std::mem::swap(
            &mut self.driver.pending_send_retries,
            &mut self.driver.send_retry_scratch,
        );
        for idx in 0..self.driver.send_retry_scratch.len() {
            let (conn_index, generation) = self.driver.send_retry_scratch[idx];
            // Connection closed or reused, or its Close already submitted:
            // the close path released the queue, so there is nothing to push.
            if self.driver.connections.get(conn_index).is_none()
                || self.driver.connections.generation(conn_index) != generation
                || self.close_submitted(conn_index)
            {
                continue;
            }
            // Nothing parked any more (the queue was released, or the head was
            // already pushed): the entry is stale, and pushing again would put
            // a second SQE on the stream.
            let state = &self.driver.send_queues[conn_index as usize];
            if !state.parked || state.queue.is_empty() {
                continue;
            }
            // Re-parks itself on `pending_send_retries` if the push fails
            // again; pops the head and returns true if it goes through.
            self.driver.submit_next_queued_inner(conn_index);
            self.wake_writable_if_unblocked(conn_index);
        }
        self.driver.send_retry_scratch.clear();
    }

    /// Retry Close submissions that failed (SQ was full). Entries are never
    /// dropped: the connection slot cannot be reused until the Close CQE
    /// runs handle_close, so giving up would leak the fd and the slot
    /// permanently. Backoff: attempt only every 4th tick.
    fn drain_close_retries(&mut self) {
        if self.driver.pending_close_retries.is_empty() {
            return;
        }
        // Backoff: attempt only every 4th tick. On the other three there is
        // nothing to do at all — the previous form drained the whole queue and
        // pushed every entry straight back unchanged, which is pure work.
        if !self.driver.tick_count.is_multiple_of(4) {
            return;
        }
        let retries = std::mem::take(&mut self.driver.pending_close_retries);
        for (conn_index, retry) in retries {
            if self.driver.submit_committed_close(conn_index).is_err() {
                self.driver
                    .pending_close_retries
                    .push((conn_index, retry.saturating_add(1)));
            }
        }
    }

    /// Push the `Shutdown` SQEs the ring refused. The write half already
    /// reads `Shutdown` and `shutdown_inflight` holds the Close, so an entry
    /// is never dropped while its connection lives; one whose slot has been
    /// released (its generation changed) is dropped, since nothing waits on
    /// the flag for a released slot and `reset_send_state` clears it at
    /// reactivation. Same backoff as `drain_close_retries`: every 4th tick.
    fn drain_shutdown_retries(&mut self) {
        if self.driver.pending_shutdown_retries.is_empty() {
            return;
        }
        if !self.driver.tick_count.is_multiple_of(4) {
            return;
        }
        let retries = std::mem::take(&mut self.driver.pending_shutdown_retries);
        for (conn_index, generation) in retries {
            if self.driver.connections.generation(conn_index) != generation {
                continue;
            }
            if self
                .driver
                .ring
                .submit_shutdown(conn_index, generation)
                .is_err()
            {
                self.driver
                    .pending_shutdown_retries
                    .push((conn_index, generation));
            }
        }
    }

    /// Push `abort`'s lone disconnects the ring refused. The connection's
    /// `disconnect` reads `Disconnect::Alone`, so its `Close` waits for the
    /// completion. An entry whose slot has been released (its generation
    /// changed) is dropped: `reset_send_state` clears the hold at
    /// reactivation. Same backoff as `drain_close_retries`: every 4th tick.
    fn drain_disconnect_retries(&mut self) {
        if self.driver.pending_disconnect_retries.is_empty() {
            return;
        }
        if !self.driver.tick_count.is_multiple_of(4) {
            return;
        }
        let retries = std::mem::take(&mut self.driver.pending_disconnect_retries);
        for (conn_index, generation) in retries {
            if self.driver.connections.generation(conn_index) != generation {
                continue;
            }
            if self
                .driver
                .ring
                .submit_disconnect(conn_index, generation)
                .is_err()
            {
                self.driver
                    .pending_disconnect_retries
                    .push((conn_index, generation));
            }
        }
    }

    /// Arm the `SendPollOut`s and `SendPollProbe`s the SQ had no room for. An
    /// entry is stale if its connection went, or if the wait ended without
    /// it: no send waits for room and no `writable` future waits.
    fn drain_send_pollout_retries(&mut self) {
        for (conn_index, generation, multi) in
            std::mem::take(&mut self.driver.pending_send_pollout_retries)
        {
            if self.driver.connections.generation(conn_index) != generation {
                continue;
            }
            let state = &mut self.driver.send_queues[conn_index as usize];
            if state.send_poll != SendPoll::Pending {
                continue;
            }
            if (state.waiting_send.is_none() && state.writable_task.is_none())
                || state.close_submitted
            {
                state.send_poll = SendPoll::None;
                continue;
            }
            self.arm_send_poll(conn_index, multi);
        }
        for (conn_index, generation) in std::mem::take(&mut self.driver.pending_send_probe_retries)
        {
            if self.driver.connections.generation(conn_index) != generation {
                continue;
            }
            let state = &mut self.driver.send_queues[conn_index as usize];
            if state.send_probe != SendProbe::Pending {
                continue;
            }
            state.send_probe = SendProbe::None;
            if state.writable_task.is_none() || state.close_submitted {
                continue;
            }
            self.driver.arm_send_probe(conn_index);
        }
        for (conn_index, generation) in std::mem::take(&mut self.driver.pending_sockopt_installs) {
            if self.driver.connections.generation(conn_index) != generation {
                continue;
            }
            let state = &self.driver.send_queues[conn_index as usize];
            if state.sockopt_task.is_none() || state.close_submitted {
                continue;
            }
            self.driver.submit_sockopt_install(conn_index);
        }
    }

    /// Test-only: inject NOPs linked in order and dispatch them in one batch.
    /// Every entry but the last has `IOSQE_IO_LINK` set. From Linux 6.10 the
    /// kernel propagates a failure along the links; below that `inject`
    /// models it.
    #[cfg(test)]
    pub(crate) fn inject_linked_and_dispatch(&mut self, cqes: &[(u64, i32)]) {
        let last = cqes.len() - 1;
        for (i, &(user_data_raw, result)) in cqes.iter().enumerate() {
            if i < last {
                self.driver
                    .ring
                    .submit_nop_inject_linked(user_data_raw, result)
                    .expect("submit_nop_inject_linked failed");
            } else {
                self.driver
                    .ring
                    .submit_nop_inject(user_data_raw, result)
                    .expect("submit_nop_inject failed");
            }
        }
        self.driver
            .ring
            .submit_and_wait(cqes.len() as u32)
            .expect("submit_and_wait failed");
        self.drain_completions();
    }

    /// Test-only: inject multiple NOPs and dispatch them all in one batch.
    #[cfg(test)]
    pub(crate) fn inject_batch_and_dispatch(&mut self, cqes: &[(u64, i32)]) {
        for &(user_data_raw, result) in cqes {
            self.driver
                .ring
                .submit_nop_inject(user_data_raw, result)
                .expect("submit_nop_inject failed");
        }
        self.driver
            .ring
            .submit_and_wait(cqes.len() as u32)
            .expect("submit_and_wait failed");
        self.drain_completions();
    }

    /// Check close_notify deadlines on the armed set. If a connection
    /// has `close_pending` and the `close_notify_deadline` has elapsed,
    /// force-close it with `force_finalize_close`.
    ///
    /// Iterates only the indices in `driver.close_notify_armed`, not
    /// every entry in `driver.send_queues`. For non-TLS workloads the
    /// armed set is permanently empty and this method is a single
    /// `Vec::is_empty()` check; for TLS workloads the set is bounded
    /// by the number of concurrent in-flight TLS graceful shutdowns
    /// (typically 0 or single digits). A walk over every slot here cost
    /// about 25 % of worker CPU in the redis bench at 1 client × 64 B,
    /// because this runs on every iteration.
    fn check_close_notify_deadlines(&mut self) {
        if self.driver.close_notify_armed.is_empty() {
            return;
        }
        let now = std::time::Instant::now();
        // Collect timed-out indices first to avoid borrow conflict
        // with `try_finalize_close`, which mutates `close_notify_armed`.
        let mut timed_out: Vec<u32> = Vec::new();
        for &idx in self.driver.close_notify_armed.iter() {
            let state = &self.driver.send_queues[idx as usize];
            if state.close_pending
                && let Some(deadline) = state.close_notify_deadline
                && now >= deadline
            {
                timed_out.push(idx);
            }
        }
        for idx in timed_out {
            // try_finalize_close would wait forever here — the deadline fired
            // precisely because the drain is stuck (peer stopped reading).
            self.driver.force_finalize_close(idx);
        }
    }

    /// Close every TLS connection whose handshake has not completed by its
    /// deadline (`ConfigBuilder::tls_handshake_timeout`). An outbound connect
    /// resolves `TimedOut`; an inbound connection has no task to report to.
    fn check_handshake_deadlines(&mut self) {
        if self.driver.handshake_deadlines.is_empty() {
            return;
        }
        let now = std::time::Instant::now();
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
}

/// TLS record bytes sealed since the task pass began or since its last
/// mid-pass flush, after which the pass flushes the ring before polling its
/// next task. Measured on a cache server with
/// 4 workers and 128 TLS connections, 4 runs a side: 5.7% fewer cycles per
/// request at 64 KiB replies, 1.5% fewer at 1 MiB, and no change at 256 B,
/// where no pass reached it, or at 4 KiB
/// (docs/journal/2026-12-tls-large-reply-copy-cost.md).
const SUBMIT_AFTER_SEALED: usize = 64 * 1024;

/// Read or write the socket option `req` names on `fd`: the value read, 0
/// after a write, or the errno that failed the call.
fn apply_sock_opt(fd: std::os::fd::RawFd, req: crate::driver_ops::SockOptReq) -> Result<u64, i32> {
    use crate::driver_ops::SockOptReq;
    let errno = || {
        io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)
    };
    match req {
        SockOptReq::SendBuffer => {
            let mut value: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: `value` and `len` outlive the call, and `len` is the
            // size of `value`.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&raw mut value).cast(),
                    &mut len,
                )
            };
            if rc == 0 {
                Ok(value.max(0) as u64)
            } else {
                Err(errno())
            }
        }
        SockOptReq::SetMaxPacingRate(rate) => {
            // SAFETY: `rate` outlives the call, and the length is its size.
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_MAX_PACING_RATE,
                    (&raw const rate).cast(),
                    std::mem::size_of::<u64>() as libc::socklen_t,
                )
            };
            if rc == 0 { Ok(0) } else { Err(errno()) }
        }
        #[cfg(all(test, has_io_uring))]
        SockOptReq::MaxPacingRate => {
            let mut value: u64 = 0;
            let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
            // SAFETY: as for `SendBuffer`.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_MAX_PACING_RATE,
                    (&raw mut value).cast(),
                    &mut len,
                )
            };
            if rc == 0 { Ok(value) } else { Err(errno()) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConfigBuilder;
    use crate::completion::{OpTag, UserData};
    use crate::config::Config;
    use crate::runtime::io::ConnCtx;
    use std::future::Future;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    /// Minimal handler for testing — does nothing.
    use std::sync::atomic::{AtomicU32, Ordering};

    struct NoopHandler;

    impl AsyncEventHandler for NoopHandler {
        #[allow(clippy::manual_async_fn)]
        fn on_accept(&self, _conn: crate::Connection) -> impl Future<Output = ()> + 'static {
            async {}
        }
        fn create_for_worker(_id: usize) -> Self {
            NoopHandler
        }
    }

    fn test_config_builder() -> ConfigBuilder {
        ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .sq_entries(32)
            .max_connections(16)
            .send_pool(16, 16384)
            .send_slab_slots(8)
            .fs(crate::fs::FsConfig {
                max_files: 2,
                max_commands_in_flight: 4,
            })
    }

    fn test_config() -> Config {
        test_config_builder().build().expect("valid config")
    }

    /// Create a test event loop. Requires Linux with io_uring support.
    fn make_test_loop() -> AsyncEventLoop<NoopHandler> {
        make_test_loop_with_config(test_config())
    }

    /// Create a test event loop from an explicit config.
    fn make_test_loop_with_config(config: Config) -> AsyncEventLoop<NoopHandler> {
        // Parallel release-mode test runs can transiently exhaust kernel memory
        // for io_uring_setup while sibling tests hold their rings — the daily
        // scheduled CI intermittently fails several of these tests at once with
        // ENOMEM (e.g. runs 31887895010, 31710717130). The pressure clears as
        // sibling tests finish, so retry briefly before failing.
        //
        // On a kernel that charges rings to RLIMIT_MEMLOCK (crate::memlock), a
        // dropped ring's charge is released asynchronously. A test that sets up
        // loops in quick succession (the proptests) can reach an 8 MiB limit
        // before earlier rings are freed; setup then fails with an
        // `Error::RingSetup` naming ENOMEM. It clears once the kernel's exit
        // work frees those rings (#589).
        let mut io_attempts = 0;
        let mut memlock_attempts = 0;
        loop {
            let shutdown = Arc::new(AtomicBool::new(false));
            let eventfd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            assert!(eventfd >= 0, "eventfd creation failed");
            let (_region_tx, region_rx) = crossbeam_channel::unbounded();
            match AsyncEventLoop::new(
                &config,
                NoopHandler,
                None,
                eventfd,
                shutdown,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                region_rx,
            ) {
                Ok(el) => return el,
                // Transient: another test binary may hold the memory or fds
                // this one needs for a moment. Retry, briefly.
                Err(crate::error::Error::Io(ref io))
                    if io_attempts < 10
                        && matches!(
                            io.raw_os_error(),
                            Some(libc::ENOMEM | libc::EAGAIN | libc::EMFILE | libc::ENFILE)
                        ) =>
                {
                    io_attempts += 1;
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                // Rings dropped by earlier tests are still releasing their
                // memlock charge. Retry for up to 5 s. If it still fails, the
                // user's total charge (this process and others) does not fit
                // under the limit, and the arm below reports it.
                Err(ref e)
                    if memlock_attempts < 50
                        && crate::backend::uring::ring::is_memlock_enomem(e) =>
                {
                    memlock_attempts += 1;
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                // Structural: io_uring is refused or unsupported on this host
                // (kernel.io_uring_disabled, seccomp, an old kernel, a limit).
                // Every test in this binary would fail the same way, so say it
                // once and stop the binary instead of reporting it 134 times.
                // Written straight to fd 2: libtest captures the print macros
                // and would discard the message on process exit.
                Err(
                    e @ (crate::error::Error::RingSetup(_)
                    | crate::error::Error::ResourceLimit(_)
                    | crate::error::Error::BufferRegistration(_)),
                ) => {
                    use std::io::Write;
                    use std::sync::atomic::{AtomicBool, Ordering};
                    // Tests run in parallel; several can reach this arm before
                    // the first one's exit lands. Only the first writes.
                    static REPORTED: AtomicBool = AtomicBool::new(false);
                    if !REPORTED.swap(true, Ordering::SeqCst) {
                        let msg = format!(
                            "\nringline: cannot create the test event loop on this host, \
                             aborting the test binary so this is reported once:\n  {e}\n\n"
                        );
                        let _ = std::io::stderr().write_all(msg.as_bytes());
                        std::process::exit(101);
                    }
                    // Another thread is exiting the process; block until it does
                    // rather than reporting the same failure again.
                    loop {
                        std::thread::park();
                    }
                }
                Err(e) => {
                    panic!(
                        "failed to create test event loop after {} retries: {e:?}",
                        io_attempts + memlock_attempts
                    )
                }
            }
        }
    }

    /// Simulate an accepted plaintext connection at the given index.
    /// Returns the conn_index that was allocated.
    fn accept_connection(el: &mut AsyncEventLoop<NoopHandler>) -> u32 {
        let conn_index = el.driver.connections.allocate().expect("no free slots");
        el.driver.accumulators.reset(conn_index);
        // As `install_accepted` leaves a plaintext connection:
        // open and direct, with no receive armed. Its hangup poll is not
        // armed; tests that need it arm it.
        if let Some(cs) = el.driver.connections.get_mut(conn_index) {
            cs.lifecycle = Lifecycle::Open;
            cs.recv_direct = true;
            cs.established = true;
            // The real install records the listener.
            cs.listener = Some(crate::ListenerId::from_index(0));
        }
        conn_index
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
        assert!(!cs.close_requested());
        let state = &el.driver.send_queues[conn_index as usize];
        assert!(!state.close_pending, "the end requested a close");
        assert!(!state.close_submitted);
        assert!(!el.driver.pending_finalize_closes.contains(&conn_index));
    }

    /// Whether the last SQE the ring took is `conn_index`'s direct receive,
    /// armed with `IORING_RECVSEND_POLL_FIRST`. Panics if it is not a direct
    /// receive on that connection.
    fn last_receive_polls_first(el: &AsyncEventLoop<NoopHandler>, conn_index: u32) -> bool {
        let sqe = el.driver.ring.last_pushed.expect("an SQE was pushed");
        let ud = UserData(sqe.user_data);
        assert_eq!(ud.tag(), Some(OpTag::RecvDirect), "{:?}", sqe.op);
        assert_eq!(ud.conn_index(), conn_index);
        match sqe.op {
            crate::backend::uring::sqe::Op::Recv { poll_first, .. } => poll_first,
            op => panic!("a direct receive is a Recv, not {op:?}"),
        }
    }

    /// Arm a direct receive on `conn_index`, complete it with `result` and
    /// `flags`, arm the next one, and return whether that one was armed with
    /// `IORING_RECVSEND_POLL_FIRST`.
    fn next_receive_polls_first(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
        result: i32,
        flags: u32,
    ) -> bool {
        assert!(!el.driver.arm_direct_recv_or_close(conn_index, None));
        assert!(
            !last_receive_polls_first(el, conn_index),
            "a connection's first receive tries the socket first"
        );
        let first = el
            .driver
            .connections
            .get(conn_index)
            .unwrap()
            .recv_direct_slot;
        el.test_dispatch_cqe(
            UserData::encode(OpTag::RecvDirect, conn_index, first).raw(),
            result,
            flags,
        );
        el.driver.ring.last_pushed = None;
        assert!(!el.driver.arm_direct_recv_or_close(conn_index, None));
        last_receive_polls_first(el, conn_index)
    }

    const SOCK_NONEMPTY: u32 = 1 << 2;

    /// A receive that returned bytes and left the socket empty (no
    /// `IORING_CQE_F_SOCK_NONEMPTY`) arms the connection's next receive with
    /// `IORING_RECVSEND_POLL_FIRST` (#840).
    #[test]
    fn a_receive_that_empties_the_socket_arms_the_next_with_poll_first() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        assert!(next_receive_polls_first(&mut el, conn_index, 5, 0));
    }

    /// A receive whose completion says bytes are still queued arms the next
    /// receive without `POLL_FIRST`, so it takes them at once.
    #[test]
    fn a_receive_that_leaves_bytes_queued_arms_the_next_without_poll_first() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        assert!(!next_receive_polls_first(
            &mut el,
            conn_index,
            5,
            SOCK_NONEMPTY
        ));
    }

    /// A Unix-domain connection always tries the socket first: only TCP is
    /// relied on to report `IORING_CQE_F_SOCK_NONEMPTY`.
    #[test]
    fn a_unix_connection_never_polls_first() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver.connections.get_mut(conn_index).unwrap().peer_addr =
            Some(crate::connection::PeerAddr::Unix(std::path::PathBuf::new()));
        assert!(!next_receive_polls_first(&mut el, conn_index, 5, 0));
    }

    /// A `POLL_FIRST` receive that completes with `-EAGAIN` (the kernel could
    /// not arm its poll, and io-wq returned instead of receiving) leaves the
    /// connection open with its read half open, and the receive the task
    /// arms next tries the socket first.
    #[test]
    fn an_eagain_poll_first_receive_keeps_the_connection_and_receives_plainly() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        assert!(next_receive_polls_first(&mut el, conn_index, 5, 0));
        let slot = el
            .driver
            .connections
            .get(conn_index)
            .unwrap()
            .recv_direct_slot;
        el.test_dispatch_cqe(
            UserData::encode(OpTag::RecvDirect, conn_index, slot).raw(),
            -libc::EAGAIN,
            0,
        );
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert_eq!(cs.read, ReadHalf::Open);
        assert!(!cs.close_requested(), "EAGAIN closed the connection");
        assert!(!cs.recv_direct_armed);
        el.driver.ring.last_pushed = None;
        assert!(!el.driver.arm_direct_recv_or_close(conn_index, None));
        assert!(!last_receive_polls_first(&el, conn_index));
    }

    /// An established TLS connection whose receive completes with `-EAGAIN`
    /// stays open with its read half open; nothing is re-armed until the
    /// task's read parks again.
    #[test]
    fn an_eagain_receive_on_an_established_tls_connection_keeps_it_open() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let (_ours, _peer) = attach_socketpair(&mut el, conn_index);
        install_handshaked_tls(&mut el, conn_index);
        assert!(!el.driver.rearms_after_completion(conn_index));
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .recv_direct_drained = true;
        assert!(!el.driver.arm_direct_recv_or_close(conn_index, None));
        assert!(last_receive_polls_first(&el, conn_index));
        let slot = el
            .driver
            .connections
            .get(conn_index)
            .unwrap()
            .recv_direct_slot;
        el.test_dispatch_cqe(
            UserData::encode(OpTag::RecvDirect, conn_index, slot).raw(),
            -libc::EAGAIN,
            0,
        );
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert_eq!(cs.read, ReadHalf::Open);
        assert!(!cs.close_requested(), "EAGAIN closed the connection");
        assert!(!cs.recv_direct_armed, "the task's next read arms");
    }

    /// On a TLS connection whose handshake has not completed, no task parks
    /// to re-arm, so a `-EAGAIN` receive is re-armed at once, without
    /// `POLL_FIRST`.
    #[test]
    fn an_eagain_tls_handshake_receive_is_rearmed_plainly() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let (_ours, _peer) = attach_socketpair(&mut el, conn_index);
        install_handshaked_tls(&mut el, conn_index);
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .established = false;
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .recv_direct_drained = true;
        assert!(!el.driver.arm_direct_recv_or_close(conn_index, None));
        assert!(last_receive_polls_first(&el, conn_index));
        let slot = el
            .driver
            .connections
            .get(conn_index)
            .unwrap()
            .recv_direct_slot;
        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(
            UserData::encode(OpTag::RecvDirect, conn_index, slot).raw(),
            -libc::EAGAIN,
            0,
        );
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert!(!cs.close_requested(), "EAGAIN closed the connection");
        assert!(cs.recv_direct_armed, "the handshake's receive was re-armed");
        assert!(!last_receive_polls_first(&el, conn_index));
        // End the re-armed receive, so the TLS state is not dropped with a
        // receive in flight (`CiphertextBuf`'s drop asserts against that).
        let slot = cs.recv_direct_slot;
        el.test_dispatch_cqe(
            UserData::encode(OpTag::RecvDirect, conn_index, slot).raw(),
            -libc::ECANCELED,
            0,
        );
        assert!(
            !el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .recv_direct_armed
        );
    }

    /// The peer's FIN, read by a direct receive, finishes the read half and
    /// requests no close.
    #[test]
    fn a_fin_finishes_the_read_half_and_requests_no_close() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        assert!(!el.driver.arm_direct_recv_or_close(conn_index, None));
        let slot = el
            .driver
            .connections
            .get(conn_index)
            .unwrap()
            .recv_direct_slot;
        el.test_dispatch_cqe(
            UserData::encode(OpTag::RecvDirect, conn_index, slot).raw(),
            0,
            0,
        );
        assert_half_open(&el, conn_index, false);
    }

    /// A hangup peek that finds the stream ended with nothing queued or
    /// buffered finishes the read half and requests no close.
    #[test]
    fn a_hangup_peek_that_finds_the_end_finishes_the_read_half() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.test_dispatch_cqe(
            UserData::encode(OpTag::HangupPeek, conn_index, generation).raw(),
            0,
            0,
        );
        assert_half_open(&el, conn_index, false);
    }

    /// Complete `conn_index`'s hangup poll with `EPOLLERR` and the peek it
    /// submits with `peek_result`.
    fn hangup_poll_then_peek(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
        peek_result: i32,
    ) {
        let generation = el.driver.connections.generation(conn_index);
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .hangup_poll_armed
        );
        el.test_dispatch_cqe(
            UserData::encode(OpTag::HangupPoll, conn_index, generation).raw(),
            libc::POLLERR as i32,
            0,
        );
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .hangup_peek_armed,
            "the poll submitted the peek"
        );
        el.test_dispatch_cqe(
            UserData::encode(OpTag::HangupPeek, conn_index, generation).raw(),
            peek_result,
            0,
        );
    }

    /// A hangup peek that returns `-EAGAIN` or `-EINTR` (the poll fired on
    /// something the peek does not see, such as `EPOLLERR` for a non-empty
    /// error queue) arms the hangup poll again, so a later FIN is still seen
    /// while no read parks (PL1). A second one in a row defers the re-arm by
    /// `HANGUP_REARM_DELAY`, which bounds the worker's wait, and the re-arm
    /// runs once it has passed.
    #[test]
    fn a_hangup_peek_that_finds_nothing_rearms_the_hangup_poll() {
        for errno in [libc::EAGAIN, libc::EINTR] {
            let mut el = make_test_loop();
            let conn_index = accept_connection(&mut el);
            let generation = el.driver.connections.generation(conn_index);
            el.driver.arm_hangup_poll(conn_index);

            hangup_poll_then_peek(&mut el, conn_index, -errno);
            let cs = el.driver.connections.get(conn_index).unwrap();
            assert!(
                !cs.recv_finished() && !cs.close_requested(),
                "errno {errno}"
            );
            assert!(
                cs.hangup_poll_armed,
                "errno {errno}: the poll is armed again"
            );
            assert!(el.driver.hangup_rearms.is_empty());

            hangup_poll_then_peek(&mut el, conn_index, -errno);
            let cs = el.driver.connections.get(conn_index).unwrap();
            assert!(
                !cs.hangup_poll_armed,
                "errno {errno}: a second re-arm waits"
            );
            assert_eq!(el.driver.hangup_rearms, vec![(conn_index, generation)]);
            let at = el
                .driver
                .hangup_rearm_at
                .expect("the deferred re-arm is due");
            assert!(el.driver.next_deadline().is_some_and(|d| d <= at));

            el.rearm_deferred_hangups_if_due();
            assert!(
                !el.driver
                    .connections
                    .get(conn_index)
                    .unwrap()
                    .hangup_poll_armed
            );
            el.driver.hangup_rearm_at = Some(std::time::Instant::now());
            el.rearm_deferred_hangups_if_due();
            assert!(
                el.driver
                    .connections
                    .get(conn_index)
                    .unwrap()
                    .hangup_poll_armed
            );
            assert!(el.driver.hangup_rearms.is_empty());
            assert!(el.driver.hangup_rearm_at.is_none());

            // A peek that finds bytes resets the count: the next `-EAGAIN`
            // re-arms at once.
            hangup_poll_then_peek(&mut el, conn_index, 1);
            assert!(
                !el.driver
                    .connections
                    .get(conn_index)
                    .unwrap()
                    .hangup_peek_eagain
            );
        }
    }

    /// Defer a hangup poll re-arm for `conn_index`, as
    /// `rearm_hangup_after_eagain` does after a second `-EAGAIN` peek, then
    /// make it due.
    fn defer_hangup_rearm(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) {
        let generation = el.driver.connections.generation(conn_index);
        el.driver.hangup_rearms.push((conn_index, generation));
        el.driver.hangup_rearm_at = Some(std::time::Instant::now());
    }

    /// A deferred hangup poll re-arm for a connection that closed and whose
    /// slot another connection took arms nothing on the new connection
    /// (the generation check in `rearm_deferred_hangups_if_due`).
    #[test]
    fn a_deferred_hangup_rearm_skips_a_recycled_slot() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        defer_hangup_rearm(&mut el, conn_index);
        el.driver.connections.release(conn_index);
        let new_index = accept_connection(&mut el);
        assert_eq!(new_index, conn_index, "the slot is reused");

        el.rearm_deferred_hangups_if_due();
        assert!(el.driver.hangup_rearm_at.is_none(), "the re-arm ran");
        assert!(el.driver.hangup_rearms.is_empty());
        assert!(
            !el.driver
                .connections
                .get(new_index)
                .unwrap()
                .hangup_poll_armed,
            "the old connection's entry armed the new connection"
        );
    }

    /// The same for a connection that is closing. `recv_finished` is true
    /// for a closing connection, but not for one that still reads its socket
    /// after a failed send (`abort_draining`), with or without a close.
    #[test]
    fn a_deferred_hangup_rearm_skips_a_closing_connection() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        defer_hangup_rearm(&mut el, conn_index);
        let cs = el.driver.connections.get_mut(conn_index).unwrap();
        cs.lifecycle = Lifecycle::Closing;
        cs.abort_draining = true;
        assert!(!cs.recv_finished(), "the draining connection reads on");

        el.rearm_deferred_hangups_if_due();
        assert!(el.driver.hangup_rearm_at.is_none(), "the re-arm ran");
        assert!(
            !el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .hangup_poll_armed,
            "a poll was armed on a closing connection"
        );
    }

    /// A deferred hangup re-arm skips an open connection reading its socket
    /// after a failed send: the drain's receives see the end.
    #[test]
    fn a_deferred_hangup_rearm_skips_an_abort_draining_connection() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        defer_hangup_rearm(&mut el, conn_index);
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .abort_draining = true;

        el.rearm_deferred_hangups_if_due();
        assert!(el.driver.hangup_rearm_at.is_none(), "the re-arm ran");
        assert!(
            !el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .hangup_poll_armed,
            "a poll was armed during the drain"
        );
    }

    /// A hangup peek cancelled by worker shutdown arms nothing.
    #[test]
    fn a_cancelled_hangup_peek_arms_nothing() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver.arm_hangup_poll(conn_index);
        hangup_poll_then_peek(&mut el, conn_index, -libc::ECANCELED);
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert!(!cs.hangup_poll_armed && !cs.hangup_peek_armed);
        assert!(el.driver.hangup_rearms.is_empty());
    }

    /// A hangup peek that returns the socket's error still closes the
    /// connection, with the read half in error.
    #[test]
    fn a_hangup_peek_error_still_closes() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.test_dispatch_cqe(
            UserData::encode(OpTag::HangupPeek, conn_index, generation).raw(),
            -libc::ECONNRESET,
            0,
        );
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert_eq!(cs.read, ReadHalf::Error);
        assert!(cs.close_requested(), "a reset closes the connection");
    }

    /// A FIN on a TLS connection without the peer's close_notify finishes the
    /// read half as a truncation and requests no close; the TLS state stays
    /// for the task's sends.
    #[test]
    fn a_tls_fin_finishes_the_read_half_as_a_truncation_and_requests_no_close() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let (_ours, _peer) = attach_socketpair(&mut el, conn_index);
        install_handshaked_tls(&mut el, conn_index);
        assert!(!el.driver.arm_direct_recv_or_close(conn_index, None));
        let slot = el
            .driver
            .connections
            .get(conn_index)
            .unwrap()
            .recv_direct_slot;
        el.test_dispatch_cqe(
            UserData::encode(OpTag::RecvDirect, conn_index, slot).raw(),
            0,
            0,
        );
        assert_half_open(&el, conn_index, true);
        assert!(
            el.driver.tls_table.as_ref().unwrap().has(conn_index),
            "the TLS state stays for the task's sends"
        );
    }

    /// Deliver a FIN to a TLS connection whose handshake has not completed.
    /// `outbound` registers a connect waiter first, as a parked
    /// `connect(..).tls(..)` does.
    fn fin_before_the_tls_handshake_completes(
        el: &mut AsyncEventLoop<NoopHandler>,
        outbound: bool,
    ) -> u32 {
        let conn_index = accept_connection(el);
        // Dropped at return: the receive's completion is injected below, and
        // nothing reads the socket.
        let (_ours, _peer) = attach_socketpair(el, conn_index);
        install_handshaked_tls(el, conn_index);
        let cs = el.driver.connections.get_mut(conn_index).unwrap();
        cs.established = false;
        cs.outbound = outbound;
        if outbound {
            el.executor.connect_waiters[conn_index as usize] = true;
        }
        assert!(!el.driver.arm_direct_recv_or_close(conn_index, None));
        let slot = el
            .driver
            .connections
            .get(conn_index)
            .unwrap()
            .recv_direct_slot;
        el.test_dispatch_cqe(
            UserData::encode(OpTag::RecvDirect, conn_index, slot).raw(),
            0,
            0,
        );
        conn_index
    }

    /// A FIN before the TLS handshake completes closes the connection. No
    /// task holds an inbound connection until its handshake completes, so
    /// nothing else would close it and the slot would be held until the
    /// worker exits.
    #[test]
    fn a_tls_fin_before_the_handshake_completes_closes_the_connection() {
        let mut el = make_test_loop();
        let conn_index = fin_before_the_tls_handshake_completes(&mut el, false);
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert_eq!(cs.read, ReadHalf::Eof { truncated: true });
        assert!(cs.close_requested(), "no task holds it to close it");
    }

    /// The same FIN on an outbound connection resolves the connect with
    /// `UnexpectedEof` and closes the connection.
    #[test]
    fn a_tls_fin_before_the_handshake_completes_fails_the_connect() {
        let mut el = make_test_loop();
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

    /// The peer's close_notify, reported by the receive path, finishes the
    /// read half cleanly and requests no close.
    #[test]
    fn the_peers_close_notify_finishes_the_read_half_and_requests_no_close() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        install_handshaked_tls(&mut el, conn_index);
        el.apply_tls_recv_result(conn_index, crate::tls::TlsRecvResult::Closed);
        assert_half_open(&el, conn_index, false);
    }

    /// A close_notify that arrives with the client's last handshake flight
    /// completes the handshake and finishes the read half, and requests no
    /// close: the task reads what arrived, then `0`.
    #[test]
    fn a_close_notify_with_the_handshake_finishes_the_read_half_and_requests_no_close() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        install_handshaked_tls(&mut el, conn_index);
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .established = false;
        el.apply_tls_recv_result(
            conn_index,
            crate::tls::TlsRecvResult::HandshakeJustCompleted { peer_closed: true },
        );
        assert!(
            el.driver.connections.get(conn_index).unwrap().established,
            "the handshake completed"
        );
        assert_half_open(&el, conn_index, false);
    }

    /// A hangup poll that completes while a direct receive is in flight puts
    /// the connection on the recheck list, so if that receive returns bytes
    /// the end behind them is found after they are read, without a read
    /// parking again.
    #[test]
    fn a_hangup_with_a_receive_in_flight_is_rechecked() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        if let Some(cs) = el.driver.connections.get_mut(conn_index) {
            cs.recv_direct = true;
            cs.recv_direct_armed = true;
        }
        let ud = UserData::encode(OpTag::HangupPoll, conn_index, generation);
        el.test_dispatch_cqe(ud.raw(), libc::POLLRDHUP as i32, 0);
        let c = el.driver.connections.get(conn_index).unwrap();
        assert!(
            !c.hangup_peek_armed,
            "the receive in flight reports the end"
        );
        assert!(c.hangup_recheck && c.hangup_recheck_due);
        assert_eq!(el.driver.hangup_rechecks, vec![(conn_index, generation)]);
    }

    /// Register an awaited send on `conn_index` and attach it to pool slot
    /// `slot` with `len`, as `ConnCtx::send` does with its final slot.
    fn await_slot(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
        slot: u16,
        len: u32,
    ) -> crate::runtime::send_completion::SendId {
        let id = el.executor.register_send(conn_index);
        el.driver.send_copy_pool.set_send_id(slot, id, len);
        id
    }

    /// Register an awaited send on `conn_index` and attach it to slab entry
    /// `slab_idx` with `len`, as `submit_batch` does.
    fn await_slab(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
        slab_idx: u16,
        len: u32,
    ) -> crate::runtime::send_completion::SendId {
        let id = el.executor.register_send(conn_index);
        el.driver.send_slab.set_send_id(slab_idx, id, len);
        id
    }

    /// What the send `id` settled with, if it has: settles the driver
    /// queued during the iteration (teardown, empty sends) are drained
    /// first, as the run loop does.
    fn send_result(
        el: &mut AsyncEventLoop<NoopHandler>,
        id: crate::runtime::send_completion::SendId,
    ) -> Option<io::Result<u32>> {
        el.drain_settled_sends();
        el.executor.take_send_result(id)
    }

    // ── Accept install ─────────────────────────────────────────────

    /// A connection installed on a plaintext listener is direct, with no
    /// receive armed, and its hangup poll is armed.
    #[test]
    fn an_accepted_plaintext_connection_is_installed_direct() {
        let mut el = make_test_loop();
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let fd = std::os::fd::IntoRawFd::into_raw_fd(a);
        el.install_accepted(
            fd,
            crate::ListenerId::from_index(0),
            crate::connection::PeerAddr::Tcp(std::net::SocketAddr::from(([127, 0, 0, 1], 1))),
        );
        let conn_index = (0..64u32)
            .find(|&i| el.driver.connections.get(i).is_some_and(|c| c.established))
            .expect("installed");
        let c = el.driver.connections.get(conn_index).unwrap();
        assert!(c.recv_direct, "direct");
        assert!(!c.recv_direct_armed, "no receive armed");
        assert!(c.hangup_poll_armed, "the hangup poll is armed");
    }

    /// A test loop serving merged listeners with the given listener indexes,
    /// each on a real listening socket, with `launch()`'s listen done.
    fn merged_accept_loop(
        indexes: &[u32],
    ) -> (AsyncEventLoop<NoopHandler>, Vec<std::net::TcpListener>) {
        use crate::backend::uring::driver::AcceptArm;
        let mut el = make_test_loop();
        let mut listeners = Vec::new();
        for &index in indexes {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let fd = std::os::fd::OwnedFd::from(listener.try_clone().expect("clone"));
            el.driver.merged_listeners.push((
                index,
                crate::listener_sockets::ListenerSockets::new(vec![fd]),
            ));
            listeners.push(listener);
        }
        el.driver.worker_index = 0;
        el.driver.merged_accept_arms = vec![AcceptArm::Unarmed; indexes.len()];
        el.driver.merged_accept_live = Some(Arc::new(AtomicBool::new(true)));
        (el, listeners)
    }

    /// A multishot accept ending: a CQE without `IORING_CQE_F_MORE`.
    fn end_merged_accept(el: &mut AsyncEventLoop<NoopHandler>, listener_index: u32, errno: i32) {
        el.handle_accept_multi(
            UserData::encode(OpTag::AcceptMulti, listener_index, 0),
            -errno,
            0,
        );
    }

    /// A merged accept whose push fails stays unarmed, keeps the worker from
    /// blocking, and is armed by the next iteration's call (#915).
    #[test]
    fn a_merged_accept_whose_push_fails_is_armed_next_iteration() {
        use crate::backend::uring::driver::AcceptArm;
        let (mut el, _listeners) = merged_accept_loop(&[5]);
        el.driver.ring.flush().unwrap();

        el.driver.ring.force_push_failures(1);
        el.arm_merged_accepts();
        assert_eq!(el.driver.merged_accept_arms, vec![AcceptArm::Unarmed]);
        assert_eq!(el.driver.merged_accept_pushes, 0);
        assert!(el.driver.merged_accept_due());
        assert_eq!(el.driver.push_retries_pending(), 1);
        assert!(el.may_block(), "the worker blocks, bounded by the retry");
        assert_eq!(
            el.wait_bound(),
            Some(std::time::Duration::ZERO),
            "the first retry is due now"
        );

        el.arm_merged_accepts();
        assert_eq!(el.driver.merged_accept_arms, vec![AcceptArm::Armed]);
        assert_eq!(el.driver.merged_accept_pushes, 1);
        assert!(el.may_block());

        // Armed: further calls push nothing.
        el.arm_merged_accepts();
        assert_eq!(el.driver.merged_accept_pushes, 1);
    }

    /// The run loop arms an unpushed accept at the start of its first
    /// iteration, before the wait, with no completion or eventfd wake to
    /// prompt it (#915). The injected loop error stops `run` at the wait.
    #[test]
    fn the_run_loop_arms_an_unpushed_merged_accept_before_its_wait() {
        use crate::backend::uring::driver::AcceptArm;
        let (mut el, _listeners) = merged_accept_loop(&[1]);
        let fault = Arc::new(crate::config::TestFault::default());
        fault.error.store(true, Ordering::Release);
        el.driver.test_fault = Some(fault);
        // The arm at the start of `run` fails; the loop's is the only other.
        el.driver.ring.force_push_failures(1);
        assert!(el.run().is_err(), "the injected error ends run");
        assert_eq!(el.driver.merged_accept_arms, vec![AcceptArm::Armed]);
        assert_eq!(el.driver.merged_accept_pushes, 1);
    }

    /// Before `launch()` has listened, nothing is armed and the worker may
    /// block: the eventfd wake arms the accepts.
    #[test]
    fn merged_accepts_wait_for_the_listen() {
        use crate::backend::uring::driver::AcceptArm;
        let (mut el, _listeners) = merged_accept_loop(&[0]);
        el.driver.ring.flush().unwrap();
        el.driver.merged_accept_live = Some(Arc::new(AtomicBool::new(false)));
        el.arm_merged_accepts();
        assert_eq!(el.driver.merged_accept_arms, vec![AcceptArm::Unarmed]);
        assert_eq!(el.driver.merged_accept_pushes, 0);
        assert!(el.may_block());
    }

    /// One listener's accept ending re-arms that listener only, and a
    /// listener left unarmed is armed without pushing the armed one again
    /// (#827).
    #[test]
    fn an_ended_merged_accept_rearms_only_its_listener() {
        use crate::backend::uring::driver::AcceptArm;
        let (mut el, _listeners) = merged_accept_loop(&[3, 7]);
        el.arm_merged_accepts();
        assert_eq!(el.driver.merged_accept_pushes, 2);

        end_merged_accept(&mut el, 7, libc::ECONNABORTED);
        assert_eq!(el.driver.merged_accept_pushes, 3, "one re-arm, not two");
        assert_eq!(
            el.driver.merged_accept_arms,
            vec![AcceptArm::Armed, AcceptArm::Armed]
        );

        el.driver.merged_accept_arms[1] = AcceptArm::Unarmed;
        el.arm_merged_accepts();
        assert_eq!(el.driver.merged_accept_pushes, 4);
    }

    /// An accept that ends with EMFILE is re-armed after
    /// `ACCEPT_ERROR_BACKOFF`, not at once, and the backoff bounds the
    /// worker's wait instead of spinning it (#826).
    #[test]
    fn a_merged_accept_ended_by_emfile_waits_for_the_backoff() {
        use crate::backend::uring::driver::AcceptArm;
        let (mut el, _listeners) = merged_accept_loop(&[2]);
        el.arm_merged_accepts();
        el.driver.ring.flush().unwrap();
        assert_eq!(el.driver.merged_accept_pushes, 1);

        let counted = || {
            crate::metrics::CONNECTIONS
                .value(crate::metrics::conn::ACCEPT_ERROR_BACKOFF)
                .unwrap_or(0)
        };
        let backoffs = counted();
        let before = std::time::Instant::now();
        end_merged_accept(&mut el, 2, libc::EMFILE);
        // A process-wide counter other tests may also move.
        assert!(counted() > backoffs, "the backoff is not counted");
        assert_eq!(el.driver.merged_accept_arms, vec![AcceptArm::Unarmed]);
        assert_eq!(el.driver.merged_accept_pushes, 1, "re-armed at once");
        let retry_at = el.driver.merged_accept_retry_at.expect("a backoff");
        assert!(retry_at >= before + crate::acceptor::ACCEPT_ERROR_BACKOFF);
        assert!(el.may_block(), "the backoff is waited, not spun");
        assert_eq!(el.driver.next_deadline(), Some(retry_at));
        let bound = el.wait_bound().expect("the backoff bounds the wait");
        assert!(bound <= crate::acceptor::ACCEPT_ERROR_BACKOFF);

        // A deadline far off, so a descheduled test thread cannot pass it
        // before the next check.
        el.driver.merged_accept_retry_at =
            Some(std::time::Instant::now() + std::time::Duration::from_secs(60));
        el.arm_merged_accepts();
        assert_eq!(
            el.driver.merged_accept_pushes, 1,
            "armed before the backoff"
        );

        el.driver.merged_accept_retry_at = Some(std::time::Instant::now());
        el.arm_merged_accepts();
        assert_eq!(el.driver.merged_accept_pushes, 2);
        assert_eq!(el.driver.merged_accept_arms, vec![AcceptArm::Armed]);
        assert_eq!(el.driver.merged_accept_retry_at, None);
    }

    /// An accept that ends because the listener stopped listening is not
    /// re-armed, and leaves the other listeners armed.
    #[test]
    fn a_stopped_merged_accept_is_not_rearmed() {
        use crate::backend::uring::driver::AcceptArm;
        let (mut el, _listeners) = merged_accept_loop(&[0, 1]);
        el.arm_merged_accepts();
        el.driver.ring.flush().unwrap();
        end_merged_accept(&mut el, 0, libc::EINVAL);
        assert_eq!(
            el.driver.merged_accept_arms,
            vec![AcceptArm::Stopped, AcceptArm::Armed]
        );
        el.arm_merged_accepts();
        assert_eq!(el.driver.merged_accept_pushes, 2);
        assert!(el.may_block());
    }

    /// An error completion of a UDP multishot `recvmsg` that reports a
    /// selected buffer returns the buffer to the socket's ring (PL2).
    #[test]
    fn a_recvmsg_udp_error_returns_its_buffer() {
        let mut cfg = test_config();
        cfg.udp_bind = vec!["127.0.0.1:0".parse().unwrap()];
        let mut el = make_test_loop_with_config(cfg);
        let free = el.driver.udp_provided_bufs[0].free();
        // IORING_CQE_F_BUFFER with bid 3, without IORING_CQE_F_MORE.
        let flags = 1 | (3 << 16);
        el.test_dispatch_cqe(
            UserData::encode(OpTag::RecvMsgUdp, 0, 0).raw(),
            -libc::EINVAL,
            flags,
        );
        assert_eq!(el.driver.udp_pending_replenish, vec![(0, 3)]);
        assert_eq!(el.driver.udp_provided_bufs[0].free(), free - 1);
        el.driver.return_udp_buffers();
        assert_eq!(el.driver.udp_provided_bufs[0].free(), free);
    }

    /// A loop with one unconnected UDP socket, and the user_data its
    /// multishot `recvmsg` re-arm carries.
    fn udp_rearm_loop() -> (AsyncEventLoop<NoopHandler>, u64) {
        let mut cfg = test_config();
        cfg.udp_bind = vec!["127.0.0.1:0".parse().unwrap()];
        let el = make_test_loop_with_config(cfg);
        (el, UserData::encode(OpTag::RecvMsgUdp, 0, 0).raw())
    }

    /// End socket 0's multishot with `errno` and report whether a re-arm
    /// was pushed at once.
    fn end_udp_recv(el: &mut AsyncEventLoop<NoopHandler>, ud: u64, errno: i32) -> bool {
        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(ud, -errno, 0);
        el.driver
            .ring
            .last_pushed
            .is_some_and(|sqe| sqe.user_data == ud)
    }

    /// A one-shot ICMP errno ends the multishot and re-arms it at once
    /// (L9): datagrams may be queued behind it.
    #[test]
    fn a_udp_icmp_errno_rearms_at_once() {
        let (mut el, ud) = udp_rearm_loop();
        for errno in [libc::ECONNREFUSED, libc::EHOSTUNREACH, libc::EINTR] {
            assert!(end_udp_recv(&mut el, ud, errno), "errno {errno}");
            assert!(el.driver.udp_sockets[0].rearm_at.is_none());
        }
    }

    /// Any other errno re-arms only after `UDP_RECV_RETRY`, through a
    /// deadline that bounds the worker's wait (L9).
    #[test]
    fn a_udp_einval_rearms_only_after_the_delay() {
        let (mut el, ud) = udp_rearm_loop();
        let before = std::time::Instant::now();
        assert!(!end_udp_recv(&mut el, ud, libc::EINVAL));
        let at = el.driver.udp_sockets[0].rearm_at.expect("a delay is set");
        assert!(at >= before + crate::backend::udp_drain::UDP_RECV_RETRY);
        assert!(el.driver.next_deadline().is_some_and(|d| d <= at));
        // Not due yet: nothing is pushed.
        el.driver.ring.last_pushed = None;
        el.driver.rearm_delayed_udp();
        assert!(el.driver.ring.last_pushed.is_none());
        assert_eq!(el.driver.udp_sockets[0].rearm_at, Some(at));
        // Due: the re-arm is pushed and the delay cleared.
        el.driver.udp_sockets[0].rearm_at = Some(std::time::Instant::now());
        el.driver.rearm_delayed_udp();
        assert!(
            el.driver
                .ring
                .last_pushed
                .is_some_and(|sqe| sqe.user_data == ud)
        );
        assert!(el.driver.udp_sockets[0].rearm_at.is_none());
    }

    /// `MAX_DRAIN_ERRORS` ends in a row with no datagram between them delay
    /// the next re-arm, whatever the errno (L9).
    #[test]
    fn a_run_of_udp_icmp_ends_delays_the_rearm() {
        let (mut el, ud) = udp_rearm_loop();
        for i in 0..crate::backend::udp_drain::MAX_DRAIN_ERRORS {
            assert!(end_udp_recv(&mut el, ud, libc::ECONNREFUSED), "end {i}");
        }
        assert!(!end_udp_recv(&mut el, ud, libc::ECONNREFUSED));
        assert!(el.driver.udp_sockets[0].rearm_at.is_some());
        // The delay starts a new run.
        assert_eq!(el.driver.udp_sockets[0].recv_errors, 0);
    }

    /// A datagram resets the count of ends in a row (L9).
    #[test]
    fn a_udp_datagram_resets_the_run_of_ends() {
        let (mut el, ud) = udp_rearm_loop();
        let n = crate::backend::udp_drain::MAX_DRAIN_ERRORS - 1;
        for _ in 0..n {
            assert!(end_udp_recv(&mut el, ud, libc::ECONNREFUSED));
        }
        // A datagram completion: IORING_CQE_F_BUFFER with bid 3 and
        // IORING_CQE_F_MORE, so the multishot goes on.
        el.test_dispatch_cqe(ud, 10, 1 | 2 | (3 << 16));
        assert_eq!(el.driver.udp_sockets[0].recv_errors, 0);
        for i in 0..n {
            assert!(end_udp_recv(&mut el, ud, libc::ECONNREFUSED), "end {i}");
        }
    }

    /// A loop with one UDP socket connected to a peer, and the user_data of
    /// its multishot receive.
    fn udp_connected_loop() -> (AsyncEventLoop<NoopHandler>, u64) {
        let mut cfg = test_config();
        cfg.udp_bind = vec!["127.0.0.1:0".parse().unwrap()];
        cfg.udp_connect_peers = vec![Some("127.0.0.1:9".parse().unwrap())];
        let el = make_test_loop_with_config(cfg);
        assert!(el.driver.udp_sockets[0].connected_peer.is_some());
        (el, UserData::encode(OpTag::RecvMsgUdp, 0, 0).raw())
    }

    /// A connected socket's receive is a multishot `recvmsg`, as an
    /// unconnected socket's is, so the `UDP_GRO` segment size and
    /// `MSG_TRUNC` reach `handle_recv_msg_udp` (F9, L11).
    #[test]
    fn a_connected_udp_socket_rearms_a_multishot_recvmsg() {
        let (mut el, ud) = udp_connected_loop();
        el.driver.ring.last_pushed = None;
        el.driver.rearm_udp_recvmsg(0);
        let sqe = el.driver.ring.last_pushed.expect("a receive was pushed");
        assert_eq!(sqe.user_data, ud);
        assert!(
            matches!(sqe.op, crate::backend::uring::sqe::Op::RecvMsgMulti { .. }),
            "{:?}",
            sqe.op
        );
    }

    /// An end of the multishot with no errno re-arms at once and ends a run
    /// of errors.
    #[test]
    fn a_udp_recv_end_without_an_errno_rearms_at_once() {
        let (mut el, ud) = udp_connected_loop();
        for _ in 0..crate::backend::udp_drain::MAX_DRAIN_ERRORS {
            assert!(end_udp_recv(&mut el, ud, libc::ECONNREFUSED));
        }
        assert!(end_udp_recv(&mut el, ud, 0));
        assert!(el.driver.udp_sockets[0].rearm_at.is_none());
        assert_eq!(el.driver.udp_sockets[0].recv_errors, 0);
    }

    /// The user_data of the send `udp_send_to` pushed last.
    fn last_udp_send(el: &AsyncEventLoop<NoopHandler>) -> u64 {
        el.driver
            .ring
            .last_pushed
            .as_ref()
            .expect("a send was pushed")
            .user_data
    }

    /// A send to the connected peer that completes with an earlier
    /// datagram's `ECONNREFUSED` is pushed again once, and keeps its send
    /// slot and pool slot until the second completion, which releases both.
    /// (`SEND_ERRORS` is process-global, so the integration test
    /// `udp_connected_bind_sends_after_peer_was_unreachable` checks it.)
    #[test]
    fn a_connected_udp_send_refused_by_an_earlier_icmp_error_is_sent_again_once() {
        let (mut el, _) = udp_connected_loop();
        let peer = el.driver.udp_sockets[0].connected_peer.unwrap();
        let free_slots = el.driver.udp_sockets[0].send_freelist.len();
        let free_pool = el.driver.send_copy_pool.free_count();
        el.driver.udp_send_to(0, peer, b"datagram", None).unwrap();
        let ud = last_udp_send(&el);

        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(ud, -libc::ECONNREFUSED, 0);
        assert_eq!(last_udp_send(&el), ud, "the same send is pushed again");
        assert_eq!(el.driver.udp_sockets[0].send_freelist.len(), free_slots - 1);
        assert_eq!(el.driver.send_copy_pool.free_count(), free_pool - 1);

        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(ud, -libc::ECONNREFUSED, 0);
        assert!(el.driver.ring.last_pushed.is_none(), "sent again only once");
        assert_eq!(el.driver.udp_sockets[0].send_freelist.len(), free_slots);
        assert_eq!(el.driver.send_copy_pool.free_count(), free_pool);
    }

    /// A GSO send to the connected peer goes out as a `SendMsg`, and its
    /// resend pushes the same `SendMsg` again.
    #[test]
    fn a_connected_gso_udp_send_refused_by_an_earlier_icmp_error_is_sent_again_once() {
        let (mut el, _) = udp_connected_loop();
        let peer = el.driver.udp_sockets[0].connected_peer.unwrap();
        let free_slots = el.driver.udp_sockets[0].send_freelist.len();
        let free_pool = el.driver.send_copy_pool.free_count();
        el.driver.udp_send_to(0, peer, &[0; 16], Some(8)).unwrap();
        let ud = last_udp_send(&el);
        assert_eq!(UserData(ud).tag(), Some(OpTag::SendMsgUdp));

        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(ud, -libc::ECONNREFUSED, 0);
        let sqe = el
            .driver
            .ring
            .last_pushed
            .expect("the send is pushed again");
        assert_eq!(sqe.user_data, ud);
        assert!(
            matches!(sqe.op, crate::backend::uring::sqe::Op::SendMsg { .. }),
            "{:?}",
            sqe.op
        );

        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(ud, 16, 0);
        assert!(el.driver.ring.last_pushed.is_none());
        assert_eq!(el.driver.udp_sockets[0].send_freelist.len(), free_slots);
        assert_eq!(el.driver.send_copy_pool.free_count(), free_pool);
    }

    /// Only `ECONNREFUSED` on a send to the connected peer is sent again,
    /// as the mio backend retries: another errno, or a send to another
    /// address, is released at once.
    #[test]
    fn a_udp_send_is_sent_again_only_for_econnrefused_to_the_connected_peer() {
        let (mut el, _) = udp_connected_loop();
        let peer = el.driver.udp_sockets[0].connected_peer.unwrap();
        let other: std::net::SocketAddr = "127.0.0.1:7".parse().unwrap();
        let free_slots = el.driver.udp_sockets[0].send_freelist.len();
        for (to, errno) in [(peer, libc::EHOSTUNREACH), (other, libc::ECONNREFUSED)] {
            el.driver.udp_send_to(0, to, b"datagram", None).unwrap();
            let ud = last_udp_send(&el);
            el.driver.ring.last_pushed = None;
            el.test_dispatch_cqe(ud, -errno, 0);
            assert!(
                el.driver.ring.last_pushed.is_none(),
                "{to} {errno}: not sent again"
            );
            assert_eq!(
                el.driver.udp_sockets[0].send_freelist.len(),
                free_slots,
                "{to} {errno}: released"
            );
            // Reported once, so the next send goes out.
            let err = el.driver.take_udp_send_error(0).expect("stored");
            assert_eq!(err.raw_os_error(), Some(errno));
        }
    }

    /// A resend the ring refuses waits on `udp_resend_retries`, keeps the
    /// worker's wait bounded, and is pushed by `retry_udp_resends`.
    #[test]
    fn a_refused_udp_resend_is_retried() {
        let (mut el, _) = udp_connected_loop();
        let peer = el.driver.udp_sockets[0].connected_peer.unwrap();
        el.driver.udp_send_to(0, peer, b"datagram", None).unwrap();
        let ud = last_udp_send(&el);
        el.driver.ring.force_push_failures(1);
        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(ud, -libc::ECONNREFUSED, 0);
        assert_eq!(el.driver.udp_resend_retries.len(), 1);
        assert!(el.driver.push_retries_pending() > 0);
        el.retry_udp_resends();
        assert!(el.driver.udp_resend_retries.is_empty());
        assert_eq!(last_udp_send(&el), ud);
    }

    /// A UDP re-arm that cannot be submitted stays listed, bounds the
    /// worker's wait by the push-retry backoff while the socket has a free
    /// buffer, and is retried.
    #[test]
    fn a_failed_udp_rearm_is_retried() {
        let mut cfg = test_config();
        cfg.udp_bind = vec!["127.0.0.1:0".parse().unwrap()];
        cfg.tick_timeout_us = 0;
        let mut el = make_test_loop_with_config(cfg);
        el.driver.ring.flush().unwrap();
        assert!(el.may_block());

        el.driver.on_udp_recv_ended(0, libc::ENOBUFS);
        el.driver.ring.force_push_failures(1);
        el.driver.return_udp_buffers();
        assert_eq!(el.driver.udp_awaiting_buffers, vec![0]);
        assert!(el.driver.udp_rearm_due());
        assert!(el.may_block());
        assert_eq!(el.wait_bound(), Some(std::time::Duration::ZERO));

        el.driver.return_udp_buffers();
        assert!(el.driver.udp_awaiting_buffers.is_empty());
        assert!(el.may_block());

        // A failure with no buffer free waits for one, and the worker may block.
        for _ in 0..el.driver.udp_provided_bufs[0].ring_entries() {
            el.driver.udp_provided_bufs[0].on_handout();
        }
        el.driver.ring.force_push_failures(1);
        el.driver.rearm_udp_recvmsg(0);
        assert_eq!(el.driver.udp_awaiting_buffers, vec![0]);
        assert!(!el.driver.udp_rearm_due());
        assert!(el.may_block());
        assert_eq!(el.wait_bound(), None, "waiting for a buffer is not a retry");

        el.driver.udp_pending_replenish.push((0, 0));
        el.driver.return_udp_buffers();
        assert!(el.driver.udp_awaiting_buffers.is_empty());
    }

    /// A queued deferred receive keeps the worker from blocking until
    /// `arm_deferred_recvs` takes it.
    #[test]
    fn a_deferred_recv_arm_keeps_the_worker_from_blocking() {
        let mut cfg = test_config();
        cfg.defer_recv_arm = true;
        cfg.tick_timeout_us = 0;
        let mut el = make_test_loop_with_config(cfg);
        el.driver.ring.flush().unwrap();
        assert!(el.may_block());

        // Slot 0 holds no connection, so the arm drops the entry.
        el.driver.deferred_recv_arms.push((0, 0, None));
        assert!(!el.may_block());
        el.arm_deferred_recvs();
        assert!(el.driver.deferred_recv_arms.is_empty());
        assert!(el.may_block());
    }

    /// A hangup poll that cannot be submitted puts the connection on the
    /// poll retry list, and the recheck submits it and drops the entry.
    #[test]
    fn a_hangup_poll_that_cannot_be_submitted_is_retried() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.ring.force_push_failures(1);
        el.driver.arm_hangup_poll(conn_index);
        let c = el.driver.connections.get(conn_index).unwrap();
        assert!(!c.hangup_poll_armed, "the push failed");
        assert!(c.hangup_poll_retry);
        assert!(!c.hangup_recheck, "a poll retry owes no peek");
        assert_eq!(
            el.driver.hangup_poll_retries,
            vec![(conn_index, generation)]
        );
        el.recheck_hangups();
        let c = el.driver.connections.get(conn_index).unwrap();
        assert!(c.hangup_poll_armed, "the recheck submitted the poll");
        assert!(!c.hangup_poll_retry);
        assert!(!c.hangup_peek_armed, "no peek is due");
        assert!(el.driver.hangup_poll_retries.is_empty(), "entry dropped");
        assert!(el.driver.hangup_rechecks.is_empty());
    }

    /// A poll retry whose push keeps failing keeps one entry on the retry
    /// list, and the entry is dropped once the poll is armed.
    #[test]
    fn a_failed_poll_retry_keeps_one_entry() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.ring.force_push_failures(4);
        el.driver.arm_hangup_poll(conn_index);
        el.recheck_hangups();
        el.recheck_hangups();
        el.recheck_hangups();
        assert_eq!(
            el.driver.hangup_poll_retries,
            vec![(conn_index, generation)]
        );
        el.recheck_hangups();
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .hangup_poll_armed
        );
        assert!(el.driver.hangup_poll_retries.is_empty());
    }

    /// A receive arm the ring refuses closes nothing (#830): the buffer goes
    /// back to the accumulator, the reader stays parked with no error, and
    /// the connection goes on `recv_arm_retries` once, with the latest
    /// `need`. While the entry is owed the worker's wait is bounded by the
    /// next retry, and the retry after the refusals end arms the receive,
    /// which then delivers the peer's bytes.
    #[test]
    fn a_receive_the_ring_refuses_is_retried_and_closes_nothing() {
        use std::os::fd::AsRawFd;
        let mut cfg = test_config();
        cfg.tick_timeout_us = 0;
        let mut el = make_test_loop_with_config(cfg);
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (_ours, peer) = attach_socketpair(&mut el, conn_index);
        el.driver.ring.flush().unwrap();
        assert!(el.may_block(), "control: nothing owed yet");

        el.executor.recv_waiters[conn_index as usize] = true;
        el.driver.ring.force_push_failures(3);
        assert!(
            !el.arm_direct_recv(conn_index, None),
            "a refused push is not a close"
        );
        // A second park while the retry is owed updates its `need`.
        assert!(!el.arm_direct_recv(conn_index, Some(100)));
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert!(!cs.recv_direct_armed);
        assert!(cs.recv_arm_retry);
        assert_eq!(cs.read, ReadHalf::Open);
        assert!(!cs.close_requested(), "a refused push closes nothing");
        assert_eq!(
            el.driver.recv_arm_retries,
            vec![(conn_index, generation, Some(100))]
        );
        assert!(el.driver.recv_aborts.is_empty(), "no error for the reader");
        assert!(
            el.executor.ready_queue.is_empty(),
            "the reader stays parked"
        );
        assert!(el.may_block(), "an owed receive lets the worker block");
        assert_eq!(
            el.wait_bound(),
            Some(std::time::Duration::ZERO),
            "the first retry is due now"
        );

        el.retry_recv_arms();
        assert_eq!(
            el.driver.recv_arm_retries,
            vec![(conn_index, generation, Some(100))],
            "a refused retry keeps one entry"
        );
        el.driver.after_push_retries(std::time::Instant::now());
        assert!(
            el.wait_bound()
                .is_some_and(|b| b <= crate::backend::uring::driver::PUSH_RETRY_BACKOFF_MIN),
            "the refused retry bounds the wait by the backoff"
        );

        el.retry_recv_arms();
        el.driver.after_push_retries(std::time::Instant::now());
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert!(cs.recv_direct_armed, "the retry armed the receive");
        assert!(!cs.recv_arm_retry);
        assert!(el.driver.recv_arm_retries.is_empty());
        assert!(el.may_block());

        let n = unsafe { libc::write(peer.as_raw_fd(), b"ping".as_ptr().cast(), 4) };
        assert_eq!(n, 4);
        el.driver
            .ring
            .submit_and_wait(1)
            .expect("submit_and_wait failed");
        el.drain_completions();
        assert_eq!(el.driver.recv_buffered(conn_index), 4);
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert!(!cs.recv_direct_armed);
        assert!(!cs.close_requested());
    }

    /// A TLS connection's handshake receive that the ring refuses is retried
    /// with no reader parked (the handshake re-arms after each completion),
    /// and the refusal ends the receive in the TLS engine, so none is in
    /// flight until the retry arms it.
    #[test]
    fn a_refused_tls_handshake_receive_is_retried() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (_ours, _peer) = attach_socketpair(&mut el, conn_index);
        install_handshaked_tls(&mut el, conn_index);
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .established = false;

        el.driver.ring.force_push_failures(1);
        assert!(!el.arm_direct_recv(conn_index, None));
        assert_eq!(
            el.driver.recv_arm_retries,
            vec![(conn_index, generation, None)]
        );
        assert!(
            crate::tls::tls_take_recv_allocation(el.driver.tls_table.as_mut().unwrap(), conn_index)
                .is_none(),
            "the refused receive was ended in the engine"
        );
        assert!(
            !el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .close_requested()
        );

        el.retry_recv_arms();
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .recv_direct_armed,
            "armed with no reader parked"
        );
        assert!(el.driver.recv_arm_retries.is_empty());

        // End the armed receive, as a completion would, so the TLS state is
        // not dropped with a receive in flight.
        let slot = el
            .driver
            .connections
            .get(conn_index)
            .unwrap()
            .recv_direct_slot;
        el.test_dispatch_cqe(
            UserData::encode(OpTag::RecvDirect, conn_index, slot).raw(),
            -libc::ECANCELED,
            0,
        );
        assert!(
            crate::tls::tls_take_recv_allocation(el.driver.tls_table.as_mut().unwrap(), conn_index)
                .is_none()
        );
    }

    /// The run loop itself retries an owed receive: one iteration of `run()`
    /// arms a receive the ring refused before the loop. A task polled in that
    /// iteration, after the retry drains, sets the test fault, so `run()`
    /// returns at the second iteration's fault check, before its wait.
    #[test]
    fn the_run_loop_arms_a_refused_receive() {
        use std::os::fd::AsRawFd;
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let (_ours, peer) = attach_socketpair(&mut el, conn_index);
        el.executor.recv_waiters[conn_index as usize] = true;
        el.driver.ring.force_push_failures(1);
        assert!(!el.arm_direct_recv(conn_index, None));
        assert_eq!(el.driver.recv_arm_retries.len(), 1);

        let fault = std::sync::Arc::new(crate::config::TestFault::default());
        el.driver.test_fault = Some(fault.clone());
        let stop = fault.clone();
        let idx = el
            .executor
            .standalone_slab
            .spawn(Box::pin(async move {
                stop.error.store(true, std::sync::atomic::Ordering::Release);
            }))
            .expect("free standalone slot");
        el.executor.ready_queue.push_back(idx | STANDALONE_BIT);

        assert!(el.run().is_err(), "the fault ends the second iteration");
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert!(cs.recv_direct_armed, "the loop's retry armed the receive");
        assert!(!cs.recv_arm_retry);
        assert!(el.driver.recv_arm_retries.is_empty());

        // The receive delivers the peer's bytes.
        let n = unsafe { libc::write(peer.as_raw_fd(), b"ping".as_ptr().cast(), 4) };
        assert_eq!(n, 4);
        el.driver
            .ring
            .submit_and_wait(1)
            .expect("submit_and_wait failed");
        el.drain_completions();
        assert_eq!(el.driver.recv_buffered(conn_index), 4);
    }

    /// An owed receive is dropped when no receive is owed any more: the
    /// connection closed, or (plaintext) its reader is no longer parked.
    #[test]
    fn a_stale_receive_retry_is_dropped() {
        let mut el = make_test_loop();
        let closed = accept_connection(&mut el);
        let unparked = accept_connection(&mut el);
        for ci in [closed, unparked] {
            el.executor.recv_waiters[ci as usize] = true;
            el.driver.ring.force_push_failures(1);
            assert!(!el.arm_direct_recv(ci, None));
        }
        assert_eq!(el.driver.recv_arm_retries.len(), 2);
        el.driver.close_connection(closed);
        el.executor.recv_waiters[unparked as usize] = false;

        el.retry_recv_arms();
        assert!(el.driver.recv_arm_retries.is_empty());
        for ci in [closed, unparked] {
            if let Some(cs) = el.driver.connections.get(ci) {
                assert!(!cs.recv_direct_armed, "no receive for {ci}");
                assert!(!cs.recv_arm_retry);
            }
        }
    }

    /// Each list of pushes the ring refused lets the worker block, with the
    /// wait bounded by the next retry: zero after the first refusal, so the
    /// first retry follows at once.
    #[test]
    fn a_refused_push_bounds_the_wait_instead_of_spinning() {
        let mut cfg = test_config();
        cfg.tick_timeout_us = 0;
        let mut el = make_test_loop_with_config(cfg);
        el.driver.ring.flush().unwrap();
        assert!(el.may_block(), "control: nothing owed");
        assert_eq!(el.wait_bound(), None, "control: nothing bounds the wait");
        for list in 0..5 {
            match list {
                0 => el.driver.recv_arm_retries.push((0, 0, None)),
                1 => el.driver.pending_send_retries.push((0, 0)),
                2 => el.driver.push_copy_retry(0, 0, 0, OpTag::Send),
                3 => el.driver.push_coalesced_retry(0, 0, 0),
                _ => el.driver.push_zc_retry(0, 0, 0),
            }
            assert!(el.may_block(), "list {list}: the worker may block");
            assert_eq!(
                el.wait_bound(),
                Some(std::time::Duration::ZERO),
                "list {list}: the first retry is due now"
            );
            el.driver.recv_arm_retries.clear();
            el.driver.pending_send_retries.clear();
            el.driver.pending_resubmit_retries.clear();
            assert_eq!(el.wait_bound(), None, "list {list} cleared");
        }
    }

    /// The user_data of every fs command in flight.
    fn fs_commands(el: &AsyncEventLoop<NoopHandler>) -> Vec<u64> {
        el.driver
            .fs_cmd_slab
            .as_ref()
            .expect("fs enabled")
            .in_flight_user_data()
            .collect()
    }

    /// Wait for and dispatch completions until no fs command is in flight.
    fn drain_fs_commands(el: &mut AsyncEventLoop<NoopHandler>) {
        let started = std::time::Instant::now();
        while !fs_commands(el).is_empty() {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "fs commands still in flight"
            );
            el.driver
                .ring
                .submit_and_wait_timeout(1, std::time::Duration::from_millis(100))
                .expect("wait");
            el.drain_completions();
        }
    }

    /// An fs command whose push the ring refuses is queued instead of
    /// failing its call, counts as owed, and completes once the retry after
    /// the next wait pushes it (#877).
    #[test]
    fn a_refused_disk_command_is_queued_until_the_ring_takes_it() {
        let mut el = make_test_loop();
        el.driver.ring.flush().unwrap();
        el.driver.ring.force_push_failures(1);
        let key = el.executor.begin_disk_io(0);
        el.driver
            .make_ctx()
            .fs_stat(std::path::Path::new("/"), false, key)
            .expect("a refused push queues the command");
        assert_eq!(el.driver.ring.disk_retries_pending(), 1);
        assert_eq!(el.driver.push_retries_pending(), 1);
        assert_eq!(
            el.wait_bound(),
            Some(std::time::Duration::ZERO),
            "the first retry is due now"
        );
        el.driver.ring.retry_disk_pushes();
        assert_eq!(el.driver.ring.disk_retries_pending(), 0);
        drain_fs_commands(&mut el);
        assert_eq!(el.executor.take_disk_io_result(key), Some(0), "statx of /");
    }

    /// A CQE whose user_data is that of an earlier operation in the same
    /// command-slab slot is ignored: it neither completes the slot's current
    /// operation nor releases the slot (#906). The current operation is held
    /// in the push queue, so the kernel cannot complete it first.
    #[test]
    fn a_cqe_for_an_earlier_operation_in_the_slab_slot_is_ignored() {
        let mut el = make_test_loop();
        el.driver.ring.flush().unwrap();
        el.driver.ring.force_push_failures(1);
        let key = el.executor.begin_disk_io(0);
        el.driver
            .make_ctx()
            .fs_stat(std::path::Path::new("/"), false, key)
            .expect("a refused push queues the command");
        let [current] = fs_commands(&el)[..] else {
            panic!("one command in flight")
        };
        let current = UserData(current);
        // The same slab index under another sequence.
        let earlier = UserData::encode(
            OpTag::Fs,
            current.conn_index(),
            current.payload() ^ (1 << 16),
        );
        el.dispatch_cqe(earlier.raw(), 0, 0);
        assert_eq!(fs_commands(&el), [current.raw()], "the slot was released");
        assert_eq!(el.executor.take_disk_io_result(key), None);

        el.driver.ring.retry_disk_pushes();
        drain_fs_commands(&mut el);
        assert_eq!(el.executor.take_disk_io_result(key), Some(0), "statx of /");
    }

    /// A command submitted while others are queued queues behind them, so
    /// queued commands are pushed in the order they were called.
    #[test]
    fn a_disk_command_queues_behind_one_already_queued() {
        let mut el = make_test_loop();
        el.driver.ring.flush().unwrap();
        el.driver.ring.force_push_failures(1);
        let [k1, k2] = [(); 2].map(|()| el.executor.begin_disk_io(0));
        let mut ctx = el.driver.make_ctx();
        ctx.fs_stat(std::path::Path::new("/"), false, k1).unwrap();
        ctx.fs_stat(std::path::Path::new("/"), false, k2).unwrap();
        assert_eq!(
            el.driver.ring.disk_retries_pending(),
            2,
            "the second command went behind the first though the ring had room"
        );
        el.driver.ring.retry_disk_pushes();
        assert_eq!(el.driver.ring.disk_retries_pending(), 0);
        drain_fs_commands(&mut el);
    }

    /// A cancel of a queued command removes it from the queue, and the
    /// event loop completes it with `-ECANCELED` as the kernel would.
    #[test]
    fn a_cancelled_queued_disk_command_completes_cancelled() {
        let mut el = make_test_loop();
        el.driver.ring.flush().unwrap();
        el.driver.ring.force_push_failures(1);
        let key = el.executor.begin_disk_io(0);
        el.driver
            .make_ctx()
            .fs_stat(std::path::Path::new("/"), false, key)
            .unwrap();
        let [ud] = fs_commands(&el)[..] else {
            panic!("one command in flight")
        };
        el.driver.ring.submit_async_cancel(ud, 0).unwrap();
        assert_eq!(el.driver.ring.disk_retries_pending(), 0, "removed");
        el.complete_cancelled_disk();
        assert!(fs_commands(&el).is_empty(), "its slab entry is released");
        assert_eq!(el.executor.take_disk_io_result(key), Some(-libc::ECANCELED));
    }

    /// A command still queued at worker exit is cancelled and completed by
    /// the exit loop instead of holding it for its whole bound.
    #[test]
    fn worker_exit_completes_a_queued_disk_command() {
        let mut el = make_test_loop();
        el.driver.ring.flush().unwrap();
        el.driver.ring.force_push_failures(1);
        let key = el.executor.begin_disk_io(0);
        el.driver
            .make_ctx()
            .fs_stat(std::path::Path::new("/"), false, key)
            .unwrap();
        assert_eq!(el.driver.ring.disk_retries_pending(), 1);
        let started = std::time::Instant::now();
        el.driver.run_shutdown();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "exit waited {:?}",
            started.elapsed()
        );
        assert!(!el.driver.disk_io_outstanding, "nothing left in flight");
    }

    /// Run `task` on `el`'s loop until it finishes or 2 s pass, and return
    /// whether it finished.
    fn run_disk_task(
        el: &mut AsyncEventLoop<NoopHandler>,
        task: impl std::future::Future<Output = ()> + 'static,
    ) -> bool {
        use std::sync::atomic::{AtomicBool, Ordering};
        let fault = std::sync::Arc::new(crate::config::TestFault::default());
        el.driver.test_fault = Some(fault.clone());
        let finished = std::sync::Arc::new(AtomicBool::new(false));
        let (stop, done) = (fault.clone(), finished.clone());
        let main = el
            .executor
            .standalone_slab
            .spawn(Box::pin(async move {
                task.await;
                done.store(true, Ordering::Release);
                stop.error.store(true, Ordering::Release);
            }))
            .expect("free standalone slot");
        let backstop = el
            .executor
            .standalone_slab
            .spawn(Box::pin(async move {
                crate::sleep(std::time::Duration::from_secs(2)).await;
                fault.error.store(true, Ordering::Release);
            }))
            .expect("free standalone slot");
        el.executor.ready_queue.push_back(main | STANDALONE_BIT);
        el.executor.ready_queue.push_back(backstop | STANDALONE_BIT);
        assert!(el.run().is_err(), "the fault ends the loop");
        el.driver.ring.force_push_failures(0);
        el.driver.unpublish_push_retries();
        finished.load(Ordering::Acquire)
    }

    /// Seals `len` bytes into one send-pool slot through `set_filled`, as
    /// `encrypt_to_sends` does for a TLS record, then frees the slot.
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
        /// How far `ring::SUBMIT_MID_PASS` rose.
        counted: u64,
        /// Whether an enter was made during the pass: an SQE is queued
        /// before it and the next enter that submits is forced to fail with
        /// `EAGAIN`, which `submit_refused` records.
        entered: bool,
    }

    /// Seals `before` outside any task, then polls two standalone tasks in
    /// one pass: the first seals `first`, one record per entry, and the
    /// second seals `second`.
    fn pass_sealing(before: u32, first: &'static [u32], second: u32) -> SealingPass {
        use std::os::fd::AsRawFd;
        let mut el = make_test_loop();
        el.driver.ring.flush().expect("an empty ring");
        let (read_end, _write_end) = idle_pipe();
        el.driver
            .ring
            .submit_poll_add(read_end.as_raw_fd(), libc::POLLIN as u32, u64::MAX - 1)
            .expect("push a poll");
        el.driver.ring.force_enter_eagain(1);
        if before > 0 {
            seal_into(&mut el.driver.send_copy_pool, before);
        }
        let counted_before = metrics::RING
            .value(metrics::ring::SUBMIT_MID_PASS)
            .unwrap_or(0);
        for task in [
            Box::pin(async move { first.iter().for_each(|&len| seal_record(len)) })
                as crate::runtime::task::BoxFuture,
            Box::pin(async move { seal_record(second) }),
        ] {
            let idx = el.executor.standalone_slab.spawn(task).expect("free slot");
            el.executor.ready_queue.push_back(idx | STANDALONE_BIT);
        }
        el.poll_ready_tasks();
        let pass = SealingPass {
            left: el.driver.send_copy_pool.sealed_bytes(),
            counted: metrics::RING
                .value(metrics::ring::SUBMIT_MID_PASS)
                .unwrap_or(0)
                - counted_before,
            entered: el.driver.ring.submit_refused(),
        };
        el.driver.ring.force_enter_eagain(0);
        pass
    }

    /// Once the tasks polled so far have sealed `SUBMIT_AFTER_SEALED` bytes,
    /// the pass enters the kernel and counts it before polling the next
    /// task, so only the next task's bytes are left in the sealed count.
    #[test]
    fn a_pass_submits_mid_pass_after_64_kib_of_sealed_records() {
        const RECORDS: &[u32] = &[16384; 4];
        assert_eq!(RECORDS.iter().sum::<u32>() as usize, SUBMIT_AFTER_SEALED);
        let pass = pass_sealing(0, RECORDS, 100);
        assert_eq!(pass.left, 100, "the count was reset before the second task");
        // The counter is process-global: under `cargo test` this check can
        // pass on another test's increment; it is reliable only under
        // nextest (one process per test), as CI runs it.
        assert!(pass.counted >= 1, "the mid-pass submit was not counted");
        assert!(pass.entered, "the pass did not submit the ring");
    }

    /// One byte short of `SUBMIT_AFTER_SEALED`, the pass does not submit
    /// before the second task, and the count holds both tasks' bytes. Bytes
    /// sealed before the pass do not count towards it.
    #[test]
    fn a_pass_below_64_kib_of_sealed_records_does_not_submit_mid_pass() {
        const RECORDS: &[u32] = &[16384, 16384, 16384, 16383];
        let pass = pass_sealing(16384, RECORDS, 100);
        assert_eq!(pass.left, SUBMIT_AFTER_SEALED - 1 + 100);
        assert!(!pass.entered, "the pass entered the kernel");
    }

    /// Through the run loop: an `fs::stat` whose push the ring refuses
    /// resolves once the loop's retry pushes it.
    #[test]
    fn the_run_loop_pushes_a_refused_disk_command() {
        let mut el = make_test_loop();
        let finished = run_disk_task(&mut el, async {
            crate::runtime::io::with_state(|d, _| d.ring.force_push_failures(1));
            let meta = crate::fs::stat("/")
                .expect("a refused push queues the command")
                .await
                .expect("statx of /");
            assert!(meta.is_dir());
        });
        assert!(finished, "the stat never resolved");
    }

    /// Through the run loop: a `read_into` dropped while its push is still
    /// queued is completed cancelled, which releases its slab entry and its
    /// parked buffer.
    #[test]
    fn the_run_loop_completes_a_dropped_queued_read() {
        let mut el = make_test_loop();
        let path = std::env::temp_dir().join(format!("ringline-877-{}", std::process::id()));
        std::fs::write(&path, b"0123456789abcdef").expect("write the file");
        let file_path = path.clone();
        let finished = run_disk_task(&mut el, async move {
            let file = crate::fs::open(&file_path, crate::fs::OpenFlags::READ, 0)
                .expect("open")
                .await
                .expect("opened");
            crate::runtime::io::with_state(|d, _| d.ring.force_push_failures(1));
            let read = crate::fs::read_into(file, 0, bytes::BytesMut::with_capacity(16));
            crate::runtime::io::with_state(|d, _| {
                assert_eq!(
                    d.ring.disk_retries_pending(),
                    1,
                    "the refused push queued the read"
                )
            });
            drop(read);
            crate::runtime::io::with_state(|d, _| {
                assert_eq!(d.ring.disk_retries_pending(), 0, "the cancel removed it")
            });
            crate::sleep(std::time::Duration::from_millis(20)).await;
            crate::runtime::io::with_state(|d, e| {
                assert!(
                    !d.fs_cmd_slab.as_ref().unwrap().has_in_flight(),
                    "its slab entry is released"
                );
                assert!(e.disk_io.is_empty(), "nothing is parked");
            });
            crate::fs::close(file).expect("close");
        });
        let _ = std::fs::remove_file(&path);
        assert!(finished, "the task did not finish");
    }

    /// Wait for and dispatch completions until `key`'s result arrives, for
    /// at most 30 s: an `O_DIRECT` write and fsync on a busy VM disk took
    /// about 5 s alongside the integration tests.
    fn wait_for_result(
        el: &mut AsyncEventLoop<NoopHandler>,
        key: crate::runtime::DiskIoKey,
    ) -> i32 {
        let started = std::time::Instant::now();
        loop {
            if let Some(result) = el.executor.take_disk_io_result(key) {
                return result;
            }
            assert!(
                started.elapsed() < std::time::Duration::from_secs(30),
                "no result for key {key}"
            );
            el.driver
                .ring
                .submit_and_wait_timeout(1, std::time::Duration::from_millis(100))
                .expect("wait");
            el.drain_completions();
        }
    }

    /// An fsync submitted while a write to the same file is in flight is
    /// held, not pushed, and is pushed once the write's completion is
    /// processed (#905). The write's CQE is not reaped until the test drains
    /// completions, so it is in flight when the fsync is submitted.
    #[test]
    fn an_fsync_waits_for_an_earlier_write_to_complete() {
        let mut el = make_test_loop();
        let path =
            std::env::temp_dir().join(format!("ringline-fsync-earlier-{}", std::process::id()));
        std::fs::write(&path, b"").unwrap();
        let open_key = el.executor.begin_disk_io(0);
        let (index, generation) = el
            .driver
            .make_ctx()
            .fs_open(&path, crate::fs::OpenFlags::WRITE, 0, open_key)
            .expect("submit open");
        assert!(wait_for_result(&mut el, open_key) >= 0, "open");
        let file = crate::fs::File::new(index, generation);

        static DATA: &[u8] = b"durable";
        let [write_key, sync_key] = [(); 2].map(|()| el.executor.begin_disk_io(0));
        {
            let mut ctx = el.driver.make_ctx();
            unsafe { ctx.fs_write(file, 0, DATA.as_ptr(), DATA.len() as u32, write_key) }
                .expect("submit write");
            ctx.fs_fsync(file, sync_key).expect("submit fsync");
        }
        assert_eq!(el.driver.write_orders.held(), 1, "the fsync is held");
        assert_eq!(wait_for_result(&mut el, write_key), DATA.len() as i32);
        assert_eq!(el.driver.write_orders.held(), 0, "the write released it");
        assert_eq!(wait_for_result(&mut el, sync_key), 0, "fsync");
        assert_eq!(std::fs::read(&path).unwrap(), DATA);
        let _ = std::fs::remove_file(&path);
    }

    /// `fs::close` closes the file's fixed-file slot with `IORING_OP_CLOSE`
    /// (#845): until that close completes the table slot is not handed to
    /// another open, and once it has, a read through the fixed slot fails
    /// with `EBADF`.
    #[test]
    fn a_closed_files_slot_is_reused_only_after_its_close_completes() {
        let mut el = make_test_loop();
        let path =
            std::env::temp_dir().join(format!("ringline-fixed-close-{}", std::process::id()));
        std::fs::write(&path, b"data").unwrap();
        let open = |el: &mut AsyncEventLoop<NoopHandler>| {
            let key = el.executor.begin_disk_io(0);
            let (index, generation) = el
                .driver
                .make_ctx()
                .fs_open(&path, crate::fs::OpenFlags::READ, 0, key)
                .expect("submit open");
            assert!(wait_for_result(el, key) >= 0, "open");
            crate::fs::File::new(index, generation)
        };
        let a = open(&mut el);
        let fd_index = el.driver.fs_fd_base + a.index() as u32;
        el.driver.make_ctx().fs_close(a).expect("close");
        assert!(
            el.driver.make_ctx().fs_close(a).is_err(),
            "the handle is stale at once"
        );
        // The close has not completed: the slot is still taken.
        let b = open(&mut el);
        assert_ne!(
            b.index(),
            a.index(),
            "the slot was reused before its close ran"
        );

        // Wait for the close: the slot becomes free.
        let started = std::time::Instant::now();
        while el
            .driver
            .fs_files
            .as_ref()
            .unwrap()
            .get(a.index() as u16)
            .is_some_and(|f| f.active)
        {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(30),
                "the close never completed"
            );
            el.driver
                .ring
                .submit_and_wait_timeout(1, std::time::Duration::from_millis(100))
                .expect("wait");
            el.drain_completions();
        }

        // The fixed slot holds no file: a read through it fails.
        let mut buf = [0u8; 4];
        let probe = UserData::encode(OpTag::Cancel, 0, 0x7e57);
        unsafe {
            el.driver
                .ring
                .submit_direct_read(fd_index, buf.as_mut_ptr(), 4, 0, None, probe)
                .expect("push probe");
        }
        let mut result = None;
        let started = std::time::Instant::now();
        while result.is_none() {
            assert!(started.elapsed() < std::time::Duration::from_secs(30));
            el.driver
                .ring
                .submit_and_wait_timeout(1, std::time::Duration::from_millis(100))
                .expect("wait");
            let mut batch = Vec::new();
            el.driver.ring.reap(&mut batch);
            result = batch
                .into_iter()
                .find(|&(ud, _, _)| ud == probe.raw())
                .map(|(_, res, _)| res);
        }
        let _ = el.driver.make_ctx().fs_close(b);
        let _ = std::fs::remove_file(&path);
        assert_eq!(result, Some(-libc::EBADF), "a read through the closed slot");
    }

    /// An open whose future was dropped is closed with `IORING_OP_CLOSE` when
    /// it completes, and its table slot stays taken until that close has
    /// completed (#845).
    #[test]
    fn an_abandoned_opens_slot_is_freed_by_its_close() {
        let mut el = make_test_loop();
        let path =
            std::env::temp_dir().join(format!("ringline-abandoned-open-{}", std::process::id()));
        std::fs::write(&path, b"data").unwrap();
        let key = el.executor.begin_disk_io(0);
        let (index, _generation) = el
            .driver
            .make_ctx()
            .fs_open(&path, crate::fs::OpenFlags::READ, 0, key)
            .expect("submit open");
        let [open_ud] = fs_commands(&el)[..] else {
            panic!("one command in flight")
        };
        el.executor.abandon_disk_io_open(key);
        let active = |el: &AsyncEventLoop<NoopHandler>| {
            el.driver
                .fs_files
                .as_ref()
                .unwrap()
                .get(index)
                .is_some_and(|f| f.active)
        };
        let reap = |el: &mut AsyncEventLoop<NoopHandler>| {
            el.driver
                .ring
                .submit_and_wait_timeout(1, std::time::Duration::from_millis(100))
                .expect("wait");
            el.driver.cqe_batch.clear();
            el.driver.cqe_cursor = 0;
            el.driver.ring.reap(&mut el.driver.cqe_batch);
            let batch = std::mem::take(&mut el.driver.cqe_batch);
            for &(ud, res, flags) in &batch {
                el.dispatch_cqe(ud, res, flags);
            }
            batch
        };
        // The open completes first; its close is pushed then, so the slot is
        // still taken after the open's completion is dispatched.
        let started = std::time::Instant::now();
        loop {
            assert!(started.elapsed() < std::time::Duration::from_secs(30));
            let batch = reap(&mut el);
            let open_done = batch.iter().any(|&(ud, _, _)| ud == open_ud);
            if open_done {
                assert!(active(&el), "the slot was freed before its close ran");
                break;
            }
        }
        while active(&el) {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(30),
                "the close never freed the slot"
            );
            reap(&mut el);
        }
        let _ = std::fs::remove_file(&path);
    }

    /// A loop with direct I/O configured.
    fn make_direct_io_test_loop() -> AsyncEventLoop<NoopHandler> {
        make_test_loop_with_config(
            test_config_builder()
                .direct_io(crate::direct_io::DirectIoConfig::default())
                .build()
                .expect("valid config"),
        )
    }

    /// A direct I/O open passes `O_DIRECT` to the kernel through `OpenAt`:
    /// on a file it opened, a write whose length is not a multiple of the
    /// block size fails with `EINVAL`, where a buffered write would succeed.
    /// It relies on the working directory's filesystem refusing unaligned
    /// `O_DIRECT` writes, as ext4 and XFS do; btrfs falls back to buffered
    /// I/O instead.
    #[test]
    fn o_direct_reaches_the_kernel_through_openat() {
        let mut el = make_direct_io_test_loop();
        let path = std::env::current_dir()
            .unwrap()
            .join(format!(".ringline-o-direct-openat-{}", std::process::id()));
        std::fs::write(&path, [0u8; 4096]).unwrap();
        let open_key = el.executor.begin_disk_io(0);
        let (index, generation) = el
            .driver
            .make_ctx()
            .direct_io_open(
                &path,
                crate::direct_io::DirectIoOpenOptions::new(),
                open_key,
            )
            .expect("submit open");
        assert!(wait_for_result(&mut el, open_key) >= 0, "O_DIRECT open");
        let kind = crate::fs::FileKind::DirectIo;
        static SHORT: [u8; 100] = [7; 100];
        let write_key = el.executor.begin_disk_io(0);
        unsafe {
            el.driver.make_ctx().file_write(
                kind,
                index,
                generation,
                0,
                SHORT.as_ptr(),
                100,
                crate::buffer::fixed::RegionId::UNREGISTERED,
                write_key,
            )
        }
        .expect("submit write");
        let result = wait_for_result(&mut el, write_key);
        let _ = el.driver.make_ctx().file_close(kind, index, generation);
        let _ = std::fs::remove_file(&path);
        assert_eq!(result, -libc::EINVAL, "an unaligned O_DIRECT write");
    }

    /// A send whose parts are all guards in one registered region is pushed
    /// with that region's buffer index when the setting is on and the probe
    /// passed that kind of send for the region's kind of memory (base pages
    /// only, or not): `SEND_ZC` for one guard, `SENDMSG_ZC` for several. Guards
    /// in two regions, guards outside any region, a copy part, the setting off,
    /// or the probe failed each give the plain `SENDMSG_ZC`.
    #[test]
    fn a_guard_only_send_from_one_region_uses_its_buffer() {
        use crate::backend::uring::fixed_send::{Allowed, Modes};
        use crate::backend::uring::sqe::Op;
        use crate::buffer::fixed::{MemoryRegion, RegionId};
        use crate::handler::SendPart;
        const ALL: Modes = Modes {
            single: true,
            multi: true,
        };
        const BOTH: Allowed = Allowed {
            huge: ALL,
            base: ALL,
        };

        struct RegionGuard {
            ptr: *const u8,
            len: u32,
            region: RegionId,
        }
        // Safety: the memory is leaked and never written while sent.
        unsafe impl Send for RegionGuard {}
        impl crate::SendGuard for RegionGuard {
            fn as_bytes(&self) -> &[u8] {
                // SAFETY: the memory is leaked, so valid for the life of the
                // process, and never written while sent.
                unsafe { std::slice::from_raw_parts(self.ptr, self.len as usize) }
            }
            fn region(&self) -> RegionId {
                self.region
            }
        }
        // Registered memory must outlive the ring, so it is leaked.
        let leak = || Box::leak(vec![5u8; 16384].into_boxed_slice()).as_mut_ptr();
        let (a, b, outside) = (leak(), leak(), leak());
        // Safety: leaked, so valid and unmoved for the life of the process.
        let mut regions = unsafe { vec![MemoryRegion::new(a, 16384), MemoryRegion::new(b, 16384)] };
        // Region 0 as a registration that found it in base pages only.
        regions[0].base_pages = true;
        // Each case takes a slab entry that is never released: more than the
        // default test slab's 8.
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .registered_regions(regions)
                .max_registered_regions(4)
                .send_slab_slots(32)
                .build()
                .expect("valid config"),
        );
        el.driver.probe_passed = Some(BOTH);
        let guard = |ptr: *mut u8, offset: usize, region: u16| {
            crate::GuardBox::new(RegionGuard {
                ptr: ptr.wrapping_add(offset),
                len: 4096,
                region: RegionId(region),
            })
        };
        let send = |el: &mut AsyncEventLoop<NoopHandler>, parts: Vec<SendPart<'_>>| {
            let conn_index = accept_connection(el);
            let conn = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
            with_driver_state(el, || conn.send_parts().submit_batch(parts)).expect("submitted");
            last_pushed_op(el)
        };

        let op = send(
            &mut el,
            vec![
                SendPart::Guard(guard(b, 0, 1)),
                SendPart::Guard(guard(b, 8192, 1)),
                SendPart::Guard(guard(b, 4096, 1)),
            ],
        );
        assert!(
            matches!(op, Op::SendMsgZcFixed { buf_index: 1, .. }),
            "three guards in region 1: {op:?}"
        );
        let op = send(&mut el, vec![SendPart::Guard(guard(b, 8192, 1))]);
        assert!(
            matches!(
                op,
                Op::SendZcFixed {
                    buf_index: 1,
                    len: 4096,
                    ..
                }
            ),
            "one guard in region 1: {op:?}"
        );
        let op = send(
            &mut el,
            vec![SendPart::Guard(guard(outside, 0, RegionId::UNREGISTERED.0))],
        );
        assert!(
            matches!(op, Op::SendMsgZc { .. }),
            "one guard outside any region: {op:?}"
        );

        // A kernel that takes the flag on `SEND_ZC` only (before 6.15).
        let single_only = Modes {
            single: true,
            multi: false,
        };
        el.driver.probe_passed = Some(Allowed {
            huge: single_only,
            base: single_only,
        });
        let op = send(&mut el, vec![SendPart::Guard(guard(a, 0, 0))]);
        assert!(
            matches!(op, Op::SendZcFixed { buf_index: 0, .. }),
            "single only, one guard: {op:?}"
        );
        let op = send(
            &mut el,
            vec![
                SendPart::Guard(guard(a, 0, 0)),
                SendPart::Guard(guard(a, 4096, 0)),
            ],
        );
        assert!(
            matches!(op, Op::SendMsgZc { .. }),
            "single only, two guards: {op:?}"
        );
        el.driver.probe_passed = Some(BOTH);

        let cases: Vec<(&str, Vec<SendPart<'_>>)> = vec![
            (
                "guards in two regions",
                vec![
                    SendPart::Guard(guard(a, 0, 0)),
                    SendPart::Guard(guard(b, 0, 1)),
                ],
            ),
            (
                "a guard outside any region",
                vec![
                    SendPart::Guard(guard(a, 0, 0)),
                    SendPart::Guard(guard(outside, 0, RegionId::UNREGISTERED.0)),
                ],
            ),
            (
                "every guard outside any region",
                vec![
                    SendPart::Guard(guard(outside, 0, RegionId::UNREGISTERED.0)),
                    SendPart::Guard(guard(outside, 4096, RegionId::UNREGISTERED.0)),
                ],
            ),
            (
                "a copy part",
                vec![SendPart::Copy(&[1; 64]), SendPart::Guard(guard(a, 0, 0))],
            ),
        ];
        for (case, parts) in cases {
            let op = send(&mut el, parts);
            assert!(matches!(op, Op::SendMsgZc { .. }), "{case}: {op:?}");
        }

        // A kernel without the charge fix: only the region in base pages
        // uses its buffer.
        el.driver.probe_passed = Some(Allowed {
            huge: Modes::default(),
            base: ALL,
        });
        let op = send(
            &mut el,
            vec![
                SendPart::Guard(guard(a, 0, 0)),
                SendPart::Guard(guard(a, 4096, 0)),
            ],
        );
        assert!(
            matches!(op, Op::SendMsgZcFixed { buf_index: 0, .. }),
            "base pages only, region in base pages: {op:?}"
        );
        let op = send(&mut el, vec![SendPart::Guard(guard(b, 0, 1))]);
        assert!(
            matches!(op, Op::SendMsgZc { .. }),
            "base pages only, other region: {op:?}"
        );

        el.driver.probe_passed = Some(Allowed::default());
        let op = send(&mut el, vec![SendPart::Guard(guard(a, 0, 0))]);
        assert!(matches!(op, Op::SendMsgZc { .. }), "probe failed: {op:?}");

        el.driver.probe_passed = Some(BOTH);
        el.driver.fixed_buffer_sends = false;
        let op = send(&mut el, vec![SendPart::Guard(guard(a, 0, 0))]);
        assert!(matches!(op, Op::SendMsgZc { .. }), "setting off: {op:?}");
    }

    /// A read or write whose buffer names a registered region is submitted
    /// as `READ_FIXED` / `WRITE_FIXED` with the region's index and moves the
    /// data; the same file with an unregistered buffer gets a plain `WRITE`;
    /// and a buffer outside the region it names is refused before anything
    /// is pushed and without taking a command slot, for a read and for a
    /// write (#841). The slab holds one command, so a slot taken by a
    /// refusal would make the operation after it fail with `WouldBlock`.
    #[test]
    fn a_buffer_in_a_registered_region_uses_the_fixed_opcodes() {
        use crate::backend::uring::sqe::Op;
        use crate::buffer::fixed::{MemoryRegion, RegionId};
        // The region outlives the loop: registered memory must stay valid
        // until the ring is gone.
        let backing: &'static mut crate::buf::AlignedBuf =
            Box::leak(Box::new(crate::buf::AlignedBuf::zeroed(16384, 4096)));
        let base = backing.as_mut_ptr();
        // Safety: `backing` is leaked, so it stays valid and unmoved.
        let region = unsafe { MemoryRegion::new(base, 16384) };
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .direct_io(crate::direct_io::DirectIoConfig::default().max_commands_in_flight(1))
                .registered_regions(vec![region])
                .max_registered_regions(4)
                .build()
                .expect("valid config"),
        );
        let rid = RegionId(0);
        let path = std::env::current_dir()
            .unwrap()
            .join(format!(".ringline-fixed-buffers-{}", std::process::id()));
        std::fs::write(&path, [0u8; 8192]).unwrap();
        let open_key = el.executor.begin_disk_io(0);
        let (index, generation) = el
            .driver
            .make_ctx()
            .direct_io_open(
                &path,
                crate::direct_io::DirectIoOpenOptions::new(),
                open_key,
            )
            .expect("submit open");
        assert!(wait_for_result(&mut el, open_key) >= 0, "O_DIRECT open");
        let kind = crate::fs::FileKind::DirectIo;
        // Safety (all three blocks): `base..base + 16384` is the leaked
        // region and outlives every operation.
        unsafe { std::ptr::write_bytes(base, 0xc3, 4096) };

        let write_key = el.executor.begin_disk_io(0);
        unsafe {
            el.driver
                .make_ctx()
                .file_write(kind, index, generation, 0, base, 4096, rid, write_key)
        }
        .expect("submit fixed write");
        let pushed = el.driver.ring.last_pushed.as_ref().unwrap().op;
        assert!(
            matches!(
                pushed,
                Op::WriteFixed {
                    buf_index: 0,
                    len: 4096,
                    ..
                }
            ),
            "a write from the region is WRITE_FIXED on index 0: {pushed:?}"
        );
        assert_eq!(wait_for_result(&mut el, write_key), 4096, "fixed write");

        let read_key = el.executor.begin_disk_io(0);
        let dest = unsafe { base.add(4096) };
        unsafe {
            el.driver
                .make_ctx()
                .file_read(kind, index, generation, 0, dest, 4096, rid, read_key)
        }
        .expect("submit fixed read");
        let pushed = el.driver.ring.last_pushed.as_ref().unwrap().op;
        assert!(
            matches!(
                pushed,
                Op::ReadFixed {
                    buf_index: 0,
                    len: 4096,
                    ..
                }
            ),
            "a read into the region is READ_FIXED on index 0: {pushed:?}"
        );
        assert_eq!(wait_for_result(&mut el, read_key), 4096, "fixed read");
        let back = unsafe { std::slice::from_raw_parts(dest, 4096) };
        assert!(
            back.iter().all(|&b| b == 0xc3),
            "the read returned the write"
        );

        let plain = crate::buf::AlignedBuf::zeroed(4096, 4096);
        let plain_key = el.executor.begin_disk_io(0);
        unsafe {
            el.driver.make_ctx().file_write(
                kind,
                index,
                generation,
                4096,
                plain.as_ptr(),
                4096,
                RegionId::UNREGISTERED,
                plain_key,
            )
        }
        .expect("submit plain write");
        let pushed = el.driver.ring.last_pushed.as_ref().unwrap().op;
        assert!(
            matches!(pushed, Op::Write { len: 4096, .. }),
            "an unregistered buffer is a plain WRITE: {pushed:?}"
        );
        assert_eq!(wait_for_result(&mut el, plain_key), 4096, "plain write");

        el.driver.ring.last_pushed = None;
        for read in [false, true, false, true] {
            let outside_key = el.executor.begin_disk_io(0);
            let mut ctx = el.driver.make_ctx();
            // Safety: refused before anything is pushed, so the kernel never
            // sees `plain` through these calls.
            let refused = unsafe {
                if read {
                    ctx.file_read(
                        kind,
                        index,
                        generation,
                        0,
                        plain.as_ptr().cast_mut(),
                        4096,
                        rid,
                        outside_key,
                    )
                } else {
                    ctx.file_write(
                        kind,
                        index,
                        generation,
                        0,
                        plain.as_ptr(),
                        4096,
                        rid,
                        outside_key,
                    )
                }
            }
            .expect_err("a buffer outside the region it names");
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "read {read}");
            assert!(
                el.driver.ring.last_pushed.is_none(),
                "read {read}: nothing was pushed for the refused operation"
            );
        }
        let after_key = el.executor.begin_disk_io(0);
        unsafe {
            el.driver
                .make_ctx()
                .file_write(kind, index, generation, 0, base, 4096, rid, after_key)
        }
        .expect("the refusals left the one command slot free");
        assert_eq!(wait_for_result(&mut el, after_key), 4096, "write after");

        let _ = el.driver.make_ctx().file_close(kind, index, generation);
        let _ = std::fs::remove_file(&path);
    }

    /// An NVMe read or write from a buffer that names a registered region
    /// pushes its `URING_CMD` with that region's index
    /// (`IORING_URING_CMD_FIXED`), and one from an unregistered buffer with
    /// none (#841). A buffer outside the region it names is refused with
    /// `InvalidInput`, with nothing pushed and no command slot taken. The
    /// device slot is filled in by hand and has no device behind it, so the
    /// kernel fails the commands; only what was pushed is checked.
    #[test]
    fn an_nvme_command_from_a_registered_region_sets_the_fixed_index() {
        use crate::backend::uring::sqe::Op;
        use crate::buffer::fixed::{MemoryRegion, RegionId};
        let backing: &'static mut crate::buf::AlignedBuf =
            Box::leak(Box::new(crate::buf::AlignedBuf::zeroed(8192, 4096)));
        let base = backing.as_mut_ptr();
        // Safety: `backing` is leaked, so it stays valid and unmoved.
        let region = unsafe { MemoryRegion::new(base, 8192) };
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .nvme(crate::nvme::NvmeConfig::default())
                .registered_regions(vec![region])
                .max_registered_regions(4)
                .build()
                .expect("valid config"),
        );
        let devices = el.driver.nvme_devices.as_mut().expect("NVMe configured");
        let index = devices.allocate().expect("a device slot");
        let generation = devices.get(index).unwrap().generation;
        let device = crate::nvme::NvmeDevice::new(index, generation);
        let rid = RegionId(0);
        let cases: [(bool, RegionId, Option<u16>); 4] = [
            (false, rid, Some(0)),
            (true, rid, Some(0)),
            (false, RegionId::UNREGISTERED, None),
            (true, RegionId::UNREGISTERED, None),
        ];
        for (write, region, want) in cases {
            let key = el.executor.begin_disk_io(0);
            let mut ctx = el.driver.make_ctx();
            // Safety: `base..base + 8192` is the leaked region.
            let submitted = unsafe {
                if write {
                    ctx.nvme_write(device, 0, 1, base as u64, 4096, region, key)
                } else {
                    ctx.nvme_read(device, 0, 1, base as u64, 4096, region, key)
                }
            };
            submitted.expect("submit NVMe command");
            let pushed = el.driver.ring.last_pushed.as_ref().unwrap().op;
            match pushed {
                Op::UringCmd80 { buf_index, .. } => assert_eq!(
                    buf_index, want,
                    "write {write}, region {region:?}: the pushed index"
                ),
                other => panic!("expected a URING_CMD, got {other:?}"),
            }
            let _ = wait_for_result(&mut el, key);
        }

        let outside = crate::buf::AlignedBuf::zeroed(4096, 4096);
        for write in [false, true] {
            el.driver.ring.last_pushed = None;
            let key = el.executor.begin_disk_io(0);
            let mut ctx = el.driver.make_ctx();
            // Safety: refused before anything is pushed, so the kernel never
            // sees `outside`.
            let refused = unsafe {
                if write {
                    ctx.nvme_write(device, 0, 1, outside.as_ptr() as u64, 4096, rid, key)
                } else {
                    ctx.nvme_read(device, 0, 1, outside.as_ptr() as u64, 4096, rid, key)
                }
            }
            .expect_err("a buffer outside the region it names");
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "write {write}");
            assert!(
                el.driver.ring.last_pushed.is_none(),
                "write {write}: nothing was pushed"
            );
            assert!(
                !el.driver.nvme_cmd_slab.as_ref().unwrap().has_in_flight(),
                "write {write}: no command slot was taken"
            );
        }
    }

    /// As `an_fsync_waits_for_an_earlier_write_to_complete`, for a direct
    /// I/O file (`O_DIRECT` through `OpenAt`).
    #[test]
    fn an_fsync_on_an_o_direct_file_waits_for_an_earlier_write() {
        let mut el = make_direct_io_test_loop();
        // In the working directory: tmpfs may refuse O_DIRECT.
        let path = std::env::current_dir()
            .unwrap()
            .join(format!(".ringline-direct-fsync-{}", std::process::id()));
        std::fs::write(&path, [0u8; 4096]).unwrap();
        let open_key = el.executor.begin_disk_io(0);
        let (index, generation) = el
            .driver
            .make_ctx()
            .direct_io_open(
                &path,
                crate::direct_io::DirectIoOpenOptions::new(),
                open_key,
            )
            .expect("submit open");
        assert!(wait_for_result(&mut el, open_key) >= 0, "O_DIRECT open");
        let kind = crate::fs::FileKind::DirectIo;
        let block = crate::buf::AlignedBuf::zeroed(4096, 4096);
        let [write_key, sync_key] = [(); 2].map(|()| el.executor.begin_disk_io(0));
        {
            let mut ctx = el.driver.make_ctx();
            unsafe {
                ctx.file_write(
                    kind,
                    index,
                    generation,
                    0,
                    block.as_ptr(),
                    4096,
                    crate::buffer::fixed::RegionId::UNREGISTERED,
                    write_key,
                )
            }
            .expect("submit write");
            ctx.file_fsync(kind, index, generation, sync_key)
                .expect("submit fsync");
        }
        assert_eq!(el.driver.write_orders.held(), 1, "the fsync is held");
        assert_eq!(wait_for_result(&mut el, write_key), 4096);
        assert_eq!(el.driver.write_orders.held(), 0, "the write released it");
        assert_eq!(wait_for_result(&mut el, sync_key), 0, "fsync");
        drop(block);
        let _ = el.driver.make_ctx().file_close(kind, index, generation);
        let _ = std::fs::remove_file(&path);
    }

    /// A write and a read submitted after a held fsync on the same file are
    /// pushed and complete while it stays held, and the fsync is pushed once
    /// the write before it completes (#905). The earlier write is a stand-in
    /// entry in `write_orders`.
    #[test]
    fn a_held_fsync_delays_no_later_write_or_read() {
        let mut el = make_test_loop();
        let path =
            std::env::temp_dir().join(format!("ringline-fsync-later-{}", std::process::id()));
        std::fs::write(&path, b"0123").unwrap();
        let open_key = el.executor.begin_disk_io(0);
        let (index, generation) = el
            .driver
            .make_ctx()
            .fs_open(&path, crate::fs::OpenFlags::READ_WRITE, 0, open_key)
            .expect("submit open");
        assert!(wait_for_result(&mut el, open_key) >= 0, "open");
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
        let [sync_key, write_key, read_key] = [(); 3].map(|()| el.executor.begin_disk_io(0));
        {
            let mut ctx = el.driver.make_ctx();
            ctx.fs_fsync(file, sync_key).expect("submit fsync");
            unsafe { ctx.fs_write(file, 8, DATA.as_ptr(), DATA.len() as u32, write_key) }
                .expect("submit write");
            unsafe { ctx.fs_read(file, 0, buf.as_mut_ptr(), 4, read_key) }.expect("submit read");
        }
        assert_eq!(el.driver.write_orders.held(), 1, "the fsync is held");
        assert_eq!(wait_for_result(&mut el, write_key), DATA.len() as i32);
        assert_eq!(wait_for_result(&mut el, read_key), 4);
        assert_eq!(
            el.driver.write_orders.held(),
            1,
            "a later write or read does not release it"
        );
        el.submit_released_fsyncs(EARLIER);
        assert_eq!(wait_for_result(&mut el, sync_key), 0, "fsync");
        let _ = std::fs::remove_file(&path);
    }

    /// An fsync held behind an earlier write (#905) is completed by worker
    /// exit instead of holding it for its whole bound: no cancel reaches it,
    /// since it was never submitted.
    #[test]
    fn worker_exit_completes_a_held_fsync() {
        let mut el = make_test_loop();
        let path = std::env::temp_dir().join(format!("ringline-held-fsync-{}", std::process::id()));
        std::fs::write(&path, b"x").unwrap();
        let open_key = el.executor.begin_disk_io(0);
        let (index, generation) = el
            .driver
            .make_ctx()
            .fs_open(&path, crate::fs::OpenFlags::WRITE, 0, open_key)
            .expect("submit open");
        drain_fs_commands(&mut el);
        assert!(
            el.executor.take_disk_io_result(open_key).unwrap() >= 0,
            "open"
        );
        let file = crate::fs::File::new(index, generation);
        // Stand in for a write still in flight on the file.
        el.driver.write_orders.begin_write(
            crate::disk_order::OrderKey {
                kind: crate::fs::FileKind::Fs,
                index,
                generation,
            },
            u64::MAX,
        );
        let sync_key = el.executor.begin_disk_io(0);
        el.driver
            .make_ctx()
            .fs_fsync(file, sync_key)
            .expect("submit fsync");
        assert_eq!(el.driver.write_orders.held(), 1, "the fsync is held");
        let started = std::time::Instant::now();
        el.driver.run_shutdown();
        let _ = std::fs::remove_file(&path);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "exit waited {:?}",
            started.elapsed()
        );
        assert!(!el.driver.disk_io_outstanding, "nothing left in flight");
    }

    /// A retry the ring refuses again sets the next one `delay` away,
    /// doubling from `PUSH_RETRY_BACKOFF_MIN` up to `PUSH_RETRY_BACKOFF_MAX`;
    /// once nothing is owed the backoff resets.
    #[test]
    fn a_refused_retry_doubles_the_wait_up_to_the_cap() {
        use crate::backend::uring::driver::{PUSH_RETRY_BACKOFF_MAX, PUSH_RETRY_BACKOFF_MIN};
        let mut el = make_test_loop();
        el.driver.pending_send_retries.push((0, 0));
        let now = std::time::Instant::now();
        let mut expected = PUSH_RETRY_BACKOFF_MIN;
        for _ in 0..12 {
            el.driver.after_push_retries(now);
            assert_eq!(el.driver.push_retry.next_at, Some(now + expected));
            assert_eq!(el.driver.next_deadline(), Some(now + expected));
            expected = (expected * 2).min(PUSH_RETRY_BACKOFF_MAX);
        }
        assert_eq!(el.driver.push_retry.delay, PUSH_RETRY_BACKOFF_MAX);
        assert_eq!(el.driver.push_retry.published, 1);

        el.driver.pending_send_retries.clear();
        el.driver.after_push_retries(now);
        assert_eq!(el.driver.push_retry.next_at, None);
        assert_eq!(el.driver.push_retry.delay, PUSH_RETRY_BACKOFF_MIN);
        assert_eq!(el.driver.push_retry.since, None);
        assert_eq!(el.driver.push_retry.published, 0);
    }

    /// Refusals lasting `PUSH_RETRY_REPORT_AFTER` are reported once per run
    /// of refusals.
    #[test]
    fn refusals_lasting_a_second_are_reported_once() {
        use crate::backend::uring::driver::PUSH_RETRY_REPORT_AFTER;
        let mut el = make_test_loop();
        el.driver.recv_arm_retries.push((0, 0, None));
        let t0 = std::time::Instant::now();
        el.driver.after_push_retries(t0);
        assert!(!el.driver.push_retry.reported, "not yet");
        el.driver.after_push_retries(t0 + PUSH_RETRY_REPORT_AFTER);
        assert!(el.driver.push_retry.reported);
        el.driver.recv_arm_retries.clear();
        el.driver.after_push_retries(t0 + PUSH_RETRY_REPORT_AFTER);
        assert!(!el.driver.push_retry.reported, "a new run reports again");
    }

    /// A worker withdraws its share of the pending gauge when it exits.
    #[test]
    fn worker_exit_withdraws_the_pending_gauge() {
        let mut el = make_test_loop();
        el.driver.pending_send_retries.push((0, 0));
        el.driver.after_push_retries(std::time::Instant::now());
        assert_eq!(el.driver.push_retry.published, 1);
        el.driver.pending_send_retries.clear();
        el.driver.run_shutdown();
        assert_eq!(el.driver.push_retry.published, 0);
    }

    /// Through `run()`: with every push refused for 200 ms, the loop waits
    /// out the backoff instead of spinning. A spinning loop runs thousands of
    /// iterations in that time; the backoff (zero, then 50 µs doubling to
    /// 10 ms) allows about 30.
    #[test]
    fn the_run_loop_waits_while_the_ring_refuses() {
        let mut cfg = test_config();
        cfg.tick_timeout_us = 0;
        let mut el = make_test_loop_with_config(cfg);
        let conn_index = accept_connection(&mut el);
        let (_ours, _peer) = attach_socketpair(&mut el, conn_index);
        el.executor.recv_waiters[conn_index as usize] = true;
        el.driver.ring.force_push_failures(1);
        assert!(!el.arm_direct_recv(conn_index, None));
        // Refuse every later push too.
        el.driver.ring.force_push_failures(usize::MAX / 2);

        let fault = std::sync::Arc::new(crate::config::TestFault::default());
        el.driver.test_fault = Some(fault.clone());
        let stop = fault.clone();
        let idx = el
            .executor
            .standalone_slab
            .spawn(Box::pin(async move {
                crate::sleep(std::time::Duration::from_millis(200)).await;
                stop.error.store(true, std::sync::atomic::Ordering::Release);
            }))
            .expect("free standalone slot");
        el.executor.ready_queue.push_back(idx | STANDALONE_BIT);

        let before = el.driver.tick_count;
        assert!(el.run().is_err(), "the fault ends the loop");
        let iterations = el.driver.tick_count - before;
        assert!(
            el.driver.push_retries_pending() > 0,
            "the receive is still owed"
        );
        assert!(iterations < 200, "{iterations} iterations in 200 ms");
        el.driver.ring.force_push_failures(0);
        el.driver.unpublish_push_retries();
    }

    /// A pipe read end with nothing written, for a poll that stays pending.
    fn idle_pipe() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
        use std::os::fd::FromRawFd;
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        unsafe {
            (
                std::os::fd::OwnedFd::from_raw_fd(fds[0]),
                std::os::fd::OwnedFd::from_raw_fd(fds[1]),
            )
        }
    }

    /// A timed wait whose submit the kernel refuses with `EAGAIN`, leaving
    /// the SQE queued, still waits out its bound: the kernel returns such an
    /// enter before its wait, so the engine waits again without submitting.
    /// The refusal is recorded until a submit goes through.
    #[test]
    fn a_refused_submit_still_waits_for_its_bound() {
        use std::os::fd::AsRawFd;
        let mut el = make_test_loop();
        el.driver.ring.flush().unwrap();
        let (read_end, _write_end) = idle_pipe();
        el.driver
            .ring
            .submit_poll_add(read_end.as_raw_fd(), libc::POLLIN as u32, u64::MAX - 1)
            .expect("push a poll");
        el.driver.ring.force_enter_eagain(1);
        let started = std::time::Instant::now();
        el.driver
            .ring
            .submit_and_wait_timeout(1, std::time::Duration::from_millis(50))
            .expect("a refused submit is backpressure");
        let waited = started.elapsed();
        assert!(
            waited >= std::time::Duration::from_millis(40),
            "returned after {waited:?}"
        );
        assert!(el.driver.ring.submit_refused());
        assert_eq!(el.driver.push_retries_pending(), 1);

        el.driver
            .ring
            .submit_and_wait_timeout(1, std::time::Duration::from_millis(1))
            .expect("the submit goes through");
        assert!(!el.driver.ring.submit_refused());
    }

    /// Through `run()`: with every submitting enter refused with `EAGAIN`
    /// and its SQEs left queued, as the kernel does when it cannot allocate
    /// a request, the loop waits out the backoff instead of spinning.
    #[test]
    fn the_run_loop_waits_while_the_kernel_refuses_submits() {
        use std::os::fd::AsRawFd;
        let mut cfg = test_config();
        cfg.tick_timeout_us = 0;
        let mut el = make_test_loop_with_config(cfg);
        el.driver.ring.flush().unwrap();
        let (read_end, _write_end) = idle_pipe();
        el.driver
            .ring
            .submit_poll_add(read_end.as_raw_fd(), libc::POLLIN as u32, u64::MAX - 1)
            .expect("push a poll");
        el.driver.ring.force_enter_eagain(usize::MAX / 2);

        let fault = std::sync::Arc::new(crate::config::TestFault::default());
        el.driver.test_fault = Some(fault.clone());
        let stop = fault.clone();
        let idx = el
            .executor
            .standalone_slab
            .spawn(Box::pin(async move {
                crate::sleep(std::time::Duration::from_millis(200)).await;
                stop.error.store(true, std::sync::atomic::Ordering::Release);
            }))
            .expect("free standalone slot");
        el.executor.ready_queue.push_back(idx | STANDALONE_BIT);

        let before = el.driver.tick_count;
        assert!(el.run().is_err(), "the fault ends the loop");
        let iterations = el.driver.tick_count - before;
        assert!(el.driver.ring.submit_refused(), "still refused");
        assert!(iterations < 200, "{iterations} iterations in 200 ms");
        el.driver.ring.force_enter_eagain(0);
        el.driver.unpublish_push_retries();
    }

    /// As `the_run_loop_waits_while_the_kernel_refuses_submits`, with no
    /// timer and no tick, so nothing else bounds the wait: the refused
    /// submit itself must (`Ring::submit_refused` counts as owed). Another
    /// thread ends the loop after 200 ms.
    #[test]
    fn a_refused_submit_bounds_an_otherwise_unbounded_wait() {
        use std::os::fd::AsRawFd;
        let mut cfg = test_config();
        cfg.tick_timeout_us = 0;
        let mut el = make_test_loop_with_config(cfg);
        el.driver.ring.flush().unwrap();
        let (read_end, _write_end) = idle_pipe();
        el.driver
            .ring
            .submit_poll_add(read_end.as_raw_fd(), libc::POLLIN as u32, u64::MAX - 1)
            .expect("push a poll");
        el.driver.ring.force_enter_eagain(usize::MAX / 2);

        let fault = std::sync::Arc::new(crate::config::TestFault::default());
        el.driver.test_fault = Some(fault.clone());
        let stop = fault.clone();
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            stop.error.store(true, std::sync::atomic::Ordering::Release);
        });

        let before = el.driver.tick_count;
        assert!(el.run().is_err(), "the fault ends the loop");
        stopper.join().unwrap();
        let iterations = el.driver.tick_count - before;
        assert!(iterations < 200, "{iterations} iterations in 200 ms");
        el.driver.ring.force_enter_eagain(0);
        el.driver.unpublish_push_retries();
    }

    /// A refused hangup poll push is owed like the other refused pushes: it
    /// counts in `push_retries_pending` and bounds the worker's wait, so the
    /// retry does not wait for another event.
    #[test]
    fn a_refused_hangup_poll_push_bounds_the_wait() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver.ring.flush().unwrap();
        assert_eq!(el.driver.push_retries_pending(), 0);
        el.driver.ring.force_push_failures(1);
        el.driver.arm_hangup_poll(conn_index);
        assert_eq!(el.driver.push_retries_pending(), 1);
        assert!(el.driver.next_deadline().is_some());
        el.driver.after_push_retries(std::time::Instant::now());
        assert!(el.driver.push_retry.next_at.is_some());

        el.recheck_hangups();
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .hangup_poll_armed
        );
        assert_eq!(el.driver.push_retries_pending(), 0);
        el.driver.unpublish_push_retries();
    }

    /// Through `run()`: while the ring refuses every push, a hangup poll
    /// that cannot be submitted is retried on the backoff, not once per
    /// unrelated event. The only other bound on the wait is a 200 ms timer,
    /// so a loop with no retry bound makes a handful of iterations.
    #[test]
    fn the_run_loop_retries_a_refused_hangup_poll_without_another_event() {
        let mut cfg = test_config();
        cfg.tick_timeout_us = 0;
        let mut el = make_test_loop_with_config(cfg);
        let conn_index = accept_connection(&mut el);
        el.driver.ring.flush().unwrap();
        el.driver.ring.force_push_failures(1);
        el.driver.arm_hangup_poll(conn_index);
        assert_eq!(el.driver.hangup_poll_retries.len(), 1);
        el.driver.ring.force_push_failures(usize::MAX / 2);

        let fault = std::sync::Arc::new(crate::config::TestFault::default());
        el.driver.test_fault = Some(fault.clone());
        let stop = fault.clone();
        let idx = el
            .executor
            .standalone_slab
            .spawn(Box::pin(async move {
                crate::sleep(std::time::Duration::from_millis(200)).await;
                stop.error.store(true, std::sync::atomic::Ordering::Release);
            }))
            .expect("free standalone slot");
        el.executor.ready_queue.push_back(idx | STANDALONE_BIT);

        let before = el.driver.tick_count;
        assert!(el.run().is_err(), "the fault ends the loop");
        let iterations = el.driver.tick_count - before;
        assert_eq!(el.driver.hangup_poll_retries.len(), 1, "still owed");
        assert!(
            iterations >= 10,
            "{iterations} iterations in 200 ms: the retry was not bounding the wait"
        );
        assert!(iterations < 200, "{iterations} iterations in 200 ms");
        el.driver.ring.force_push_failures(0);
        el.driver.unpublish_push_retries();
    }

    /// A peek that the hangup poll triggers and that cannot be submitted puts
    /// the connection on the recheck list with a peek due, and the recheck
    /// submits it.
    #[test]
    fn a_hangup_peek_that_cannot_be_submitted_is_retried() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.arm_hangup_poll(conn_index);
        el.driver.ring.force_push_failures(1);
        let ud = UserData::encode(OpTag::HangupPoll, conn_index, generation);
        el.test_dispatch_cqe(ud.raw(), libc::POLLRDHUP as i32, 0);
        let c = el.driver.connections.get(conn_index).unwrap();
        assert!(!c.hangup_peek_armed, "the push failed");
        assert!(c.hangup_recheck && c.hangup_recheck_due);
        assert_eq!(el.driver.hangup_rechecks, vec![(conn_index, generation)]);
        el.recheck_hangups();
        let c = el.driver.connections.get(conn_index).unwrap();
        assert!(c.hangup_peek_armed, "the recheck submitted the peek");
        assert!(!c.hangup_recheck_due);
    }

    // ── Reader callback guard ──────────────────────────────────────

    /// A reader callback on another connection, run from inside A's
    /// callback, restores A as the running callback when it returns, so a
    /// `forward_recv_buf` that A makes after B's callback can still detach
    /// A's accumulator (`in_reader_callback`).
    #[test]
    fn a_nested_reader_callback_restores_the_outer_connection() {
        use crate::runtime::io::in_reader_callback;
        let mut el = make_test_loop();
        let conn_a = accept_connection(&mut el);
        let conn_b = accept_connection(&mut el);
        el.driver.accumulators.append(conn_a, b"GET a");
        el.driver.accumulators.append(conn_b, b"GET b");
        let ctx_a = ConnCtx::new(conn_a, el.driver.connections.generation(conn_a));
        let ctx_b = ConnCtx::new(conn_b, el.driver.connections.generation(conn_b));
        let waker = noop_waker();
        let mut fut = std::pin::pin!(ctx_a.with_bytes(|b| {
            assert!(in_reader_callback(conn_a), "A's callback is recorded");
            let inner = ctx_b.try_with_data(|d| {
                assert!(in_reader_callback(conn_b) && !in_reader_callback(conn_a));
                crate::runtime::io::ParseResult::Consumed(d.len())
            });
            assert!(inner.is_some(), "B's callback ran");
            assert!(
                in_reader_callback(conn_a),
                "A's callback is the running one again once B's returns"
            );
            crate::runtime::io::ParseResult::Consumed(b.len())
        }));
        let consumed = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });
        assert!(matches!(consumed, std::task::Poll::Ready(5)));
        assert!(!in_reader_callback(conn_a), "and none once A's returns");
    }

    /// Whether a forced close (`force_finalize_close`, as when a TLS
    /// close_notify deadline passes) of a connection with a send stuck in the
    /// kernel, with `lead` ahead of its `Close`, releases the socket. The send
    /// is a `MSG_WAITALL` send, which stays in the kernel until it finishes
    /// (no send path submits one; the test pushes it directly), or (with
    /// `waitall` false) a send waiting for room, which leaves only its poll
    /// there. Either holds the socket until something ends it; the peer never
    /// reads, and sees a hang-up once the socket is shut down or released
    /// (#586).
    fn forced_close_releases_a_stuck_send(
        lead: crate::backend::uring::ring::CloseLead,
        waitall: bool,
    ) -> bool {
        use std::os::fd::AsRawFd;
        let mut config = test_config();
        config.close_lead_override = Some(lead);
        let mut el = make_test_loop_with_config(config);
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let (ours, peer) = attach_socketpair(&mut el, conn_index);
        // A small send buffer, so a 16 KiB send cannot complete while the
        // peer does not read. Then only the fixed slot holds our end.
        let small: libc::c_int = 4096;
        unsafe {
            libc::setsockopt(
                ours.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                &small as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        drop(ours);

        if waitall {
            let (slot, ptr, len) = el
                .driver
                .send_copy_pool
                .copy_in(crate::buffer::send_copy::SlotOwner::NONE, &[7u8; 16384])
                .unwrap();
            let payload = UserData::send_payload(slot, generation);
            let ud = UserData::encode(OpTag::Send, conn_index, payload);
            let entry = crate::backend::uring::sqe::Sqe::new(
                crate::backend::uring::sqe::Op::Send {
                    fd: crate::backend::uring::sqe::Fd::Fixed(conn_index),
                    buf: ptr,
                    len,
                    flags: libc::MSG_WAITALL,
                },
                ud.raw(),
            );
            unsafe { el.driver.ring.push_sqe(&entry) }.expect("push");
            el.driver.send_queues[conn_index as usize].in_flight = true;
        } else {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, &[7u8; 16384]).expect("send");
        }
        el.driver.ring.submit_and_get_events().expect("submit");
        el.drain_completions();
        assert!(
            el.driver.send_queues[conn_index as usize].in_flight,
            "the send must still be outstanding"
        );

        // Request the close, then give up on the send.
        el.driver.close_connection(conn_index);
        el.driver.force_finalize_close(conn_index);
        let pending = std::mem::take(&mut el.driver.pending_finalize_closes);
        for c in pending {
            el.driver.try_finalize_close(c);
        }
        for _ in 0..10 {
            el.driver.ring.submit_and_wait(1).expect("submit the close");
            el.drain_completions();
            if el.driver.connections.get(conn_index).is_none() {
                break;
            }
        }
        assert!(
            el.driver.connections.get(conn_index).is_none(),
            "the slot was released"
        );

        let mut pfd = libc::pollfd {
            fd: peer.as_raw_fd(),
            events: libc::POLLRDHUP,
            revents: 0,
        };
        // Linux 6.1 releases a closed fixed file about 1.1 s later, measured
        // on 6.1.159.
        let n = unsafe { libc::poll(&mut pfd, 1, 2500) };
        n > 0 && pfd.revents & (libc::POLLRDHUP | libc::POLLHUP) != 0
    }

    #[test]
    fn a_forced_close_led_by_a_cancel_releases_a_stuck_send() {
        assert!(forced_close_releases_a_stuck_send(
            crate::backend::uring::ring::CloseLead::CancelAll,
            true
        ));
    }

    #[test]
    fn a_forced_close_led_by_a_shutdown_releases_a_stuck_send() {
        assert!(forced_close_releases_a_stuck_send(
            crate::backend::uring::ring::CloseLead::Shutdown,
            true
        ));
    }

    /// The control: with nothing ahead of the `Close`, the stuck send holds
    /// the socket open.
    #[test]
    fn a_forced_close_led_by_nothing_leaves_a_stuck_send_holding_the_socket() {
        assert!(!forced_close_releases_a_stuck_send(
            crate::backend::uring::ring::CloseLead::Nothing,
            true
        ));
    }

    /// A waiting send leaves only its poll in the kernel, and the cancel of the
    /// poll releases the socket with nothing ahead of the `Close`.
    #[test]
    fn a_forced_close_led_by_nothing_releases_a_waiting_send() {
        assert!(forced_close_releases_a_stuck_send(
            crate::backend::uring::ring::CloseLead::Nothing,
            false
        ));
    }

    // ── Send path tests ────────────────────────────────────────────

    #[test]
    fn handle_send_complete_releases_pool_slot() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Allocate a pool slot (simulating a copy send).
        let data = b"hello";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();
        let free_before = el.driver.send_copy_pool.free_count();

        // Simulate send CQE: all bytes sent.
        let ud = UserData::encode(OpTag::Send, conn_index, slot as u32);
        el.test_dispatch_cqe(ud.raw(), data.len() as i32, 0);

        // Pool slot should be released.
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            free_before + 1,
            "pool slot not released after send complete"
        );
    }

    #[test]
    fn handle_send_error_releases_pool_slot() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let data = b"hello";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();
        let free_before = el.driver.send_copy_pool.free_count();

        // Simulate send error (ECONNRESET = -104).
        let ud = UserData::encode(OpTag::Send, conn_index, slot as u32);
        el.test_dispatch_cqe(ud.raw(), -104, 0);

        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            free_before + 1,
            "pool slot not released after send error"
        );
    }

    #[test]
    fn handle_send_settles_the_awaited_send() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let data = b"hello";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();
        let id = await_slot(&mut el, conn_index, slot, data.len() as u32);

        let ud = UserData::encode(OpTag::Send, conn_index, slot as u32);
        el.test_dispatch_cqe(ud.raw(), data.len() as i32, 0);

        assert_eq!(
            send_result(&mut el, id)
                .expect("send result not stored")
                .expect("the send succeeded"),
            data.len() as u32
        );
    }

    #[test]
    fn handle_send_multichunk_wakes_once_with_total() {
        // A logical send larger than one pool slot is split into several
        // chunks. They complete as separate CQEs when a run cannot carry them
        // (no free slab entry, or more than 32 slots); this test builds that
        // state by hand. Only the final chunk's slot carries the send's id,
        // so the send settles once, when the whole logical send has drained,
        // with its full length, not the first chunk's short count.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Chunk 0 is in flight; chunk 1 is queued behind it. Distinct sizes
        // so the total can't be mistaken for either chunk alone.
        let chunk0 = vec![b'a'; 16384];
        let chunk1 = vec![b'b'; 4096];
        let total = (chunk0.len() + chunk1.len()) as u32;
        let (slot0, _p0, _l0) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, &chunk0)
            .unwrap();
        let (slot1, ptr1, len1) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, &chunk1)
            .unwrap();
        // One logical send split across two slots: only the last carries the id.
        let id = await_slot(&mut el, conn_index, slot1, total);

        // Queue chunk 1 as a real BuiltSend behind the in-flight chunk 0.
        let ud1 = UserData::encode(OpTag::Send, conn_index, slot1 as u32);
        let entry1 =
            crate::backend::uring::sqe::Sqe::stream_send(conn_index, ptr1, len1, ud1.raw());
        el.driver.send_queues[conn_index as usize]
            .queue
            .push_back(crate::handler::BuiltSend {
                entry: entry1,
                pool_slot: slot1,
                slab_idx: u16::MAX,
            });
        el.driver.send_queues[conn_index as usize].in_flight = true;

        // Chunk 0 completes. The send must NOT settle yet.
        let ud0 = UserData::encode(OpTag::Send, conn_index, slot0 as u32);
        el.test_dispatch_cqe(ud0.raw(), chunk0.len() as i32, 0);
        assert!(
            send_result(&mut el, id).is_none(),
            "send settled on the first chunk of a multi-chunk send"
        );

        // Chunk 1 completes. The send settles once, with its whole length.
        el.test_dispatch_cqe(ud1.raw(), chunk1.len() as i32, 0);
        assert_eq!(
            send_result(&mut el, id)
                .expect("send not settled after its final chunk")
                .expect("the send succeeded"),
            total,
            "settled with a short count instead of the full logical send"
        );
    }

    /// A copied send wider than the free part of the pool must be refused
    /// before anything is copied or queued. Before the up-front reservation,
    /// the chunks that fit were queued (or pushed to the ring) and the caller
    /// got `Err` for the tail, so a retry duplicated the prefix on the wire.
    #[test]
    fn send_wider_than_free_slots_commits_nothing() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(4, 64)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);

        // Hold three of the four slots so only one is free.
        let (_f1, _, _) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"a")
            .unwrap();
        let (_f2, _, _) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"b")
            .unwrap();
        let (_f3, _, _) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"c")
            .unwrap();
        assert_eq!(el.driver.send_copy_pool.free_count(), 1);

        // 100 bytes over 64-byte slots needs 2 slots; only 1 is free.
        let data = [0u8; 100];
        let result = {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, &data)
        };
        let err = result.expect_err("send needing 2 slots with 1 free must fail");
        assert_eq!(err.kind(), io::ErrorKind::Other);

        // Nothing was taken from the pool and nothing was queued or pushed.
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            1,
            "a refused send must not consume pool slots"
        );
        let state = &el.driver.send_queues[conn_index as usize];
        assert!(state.queue.is_empty(), "a refused send must queue nothing");
        assert!(!state.in_flight, "a refused send must not push an SQE");
    }

    /// A send that needs more slots than the whole pool holds can never
    /// succeed, so it is refused up front with `InvalidInput` instead of
    /// committing the first `slot_count` chunks and failing on the rest.
    #[test]
    fn send_wider_than_the_pool_is_invalid_input() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(4, 64)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        assert_eq!(el.driver.send_copy_pool.free_count(), 4);

        // 300 bytes over 64-byte slots needs 5 slots; the pool has 4.
        let data = [0u8; 300];
        let result = {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, &data)
        };
        let err = result.expect_err("send wider than the pool must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            4,
            "a refused send must not consume pool slots"
        );
        let state = &el.driver.send_queues[conn_index as usize];
        assert!(state.queue.is_empty(), "a refused send must queue nothing");
        assert!(!state.in_flight, "a refused send must not push an SQE");
    }

    /// Guards the streaming rewrite: a multi-slot send that is admitted still
    /// queues one entry per chunk, in order.
    #[test]
    fn multi_chunk_send_still_queues_all_chunks_in_order() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(6, 64)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);

        // Pool of 6, one slot held, a 4-slot send: the final free count then
        // tells "reservation consumed" (1 free) from "reservation still
        // outstanding" (0 free).
        let (_held, _, _) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"x")
            .unwrap();
        assert_eq!(el.driver.send_copy_pool.free_count(), 5);

        // With a send already in flight, every chunk is queued rather than
        // pushed to the ring, so the whole logical send is inspectable.
        el.driver.send_queues[conn_index as usize].in_flight = true;

        // 200 bytes over 64-byte slots: 64 + 64 + 64 + 8 = 4 chunks.
        let data = [0u8; 200];
        let result = {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, &data)
        };
        result.expect("a send that fits the free pool must be admitted");

        let state = &el.driver.send_queues[conn_index as usize];
        assert_eq!(state.queue.len(), 4, "one queued entry per chunk");
        let lens: Vec<u32> = state
            .queue
            .iter()
            .map(|b| match b.entry.op {
                crate::backend::uring::sqe::Op::Send { len, .. } => len,
                op => panic!("expected a send, got {op:?}"),
            })
            .collect();
        assert_eq!(lens, vec![64, 64, 64, 8], "chunks queued in order");
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            1,
            "every reserved slot was filled and the reservation fully consumed"
        );
    }

    // ── SQ-pressure parking tests ──────────────────────────────────
    //
    // A built send whose SQE cannot be pushed (SQ still full after submit)
    // is parked at its queue head with `in_flight = true` and re-pushed by
    // `drain_send_retries`; it is never dropped. `Ring::force_push_failures`
    // stands in for the full SQ.

    /// Build a plain copied `Send` entry for `data` in a fresh pool slot, the
    /// way `DriverCtx::send` does, so tests can hand entries to the queue.
    fn built_copy_send(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
        data: &[u8],
    ) -> crate::handler::BuiltSend {
        let generation = el.driver.connections.generation(conn_index);
        let (slot, ptr, len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );
        let entry = crate::backend::uring::sqe::Sqe::stream_send(conn_index, ptr, len, ud.raw());
        crate::handler::BuiltSend {
            entry,
            pool_slot: slot,
            slab_idx: u16::MAX,
        }
    }

    /// Register one end of a socketpair as `conn_index`'s fixed file so a
    /// real `Send` SQE on `Fixed(conn_index)` completes against it. Returns
    /// both ends; the caller keeps them alive for the test's duration.
    fn attach_socketpair(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
    ) -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
        use std::os::fd::AsRawFd;
        let (ours, peer) = make_socketpair();
        el.driver
            .ring
            .register_files_update(conn_index, &[ours.as_raw_fd()])
            .expect("register_files_update failed");
        (ours, peer)
    }

    /// Non-blocking read of up to `buf.len()` bytes from `fd`. Returns the
    /// byte count, or `None` on `EAGAIN`/`EWOULDBLOCK`.
    fn try_recv(fd: &std::os::fd::OwnedFd, buf: &mut [u8]) -> Option<usize> {
        use std::os::fd::AsRawFd;
        let n = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            assert!(
                matches!(err.kind(), io::ErrorKind::WouldBlock),
                "unexpected recv error: {err}"
            );
            return None;
        }
        Some(n as usize)
    }

    /// A push failure on an idle connection's first send parks the entry
    /// (previously `DriverCtx::send` returned `Err`, and for TLS the
    /// ciphertext — with rustls' sequence already advanced — was lost). The
    /// next iteration's `drain_send_retries` pushes it and the bytes reach
    /// the peer exactly once.
    #[test]
    fn first_push_failure_parks_and_completes_next_iteration() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(8, 64)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let (_ours, peer) = attach_socketpair(&mut el, conn_index);

        el.driver.ring.force_push_failures(1);
        let result = {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, b"hello")
        };
        result.expect("SQ pressure must not surface as a send error");

        // Parked: still queued, in_flight held, registered for retry, and
        // the pool slot still owned by the queued entry.
        {
            let state = &el.driver.send_queues[conn_index as usize];
            assert_eq!(state.queue.len(), 1, "the entry must stay queued");
            assert!(state.in_flight, "a parked send holds in_flight");
        }
        assert_eq!(
            el.driver.pending_send_retries,
            vec![(conn_index, generation)],
            "the connection must be registered for one retry"
        );
        assert_eq!(el.driver.send_copy_pool.free_count(), 7);

        // Next iteration: the retry pushes the parked entry.
        el.drain_send_retries();
        assert!(
            el.driver.send_queues[conn_index as usize].queue.is_empty(),
            "the retry must pop the entry once its SQE is pushed"
        );
        assert!(
            el.driver.pending_send_retries.is_empty(),
            "a successful retry must not re-register"
        );
        assert!(el.driver.send_queues[conn_index as usize].in_flight);

        // Drive the send CQE through the real ring.
        el.driver
            .ring
            .submit_and_wait(1)
            .expect("submit_and_wait failed");
        el.drain_completions();
        assert!(
            !el.driver.send_queues[conn_index as usize].in_flight,
            "the send CQE must clear in_flight"
        );
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            8,
            "the send CQE must release the pool slot"
        );

        // The peer sees the bytes exactly once.
        let mut buf = [0u8; 16];
        assert_eq!(
            try_recv(&peer, &mut buf),
            Some(5),
            "peer must receive the send"
        );
        assert_eq!(&buf[..5], b"hello");
        assert_eq!(
            try_recv(&peer, &mut buf),
            None,
            "the parked send must not be delivered twice"
        );
    }

    /// A push failure on the queued tail of a stream must leave the whole
    /// queue intact and in order. Before parking, both failure arms released
    /// the entry *and everything behind it*: the prefix was on the wire, the
    /// tail vanished, and no waiter was ever woken.
    #[test]
    fn queued_tail_push_failure_parks_without_dropping_the_queue() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(8, 64)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        // No free slab entry, so the queued copy sends cannot coalesce
        // (#628 lets a run span sends) and the single-entry push path runs.
        el.driver.send_slab = crate::buffer::send_slab::InFlightSendSlab::new(0);
        // A send is in flight; behind it: one independent send and then the
        // two chunks of a second logical send.
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let head = built_copy_send(&mut el, conn_index, b"X");
        let chunk0 = built_copy_send(&mut el, conn_index, b"AA");
        let chunk1 = built_copy_send(&mut el, conn_index, b"BBB");
        let expected_slots = [head.pool_slot, chunk0.pool_slot, chunk1.pool_slot];
        {
            let q = &mut el.driver.send_queues[conn_index as usize].queue;
            q.push_back(head);
            q.push_back(chunk0);
            q.push_back(chunk1);
        }
        assert_eq!(el.driver.send_copy_pool.free_count(), 5);

        // The in-flight send completes and the CQE path tries to push the
        // head; the SQ refuses.
        el.driver.ring.force_push_failures(1);
        assert!(
            !el.driver.submit_next_queued(conn_index),
            "a refused push must report false"
        );
        {
            let state = &el.driver.send_queues[conn_index as usize];
            let slots: Vec<u16> = state.queue.iter().map(|b| b.pool_slot).collect();
            assert_eq!(
                slots,
                expected_slots.to_vec(),
                "queue must be intact and in order"
            );
            assert!(state.in_flight, "a parked send holds in_flight");
        }
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            5,
            "parking must not release any pool slot"
        );
        assert_eq!(
            el.driver.pending_send_retries,
            vec![(conn_index, generation)]
        );

        // The retry pushes the head; the two chunks behind it are untouched.
        el.drain_send_retries();
        {
            let state = &el.driver.send_queues[conn_index as usize];
            let slots: Vec<u16> = state.queue.iter().map(|b| b.pool_slot).collect();
            assert_eq!(
                slots,
                expected_slots[1..].to_vec(),
                "only the head may be popped by the retry"
            );
            assert!(state.in_flight);
        }
        assert!(el.driver.pending_send_retries.is_empty());
        assert_eq!(el.driver.send_copy_pool.free_count(), 5);
    }

    /// When the coalesced `sendmsg` for a run of chunks cannot be pushed,
    /// only the slab entry is released. `allocate_coalesced` records the pool
    /// slots in the entry but does not take ownership of them; the queued
    /// `BuiltSend`s still do, and they stay queued.
    #[test]
    fn coalesced_push_failure_releases_only_the_slab_entry() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(8, 64)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        // Three chunks of one logical send behind an in-flight send: a
        // coalescable run of three.
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let c0 = built_copy_send(&mut el, conn_index, b"aa");
        let c1 = built_copy_send(&mut el, conn_index, b"bb");
        let c2 = built_copy_send(&mut el, conn_index, b"cc");
        let expected_slots = [c0.pool_slot, c1.pool_slot, c2.pool_slot];
        {
            let q = &mut el.driver.send_queues[conn_index as usize].queue;
            q.push_back(c0);
            q.push_back(c1);
            q.push_back(c2);
        }
        let slab_free = el.driver.send_slab.free_count();
        assert_eq!(el.driver.send_copy_pool.free_count(), 5);

        el.driver.ring.force_push_failures(1);
        assert!(!el.driver.submit_next_queued(conn_index));

        assert_eq!(
            el.driver.send_slab.free_count(),
            slab_free,
            "the coalesced slab entry must be released on a refused push"
        );
        {
            let state = &el.driver.send_queues[conn_index as usize];
            let slots: Vec<u16> = state.queue.iter().map(|b| b.pool_slot).collect();
            assert_eq!(
                slots,
                expected_slots.to_vec(),
                "the run must stay queued in order"
            );
            assert!(state.in_flight);
        }
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            5,
            "the queued entries still own their pool slots"
        );
        assert_eq!(
            el.driver.pending_send_retries,
            vec![(conn_index, generation)]
        );

        // The retry re-coalesces the run and pushes it: the queue drains
        // into one slab entry.
        el.drain_send_retries();
        assert!(
            el.driver.send_queues[conn_index as usize].queue.is_empty(),
            "the retry must push the whole coalesced run"
        );
        assert_eq!(
            el.driver.send_slab.free_count(),
            slab_free - 1,
            "the pushed run must hold one slab entry"
        );
        assert!(el.driver.pending_send_retries.is_empty());
    }

    /// SQ backpressure on a queued head is never terminal (#830): a send the
    /// ring refuses on the first push and on four retries stays parked, with
    /// the connection open and the send unresolved, and the retry after the
    /// refusals end pushes it. The send then completes with its bytes on the
    /// wire once. Before #830 the third refusal failed the send and closed
    /// the connection.
    #[test]
    fn send_retry_keeps_the_send_parked_until_the_ring_takes_it() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(8, 64)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let (_ours, peer) = attach_socketpair(&mut el, conn_index);
        let id = el.executor.register_send(conn_index);

        // The initial push and four retries are refused.
        el.driver.ring.force_push_failures(5);
        let result = {
            let mut ctx = el.driver.make_ctx();
            ctx.send_awaited(token, b"hello", id)
        };
        result.expect("SQ pressure must not surface as a send error");

        for retry in 1..=4 {
            assert_eq!(
                el.driver.pending_send_retries,
                vec![(conn_index, generation)],
                "one entry before retry {retry}"
            );
            el.drain_send_retries();
            let state = &el.driver.send_queues[conn_index as usize];
            assert_eq!(state.queue.len(), 1, "retry {retry}: still queued");
            assert!(state.in_flight, "retry {retry}: in_flight held");
            assert!(state.parked, "retry {retry}: parked again");
            assert!(
                send_result(&mut el, id).is_none(),
                "retry {retry}: a refused push resolves nothing"
            );
            assert!(
                !el.driver
                    .connections
                    .get(conn_index)
                    .expect("the connection stays open")
                    .close_requested(),
                "retry {retry}: a refused push closes nothing"
            );
            assert_eq!(el.driver.send_copy_pool.free_count(), 7);
        }
        assert_eq!(
            el.driver.pending_send_retries,
            vec![(conn_index, generation)]
        );

        // The refusals have ended: this retry pushes the head.
        el.drain_send_retries();
        assert!(el.driver.pending_send_retries.is_empty());
        assert!(el.driver.send_queues[conn_index as usize].queue.is_empty());

        el.driver
            .ring
            .submit_and_wait(1)
            .expect("submit_and_wait failed");
        el.drain_completions();
        assert_eq!(
            send_result(&mut el, id)
                .expect("the send completed")
                .expect("the send succeeded"),
            5
        );
        assert_eq!(el.driver.send_copy_pool.free_count(), 8);
        let mut buf = [0u8; 16];
        assert_eq!(try_recv(&peer, &mut buf), Some(5));
        assert_eq!(&buf[..5], b"hello");
        assert_eq!(try_recv(&peer, &mut buf), None, "delivered once");
    }

    /// A parked send satisfies `in_flight` for the close-deferral machinery:
    /// a close requested while parked waits for the parked bytes to go out,
    /// and their CQE registers it for the end-of-iteration drain, which
    /// commits it. Without this, the Close SQE would race (or truncate) the
    /// parked send.
    #[test]
    fn parked_send_defers_a_requested_close() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(8, 64)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let (_ours, peer) = attach_socketpair(&mut el, conn_index);

        el.driver.ring.force_push_failures(1);
        {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, b"hello").expect("send must park, not fail");
        }
        assert!(el.driver.send_queues[conn_index as usize].in_flight);

        // Close while parked: deferred, not submitted.
        el.driver.close_connection(conn_index);
        {
            let state = &el.driver.send_queues[conn_index as usize];
            assert!(state.close_pending, "close must defer behind a parked send");
            assert!(
                !state.close_submitted,
                "Close must not be submitted while a send is parked"
            );
        }
        // Re-driving the finalize (as the loop's end-of-iteration drain does)
        // must still hold off.
        el.driver.try_finalize_close(conn_index);
        assert!(
            !el.driver.send_queues[conn_index as usize].close_submitted,
            "try_finalize_close must wait for the parked send"
        );

        // The retry pushes the parked send; the close still waits for its CQE.
        el.drain_send_retries();
        assert!(el.driver.send_queues[conn_index as usize].queue.is_empty());
        assert!(
            !el.driver.send_queues[conn_index as usize].close_submitted,
            "Close must wait for the pushed send's CQE"
        );

        // The send CQE drains the queue. The Close is owed to the
        // end-of-iteration drain, not committed inside the completion drain:
        // a task woken in the same batch has not been polled yet.
        el.driver
            .ring
            .submit_and_wait(1)
            .expect("submit_and_wait failed");
        el.drain_completions();
        {
            let state = &el.driver.send_queues[conn_index as usize];
            assert!(!state.in_flight);
            assert!(
                state.close_pending,
                "the close stays pending until the drain"
            );
            assert!(
                !state.close_submitted,
                "the completion drain must not commit the Close"
            );
        }
        assert!(el.driver.pending_finalize_closes.contains(&conn_index));
        el.finalize_pending_closes();
        {
            let state = &el.driver.send_queues[conn_index as usize];
            assert!(!state.close_pending, "the drain finalizes the close");
            assert!(
                state.close_submitted,
                "the deferred Close must be submitted once the parked send drained"
            );
        }

        // And the parked bytes did reach the peer before the close.
        let mut buf = [0u8; 16];
        assert_eq!(try_recv(&peer, &mut buf), Some(5));
        assert_eq!(&buf[..5], b"hello");
    }

    /// `queue_built_sends` (the TLS ciphertext path) is infallible: a push
    /// failure on the first entry parks it and queues the rest behind it in
    /// order. Previously the first entry was released, the rest released
    /// too, and three callers discarded the `Err` — a handshake reply or
    /// close_notify vanished silently under SQ pressure.
    /// A retry entry that outlives its park must not push a second SQE.
    /// Park A with B queued behind it, let "another path" push A directly
    /// (`submit_next_queued` clears `parked`), then run the drain: B must
    /// stay queued because A is now in flight.
    #[test]
    fn stale_retry_entry_does_not_push_a_second_sqe() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(8, 64)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        // No free slab entry, so the queued copy sends cannot coalesce
        // (#628 lets a run span sends) and the single-entry push path runs.
        el.driver.send_slab = crate::buffer::send_slab::InFlightSendSlab::new(0);
        let generation = el.driver.connections.generation(conn_index);

        let a = built_copy_send(&mut el, conn_index, b"aaa");
        let b = built_copy_send(&mut el, conn_index, b"bbb");
        let slot_b = b.pool_slot;
        el.driver.ring.force_push_failures(1);
        {
            let mut ctx = el.driver.make_ctx();
            ctx.queue_built_sends(conn_index, vec![a, b]);
        }
        assert!(el.driver.send_queues[conn_index as usize].parked);
        assert_eq!(
            el.driver.pending_send_retries,
            vec![(conn_index, generation)]
        );

        // Another path pushes the head first.
        assert!(el.driver.submit_next_queued(conn_index));
        {
            let state = &el.driver.send_queues[conn_index as usize];
            assert!(!state.parked, "a successful push clears parked");
            assert_eq!(state.queue.len(), 1);
            assert!(state.in_flight);
        }

        // The stale retry entry must be a no-op: B stays queued behind the
        // in-flight A rather than becoming a parallel SQE on the stream.
        el.drain_send_retries();
        {
            let state = &el.driver.send_queues[conn_index as usize];
            assert_eq!(state.queue.len(), 1, "stale retry pushed a second SQE");
            assert_eq!(state.queue[0].pool_slot, slot_b);
            assert!(state.in_flight);
        }
        assert!(el.driver.pending_send_retries.is_empty());
    }

    #[test]
    fn queue_built_sends_parks_under_sq_pressure() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(8, 64)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        // No free slab entry, so the queued copy sends cannot coalesce
        // (#628 lets a run span sends) and the single-entry push path runs.
        el.driver.send_slab = crate::buffer::send_slab::InFlightSendSlab::new(0);
        let generation = el.driver.connections.generation(conn_index);

        let first = built_copy_send(&mut el, conn_index, b"one");
        let second = built_copy_send(&mut el, conn_index, b"two");
        let expected_slots = [first.pool_slot, second.pool_slot];
        assert_eq!(el.driver.send_copy_pool.free_count(), 6);

        el.driver.ring.force_push_failures(1);
        {
            let mut ctx = el.driver.make_ctx();
            ctx.queue_built_sends(conn_index, vec![first, second]);
        }

        {
            let state = &el.driver.send_queues[conn_index as usize];
            let slots: Vec<u16> = state.queue.iter().map(|b| b.pool_slot).collect();
            assert_eq!(
                slots,
                expected_slots.to_vec(),
                "both entries must be queued in order"
            );
            assert!(state.in_flight, "the parked head holds in_flight");
        }
        assert_eq!(
            el.driver.pending_send_retries,
            vec![(conn_index, generation)]
        );
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            6,
            "parking must not touch the pool"
        );

        // The retry pushes the head alone (the slab has no entry for a run);
        // the second stays queued.
        el.drain_send_retries();
        {
            let state = &el.driver.send_queues[conn_index as usize];
            let slots: Vec<u16> = state.queue.iter().map(|b| b.pool_slot).collect();
            assert_eq!(slots, expected_slots[1..].to_vec());
            assert!(state.in_flight);
        }
        assert!(el.driver.pending_send_retries.is_empty());
    }

    /// Two TLS ciphertext slots from one send go to the kernel as one
    /// `sendmsg`.
    #[test]
    fn queue_built_sends_submits_two_tls_slots_as_one_sendmsg() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(8, 64)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let tls_send = |el: &mut AsyncEventLoop<NoopHandler>, data: &[u8]| {
            let (slot, ptr, len) = el
                .driver
                .send_copy_pool
                .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
                .unwrap();
            let ud = UserData::encode(
                OpTag::TlsSend,
                conn_index,
                UserData::send_payload(slot, generation),
            );
            crate::handler::BuiltSend {
                entry: crate::backend::uring::sqe::Sqe::stream_send(conn_index, ptr, len, ud.raw()),
                pool_slot: slot,
                slab_idx: u16::MAX,
            }
        };
        let first = tls_send(&mut el, b"record one");
        let second = tls_send(&mut el, b"record two");
        {
            let mut ctx = el.driver.make_ctx();
            ctx.queue_built_sends(conn_index, vec![first, second]);
        }
        let state = &el.driver.send_queues[conn_index as usize];
        assert!(state.queue.is_empty(), "both slots went out as one SQE");
        assert!(state.in_flight);
        let pushed = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        assert_eq!(pushed.tag(), Some(OpTag::SendMsgCoalesced));
    }

    /// A multi-slot send that finds the SQ full parks its whole run, with
    /// the first attempt recorded, and the retry sends the run as one
    /// `sendmsg`.
    #[test]
    fn a_multi_slot_send_parks_its_run_when_the_sq_is_full() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(8, 64)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        el.driver.ring.force_push_failures(1);
        el.driver
            .make_ctx()
            .send(token, &[b'p'; 150])
            .expect("send");
        {
            let state = &el.driver.send_queues[conn_index as usize];
            assert_eq!(state.queue.len(), 3, "the run stays queued");
            assert!(state.in_flight && state.parked);
        }
        assert_eq!(
            el.driver.pending_send_retries,
            vec![(conn_index, generation)],
            "registered once, at attempt 0"
        );
        el.drain_send_retries();
        let state = &el.driver.send_queues[conn_index as usize];
        assert!(state.queue.is_empty(), "the retry sent the whole run");
        assert_eq!(
            UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data).tag(),
            Some(OpTag::SendMsgCoalesced)
        );
        assert!(el.driver.pending_send_retries.is_empty());
    }

    #[test]
    fn handle_send_pipelined_independent_sends_wake_separately() {
        // Two awaited sends pipelined on one connection share the send
        // queue, and both are awaited at once. Each settles with its own
        // byte count when its own completion lands, not with a running
        // total and not with the other's.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Each is its own logical send. Different lengths, so neither can
        // pass for the other.
        let a = b"HELLO";
        let b = b"WORLD!!";
        let (slot_a, _pa, _la) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, a)
            .unwrap();
        let (slot_b, ptr_b, len_b) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b)
            .unwrap();
        let id_a = await_slot(&mut el, conn_index, slot_a, a.len() as u32);
        let id_b = await_slot(&mut el, conn_index, slot_b, b.len() as u32);

        // Send A is in flight; send B is queued behind it.
        let ud_b = UserData::encode(OpTag::Send, conn_index, slot_b as u32);
        let entry_b =
            crate::backend::uring::sqe::Sqe::stream_send(conn_index, ptr_b, len_b, ud_b.raw());
        el.driver.send_queues[conn_index as usize]
            .queue
            .push_back(crate::handler::BuiltSend {
                entry: entry_b,
                pool_slot: slot_b,
                slab_idx: u16::MAX,
            });
        el.driver.send_queues[conn_index as usize].in_flight = true;

        // A completes: A settles with its own count; B is still pending.
        let ud_a = UserData::encode(OpTag::Send, conn_index, slot_a as u32);
        el.test_dispatch_cqe(ud_a.raw(), a.len() as i32, 0);
        assert_eq!(
            send_result(&mut el, id_a)
                .expect("send A was not settled")
                .expect("send A succeeded"),
            a.len() as u32
        );
        assert!(
            send_result(&mut el, id_b).is_none(),
            "send B settled by A's completion"
        );

        // B completes: B settles with its own count, not A + B.
        el.test_dispatch_cqe(ud_b.raw(), b.len() as i32, 0);
        assert_eq!(
            send_result(&mut el, id_b)
                .expect("send B was not settled")
                .expect("send B succeeded"),
            b.len() as u32
        );
    }

    // ── Stale-send identity tests (CQE outlives its connection slot) ──

    /// A Send CQE whose connection slot was released and reused must only
    /// release the orphaned pool slot — never touch the new occupant's
    /// state. The partial-send result is the nastiest case: misattribution
    /// would resubmit the dead connection's bytes onto the new occupant's
    /// socket.
    #[test]
    fn stale_send_cqe_for_reused_index_releases_slot_only() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let old_gen = el.driver.connections.generation(conn_index);

        // A copy send in flight when the connection goes away.
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"orphaned bytes")
            .unwrap();
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, old_gen),
        );

        // Close + reuse: generation bumps, same index preferred by allocate.
        el.driver.connections.release(conn_index);
        let reused = el.driver.connections.allocate().unwrap();
        assert_eq!(reused, conn_index, "test premise: index reused");
        assert_ne!(el.driver.connections.generation(conn_index), old_gen);

        // The new occupant has its own send slot outstanding.
        let (slot2, _p2, _l2) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"new occupant")
            .unwrap();

        // Stale partial-send CQE for the old occupant.
        el.test_dispatch_cqe(ud.raw(), 3, 0);

        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "orphaned slot must be released by its stale CQE"
        );
        assert!(
            el.driver.send_copy_pool.in_use(slot2),
            "new occupant's slot must be untouched"
        );

        // Error-result variant: must not drain the new occupant's queue or
        // fail its send.
        let (slot3, _p3, _l3) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"orphan two")
            .unwrap();
        let ud3 = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot3, old_gen),
        );
        el.test_dispatch_cqe(ud3.raw(), -(libc::ECANCELED), 0);
        assert!(!el.driver.send_copy_pool.in_use(slot3));
        assert!(el.driver.send_copy_pool.in_use(slot2));
    }

    /// A ZC main+notification CQE pair that outlives its connection slot
    /// must run the notification accounting and release the slab entry,
    /// with no per-connection effects.
    #[test]
    fn stale_zc_cqe_for_reused_index_resource_only() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let old_gen = el.driver.connections.generation(conn_index);

        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _ptr) = el
            .driver
            .send_slab
            .allocate(conn_index, old_gen, &iovecs, u16::MAX, guards, 0, 100)
            .unwrap();
        let free_before = el.driver.send_slab.free_count();

        el.driver.connections.release(conn_index);
        let reused = el.driver.connections.allocate().unwrap();
        assert_eq!(reused, conn_index);

        let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
        // Stale main CQE (success): notification still in flight — the entry
        // must survive until it lands. IORING_CQE_F_MORE is how the kernel
        // says a notification is coming, and a successful ZC send always
        // carries it.
        el.test_dispatch_cqe(ud.raw(), 100, 2);
        assert!(el.driver.send_slab.in_use(slab_idx));
        // Stale notification CQE: releases the entry.
        el.test_dispatch_cqe(ud.raw(), 0, 8);
        assert_eq!(
            el.driver.send_slab.free_count(),
            free_before + 1,
            "slab entry must be released after the stale notification"
        );
    }

    /// A reused connection slot must start with clean send state. The
    /// previous occupant's close can leave `in_flight`/`close_pending` set
    /// when its final send CQE outlives the slot (the identity check
    /// correctly refuses to clear another occupant's flags) — without the
    /// activation-time reset, the next occupant's first send parks forever
    /// behind a completion that will never come. (Observed as
    /// async_select_with_sleep hanging when run after any other test whose
    /// probe connection recycled index 0.)
    #[test]
    fn reused_slot_starts_with_clean_send_state() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Poison the state exactly as an orphaned deferred close leaves it.
        el.driver.send_queues[conn_index as usize].in_flight = true;
        el.driver.send_queues[conn_index as usize].close_pending = true;
        el.driver.close_notify_armed.push(conn_index);

        // Slot recycles; the activation path resets send state.
        el.driver.connections.release(conn_index);
        let reused = el.driver.connections.allocate().unwrap();
        assert_eq!(reused, conn_index);
        el.driver.reset_send_state(conn_index);

        let state = &el.driver.send_queues[conn_index as usize];
        assert!(!state.in_flight, "reused slot must not inherit in_flight");
        assert!(!state.close_pending);
        assert!(!el.driver.close_notify_armed.contains(&conn_index));
    }

    /// After the Close SQE is submitted (close_submitted), a late partial
    /// send CQE must release its slot and fail its send instead of
    /// resubmitting the remainder — the resubmit would race the in-flight
    /// Close (post-force-close scenario).
    #[test]
    fn partial_send_after_close_submitted_releases_instead_of_resubmitting() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        // A send in flight; close is forced past it (deadline path):
        // in_flight cleared, close_pending set, finalize submits Close.
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"stuck send")
            .unwrap();
        el.driver.send_queues[conn_index as usize].close_pending = true;
        el.driver.force_finalize_close(conn_index);
        assert!(
            el.driver.send_queues[conn_index as usize].close_submitted,
            "finalize must mark close_submitted"
        );

        // The stuck send's partial CQE arrives pre-bump (generation still
        // matches): the slot must be released, not resubmitted.
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );
        el.test_dispatch_cqe(ud.raw(), 3, 0);
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "slot must be released instead of resubmitted past a submitted Close"
        );
    }

    /// The guard predicate is `close_submitted`, deliberately NOT
    /// `recv_finished()`: during a deferred close's drain window
    /// (read half already finished, Close SQE not yet submitted), in-flight
    /// sends must still resubmit partials so their bytes reach the wire.
    /// This test pins the predicate: a finished read half alone must not
    /// suppress a resubmit.
    #[test]
    fn half_close_does_not_suppress_partial_resubmit() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        if let Some(cs) = el.driver.connections.get_mut(conn_index) {
            // The read half finished and a close requested (the task returned
            // after the peer's FIN) but not yet committed: the deferred-close
            // drain window this test exists to cover.
            cs.note_eof(false);
            cs.lifecycle = Lifecycle::Closing;
        }
        assert!(!el.driver.send_queues[conn_index as usize].close_submitted);

        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"response")
            .unwrap();
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );
        // Partial completion: the remainder must be resubmitted (slot stays
        // in use), not cancelled.
        el.test_dispatch_cqe(ud.raw(), 3, 0);
        assert!(
            el.driver.send_copy_pool.in_use(slot),
            "half-close must not cancel a legitimate in-progress send"
        );
    }

    /// A copy-only batch wider than one send-pool
    /// slot can never fit: it is refused with `InvalidInput`, as the same
    /// data beside a guard part already is, not with the retryable `Other`
    /// of an exhausted pool. Nothing is taken from the pool.
    #[test]
    fn copy_data_wider_than_a_slot_is_invalid_input_on_every_builder() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(4, 64)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let half = [0u8; 40];

        let err = {
            let mut ctx = el.driver.make_ctx();
            ctx.send_parts(token)
                .unwrap()
                .copy(&half)
                .copy(&half)
                .submit()
                .expect_err("80 bytes do not fit a 64-byte slot")
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "send_parts: {err}");

        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            4,
            "nothing was taken"
        );
        assert!(el.driver.send_queues[conn_index as usize].queue.is_empty());
    }

    /// A `send_parts` batch whose parts carry no bytes queues nothing: no
    /// SQE and no pool slot. Without an id (crate-internal) it returns `Ok`;
    /// with one, as every public batch has, it is refused with
    /// `InvalidInput` and settles nothing. A zero-length Send SQE would
    /// complete with 0, which `handle_send` treats as a failed send and
    /// drains the queue behind it.
    #[test]
    fn a_zero_length_send_parts_batch_queues_nothing() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let idx = conn_index as usize;
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let free = el.driver.send_copy_pool.free_count();

        el.driver
            .make_ctx()
            .send_parts(token)
            .unwrap()
            .copy(b"")
            .submit()
            .expect("nothing to send is not an error");
        assert!(!el.driver.send_queues[idx].in_flight, "no SQE was pushed");
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            free,
            "no slot was taken"
        );

        let id = el.executor.register_send(conn_index);
        let err = el
            .driver
            .make_ctx()
            .send_parts(token)
            .unwrap()
            .copy(b"")
            .copy(b"")
            .submit_awaited(id)
            .expect_err("an awaited empty batch is refused");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        assert!(!el.driver.send_queues[idx].in_flight);
        assert_eq!(el.driver.send_copy_pool.free_count(), free);
        el.drain_settled_sends();
        assert!(
            el.executor.take_send_result(id).is_none(),
            "the refused batch settled its id"
        );
        el.executor.withdraw_send(id);
    }

    /// A `Shutdown` SQE the ring refuses is kept and pushed later, as a
    /// refused send or Close is, so the write half reads `Shutdown` from the
    /// request on and the Close waits for the FIN's completion. The old code
    /// set the write half back to `Open` and relied on the application
    /// calling `shutdown_write` again.
    #[test]
    fn a_refused_shutdown_sqe_still_requests_the_fin() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let idx = conn_index as usize;
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);

        el.driver.ring.force_push_failures(1);
        el.driver.make_ctx().shutdown_write(token);
        assert!(
            matches!(
                el.driver.connections.get(conn_index).unwrap().write,
                crate::connection::WriteHalf::Shutdown
            ),
            "the FIN is requested, not forgotten"
        );
        assert!(
            el.driver.send_queues[idx].shutdown_inflight,
            "the Close waits for the FIN"
        );
    }

    /// The refused `Shutdown` SQE is pushed on a later tick by the shutdown
    /// retry drain, on the same backoff as a refused Close.
    #[test]
    fn a_refused_shutdown_sqe_is_pushed_on_a_later_tick() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let idx = conn_index as usize;
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);

        el.driver.ring.force_push_failures(1);
        el.driver.make_ctx().shutdown_write(token);
        assert_eq!(
            el.driver.pending_shutdown_retries,
            vec![(conn_index, generation)],
            "the refused SQE is on the retry list"
        );

        el.driver.tick_count = 4;
        el.drain_shutdown_retries();
        assert!(
            el.driver.pending_shutdown_retries.is_empty(),
            "the retry pushed it"
        );
        assert!(el.driver.send_queues[idx].shutdown_inflight);
        assert!(matches!(
            el.driver.connections.get(conn_index).unwrap().write,
            crate::connection::WriteHalf::Shutdown
        ));
    }

    /// Dropping the last half closes gracefully, with a close_notify on TLS. An
    /// unwinding handler passes `abrupt`, so the peer sees a truncated stream.
    #[test]
    fn the_last_half_sends_close_notify_unless_unwinding() {
        use crate::runtime::io::{Half, release_half};
        for abrupt in [false, true] {
            let mut el = make_test_loop();
            let conn_index = accept_connection(&mut el);
            let generation = el.driver.connections.generation(conn_index);
            let _peer = install_handshaked_tls_with_peer(&mut el, conn_index);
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
                el.driver.send_queues[conn_index as usize].in_flight, !abrupt,
                "close_notify went out unless unwinding"
            );
        }
    }

    /// `DriverCtx::close`, the fatal-encrypt close, bounds a TLS drain.
    #[test]
    fn ctx_close_arms_a_close_notify_deadline_on_tls() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let _peer = install_handshaked_tls_with_peer(&mut el, conn_index);

        el.driver
            .make_ctx()
            .close(crate::handler::ConnId::new(conn_index, generation));

        assert!(
            el.driver.send_queues[conn_index as usize]
                .close_notify_deadline
                .is_some()
        );
        assert!(
            el.driver.send_queues[conn_index as usize].in_flight,
            "the close_notify went out"
        );
    }

    /// `DriverCtx::close` after a write shutdown queues no close_notify: the
    /// FIN has been issued, and `queue_tls_close_notify` applies the same
    /// rule to the application's close. The deadline is still armed.
    #[test]
    fn ctx_close_after_a_write_shutdown_queues_no_close_notify() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let _peer = install_handshaked_tls_with_peer(&mut el, conn_index);
        el.driver.connections.get_mut(conn_index).unwrap().write =
            crate::connection::WriteHalf::Shutdown;

        el.driver
            .make_ctx()
            .close(crate::handler::ConnId::new(conn_index, generation));

        let state = &el.driver.send_queues[conn_index as usize];
        assert!(state.close_pending, "the close was requested");
        assert!(!state.in_flight, "no alert was queued behind the FIN");
        assert!(state.sealed.is_none());
        assert!(
            state.close_notify_deadline.is_some(),
            "the drain is still bounded"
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
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let _peer = install_handshaked_tls_with_peer(&mut el, conn_index);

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
    }

    /// Take every free slot of the send pool and return them, so a test can
    /// make a close find the pool exhausted and then hand slots back.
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
    #[test]
    fn close_notify_waits_for_a_pool_slot_when_the_pool_is_exhausted_at_close() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let idx = conn_index as usize;
        let _peer = install_handshaked_tls_with_peer(&mut el, conn_index);
        let mut held = exhaust_send_pool(&mut el);

        el.driver.close_connection_graceful(conn_index);
        assert!(
            !el.driver.send_queues[idx].in_flight,
            "test premise: nothing could be queued with the pool exhausted"
        );
        assert!(el.driver.send_queues[idx].close_pending);

        // A slot comes back (another connection's send completed), and the
        // end-of-iteration drain runs.
        el.driver.send_copy_pool.release(held.pop().unwrap());
        el.finalize_pending_closes();
        assert!(
            el.driver.send_queues[idx].in_flight,
            "the close_notify went out once a slot was free"
        );
        assert!(
            el.driver.send_queues[idx].close_pending && !el.driver.send_queues[idx].close_submitted,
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
    }

    /// A close_notify that still finds no slot when the close drain runs is
    /// dropped, and the connection does not record it as sent: the peer gets
    /// a bare FIN and reads the stream as truncated, and the flag must say so.
    #[test]
    fn close_notify_dropped_for_lack_of_a_slot_is_not_recorded_as_sent() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let idx = conn_index as usize;
        let _peer = install_handshaked_tls_with_peer(&mut el, conn_index);
        let _held = exhaust_send_pool(&mut el);

        el.driver.close_connection_graceful(conn_index);
        el.finalize_pending_closes();
        assert!(
            el.driver.send_queues[idx].close_submitted,
            "the Close is committed without the alert"
        );
        assert!(!el.driver.send_queues[idx].in_flight);
        assert!(
            !el.driver
                .tls_table
                .as_ref()
                .unwrap()
                .close_notify_sent(conn_index),
            "a dropped alert is not recorded as sent"
        );
    }

    /// DriverCtx::close (the fatal-encrypt close) must defer behind an
    /// in-flight send instead of forcing in_flight=false and submitting
    /// Close directly (which orphaned the send's CQE).
    #[test]
    fn ctx_close_defers_behind_in_flight_send() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        // A send SQE is in the kernel.
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"in flight")
            .unwrap();

        {
            let mut ctx = el.driver.make_ctx();
            ctx.close(crate::handler::ConnId::new(conn_index, generation));
        }
        assert!(el.driver.send_queues[conn_index as usize].close_pending);

        // The event loop's post-callback drain defers while in_flight.
        let pending = std::mem::take(&mut el.driver.pending_finalize_closes);
        for idx in pending {
            el.driver.try_finalize_close(idx);
        }
        assert!(
            el.driver.send_queues[conn_index as usize].close_pending,
            "must not finalize with a send still in flight"
        );

        // The in-flight send completes; its CQE registers the close again
        // and the end-of-iteration drain commits it.
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );
        el.test_dispatch_cqe(ud.raw(), b"in flight".len() as i32, 0);
        el.finalize_pending_closes();
        assert!(
            !el.driver.send_queues[conn_index as usize].close_pending,
            "close must finalize after the in-flight send drains"
        );
    }

    // ── ZC send path tests ─────────────────────────────────────────

    #[test]
    fn handle_send_msg_zc_notif_releases_slab() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Allocate a slab entry.
        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _ptr) = el
            .driver
            .send_slab
            .allocate(
                conn_index,
                el.driver.connections.generation(conn_index),
                &iovecs,
                u16::MAX,
                guards,
                0,
                100,
            )
            .unwrap();
        let free_before = el.driver.send_slab.free_count();

        // Simulate successful operation CQE (result > 0, not partial).
        el.driver.send_slab.inc_pending_notifs(slab_idx);
        el.driver.send_slab.mark_awaiting_notifications(slab_idx);

        // Simulate notification CQE.
        let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
        let notif_flags = 8u32; // IORING_CQE_F_NOTIF
        el.test_dispatch_cqe(ud.raw(), 0, notif_flags);

        assert_eq!(
            el.driver.send_slab.free_count(),
            free_before + 1,
            "slab entry not released after notification"
        );
    }

    #[test]
    fn handle_send_msg_zc_error_does_not_increment_notifs() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _ptr) = el
            .driver
            .send_slab
            .allocate(
                conn_index,
                el.driver.connections.generation(conn_index),
                &iovecs,
                u16::MAX,
                guards,
                0,
                100,
            )
            .unwrap();

        // Simulate error CQE (result < 0).
        let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
        el.test_dispatch_cqe(ud.raw(), -104, 0);

        // Slab should be released (not leaked waiting for notification).
        assert!(
            el.driver.send_slab.should_release(slab_idx) || !el.driver.send_slab.in_use(slab_idx),
            "slab entry leaked after ZC send error"
        );
    }

    /// Allocate a one-iovec ZC send entry for `conn_index`.
    fn alloc_zc_entry(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) -> u16 {
        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _ptr) = el
            .driver
            .send_slab
            .allocate(
                conn_index,
                el.driver.connections.generation(conn_index),
                &iovecs,
                u16::MAX,
                guards,
                0,
                100,
            )
            .unwrap();
        slab_idx
    }

    const CQE_F_MORE: u32 = 1 << 1; // IORING_CQE_F_MORE
    const CQE_F_NOTIF: u32 = 1 << 3; // IORING_CQE_F_NOTIF

    /// A ZC notification follows whenever the main CQE carries
    /// `IORING_CQE_F_MORE`, whatever its result. #488 found that a main CQE
    /// with an error or a zero result can carry F_MORE; releasing the entry
    /// then let a late notification decrement whichever send reused it
    /// (#487's notification-underflow panic). The entry must stay in use until
    /// that notification arrives.
    #[test]
    fn handle_send_msg_zc_error_with_f_more_waits_for_its_notification() {
        for result in [-libc::ECONNRESET, 0] {
            let mut el = make_test_loop();
            let conn_index = accept_connection(&mut el);
            let slab_idx = alloc_zc_entry(&mut el, conn_index);
            let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);

            el.test_dispatch_cqe(ud.raw(), result, CQE_F_MORE);
            assert!(
                el.driver.send_slab.in_use(slab_idx),
                "result {result} with F_MORE: entry released before its notification"
            );

            el.test_dispatch_cqe(ud.raw(), 0, CQE_F_NOTIF);
            assert!(
                !el.driver.send_slab.in_use(slab_idx),
                "result {result}: entry not released after its notification"
            );
        }
    }

    /// The CI panic (ringline-rs/ringline#487): an entry released on an error
    /// CQE that carried F_MORE is reused by the next send, and the first
    /// send's late notification then decrements the new send's count --
    /// "notification underflow" in debug, and in release an entry released
    /// while the kernel may still hold the new send's pages.
    #[test]
    fn a_late_notification_never_reaches_a_reused_entry() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let first = alloc_zc_entry(&mut el, conn_index);
        let first_ud = UserData::encode(OpTag::SendMsgZc, conn_index, first as u32);
        el.test_dispatch_cqe(first_ud.raw(), -libc::ECONNRESET, CQE_F_MORE);

        // The next send, before the first one's notification arrives.
        let second = alloc_zc_entry(&mut el, conn_index);
        let second_ud = UserData::encode(OpTag::SendMsgZc, conn_index, second as u32);

        // The first send's notification, late.
        el.test_dispatch_cqe(first_ud.raw(), 0, CQE_F_NOTIF);

        // The second send is untouched: still in use, and its own main CQE
        // and notification complete it normally.
        assert!(
            el.driver.send_slab.in_use(second),
            "the second send's entry was released"
        );
        el.test_dispatch_cqe(second_ud.raw(), 100, CQE_F_MORE);
        assert!(el.driver.send_slab.in_use(second));
        el.test_dispatch_cqe(second_ud.raw(), 0, CQE_F_NOTIF);
        assert!(!el.driver.send_slab.in_use(second));
    }

    #[test]
    fn handle_send_msg_zc_result_zero_does_not_leak_slab() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _ptr) = el
            .driver
            .send_slab
            .allocate(
                conn_index,
                el.driver.connections.generation(conn_index),
                &iovecs,
                u16::MAX,
                guards,
                0,
                100,
            )
            .unwrap();

        // Simulate result == 0 CQE (no bytes sent, no notification expected).
        let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
        el.test_dispatch_cqe(ud.raw(), 0, 0);

        // Slab should be releasable (pending_notifs == 0).
        assert!(
            !el.driver.send_slab.in_use(slab_idx) || el.driver.send_slab.should_release(slab_idx),
            "slab entry leaked on result == 0"
        );
    }

    // ── Recv path tests ────────────────────────────────────────────

    /// Close `conn_index` through its `Close` CQE (which releases the slot and
    /// bumps its generation), then re-accept it. The free list is LIFO, so the
    /// released index comes straight back — the reuse a stale completion races.
    fn recycle_connection(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) {
        el.driver.close_connection(conn_index);
        let close_ud = UserData::encode(OpTag::Close, conn_index, 0);
        el.test_dispatch_cqe(close_ud.raw(), 0, 0);
        assert!(
            el.driver.connections.get(conn_index).is_none(),
            "the Close CQE must release the slot"
        );
        // What the real accept path does before handing a reused slot out.
        el.driver.reset_send_state(conn_index);
        let reused = accept_connection(el);
        assert_eq!(
            reused, conn_index,
            "the free list must hand the same slot back"
        );
    }

    /// Write `data` where the kernel would: into the spare capacity of the
    /// buffer held by direct-receive entry `slot`.
    fn write_direct_landing(el: &mut AsyncEventLoop<NoopHandler>, slot: usize, data: &[u8]) {
        let entry = el.driver.direct_recvs[slot].as_mut().expect("entry in use");
        let spare = match &mut entry.buf {
            crate::backend::uring::driver::DirectRecvBuf::Accumulator(b) => b.spare_capacity_mut(),
            crate::backend::uring::driver::DirectRecvBuf::Tls(_) => {
                unreachable!("a plaintext direct receive")
            }
        };
        for (d, &b) in spare.iter_mut().zip(data) {
            d.write(b);
        }
    }

    /// A direct receive holds the accumulator's buffer from arm to
    /// completion: through a close and the slot's reuse, and its completion
    /// for the closed connection does not reach the new occupant.
    #[test]
    fn a_direct_receive_outlives_its_connection_and_its_completion_is_stale() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .recv_direct = true;
        el.driver.accumulators.append(conn_index, b"abc");
        assert!(!el.driver.arm_direct_recv_or_close(conn_index, None));
        assert!(
            el.driver.accumulators.is_empty(conn_index),
            "buffer detached"
        );
        assert_eq!(el.driver.direct_recvs.len(), 1);
        write_direct_landing(&mut el, 0, b"XYZ");

        recycle_connection(&mut el, conn_index);
        assert!(
            el.driver.direct_recvs[0].is_some(),
            "the entry must stay until its completion, not the close"
        );

        let ud = UserData::encode(OpTag::RecvDirect, conn_index, 0);
        el.test_dispatch_cqe(ud.raw(), 3, 0);
        assert!(
            el.driver.direct_recvs[0].is_none(),
            "freed at its completion"
        );
        assert!(
            el.driver.accumulators.is_empty(conn_index),
            "a stale completion's bytes reached the next connection"
        );

        // The new occupant's own receive delivers behind its contents.
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .recv_direct = true;
        el.driver.accumulators.append(conn_index, b"ab");
        assert!(!el.driver.arm_direct_recv_or_close(conn_index, None));
        write_direct_landing(&mut el, 0, b"cde");
        el.test_dispatch_cqe(ud.raw(), 3, 0);
        assert_eq!(el.driver.accumulators.data(conn_index), b"abcde");
        assert!(
            !el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .recv_direct_armed
        );
    }

    /// At `recv_accumulator_max` a direct connection closes instead of
    /// waiting with no receive armed.
    #[test]
    fn a_direct_connection_at_the_accumulator_cap_closes() {
        let config = ConfigBuilder::new()
            .recv_accumulator_max(4096)
            .recv_direct_region(1024)
            .build()
            .unwrap();
        let mut el = make_test_loop_with_config(config);
        let conn_index = accept_connection(&mut el);
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .recv_direct = true;
        el.driver.accumulators.append(conn_index, &[0u8; 4096]);
        assert!(el.driver.arm_direct_recv_or_close(conn_index, None));
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .is_none_or(|c| c.close_requested())
        );
    }

    /// A closed connection's accumulator gives its allocation back, so a
    /// slot does not keep the largest message its last connection buffered.
    #[test]
    fn close_releases_the_accumulator_allocation() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver
            .accumulators
            .append(conn_index, &vec![0u8; 1024 * 1024]);
        assert!(el.driver.accumulators.capacity(conn_index) >= 1024 * 1024);

        recycle_connection(&mut el, conn_index);

        assert_eq!(
            el.driver.accumulators.capacity(conn_index),
            0,
            "the slot holds no allocation until its next connection's data"
        );
    }

    /// A worker advises its send pool `MADV_NOHUGEPAGE` unless it prefaults
    /// the pool (#936). 64 MiB pools, so each is a fresh mapping.
    #[test]
    fn the_send_pool_avoids_huge_pages_unless_prefaulted() {
        if !std::path::Path::new("/sys/kernel/mm/transparent_hugepage").exists() {
            eprintln!("skipping: the kernel has no transparent huge pages");
            return;
        }
        let nh = |el: &AsyncEventLoop<NoopHandler>| {
            crate::buffer::prefault::vm_flags(el.driver.send_copy_pool.backing_mid())
                .split_whitespace()
                .any(|f| f == "nh")
        };
        let lazy = test_config_builder()
            .send_pool(1024, 65536)
            .build()
            .expect("config");
        let el = make_test_loop_with_config(lazy);
        assert!(nh(&el), "a pool that is not prefaulted");
        drop(el);
        let prefaulted = test_config_builder()
            .send_pool(1024, 65536)
            .prefault_buffers(true)
            .build()
            .expect("config");
        let el = make_test_loop_with_config(prefaulted);
        assert!(!nh(&el), "a prefaulted pool");
    }

    /// A new worker allocates no accumulator for its connection slots (#935).
    #[test]
    fn a_new_worker_allocates_no_accumulator() {
        let config = test_config();
        let slots = config.max_connections;
        let el = make_test_loop_with_config(config);
        for i in 0..slots {
            assert_eq!(el.driver.accumulators.capacity(i), 0, "slot {i}");
        }
    }

    // ── Close path tests ───────────────────────────────────────────

    #[test]
    fn handle_close_releases_connection_slot() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        assert!(el.driver.connections.get(conn_index).is_some());

        // Request the close (sets Lifecycle::Closing; the Close SQE is
        // committed by the event loop's drain, simulated by the CQE below).
        el.driver.close_connection(conn_index);

        // Simulate Close CQE.
        let ud = UserData::encode(OpTag::Close, conn_index, 0);
        el.test_dispatch_cqe(ud.raw(), 0, 0);

        // Connection slot should be released.
        assert!(
            el.driver.connections.get(conn_index).is_none(),
            "connection slot not released after Close CQE"
        );
    }

    /// A Close CQE carries the generation it was submitted for. One for
    /// another generation leaves the slot's occupant alone, and the Close the
    /// driver submits, completed by the kernel, releases a slot that has been
    /// reused (#892).
    #[test]
    fn a_close_cqe_releases_only_the_generation_it_was_submitted_for() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        recycle_to_generation(&mut el, conn_index, PATTERNED_GENERATION);
        let generation = el.driver.connections.generation(conn_index);

        let other = UserData::encode(OpTag::Close, conn_index, generation - 1);
        el.test_dispatch_cqe(other.raw(), 0, 0);
        assert!(
            el.driver.connections.get(conn_index).is_some(),
            "a Close CQE for another generation released the slot"
        );

        el.driver.close_connection(conn_index);
        el.finalize_pending_closes();
        assert!(el.driver.send_queues[conn_index as usize].close_submitted);
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        while el.driver.connections.get(conn_index).is_some() {
            assert!(
                Instant::now() < deadline,
                "the Close CQE did not release the slot"
            );
            // Without waiting: once the Close CQE has been drained, nothing
            // else completes, and a wait would block past the deadline.
            el.driver.ring.submit_and_get_events().expect("submit");
            el.drain_completions();
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// #371: a close requested by the driver (read error, task exit) must
    /// not commit the Close SQE synchronously — the task gets its poll
    /// window first. The event loop's end-of-iteration drain of
    /// `pending_finalize_closes` commits it.
    #[test]
    fn close_connection_on_idle_connection_defers_finalize_to_the_drain() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        el.driver.close_connection(conn_index);

        let state = &el.driver.send_queues[conn_index as usize];
        assert!(state.close_pending, "close must be pending");
        assert!(
            !state.close_submitted,
            "Close must not be committed before the drain"
        );
        assert!(el.driver.pending_finalize_closes.contains(&conn_index));

        // A repeated request is a no-op and does not double-register.
        el.driver.close_connection(conn_index);
        assert_eq!(
            el.driver
                .pending_finalize_closes
                .iter()
                .filter(|&&i| i == conn_index)
                .count(),
            1
        );

        // The drain commits it.
        let pending = std::mem::take(&mut el.driver.pending_finalize_closes);
        for idx in pending {
            el.driver.try_finalize_close(idx);
        }
        let state = &el.driver.send_queues[conn_index as usize];
        assert!(state.close_submitted, "drain must commit the Close");
        assert!(!state.close_pending);
    }

    /// The peer's FIN and the CQE of an in-flight send land in one completion
    /// batch. The FIN requests no close; the task woken by it sends its reply
    /// in the poll that follows the batch and returns once the reply is
    /// delivered, and that return closes the connection behind the reply,
    /// which reaches the peer.
    #[test]
    fn a_fin_batched_with_the_last_send_cqe_leaves_the_close_to_the_task() {
        use std::cell::Cell;
        use std::rc::Rc;

        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (_ours, peer) = attach_socketpair(&mut el, conn_index);

        // The connection's task: read to the peer's close, then reply, and
        // record how the reply went. `None` after teardown means the task
        // was dropped before it ran.
        let seen: Rc<Cell<Option<Result<(), io::ErrorKind>>>> = Rc::new(Cell::new(None));
        let record = Rc::clone(&seen);
        let ctx = ConnCtx::new(conn_index, generation);
        el.executor.task_slab.spawn(
            conn_index,
            Box::pin(async move {
                let read = ctx
                    .with_data_result(|d| crate::ParseResult::Consumed(d.len()))
                    .await;
                let sent = match read {
                    Ok(0) => match ctx.send(b"bye") {
                        Ok(fut) => fut.await.map(|_| ()),
                        Err(e) => Err(e),
                    },
                    Ok(n) => Err(io::Error::other(format!("read {n} bytes"))),
                    Err(e) => Err(e),
                };
                record.set(Some(sent.map_err(|e| e.kind())));
            }),
        );
        el.executor.ready_queue.push_back(conn_index);
        el.poll_ready_tasks();
        assert!(
            el.executor.recv_waiters[conn_index as usize],
            "the task parked on its read"
        );
        let recv_slot = el
            .driver
            .connections
            .get(conn_index)
            .unwrap()
            .recv_direct_slot;
        let recv_ud = UserData::encode(OpTag::RecvDirect, conn_index, recv_slot);

        // A send is in the kernel when the FIN arrives, so the close waits
        // on its CQE.
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"data")
            .unwrap();
        let send_ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );

        // The FIN, then the send's CQE, in one batch.
        el.inject_batch_and_dispatch(&[(recv_ud.raw(), 0), (send_ud.raw(), 4)]);
        {
            let state = &el.driver.send_queues[conn_index as usize];
            assert!(!state.close_pending, "the FIN requested a close");
            assert!(!state.in_flight, "the send's CQE drained the queue");
        }
        assert!(!el.driver.pending_finalize_closes.contains(&conn_index));
        assert_eq!(
            el.driver.connections.get(conn_index).unwrap().read,
            ReadHalf::Eof { truncated: false }
        );

        // The rest of the iteration: the woken task is polled and replies.
        el.executor.collect_wakeups();
        el.poll_ready_tasks();
        assert_eq!(seen.get(), None, "the reply is in flight");
        assert!(
            el.driver.send_queues[conn_index as usize].in_flight,
            "the reply was accepted and submitted"
        );
        el.finalize_pending_closes();
        assert!(
            !el.driver.send_queues[conn_index as usize].close_pending,
            "nothing closes while the task runs"
        );

        // The reply's CQE lands; the task sees its send resolve and returns,
        // which closes the connection; the drain commits the Close.
        complete_one_cqe(&mut el);
        el.executor.collect_wakeups();
        el.poll_ready_tasks();
        assert_eq!(seen.get(), Some(Ok(())), "the reply was refused");
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .is_none_or(|c| c.close_requested()),
            "the task's return closes the connection"
        );
        el.finalize_pending_closes();
        assert!(el.driver.send_queues[conn_index as usize].close_submitted);
        let mut buf = [0u8; 16];
        assert_eq!(drain_peer(&peer, &mut buf), 3);
        assert_eq!(&buf[..3], b"bye");
    }

    // ── Recv data delivery tests ───────────────────────────────────

    // ── Test helpers for driving receive futures and ring delivery ──

    /// A minimal no-op waker for driving receive futures in tests. The
    /// futures park via `recv_waiters` and are re-polled manually, so the waker
    /// is never actually invoked.
    fn noop_waker() -> std::task::Waker {
        use std::task::{RawWaker, RawWakerVTable, Waker};
        unsafe fn no_op(_: *const ()) {}
        unsafe fn clone_fn(_: *const ()) -> RawWaker {
            RawWaker::new(std::ptr::null(), &VTABLE)
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone_fn, no_op, no_op, no_op);
        unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
    }

    /// Run `f` with the worker's `CURRENT_DRIVER` thread-local pointing at
    /// `el`'s driver/executor — the same mechanism the real event loop installs
    /// around task polls — so futures/`Drop` impls that call `with_state` /
    /// `try_with_state` observe a live driver. `f` must not touch `el` directly
    /// (it aliases the raw pointers installed here); use `with_state` inside.
    fn with_driver_state<R>(el: &mut AsyncEventLoop<NoopHandler>, f: impl FnOnce() -> R) -> R {
        let driver_ptr = &mut el.driver as *mut Driver;
        let executor_ptr = &mut el.executor as *mut crate::runtime::Executor;
        let mut ds = DriverState {
            driver: unsafe { NonNull::new_unchecked(driver_ptr) },
            executor: unsafe { NonNull::new_unchecked(executor_ptr) },
        };
        let _guard = unsafe { set_driver_state_guarded(&mut ds) };
        f()
    }

    /// Every sleep variant records its deadline in the timer heap without
    /// pushing an SQE, holds its slot until it completes, and completes no
    /// earlier than its delay once the loop fires expired timers, which wakes
    /// its task. A `timeout` dropped before its deadline pushes no cancel and
    /// frees its slot (#838). Covers `sleep`, `sleep_until`, `try_sleep` and
    /// `try_sleep_until`.
    #[test]
    fn sleeps_push_no_sqe_and_fire_from_the_heap() {
        use crate::runtime::io::{
            Deadline, sleep, sleep_until, timeout, try_sleep, try_sleep_until,
        };
        use std::task::{Context, Poll, Wake, Waker};
        use std::time::Duration;

        struct Count(AtomicU32);
        impl Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let mut el = make_test_loop();
        let free = el.executor.timer_pool.free_slots();
        let delay = Duration::from_millis(5);
        for (name, eager, absolute) in [
            ("sleep", false, false),
            ("sleep_until", false, true),
            ("try_sleep", true, false),
            ("try_sleep_until", true, true),
        ] {
            let wakes = Arc::new(Count(AtomicU32::new(0)));
            let waker = Waker::from(Arc::clone(&wakes));
            let mut cx = Context::from_waker(&waker);
            let start = Instant::now();
            el.driver.ring.last_pushed = None;

            let mut fut = with_driver_state(&mut el, || {
                Box::pin(match (eager, absolute) {
                    (false, false) => sleep(delay),
                    (false, true) => sleep_until(Deadline::after(delay)),
                    (true, false) => try_sleep(delay).expect("a free slot"),
                    (true, true) => try_sleep_until(Deadline::after(delay)).expect("a free slot"),
                })
            });
            let polled = with_driver_state(&mut el, || fut.as_mut().poll(&mut cx));
            assert!(polled.is_pending(), "{name}: ready before its deadline");
            assert!(
                el.driver.ring.last_pushed.is_none(),
                "{name}: arming pushed an SQE"
            );
            assert_eq!(
                el.executor.timer_pool.free_slots(),
                free - 1,
                "{name}: the slot was not held"
            );
            assert!(
                el.executor.timer_pool.next_deadline().is_some(),
                "{name}: no deadline in the heap"
            );

            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                el.executor.fire_expired_timers();
                let polled = with_driver_state(&mut el, || fut.as_mut().poll(&mut cx));
                if polled == Poll::Ready(()) {
                    break;
                }
                assert!(Instant::now() < deadline, "{name}: the timer never fired");
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(start.elapsed() >= delay, "{name}: fired early");
            assert!(
                wakes.0.load(Ordering::SeqCst) >= 1,
                "{name}: firing did not wake the task"
            );
            assert_eq!(
                el.executor.timer_pool.free_slots(),
                free,
                "{name}: slot kept"
            );
            assert!(
                el.driver.ring.last_pushed.is_none(),
                "{name}: pushed an SQE"
            );
            with_driver_state(&mut el, || drop(fut));
        }

        // A timeout whose future is pending is dropped before its deadline,
        // as one whose future completes first drops its timer.
        let waker = Waker::from(Arc::new(Count(AtomicU32::new(0))));
        let mut cx = Context::from_waker(&waker);
        el.driver.ring.last_pushed = None;
        el.driver.ring.pushed_cancels.clear();
        with_driver_state(&mut el, || {
            let mut fut = Box::pin(timeout(
                Duration::from_secs(60),
                std::future::pending::<()>(),
            ));
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            drop(fut);
        });
        assert_eq!(
            el.executor.timer_pool.free_slots(),
            free,
            "a dropped timeout kept its slot"
        );
        assert!(
            el.driver.ring.last_pushed.is_none(),
            "a timeout pushed an SQE"
        );
        assert!(
            el.driver.ring.pushed_cancels.is_empty(),
            "a dropped timeout pushed a cancel"
        );
        assert_eq!(
            el.executor.timer_pool.next_deadline(),
            None,
            "a dropped timeout left a live deadline"
        );
    }

    /// A `Child::wait` whose poll cannot be pushed registers no waiter; a
    /// `WaitFuture` dropped before the child exits cancels its pidfd poll; and
    /// one that resolved cancels nothing (#833).
    #[test]
    fn child_wait_registers_after_its_push_and_cancels_its_poll_on_drop() {
        use crate::runtime::io::with_state;
        use std::os::fd::{FromRawFd, OwnedFd};
        use std::task::{Context, Poll};

        let mut el = make_test_loop();
        // The `WaitFuture` below reaps the child with waitid(2), which
        // clippy cannot see.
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
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        with_driver_state(&mut el, || {
            with_state(|d, _| d.ring.force_push_failures(1));
            assert!(child.wait().is_err(), "the push was refused");
        });
        assert!(
            el.executor.pidfd_waiters.is_empty(),
            "a wait whose poll was not pushed left a waiter"
        );

        el.driver.ring.pushed_cancels.clear();
        let seq = with_driver_state(&mut el, || {
            let mut fut = Box::pin(child.wait().expect("wait"));
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            drop(fut);
            with_state(|_, e| e.next_pidfd_seq - 1)
        });
        assert!(el.executor.pidfd_waiters.is_empty());
        assert_eq!(
            el.driver.ring.pushed_cancels,
            vec![UserData::encode(OpTag::PidfdPoll, 0, seq).raw()],
            "the dropped wait cancels its poll"
        );

        sleeper.kill().expect("kill");
        el.driver.ring.pushed_cancels.clear();
        let mut fut = with_driver_state(&mut el, || Box::pin(child.wait().expect("wait")));
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        loop {
            el.driver.ring.submit_and_get_events().expect("submit");
            el.drain_completions();
            if let Poll::Ready(status) = with_driver_state(&mut el, || fut.as_mut().poll(&mut cx)) {
                assert!(!status.expect("exit status").success(), "killed");
                break;
            }
            assert!(Instant::now() < deadline, "the wait never resolved");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        with_driver_state(&mut el, || drop(fut));
        assert!(
            el.driver.ring.pushed_cancels.is_empty(),
            "a resolved wait cancelled its poll"
        );
        assert!(el.executor.pidfd_waiters.is_empty());
        assert!(el.executor.pidfd_results.is_empty());
    }

    /// Deliver `data` to `conn_index` through a direct receive: arm one into
    /// the accumulator's spare capacity, write `data` where the kernel would,
    /// and dispatch its completion.
    fn deliver_direct(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32, data: &[u8]) {
        assert!(
            !el.driver.arm_direct_recv_or_close(conn_index, None),
            "the receive was refused"
        );
        let slot = el
            .driver
            .connections
            .get(conn_index)
            .expect("open")
            .recv_direct_slot;
        write_direct_landing(el, slot as usize, data);
        let ud = UserData::encode(OpTag::RecvDirect, conn_index, slot);
        el.test_dispatch_cqe(ud.raw(), data.len() as i32, 0);
    }

    /// A stale handle must not read — or consume — the new occupant's bytes.
    ///
    /// `try_with_data` both hands the caller the accumulator's contents and
    /// advances it past what the closure consumed, so an ungated stale call
    /// leaks one connection's data to another and eats it. See #429.
    #[test]
    fn try_with_data_refuses_a_stale_handle() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let stale = ConnCtx::new(conn_index, generation.wrapping_add(1));

        assert!(
            el.driver
                .accumulators
                .append(conn_index, b"the new occupant's bytes"),
            "append into the live occupant's accumulator"
        );

        let seen = with_driver_state(&mut el, || {
            stale.try_with_data(|data| crate::ParseResult::Consumed(data.len()))
        });
        assert!(
            seen.is_none(),
            "a stale handle must not see another connection's data"
        );
        assert_eq!(
            el.driver.accumulators.data(conn_index),
            b"the new occupant's bytes",
            "and must not consume it either"
        );
    }

    /// A stale handle must not close the slot's new occupant (#535).
    ///
    /// A `ConnCtx` can outlive its connection, and the slot can be reused by
    /// then; closing by slot index alone would close the new occupant.
    #[test]
    fn close_ignores_a_stale_handle() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let stale = ConnCtx::new(conn_index, generation.wrapping_add(1));

        with_driver_state(&mut el, || stale.close());
        assert!(
            !el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .close_requested(),
            "a stale handle must not close the new occupant"
        );

        // The control: the current handle still closes it.
        let current = ConnCtx::new(conn_index, generation);
        with_driver_state(&mut el, || current.close());
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .is_none_or(|c| c.close_requested()),
            "the current handle must still close its own connection"
        );
    }

    /// A stale source or sink is refused with `EPIPE`, and neither slot is
    /// marked. An accepted forward marks its source, so a
    /// second forward from it gets `EBUSY` until the first is dropped.
    #[test]
    fn forward_refuses_stale_slots_and_a_running_forward() {
        let mut el = make_test_loop();
        let src = accept_connection(&mut el);
        let sink = accept_connection(&mut el);
        let src_gen = el.driver.connections.generation(src);
        let sink_gen = el.driver.connections.generation(sink);
        let source = ConnCtx::new(src, src_gen);
        let sink_ctx = ConnCtx::new(sink, sink_gen);
        let waker = noop_waker();
        let refused = |el: &mut AsyncEventLoop<NoopHandler>, from: ConnCtx, to: ConnCtx| {
            with_driver_state(el, || {
                let mark = || {
                    crate::runtime::io::with_state(|d, _| {
                        d.connections.get(src).is_some_and(|c| c.direct_forwarding)
                    })
                };
                let before = mark();
                let mut fut = Box::pin(from.forward_to(to.conn_index, to.generation, 5));
                assert_eq!(mark(), before, "a refused forward changed the mark");
                let mut cx = std::task::Context::from_waker(&waker);
                match fut.as_mut().poll(&mut cx) {
                    std::task::Poll::Ready(Err(e)) => e.error().raw_os_error(),
                    other => panic!("not refused: {other:?}"),
                }
            })
        };
        let marked = |el: &AsyncEventLoop<NoopHandler>, i: u32| {
            el.driver
                .connections
                .get(i)
                .is_some_and(|c| c.direct_forwarding)
        };

        let stale_source = ConnCtx::new(src, src_gen.wrapping_add(1));
        assert_eq!(refused(&mut el, stale_source, sink_ctx), Some(libc::EPIPE));
        assert!(!marked(&el, src), "a stale source marked the occupant");
        let stale_sink = ConnCtx::new(sink, sink_gen.wrapping_add(1));
        assert_eq!(refused(&mut el, source, stale_sink), Some(libc::EPIPE));
        assert!(!marked(&el, src), "a refusal marked the source");

        let first = with_driver_state(&mut el, || source.forward_to(sink, sink_gen, 5));
        assert!(marked(&el, src), "an accepted forward marks its source");
        assert_eq!(refused(&mut el, source, sink_ctx), Some(libc::EBUSY));
        assert!(
            marked(&el, src),
            "a refused forward cleared the running one's mark"
        );
        with_driver_state(&mut el, || drop(first));
        assert!(!marked(&el, src), "dropping the forward clears the mark");
    }

    /// A stale handle's `forward_recv_buf` must not detach the slot's new
    /// occupant's accumulator, which would drop its buffered bytes (#544).
    /// The current handle still forwards it.
    #[test]
    fn forward_recv_buf_refuses_a_stale_handle_on_the_accumulator() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let stale = ConnCtx::new(conn_index, generation.wrapping_add(1));
        assert!(el.driver.accumulators.append(conn_index, b"buffered bytes"));
        let data = el.driver.accumulators.data(conn_index);
        let (ptr, len) = (data.as_ptr(), data.len());
        // SAFETY: the accumulator is not touched between here and the calls
        // below, so the slice stays valid.
        let view = unsafe { std::slice::from_raw_parts(ptr, len) };

        let err = with_driver_state(&mut el, || {
            crate::runtime::io::as_reader_callback(conn_index, || stale.forward_recv_buf(view))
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
        with_driver_state(&mut el, || {
            crate::runtime::io::as_reader_callback(conn_index, || {
                current.forward_recv_buf(view).map(drop)
            })
        })
        .expect("the current handle forwards its accumulator");
        assert!(el.driver.accumulators.data(conn_index).is_empty());
        assert_eq!(
            el.driver.forward_zc_consumed[conn_index as usize],
            len as u32
        );
    }

    /// Once the connection's Close is submitted, `forward_recv_buf` on the
    /// current handle is refused without committing anything: the
    /// accumulator keeps its bytes.
    #[test]
    fn forward_recv_buf_on_a_closing_connection_commits_nothing() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let current = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        el.driver.send_queues[conn_index as usize].close_submitted = true;

        assert!(el.driver.accumulators.append(conn_index, b"buffered bytes"));
        let data = el.driver.accumulators.data(conn_index);
        // SAFETY: the accumulator is not touched before the call below.
        let view = unsafe { std::slice::from_raw_parts(data.as_ptr(), data.len()) };
        assert!(
            with_driver_state(&mut el, || {
                crate::runtime::io::as_reader_callback(conn_index, || {
                    current.forward_recv_buf(view)
                })
            })
            .is_err()
        );
        assert_eq!(
            el.driver.accumulators.data(conn_index),
            b"buffered bytes",
            "a refused forward dropped the accumulator's bytes"
        );
        assert_eq!(el.driver.forward_zc_consumed[conn_index as usize], 0);
        el.driver.send_queues[conn_index as usize].close_submitted = false;
    }

    /// When the zero-copy send slab is full, a whole-accumulator forward on
    /// the current handle fails, and the accumulator keeps its bytes.
    #[test]
    fn forward_recv_buf_with_a_full_send_slab_keeps_the_accumulator() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let current = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        // Above `send_zc_threshold`, so each forward takes a slab entry.
        let message = vec![9u8; 5000];
        let mut refused = None;
        for attempt in 0..64 {
            assert!(el.driver.accumulators.append(conn_index, &message));
            let data = el.driver.accumulators.data(conn_index);
            // SAFETY: the accumulator is not touched before the call below.
            let view = unsafe { std::slice::from_raw_parts(data.as_ptr(), data.len()) };
            if let Err(e) = with_driver_state(&mut el, || {
                crate::runtime::io::as_reader_callback(conn_index, || {
                    current.forward_recv_buf(view).map(drop)
                })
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

    /// `len` bytes of `9` whose allocation sets the returned flag when it is
    /// freed.
    fn drop_flagged_bytes(
        len: usize,
    ) -> (bytes::Bytes, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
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
    /// remainder put back by `with_bytes`, with a closure that forwards the
    /// slice it is given. Returns whether the remainder's allocation had been
    /// freed when `forward_recv_buf` returned, while the closure still held
    /// the slice, and whether it had been freed when `try_with_data`
    /// returned.
    fn forward_a_put_back_remainder(len: usize, tls: bool) -> (bool, bool) {
        use std::sync::atomic::Ordering;
        let mut el = if tls {
            tls_bounded_test_loop()
        } else {
            make_test_loop()
        };
        let conn_index = accept_connection(&mut el);
        if tls {
            install_handshaked_tls(&mut el, conn_index);
        }
        let current = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let (remainder, freed) = drop_flagged_bytes(len);
        el.driver.accumulators.put_back(conn_index, remainder);
        let mut freed_in_closure = None;
        let result = with_driver_state(&mut el, || {
            current.try_with_data(|data| {
                assert_eq!(data.len(), len);
                current.forward_recv_buf(data).expect("forward");
                freed_in_closure = Some(freed.load(Ordering::SeqCst));
                crate::ParseResult::Consumed(data.len())
            })
        });
        assert_eq!(result, Some(crate::ParseResult::Consumed(len)));
        assert!(el.driver.accumulators.data(conn_index).is_empty());
        (
            freed_in_closure.expect("the closure ran"),
            freed.load(Ordering::SeqCst),
        )
    }

    /// A forward below `send_zc_threshold` copies the bytes and drops its
    /// guard inside `forward_recv_buf`. The bytes stay allocated until the
    /// reader closure that holds a slice of them returns, and are freed then.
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

    /// A closure that forwards the whole accumulator, then closes or aborts
    /// the connection, then reports consuming what it forwarded. The
    /// forwarded count survives the close, so the delivery path consumes
    /// nothing more from the empty accumulator. The bytes stay allocated
    /// while the closure holds the slice and are freed when it returns (the
    /// forward is below `send_zc_threshold`, so it copied them).
    fn forward_then_end_in_the_closure(abort: bool) {
        use std::sync::atomic::Ordering;
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let current = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let (remainder, freed) = drop_flagged_bytes(99);
        el.driver.accumulators.put_back(conn_index, remainder);
        let mut freed_in_closure = None;
        let result = with_driver_state(&mut el, || {
            current.try_with_data(|data| {
                current.forward_recv_buf(data).expect("forward");
                if abort {
                    current.abort();
                } else {
                    current.close();
                }
                freed_in_closure = Some(freed.load(Ordering::SeqCst));
                crate::ParseResult::Consumed(data.len())
            })
        });
        assert_eq!(result, Some(crate::ParseResult::Consumed(99)));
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
    /// gave the accumulator. Forwarding it after the callback returned copies
    /// it and leaves the accumulator and the forwarded count alone, so the
    /// next read consumes what it reports and delivers no byte twice.
    #[test]
    fn a_forward_outside_a_reader_closure_copies_and_leaves_no_count() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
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

        with_driver_state(&mut el, || current.forward_recv_buf(&rest).map(drop)).expect("forward");
        assert_eq!(el.driver.forward_zc_consumed[conn_index as usize], 0);
        assert_eq!(el.driver.accumulators.data(conn_index), &message[1..]);

        let result = with_driver_state(&mut el, || {
            current.try_with_data(|_| crate::ParseResult::Consumed(6))
        });
        assert_eq!(result, Some(crate::ParseResult::Consumed(6)));
        assert_eq!(el.driver.accumulators.data(conn_index), &message[7..]);
    }

    /// Control: at `send_zc_threshold` and above the send slab holds the
    /// guard until the kernel's notification, so the bytes outlive the
    /// closure.
    #[test]
    fn a_zero_copy_forward_holds_the_bytes_past_the_closure() {
        assert_eq!(forward_a_put_back_remainder(5000, false), (false, false));
    }

    /// A handle made stale by real teardown and the slot's re-accept must not
    /// detach the new occupant's accumulator (#544).
    #[test]
    fn forward_recv_buf_refuses_a_handle_made_stale_by_teardown() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let old = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));

        el.driver.close_connection(conn_index);
        let ud = UserData::encode(OpTag::Close, conn_index, 0);
        el.test_dispatch_cqe(ud.raw(), 0, 0);
        let new_index = accept_connection(&mut el);
        assert_eq!(new_index, conn_index, "the test needs the slot reused");

        assert!(el.driver.accumulators.append(conn_index, b"new occupant"));
        let data = el.driver.accumulators.data(conn_index);
        // SAFETY: the accumulator is not touched before the call below.
        let view = unsafe { std::slice::from_raw_parts(data.as_ptr(), data.len()) };
        let err = with_driver_state(&mut el, || {
            crate::runtime::io::as_reader_callback(conn_index, || old.forward_recv_buf(view))
        })
        .expect_err("a stale handle must be refused");
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
        assert_eq!(
            el.driver.accumulators.data(conn_index),
            b"new occupant",
            "the stale handle dropped the new occupant's buffered bytes"
        );
    }

    /// A handle made stale by real teardown (close, the Close CQE, release)
    /// and the slot's re-accept must not close the new occupant.
    #[test]
    fn close_ignores_a_handle_made_stale_by_teardown() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let old_gen = el.driver.connections.generation(conn_index);
        let old = ConnCtx::new(conn_index, old_gen);

        el.driver.close_connection(conn_index);
        let ud = UserData::encode(OpTag::Close, conn_index, 0);
        el.test_dispatch_cqe(ud.raw(), 0, 0);
        assert!(el.driver.connections.get(conn_index).is_none());

        let new_index = accept_connection(&mut el);
        assert_eq!(new_index, conn_index, "the test needs the slot reused");
        let new_gen = el.driver.connections.generation(conn_index);
        assert_ne!(new_gen, old_gen, "release must change the generation");

        with_driver_state(&mut el, || old.close());
        assert!(
            !el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .close_requested(),
            "the stale handle closed the new occupant"
        );
        let current = ConnCtx::new(conn_index, new_gen);
        with_driver_state(&mut el, || current.close());
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .close_requested()
        );
    }

    /// A half that outlives its connection must not clear the slot's new
    /// occupant's flag: the flags are per slot, and `spawn` needs only
    /// `'static`, so a standalone task can hold a stale half.
    #[test]
    fn a_stale_half_drop_keeps_the_new_occupants_flag() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let old_gen = el.driver.connections.generation(conn_index);
        let stale = crate::Connection::from_claimed(ConnCtx::new(conn_index, old_gen));

        // Recycle the slot, as teardown does.
        el.driver.clear_conn_claims(conn_index);
        el.driver.connections.release(conn_index);
        let new_index = accept_connection(&mut el);
        assert_eq!(new_index, conn_index, "the test needs the slot reused");
        assert_ne!(
            el.driver.connections.generation(conn_index),
            old_gen,
            "release must bump the generation"
        );
        el.driver.recv_half_taken[conn_index as usize] = true;
        el.driver.send_half_taken[conn_index as usize] = true;

        with_driver_state(&mut el, || drop(stale));

        assert!(el.driver.recv_half_taken[conn_index as usize]);
        assert!(el.driver.send_half_taken[conn_index as usize]);
    }

    /// A half dropped during teardown, with no driver in scope, leaves its flag
    /// set, and the flags are indexed by slot, so the recycle point clears both.
    #[test]
    fn clear_conn_claims_clears_both_flags() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver.recv_half_taken[conn_index as usize] = true;
        el.driver.send_half_taken[conn_index as usize] = true;

        el.driver.clear_conn_claims(conn_index);

        assert!(!el.driver.recv_half_taken[conn_index as usize]);
        assert!(!el.driver.send_half_taken[conn_index as usize]);
    }

    fn make_socketpair() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
        use std::os::fd::FromRawFd;
        let mut fds = [0 as libc::c_int; 2];
        let r = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
        assert_eq!(r, 0, "socketpair failed");
        unsafe {
            (
                std::os::fd::OwnedFd::from_raw_fd(fds[0]),
                std::os::fd::OwnedFd::from_raw_fd(fds[1]),
            )
        }
    }

    /// A connection accepted while the table is full is closed before it
    /// reaches a handler, and counted, so the drop can be told apart from a
    /// handler that never ran (#598).
    #[test]
    fn an_accept_into_a_full_table_is_closed_and_counted() {
        use std::os::fd::IntoRawFd;
        let mut el = make_test_loop();
        while el.driver.connections.allocate().is_some() {}
        let (ours, peer) = make_socketpair();
        let raw = ours.into_raw_fd();
        let before = metrics::CONNECTIONS
            .value(metrics::conn::ACCEPT_TABLE_FULL)
            .unwrap_or(0);

        el.install_accepted(
            raw,
            crate::ListenerId::from_index(0),
            crate::connection::PeerAddr::Tcp(std::net::SocketAddr::from(([127, 0, 0, 1], 9))),
        );

        let after = metrics::CONNECTIONS
            .value(metrics::conn::ACCEPT_TABLE_FULL)
            .unwrap_or(0);
        assert!(
            after > before,
            "the drop was not counted ({before} -> {after})"
        );
        // The peer reads EOF once the accepted end is closed. (Checking `raw`
        // itself could see another thread's fd reuse the number.)
        let mut peer = std::os::unix::net::UnixStream::from(peer);
        let mut b = [0u8; 1];
        assert_eq!(
            std::io::Read::read(&mut peer, &mut b).expect("read peer"),
            0,
            "the accepted fd was not closed"
        );
    }

    // ── Receive arrival log ────────────────────────────────────────

    /// Parse one `\n`-terminated line.
    fn arrival_line(d: &[u8]) -> crate::runtime::io::ParseResult {
        match d.iter().position(|&b| b == b'\n') {
            Some(i) => crate::runtime::io::ParseResult::Consumed(i + 1),
            None => crate::runtime::io::ParseResult::NeedMore,
        }
    }

    fn at(base: u64, ms: u64) -> u64 {
        base + ms * 1_000_000
    }

    /// Deliver `data` as the first completion of a batch whose time is
    /// `time`.
    fn deliver_in_batch(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
        data: &[u8],
        time: u64,
    ) {
        el.driver.recv_batch.begin_at(time);
        deliver_direct(el, conn_index, data);
    }

    /// Read one line with `with_data` and return the bytes consumed and the
    /// connection's `recv_arrival` afterwards. Panics if the read does not
    /// resolve on its first poll.
    fn read_line(
        el: &mut AsyncEventLoop<NoopHandler>,
        ctx: ConnCtx,
    ) -> (usize, Option<crate::RecvArrival>) {
        let waker = noop_waker();
        let mut fut = std::pin::pin!(ctx.with_data(arrival_line));
        with_driver_state(el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            match fut.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(n) => (n, ctx.recv_arrival()),
                std::task::Poll::Pending => panic!("the line is not complete"),
            }
        })
    }

    fn times(a: Option<crate::RecvArrival>) -> Option<(u64, u64)> {
        a.map(|a| (a.first_ns(), a.last_ns()))
    }

    /// Lines delivered in separate batches report their own batch's time;
    /// lines delivered in one batch report the same time.
    #[test]
    fn arrival_times_follow_the_batch_that_delivered_each_line() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let base = crate::recv::arrival::monotonic_ns();

        deliver_in_batch(&mut el, conn_index, b"a\n", at(base, 1));
        let (n, a) = read_line(&mut el, ctx);
        assert_eq!((n, times(a)), (2, Some((at(base, 1), at(base, 1)))));

        deliver_in_batch(&mut el, conn_index, b"b\n", at(base, 2));
        let (n, a) = read_line(&mut el, ctx);
        assert_eq!((n, times(a)), (2, Some((at(base, 2), at(base, 2)))));

        // Two completions in one batch.
        deliver_in_batch(&mut el, conn_index, b"c\n", at(base, 3));
        deliver_direct(&mut el, conn_index, b"d\n");
        let (_, a) = read_line(&mut el, ctx);
        assert_eq!(times(a), Some((at(base, 3), at(base, 3))));
        let (_, a) = read_line(&mut el, ctx);
        assert_eq!(times(a), Some((at(base, 3), at(base, 3))));
    }

    /// A line that arrives over two batches takes its first byte's time from
    /// the first and its last byte's from the second, although the read
    /// polled in between.
    #[test]
    fn a_line_spanning_two_batches_reports_both_times() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let base = crate::recv::arrival::monotonic_ns();
        let waker = noop_waker();
        let mut fut = std::pin::pin!(ctx.with_data(arrival_line));

        deliver_in_batch(&mut el, conn_index, b"hel", at(base, 1));
        let first = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });
        assert!(first.is_pending(), "the line is not complete yet");

        deliver_in_batch(&mut el, conn_index, b"lo\n", at(base, 2));
        let (second, a) = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            (fut.as_mut().poll(&mut cx), ctx.recv_arrival())
        });
        assert!(matches!(second, std::task::Poll::Ready(6)));
        assert_eq!(times(a), Some((at(base, 1), at(base, 2))));
    }

    /// The second of two pipelined lines starts in the first line's batch.
    #[test]
    fn a_pipelined_line_reports_the_batch_of_its_own_first_byte() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let base = crate::recv::arrival::monotonic_ns();

        deliver_in_batch(&mut el, conn_index, b"a\nbb", at(base, 1));
        deliver_in_batch(&mut el, conn_index, b"b\n", at(base, 2));
        let (_, a) = read_line(&mut el, ctx);
        assert_eq!(times(a), Some((at(base, 1), at(base, 1))));
        let (n, a) = read_line(&mut el, ctx);
        assert_eq!(n, 4);
        assert_eq!(times(a), Some((at(base, 1), at(base, 2))));
    }

    /// A record trims before it adds. With 65 unread batches, the trim due
    /// at the next completion must use the counts from before that
    /// completion; counting its bytes as delivered but not yet buffered would
    /// drop the oldest unread entry.
    #[test]
    fn a_record_trims_before_it_adds_its_bytes() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let base = crate::recv::arrival::monotonic_ns();
        // 65 one-byte batches, recorded and appended as a receive completion
        // does.
        for i in 0..65u64 {
            el.driver.recv_batch.begin_at(at(base, i));
            el.driver.record_arrival(conn_index, 1);
            el.driver.accumulators.append(conn_index, b"x");
        }
        assert!(el.driver.arrival[conn_index as usize].trim_due());

        deliver_in_batch(&mut el, conn_index, b"\n", at(base, 100));
        let waker = noop_waker();
        let mut fut =
            std::pin::pin!(ctx.with_data(|_| crate::runtime::io::ParseResult::Consumed(1)));
        let a = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            assert!(fut.as_mut().poll(&mut cx).is_ready());
            ctx.recv_arrival()
        });
        assert_eq!(times(a), Some((at(base, 0), at(base, 0))));
    }

    /// A log whose bytes a non-reporting consumer took is trimmed by a
    /// record once it reaches the 1024-entry cap, instead of merging on
    /// every later record. 600 unread batches set the trim threshold past
    /// 512 entries; the threshold is capped at 1024.
    #[test]
    fn a_log_drained_without_readers_is_trimmed_at_the_cap() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let idx = conn_index as usize;
        let base = crate::recv::arrival::monotonic_ns();
        for i in 0..600u64 {
            el.driver.recv_batch.begin_at(at(base, i));
            el.driver.record_arrival(conn_index, 1);
            el.driver.accumulators.append(conn_index, b"x");
        }
        assert_eq!(el.driver.arrival[idx].len(), 600);
        // A `ConnStream` or forward takes them without reporting.
        el.driver.accumulators.consume(conn_index, 600);
        // Later batches go straight to a consumer that holds nothing.
        for i in 600..1024u64 {
            el.driver.recv_batch.begin_at(at(base, i));
            el.driver.record_arrival(conn_index, 1);
        }
        assert_eq!(el.driver.arrival[idx].len(), 1024);
        el.driver.recv_batch.begin_at(at(base, 1024));
        el.driver.record_arrival(conn_index, 1);
        assert_eq!(
            el.driver.arrival[idx].len(),
            1,
            "the record at the cap trims every consumed entry instead of merging"
        );
    }

    /// A `with_bytes` parser that reports more than it was shown is credited
    /// with the bytes the read removed, and the next read still finds its own
    /// batch.
    #[test]
    fn a_parser_claiming_more_than_it_was_shown_reports_what_was_removed() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let base = crate::recv::arrival::monotonic_ns();
        deliver_in_batch(&mut el, conn_index, b"ab\n", at(base, 1));
        let waker = noop_waker();
        let mut fut =
            std::pin::pin!(ctx.with_bytes(|_| crate::runtime::io::ParseResult::Consumed(100)));
        let a = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            assert!(fut.as_mut().poll(&mut cx).is_ready());
            ctx.recv_arrival()
        });
        assert_eq!(times(a), Some((at(base, 1), at(base, 1))));
        deliver_in_batch(&mut el, conn_index, b"c\n", at(base, 2));
        let (_, a) = read_line(&mut el, ctx);
        assert_eq!(times(a), Some((at(base, 2), at(base, 2))));
    }

    /// A slot reused by a new connection starts with an empty log, and the
    /// old handle reads `None`, also after the new connection has read.
    #[test]
    fn a_reused_slot_starts_with_an_empty_arrival_log() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let old = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let base = crate::recv::arrival::monotonic_ns();
        // Leave an unread line behind.
        deliver_in_batch(&mut el, conn_index, b"a\nb\n", at(base, 1));
        let (_, a) = read_line(&mut el, old);
        assert!(a.is_some());

        el.driver.close_connection(conn_index);
        let ud = UserData::encode(OpTag::Close, conn_index, 0);
        el.test_dispatch_cqe(ud.raw(), 0, 0);
        assert!(el.driver.connections.get(conn_index).is_none());

        let reused = accept_connection(&mut el);
        assert_eq!(reused, conn_index, "precondition: the slot is reused");
        let new = ConnCtx::new(reused, el.driver.connections.generation(reused));
        assert_eq!(el.driver.arrival[reused as usize].delivered(), 0);
        assert_eq!(el.driver.arrival[reused as usize].len(), 0);
        with_driver_state(&mut el, || {
            assert!(new.recv_arrival().is_none());
            assert!(old.recv_arrival().is_none());
        });

        // Once the new connection has read, the old handle still reads None.
        deliver_in_batch(&mut el, reused, b"c\n", at(base, 2));
        let (_, a) = read_line(&mut el, new);
        assert_eq!(times(a), Some((at(base, 2), at(base, 2))));
        with_driver_state(&mut el, || {
            assert!(new.recv_arrival().is_some());
            assert!(old.recv_arrival().is_none());
        });
    }

    /// Each `drain_completions` begins a batch: a record after the second
    /// drain does not extend the first drain's entry or reuse its time.
    #[test]
    fn each_completion_drain_begins_a_batch() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let idx = conn_index as usize;
        el.drain_completions();
        el.driver.record_arrival(conn_index, 1);
        el.drain_completions();
        el.driver.record_arrival(conn_index, 1);
        assert_eq!(el.driver.arrival[idx].len(), 2);
    }

    /// A `try_with_data` that finds nothing buffered returns `None` and
    /// clears the previous call's times.
    #[test]
    fn try_with_data_on_an_empty_connection_clears_the_arrival() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        el.driver
            .recv_batch
            .begin_at(crate::recv::arrival::monotonic_ns());
        el.driver.record_arrival(conn_index, 2);
        el.driver.accumulators.append(conn_index, b"a\n");
        let (_, a) = read_line(&mut el, ctx);
        assert!(a.is_some());
        let r = with_driver_state(&mut el, || {
            ctx.try_with_data(|_| crate::runtime::io::ParseResult::Consumed(1))
        });
        assert!(r.is_none(), "nothing is buffered");
        assert!(with_driver_state(&mut el, || ctx.recv_arrival()).is_none());
    }

    /// A reader call that consumes nothing leaves `recv_arrival` at `None`.
    #[test]
    fn a_read_that_consumes_nothing_reports_none() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let base = crate::recv::arrival::monotonic_ns();
        el.driver.recv_batch.begin_at(at(base, 1));
        el.driver.record_arrival(conn_index, 4);
        el.driver.accumulators.append(conn_index, b"a\nbb");
        let (_, a) = read_line(&mut el, ctx);
        assert!(a.is_some());
        let r = with_driver_state(&mut el, || {
            ctx.try_with_data(|_| crate::runtime::io::ParseResult::NeedMore)
        });
        assert!(matches!(r, Some(crate::runtime::io::ParseResult::NeedMore)));
        assert!(with_driver_state(&mut el, || ctx.recv_arrival()).is_none());
    }

    // ── Connect tests ──────────────────────────────────────────────

    #[test]
    fn handle_connect_success_wakes_waiter() {
        let mut el = make_test_loop();

        // Allocate an outbound connection slot.
        let conn_index = el
            .driver
            .connections
            .allocate_outbound()
            .expect("no free slots");
        // As the connect's submit leaves a plaintext connection.
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .recv_direct = true;
        el.executor.connect_waiters[conn_index as usize] = true;

        // Simulate successful connect CQE (result == 0).
        let ud = UserData::encode(
            OpTag::Connect,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(ud.raw(), 0, 0);

        // Connect waiter should be cleared and result stored.
        assert!(
            !el.executor.connect_waiters[conn_index as usize],
            "connect waiter not cleared"
        );
        assert!(
            el.executor.io_results[conn_index as usize].is_some(),
            "connect result not stored"
        );
        // Connection should be established and open, with its hangup poll
        // armed.
        let conn = el.driver.connections.get(conn_index).unwrap();
        assert!(conn.established, "connection not marked established");
        assert!(
            matches!(conn.lifecycle, Lifecycle::Open),
            "connection not Open after connect"
        );
        assert!(conn.hangup_poll_armed, "no hangup poll after connect");
    }

    #[test]
    fn handle_connect_error_wakes_waiter_and_closes() {
        let mut el = make_test_loop();

        let conn_index = el
            .driver
            .connections
            .allocate_outbound()
            .expect("no free slots");
        el.executor.connect_waiters[conn_index as usize] = true;

        // Simulate ECONNREFUSED (errno 111).
        let ud = UserData::encode(
            OpTag::Connect,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(ud.raw(), -111, 0);

        // Connect waiter should be cleared with error result.
        assert!(
            !el.executor.connect_waiters[conn_index as usize],
            "connect waiter not cleared on error"
        );
        assert!(
            el.executor.io_results[conn_index as usize].is_some(),
            "connect error result not stored"
        );
        // Connection should be closing.
        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_none() || conn.unwrap().close_requested(),
            "connection not closed after connect error"
        );
    }

    // ── Timer tests ────────────────────────────────────────────────

    /// An expired timer is marked fired. `sleeps_push_no_sqe_and_fire_from_the_heap`
    /// checks that firing wakes the task.
    #[test]
    fn fire_expired_timers_marks_the_timer_fired() {
        let mut el = make_test_loop();
        let waker_id = 0u32; // conn_index 0 as waker
        let (slot, _) = el.executor.timer_pool.allocate(waker_id).unwrap();
        el.executor
            .timer_pool
            .set_relative(slot, std::time::Duration::ZERO);
        el.executor.fire_expired_timers();
        assert!(
            el.executor.timer_pool.is_fired(slot),
            "timer not marked as fired"
        );
    }

    /// The expired deadline of a released timer does not fire the slot's
    /// next occupant or wake the old task.
    #[test]
    fn a_released_timer_does_not_fire_its_slots_next_occupant() {
        let mut el = make_test_loop();
        let (slot, generation) = el.executor.timer_pool.allocate(0).unwrap();
        el.executor
            .timer_pool
            .set_relative(slot, std::time::Duration::ZERO);
        el.executor.timer_pool.release(slot);
        let (slot2, gen2) = el.executor.timer_pool.allocate(1).unwrap();
        assert_eq!(slot2, slot);
        assert_ne!(generation, gen2, "generation should have changed");
        el.executor
            .timer_pool
            .set_relative(slot2, std::time::Duration::from_secs(60));
        el.executor.fire_expired_timers();
        assert!(
            !el.executor.timer_pool.is_fired(slot2),
            "the released timer's deadline fired the next occupant"
        );
    }

    /// The wait is bounded by the earliest of the next tick, the earliest
    /// timer and the earliest handshake deadline, and is unbounded only with
    /// no tick and nothing pending.
    #[test]
    fn the_wait_bound_is_the_earliest_deadline() {
        use std::time::Duration;
        let mut cfg = test_config();
        cfg.tick_timeout_us = 0;
        let mut el = make_test_loop_with_config(cfg);
        assert_eq!(el.wait_bound(), None, "nothing pending bounds the wait");

        // A handshake deadline (the test config's 10 s handshake timeout).
        el.driver.handshake_deadlines.arm(0, 0, |_, _| true);
        let bound = el.wait_bound().expect("the handshake deadline bounds it");
        assert!(bound > Duration::from_secs(5) && bound <= Duration::from_secs(10));

        // An earlier timer.
        let (slot, _) = el.executor.timer_pool.allocate(0).unwrap();
        el.executor
            .timer_pool
            .set_relative(slot, Duration::from_millis(50));
        let bound = el.wait_bound().expect("the timer bounds it");
        assert!(bound <= Duration::from_millis(50), "{bound:?}");

        // A released timer no longer bounds it.
        el.executor.timer_pool.release(slot);
        let bound = el.wait_bound().expect("the handshake deadline bounds it");
        assert!(bound > Duration::from_secs(5), "{bound:?}");

        // A tick earlier than both.
        el.driver.next_tick = Some(Instant::now() + Duration::from_millis(1));
        let bound = el.wait_bound().expect("the tick bounds it");
        assert!(bound <= Duration::from_millis(1), "{bound:?}");

        // A passed deadline gives a zero bound.
        let (slot, _) = el.executor.timer_pool.allocate(0).unwrap();
        el.executor.timer_pool.set_relative(slot, Duration::ZERO);
        assert_eq!(el.wait_bound(), Some(Duration::ZERO));
    }

    /// With no tick, a pending sleep bounds the kernel wait: the timed wait
    /// returns at the deadline with no completion, and the sleep fires.
    #[test]
    fn a_timed_wait_ends_at_the_timer_deadline() {
        use crate::runtime::io::sleep;
        use std::task::{Context, Poll};
        use std::time::Duration;

        let mut cfg = test_config();
        cfg.tick_timeout_us = 0;
        let mut el = make_test_loop_with_config(cfg);
        el.driver.ring.flush().unwrap();
        el.drain_completions();
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let delay = Duration::from_millis(20);
        let start = Instant::now();
        let mut fut = Box::pin(sleep(delay));
        assert!(with_driver_state(&mut el, || fut.as_mut().poll(&mut cx)).is_pending());
        let mut waits = 0;
        loop {
            let bound = el.wait_bound().expect("the sleep bounds the wait");
            assert!(bound <= delay, "{bound:?}");
            el.driver
                .ring
                .submit_and_wait_timeout(1, bound)
                .expect("timed wait");
            waits += 1;
            el.drain_completions();
            el.executor.fire_expired_timers();
            if with_driver_state(&mut el, || fut.as_mut().poll(&mut cx)) == Poll::Ready(()) {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "the sleep never fired"
            );
        }
        let elapsed = start.elapsed();
        assert!(elapsed >= delay, "fired early: {elapsed:?}");
        assert!(
            elapsed < Duration::from_secs(1),
            "fired late: {elapsed:?} after {waits} waits"
        );
    }

    /// A tick that has passed publishes the load and sets the next tick one
    /// interval later; one that has not changes nothing.
    #[test]
    fn a_due_tick_moves_the_next_tick() {
        use std::time::Duration;
        let mut el = make_test_loop();
        let interval = el.driver.tick_interval.expect("the test config ticks");
        let future = Instant::now() + Duration::from_secs(60);
        el.driver.next_tick = Some(future);
        el.tick_if_due();
        assert_eq!(el.driver.next_tick, Some(future));
        let before = Instant::now();
        el.driver.next_tick = Some(before);
        el.tick_if_due();
        let next = el.driver.next_tick.expect("a next tick");
        assert!(next >= before + interval && next <= Instant::now() + interval);
    }

    // ── TLS send tests ─────────────────────────────────────────────

    #[test]
    fn handle_tls_send_complete_releases_pool_slot() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let data = b"ciphertext";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();
        let free_before = el.driver.send_copy_pool.free_count();

        // Simulate full TLS send completion (all bytes sent, try_advance returns None).
        let ud = UserData::encode(OpTag::TlsSend, conn_index, slot as u32);
        el.test_dispatch_cqe(ud.raw(), data.len() as i32, 0);

        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            free_before + 1,
            "pool slot not released after TLS send complete"
        );
    }

    #[test]
    fn handle_tls_send_error_closes_connection() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let data = b"ciphertext";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();

        // Simulate TLS send error (result < 0).
        let ud = UserData::encode(OpTag::TlsSend, conn_index, slot as u32);
        el.test_dispatch_cqe(ud.raw(), -104, 0);

        // Pool slot should be released.
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "pool slot not released after TLS send error"
        );
        // Connection should be closing once the socket is read.
        finish_abort_drain_empty(&mut el, conn_index);
        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_none() || conn.unwrap().close_requested(),
            "connection not closed after TLS send error"
        );
    }

    /// A `TlsSend` that fails during an outbound TLS handshake (the
    /// ClientHello's write meeting a reset) resolves the connect with the
    /// send's error and closes the connection (F23 in
    /// `docs/journal/2026-11-send-recv-paradigms-audit.md`). Without the
    /// wake, the close recycles the slot and the connect resolves
    /// `ConnectionAborted`.
    #[test]
    fn handle_tls_send_error_during_the_handshake_fails_the_connect_with_it() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let cs = el.driver.connections.get_mut(conn_index).unwrap();
        cs.established = false;
        cs.outbound = true;
        el.executor.connect_waiters[conn_index as usize] = true;

        let data = b"client hello";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();
        let ud = UserData::encode(OpTag::TlsSend, conn_index, slot as u32);
        el.test_dispatch_cqe(ud.raw(), -libc::ECONNRESET, 0);

        assert!(!el.executor.connect_waiters[conn_index as usize]);
        match el.executor.io_results[conn_index as usize].take() {
            Some(crate::runtime::IoResult::Connect(Err(e))) => {
                assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
            }
            _ => panic!("the connect waiter was not given the send error"),
        }
        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_none() || conn.unwrap().close_requested(),
            "the failed connect holds no slot"
        );
    }

    /// A `TlsSend` completion of zero bytes closes the connection, as a
    /// plaintext one does (#846). Continuing the queue would send the next
    /// record after a gap.
    #[test]
    fn handle_tls_send_zero_bytes_closes_connection() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let data = b"ciphertext";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();
        let ud = UserData::encode(OpTag::TlsSend, conn_index, slot as u32);
        el.test_dispatch_cqe(ud.raw(), 0, 0);

        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "the slot is released"
        );
        finish_abort_drain_empty(&mut el, conn_index);
        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_none() || conn.unwrap().close_requested(),
            "a zero-byte TLS send completion closes the connection"
        );
    }

    /// A completed `TlsSend` chunk counts in `bytes/sent`, as a plaintext
    /// send does (#846).
    #[test]
    fn handle_tls_send_counts_sent_bytes() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let data = b"ciphertext";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();
        let before = metrics::BYTES.value(metrics::bytes::SENT).unwrap_or(0);
        let ud = UserData::encode(OpTag::TlsSend, conn_index, slot as u32);
        el.test_dispatch_cqe(ud.raw(), data.len() as i32, 0);
        let after = metrics::BYTES.value(metrics::bytes::SENT).unwrap_or(0);
        assert!(
            after >= before + data.len() as u64,
            "bytes/sent rose by {} for a {}-byte chunk",
            after - before,
            data.len()
        );
    }

    /// End the reading a failed send started on `conn_index`, if one runs,
    /// with an empty socket (`-EAGAIN`): with nothing read, the connection
    /// closes.
    fn finish_abort_drain_empty(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) {
        if el.driver.abort_drain_pending(conn_index) {
            let (ud, _buf) = abort_drain_receive(el, conn_index);
            el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        }
    }

    /// The `MSG_DONTWAIT` receive a failed send armed to read the socket
    /// (`begin_abort_drain`): its user_data and buffer. Panics if the last
    /// SQE the ring took is not one on `conn_index`.
    fn abort_drain_receive(
        el: &AsyncEventLoop<NoopHandler>,
        conn_index: u32,
    ) -> (UserData, *mut u8) {
        let sqe = el.driver.ring.last_pushed.expect("an SQE was pushed");
        let ud = UserData(sqe.user_data);
        assert_eq!(ud.tag(), Some(OpTag::RecvDirect), "{:?}", sqe.op);
        assert_eq!(ud.conn_index(), conn_index);
        match sqe.op {
            crate::backend::uring::sqe::Op::Recv {
                buf,
                flags,
                poll_first,
                ..
            } => {
                assert_eq!(flags, libc::MSG_DONTWAIT, "the receive does not wait");
                assert!(!poll_first);
                (ud, buf)
            }
            op => panic!("a direct receive is a Recv, not {op:?}"),
        }
    }

    /// What every failed send leaves for the reader: the read half records
    /// the failure, the reader parked on `with_data_result` is handed the
    /// send's error, and the connection is closing. The receive that reads
    /// the socket first is completed here with `-EAGAIN`, an empty socket.
    fn assert_send_error_aborted(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
        generation: u32,
        errno: i32,
    ) {
        let (ud, _buf) = abort_drain_receive(el, conn_index);
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        let cs = el
            .driver
            .connections
            .get(conn_index)
            .expect("the slot stays occupied until the Close commits");
        assert!(cs.close_requested(), "the connection is closing");
        assert_eq!(
            cs.read,
            crate::connection::ReadHalf::Error,
            "the read half records the failure"
        );
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed the send's error");
        assert_eq!(err.raw_os_error(), Some(errno), "the send's own errno");
    }

    /// A plaintext send that fails ends the connection and tells the reader
    /// why. Left open, the connection reported a peer reset as a clean close
    /// whenever the send, not the parked receive, took the socket's error
    /// (connection-close audit F13).
    #[test]
    fn a_plaintext_send_error_aborts_the_connection() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"reply")
            .unwrap();
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );

        el.test_dispatch_cqe(ud.raw(), -libc::ECONNRESET, 0);

        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "the error path returns the slot"
        );
        assert_send_error_aborted(&mut el, conn_index, generation, libc::ECONNRESET);
    }

    #[test]
    fn a_zero_copy_send_error_aborts_the_connection() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _ptr) = el
            .driver
            .send_slab
            .allocate(conn_index, generation, &iovecs, u16::MAX, guards, 0, 100)
            .unwrap();
        let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);

        el.test_dispatch_cqe(ud.raw(), -libc::EPIPE, 0);

        assert!(
            !el.driver.send_slab.in_use(slab_idx),
            "the error path returns the slab entry"
        );
        assert_send_error_aborted(&mut el, conn_index, generation, libc::EPIPE);
    }

    /// Two plaintext slots coalesced into one `sendmsg`: its failure ends the
    /// connection as a TLS run's does.
    #[test]
    fn a_plaintext_run_send_error_aborts_the_connection() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(8, 64)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let plain_send = |el: &mut AsyncEventLoop<NoopHandler>, data: &[u8]| {
            let (slot, ptr, len) = el
                .driver
                .send_copy_pool
                .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
                .unwrap();
            let ud = UserData::encode(
                OpTag::Send,
                conn_index,
                UserData::send_payload(slot, generation),
            );
            crate::handler::BuiltSend {
                entry: crate::backend::uring::sqe::Sqe::stream_send(conn_index, ptr, len, ud.raw()),
                pool_slot: slot,
                slab_idx: u16::MAX,
            }
        };
        let first = plain_send(&mut el, b"part one");
        let second = plain_send(&mut el, b"part two");
        {
            let mut ctx = el.driver.make_ctx();
            ctx.queue_built_sends(conn_index, vec![first, second]);
        }
        let pushed = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        assert_eq!(
            pushed.tag(),
            Some(OpTag::SendMsgCoalesced),
            "both slots went out as one run"
        );
        let slab_idx = pushed.payload() as u16;

        el.test_dispatch_cqe(pushed.raw(), -libc::ECONNRESET, 0);

        assert!(
            !el.driver.send_slab.in_use(slab_idx),
            "the error path returns the run's entry"
        );
        assert_send_error_aborted(&mut el, conn_index, generation, libc::ECONNRESET);
    }

    /// A failed TLS chunk closed the connection before; the reader is now
    /// told why as well.
    #[test]
    fn a_tls_send_error_aborts_the_connection() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"ciphertext")
            .unwrap();
        let ud = UserData::encode(
            OpTag::TlsSend,
            conn_index,
            UserData::send_payload(slot, generation),
        );

        el.test_dispatch_cqe(ud.raw(), -libc::ECONNRESET, 0);

        assert_send_error_aborted(&mut el, conn_index, generation, libc::ECONNRESET);
    }

    /// A failed send's connection has its write half shut, so later sends
    /// fail, but its read half stays open, no error is recorded and no close
    /// is requested until the receive that reads the socket completes.
    fn assert_abort_draining(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) {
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
        assert!(cs.recv_direct_armed);
        assert!(el.driver.abort_drain_pending(conn_index));
        assert!(
            el.executor.recv_errors[conn_index as usize].is_none(),
            "the error waits for the receive"
        );
        el.driver.try_finalize_close(conn_index);
        assert!(
            !el.driver.send_queues[conn_index as usize].close_submitted,
            "the Close waits for the receive"
        );
    }

    /// A plaintext send error on `conn_index`, through `handle_send`.
    fn fail_a_plaintext_send(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32, errno: i32) {
        let generation = el.driver.connections.generation(conn_index);
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"reply")
            .unwrap();
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );
        el.test_dispatch_cqe(ud.raw(), -errno, 0);
    }

    /// Bytes the peer sent before it reset, still queued in the socket when
    /// a send fails, reach the reader before the send's error
    /// (send-recv paradigms audit F3).
    #[test]
    fn a_send_error_delivers_the_bytes_queued_in_the_socket_first() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        fail_a_plaintext_send(&mut el, conn_index, libc::ECONNRESET);
        assert_abort_draining(&mut el, conn_index);

        let (ud, buf) = abort_drain_receive(&el, conn_index);
        // SAFETY: the receive's buffer has room for `recv_direct_region` bytes.
        unsafe { std::ptr::copy_nonoverlapping(b"ping".as_ptr(), buf, 4) };
        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(ud.raw(), 4, 0);
        // Bytes are followed by another receive; `-EAGAIN` ends the reading.
        assert_abort_draining(&mut el, conn_index);
        let (ud, _buf) = abort_drain_receive(&el, conn_index);
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);

        assert_eq!(el.driver.accumulators.data(conn_index), b"ping");
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert_eq!(cs.read, ReadHalf::Error);
        assert!(!el.driver.abort_drain_pending(conn_index));
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed the send's error");
        assert_eq!(err.raw_os_error(), Some(libc::ECONNRESET));
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert!(
            !cs.close_requested(),
            "the connection stays open while the bytes are unread"
        );
        assert_eq!(cs.write, crate::connection::WriteHalf::Shutdown);
    }

    /// A receive that returns bytes is followed by another, with or without
    /// `SOCK_NONEMPTY` (a Unix-domain socket does not report it before Linux
    /// 6.17); the read half ends when one returns `-EAGAIN`.
    #[test]
    fn a_send_error_reads_the_socket_until_a_receive_finds_it_empty() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        fail_a_plaintext_send(&mut el, conn_index, libc::ECONNRESET);

        let (ud, buf) = abort_drain_receive(&el, conn_index);
        // SAFETY: as above.
        unsafe { std::ptr::copy_nonoverlapping(b"ab".as_ptr(), buf, 2) };
        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(ud.raw(), 2, 0);
        assert_abort_draining(&mut el, conn_index);

        let (ud, buf) = abort_drain_receive(&el, conn_index);
        // SAFETY: as above.
        unsafe { std::ptr::copy_nonoverlapping(b"cd".as_ptr(), buf, 2) };
        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(ud.raw(), 2, 0);
        assert_abort_draining(&mut el, conn_index);
        let (ud, _buf) = abort_drain_receive(&el, conn_index);
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);

        assert_eq!(el.driver.accumulators.data(conn_index), b"abcd");
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed the send's error");
        assert_eq!(err.raw_os_error(), Some(libc::ECONNRESET));
    }

    /// A receive in flight when the send fails is cancelled, since it may
    /// wait for bytes that never come. If it read before the cancel, its
    /// bytes reach the reader.
    #[test]
    fn a_send_error_cancels_the_receive_in_flight_and_keeps_its_bytes() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        assert!(!el.driver.arm_direct_recv_or_close(conn_index, None));
        let sqe = el.driver.ring.last_pushed.unwrap();
        let recv_ud = UserData(sqe.user_data);
        let buf = match sqe.op {
            crate::backend::uring::sqe::Op::Recv { buf, .. } => buf,
            op => panic!("{op:?}"),
        };

        fail_a_plaintext_send(&mut el, conn_index, libc::ECONNRESET);
        match el.driver.ring.last_pushed.unwrap().op {
            crate::backend::uring::sqe::Op::Cancel { target } => {
                assert_eq!(target, recv_ud.raw(), "the receive in flight is cancelled")
            }
            op => panic!("expected a cancel, not {op:?}"),
        }
        assert_abort_draining(&mut el, conn_index);

        // SAFETY: as above.
        unsafe { std::ptr::copy_nonoverlapping(b"ping".as_ptr(), buf, 4) };
        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(recv_ud.raw(), 4, 0);
        let (ud, _buf) = abort_drain_receive(&el, conn_index);
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);

        assert_eq!(el.driver.accumulators.data(conn_index), b"ping");
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed the send's error");
        assert_eq!(err.raw_os_error(), Some(libc::ECONNRESET));
    }

    /// A receive the cancel ended before it read is followed by one
    /// `MSG_DONTWAIT` receive, for bytes that arrived with the reset. A
    /// failure of that one ends the read half rather than arming another.
    #[test]
    fn a_cancelled_receive_is_followed_by_one_receive_that_does_not_wait() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        assert!(!el.driver.arm_direct_recv_or_close(conn_index, None));
        let recv_ud = UserData(el.driver.ring.last_pushed.unwrap().user_data);
        fail_a_plaintext_send(&mut el, conn_index, libc::EPIPE);

        el.test_dispatch_cqe(recv_ud.raw(), -libc::ECANCELED, 0);
        assert_abort_draining(&mut el, conn_index);
        let (ud, _buf) = abort_drain_receive(&el, conn_index);
        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(ud.raw(), -libc::ECANCELED, 0);

        assert!(el.driver.ring.last_pushed.is_none(), "no third receive");
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed the send's error");
        assert_eq!(err.raw_os_error(), Some(libc::EPIPE));
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .close_requested(),
            "with nothing read, the connection closes"
        );
    }

    /// A peer that is still sending fills every receive; the reading ends
    /// once `ABORT_DRAIN_BUDGET` bytes have been read, and the Close goes
    /// ahead.
    #[test]
    fn a_send_error_reads_at_most_the_budget() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .recv_accumulator_max(64 << 20)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        fail_a_plaintext_send(&mut el, conn_index, libc::EPIPE);

        let mut read = 0usize;
        let mut receives = 0usize;
        let mut largest = 0usize;
        while el.driver.abort_drain_pending(conn_index) {
            let (ud, buf) = abort_drain_receive(&el, conn_index);
            let len = match el.driver.ring.last_pushed.unwrap().op {
                crate::backend::uring::sqe::Op::Recv { len, .. } => len as usize,
                op => panic!("{op:?}"),
            };
            // SAFETY: the receive's buffer has room for `len` bytes.
            unsafe { std::ptr::write_bytes(buf, 0, len) };
            el.driver.ring.last_pushed = None;
            el.test_dispatch_cqe(ud.raw(), len as i32, 0);
            read += len;
            largest = largest.max(len);
            receives += 1;
            assert!(receives < 10_000, "the reading did not end");
        }

        let budget = crate::backend::uring::driver::ABORT_DRAIN_BUDGET;
        assert!(read >= budget, "read {read} of a {budget} budget");
        assert!(
            read < budget + largest,
            "read {read}: the receive that crossed the {budget} budget was not the last"
        );
        assert!(
            el.driver.ring.last_pushed.is_none(),
            "nothing more is armed"
        );
        assert_eq!(el.driver.accumulators.data(conn_index).len(), read);
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed the send's error");
        assert_eq!(err.raw_os_error(), Some(libc::EPIPE));
        assert!(
            !el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .close_requested(),
            "the connection stays open while the bytes are unread"
        );
    }

    /// Complete the abort drain's receives: `first`, the one in flight,
    /// returns `bytes`, and every later one `-EAGAIN`, an empty socket.
    fn finish_abort_drain_with(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
        first: (UserData, *mut u8),
        bytes: &[u8],
    ) {
        let (ud, buf) = first;
        // SAFETY: the receive's buffer has room for `recv_direct_region` bytes.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len()) };
        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(ud.raw(), bytes.len() as i32, 0);
        while el.driver.abort_drain_pending(conn_index) {
            let (ud, _buf) = abort_drain_receive(el, conn_index);
            el.driver.ring.last_pushed = None;
            el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        }
    }

    /// A close the task requests while the socket is read after a failed
    /// send is not lost: the connection closes when the reading ends,
    /// though the reading left bytes no task has read.
    #[test]
    fn a_close_during_the_abort_drain_goes_ahead_after_it() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        fail_a_plaintext_send(&mut el, conn_index, libc::ECONNRESET);
        assert_abort_draining(&mut el, conn_index);
        let first = abort_drain_receive(&el, conn_index);

        let ctx = ConnCtx::new(conn_index, generation);
        run_task(&mut el, async move { ctx.close() });
        assert!(
            el.driver.abort_drain_pending(conn_index),
            "the close waits for the reading"
        );
        finish_abort_drain_with(&mut el, conn_index, first, b"ping");

        assert_eq!(el.driver.accumulators.data(conn_index), b"ping");
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .close_requested(),
            "the task's close goes ahead"
        );
    }

    /// A `shutdown_write` while the socket is read after a failed send
    /// changes nothing: the write half is already shut, and the connection
    /// stays open for its task when the reading leaves bytes unread.
    #[test]
    fn a_shutdown_write_during_the_abort_drain_keeps_the_connection_open() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        fail_a_plaintext_send(&mut el, conn_index, libc::ECONNRESET);
        assert_abort_draining(&mut el, conn_index);
        let first = abort_drain_receive(&el, conn_index);

        let ctx = ConnCtx::new(conn_index, generation);
        run_task(&mut el, async move { ctx.shutdown_write() });
        finish_abort_drain_with(&mut el, conn_index, first, b"ping");

        assert_eq!(el.driver.accumulators.data(conn_index), b"ping");
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert_eq!(cs.write, crate::connection::WriteHalf::Shutdown);
        assert!(!cs.close_requested(), "the bytes are unread");
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed the send's error");
        assert_eq!(err.raw_os_error(), Some(libc::ECONNRESET));
    }

    /// An abort during the reading ends it: the Close is committed, so a
    /// drain receive that completes afterwards is stale, arms nothing and
    /// records nothing over the abort's error.
    #[test]
    fn an_abort_during_the_reading_ends_it() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        fail_a_plaintext_send(&mut el, conn_index, libc::ECONNRESET);
        let (ud, _buf) = abort_drain_receive(&el, conn_index);

        el.driver.abort(conn_index);
        assert!(!el.driver.abort_drain_pending(conn_index));
        assert!(el.driver.abort_drains[conn_index as usize].is_none());
        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(ud.raw(), -libc::ECANCELED, 0);

        assert!(
            el.driver.ring.last_pushed.is_none(),
            "no receive follows the committed Close"
        );
        assert!(
            el.executor
                .take_recv_error(conn_index, generation)
                .is_none(),
            "the send's error is not recorded over the abort"
        );
    }

    /// A connection whose read half has finished has nothing queued to
    /// read: the send's error ends it at once, as before.
    #[test]
    fn a_send_error_after_the_peer_fin_aborts_at_once() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .note_eof(false);
        el.driver.ring.last_pushed = None;

        fail_a_plaintext_send(&mut el, conn_index, libc::EPIPE);

        assert!(el.driver.ring.last_pushed.is_none(), "nothing is armed");
        assert!(!el.driver.abort_drain_pending(conn_index));
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed the send's error");
        assert_eq!(err.raw_os_error(), Some(libc::EPIPE));
    }

    /// A send the close's lead cancelled is not a failure of the connection:
    /// the read half stays as the requested close left it, and no error is
    /// recorded for the reader.
    #[test]
    fn a_send_error_after_a_requested_close_does_not_mark_the_read_as_an_error() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"reply")
            .unwrap();
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );
        el.driver.close_connection(conn_index);

        el.test_dispatch_cqe(ud.raw(), -libc::ECANCELED, 0);

        let cs = el
            .driver
            .connections
            .get(conn_index)
            .expect("the slot stays occupied until the Close commits");
        assert_eq!(
            cs.read,
            crate::connection::ReadHalf::Open,
            "a requested close is not a read failure"
        );
        assert!(
            el.executor
                .take_recv_error(conn_index, generation)
                .is_none(),
            "nothing is recorded for the reader"
        );
    }

    #[test]
    fn handle_tls_send_eagain_arms_pollout() {
        // EAGAIN is ordinary socket backpressure: keep the slot (the unsent
        // ciphertext) and arm POLLOUT — do NOT tear the connection down.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let data = b"ciphertext";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();

        let ud = UserData::encode(OpTag::TlsSend, conn_index, slot as u32);
        el.test_dispatch_cqe(ud.raw(), -(libc::EAGAIN), 0);

        assert!(
            el.driver.send_copy_pool.in_use(slot),
            "slot must stay alive across EAGAIN (unsent bytes)"
        );
        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_some() && !conn.unwrap().close_requested(),
            "EAGAIN must not close the connection"
        );
    }

    /// The last operation the loop pushed.
    fn last_pushed_op(el: &AsyncEventLoop<NoopHandler>) -> crate::backend::uring::sqe::Op {
        el.driver
            .ring
            .last_pushed
            .as_ref()
            .expect("an SQE was pushed")
            .op
    }

    /// A slab entry's plain `send`, tagged so its completion reaches the same
    /// handler, is what a `SendMsgZc`'s `-ENOMEM` must be followed by (#642).
    fn assert_plain_drain(el: &AsyncEventLoop<NoopHandler>, conn_index: u32) {
        assert!(
            matches!(
                last_pushed_op(el),
                crate::backend::uring::sqe::Op::Send { .. }
            ),
            "the entry must continue with a plain send"
        );
        let ud = UserData(
            el.driver
                .ring
                .last_pushed
                .as_ref()
                .expect("an SQE was pushed")
                .user_data,
        );
        assert_eq!(ud.tag(), Some(OpTag::SendMsgZcDrain));
        assert_eq!(ud.conn_index(), conn_index);
        assert_eq!(ud.payload(), 0, "the drain names the same slab entry");
    }

    /// The last SQE is the connection's `POLLOUT` poll, one shot or multishot.
    fn assert_waits_on_poll(el: &AsyncEventLoop<NoopHandler>, conn_index: u32, multi: bool) {
        match last_pushed_op(el) {
            crate::backend::uring::sqe::Op::PollAdd {
                mask, multi: armed, ..
            } => {
                assert_eq!(mask, libc::POLLOUT as u32);
                assert_eq!(armed, multi);
            }
            op => panic!("expected a POLLOUT poll, got {op:?}"),
        }
        let state = &el.driver.send_queues[conn_index as usize];
        assert!(state.waiting_send.is_some(), "the send must be waiting");
        assert!(state.in_flight, "nothing else may send meanwhile");
    }

    /// The `SendPollOut` CQE of `conn_index`.
    fn pollout_ud(el: &AsyncEventLoop<NoopHandler>, conn_index: u32) -> u64 {
        let generation = el.driver.connections.generation(conn_index);
        UserData::encode(OpTag::SendPollOut, conn_index, generation).raw()
    }

    /// A send of `data` in a pool slot, submitted on a new connection.
    fn stage_send(el: &mut AsyncEventLoop<NoopHandler>, data: &[u8]) -> (u32, u16, UserData) {
        let conn_index = accept_connection(el);
        let generation = el.driver.connections.generation(conn_index);
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let payload = UserData::send_payload(slot, generation);
        (
            conn_index,
            slot,
            UserData::encode(OpTag::Send, conn_index, payload),
        )
    }

    /// A coalesced copy send of two 4096-byte pool slots in slab entry 0,
    /// submitted on a new connection.
    fn stage_coalesced(el: &mut AsyncEventLoop<NoopHandler>) -> u32 {
        let conn_index = accept_connection(el);
        let data = [7u8; 4096];
        let mut iovecs = Vec::new();
        let mut slots = Vec::new();
        for _ in 0..2 {
            let (slot, ptr, len) = el
                .driver
                .send_copy_pool
                .copy_in(crate::buffer::send_copy::SlotOwner::NONE, &data)
                .unwrap();
            iovecs.push(libc::iovec {
                iov_base: ptr as *mut libc::c_void,
                iov_len: len as usize,
            });
            slots.push(slot);
        }
        let generation = el.driver.connections.generation(conn_index);
        let (idx, _) = el
            .driver
            .send_slab
            .allocate_coalesced(conn_index, generation, &iovecs, &slots, 8192, [])
            .unwrap();
        assert_eq!(idx, 0, "the send uses slab entry 0");
        el.driver.send_queues[conn_index as usize].in_flight = true;
        conn_index
    }

    #[test]
    fn coalesced_eagain_waits_for_room() {
        let mut el = make_test_loop();
        let conn_index = stage_coalesced(&mut el);

        let ud = UserData::encode(OpTag::SendMsgCoalesced, conn_index, 0);
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        assert_waits_on_poll(&el, conn_index, false);
        assert!(el.driver.send_slab.in_use(0), "the entry stays alive");

        let poll = pollout_ud(&el, conn_index);
        el.test_dispatch_cqe(poll, libc::POLLOUT as i32, 0);
        assert!(
            matches!(
                last_pushed_op(&el),
                crate::backend::uring::sqe::Op::SendMsg { .. }
            ),
            "the entry is resubmitted"
        );

        // A short result waits again, and is not resubmitted first.
        el.test_dispatch_cqe(ud.raw(), 4096, 0);
        assert_waits_on_poll(&el, conn_index, false);
        assert!(el.driver.send_slab.in_use(0));

        el.test_dispatch_cqe(poll, libc::POLLOUT as i32, 0);
        el.test_dispatch_cqe(ud.raw(), 4096, 0);
        assert!(!el.driver.send_slab.in_use(0), "fully sent: entry released");
    }

    #[test]
    fn a_failed_poll_fails_the_waiting_send() {
        let mut el = make_test_loop();
        let conn_index = stage_coalesced(&mut el);
        let ud = UserData::encode(OpTag::SendMsgCoalesced, conn_index, 0);
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        assert_waits_on_poll(&el, conn_index, false);

        let poll = pollout_ud(&el, conn_index);
        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(poll, -libc::EBADF, 0);
        assert!(!el.driver.send_slab.in_use(0), "the entry is released");
        // Nothing is resubmitted after an error: the only SQE is the receive
        // that reads the socket before the close (`begin_abort_drain`).
        abort_drain_receive(&el, conn_index);
        assert!(!el.driver.send_queues[conn_index as usize].in_flight);
    }

    /// The sequence on a peer that has half-closed: the one-shot poll reports
    /// `POLLRDHUP` and no `POLLOUT`, the multishot poll waits, and a `POLLOUT`
    /// that lands while the resubmit is in the kernel answers its `-EAGAIN`.
    #[test]
    fn a_half_closed_peer_waits_on_a_multishot_poll() {
        const F_MORE: u32 = 2; // IORING_CQE_F_MORE
        let rdhup = libc::POLLRDHUP as i32;
        let out = libc::POLLOUT as i32;
        let mut el = make_test_loop();
        let (conn_index, slot, ud) = stage_send(&mut el, &[7u8; 300]);
        let poll = pollout_ud(&el, conn_index);

        el.test_dispatch_cqe(ud.raw(), 100, 0);
        assert_waits_on_poll(&el, conn_index, false);

        el.test_dispatch_cqe(poll, rdhup, 0);
        assert_waits_on_poll(&el, conn_index, true);

        // The multishot poll's own report of the FIN changes nothing.
        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(poll, rdhup, F_MORE);
        assert!(el.driver.ring.last_pushed.is_none());

        el.test_dispatch_cqe(poll, rdhup | out, F_MORE);
        assert!(matches!(
            last_pushed_op(&el),
            crate::backend::uring::sqe::Op::Send { len: 200, .. }
        ));

        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(poll, rdhup | out, F_MORE);
        assert!(
            el.driver.ring.last_pushed.is_none(),
            "the send is in the kernel: a second one would reorder the stream"
        );
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        assert!(matches!(
            last_pushed_op(&el),
            crate::backend::uring::sqe::Op::Send { len: 200, .. }
        ));

        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        assert!(
            el.driver.ring.last_pushed.is_none(),
            "the multishot poll is still armed"
        );
        assert!(
            el.driver.send_queues[conn_index as usize]
                .waiting_send
                .is_some()
        );

        el.test_dispatch_cqe(poll, out, F_MORE);
        el.test_dispatch_cqe(ud.raw(), 200, 0);
        assert!(!el.driver.send_copy_pool.in_use(slot));
        assert!(!el.driver.send_queues[conn_index as usize].in_flight);
    }

    /// A `POLLOUT` followed by `-EAGAIN` moves to the multishot poll, because a
    /// one-shot poll would report the same `POLLOUT` and repeat the pair.
    #[test]
    fn eagain_after_pollout_does_not_repeat_the_poll() {
        let mut el = make_test_loop();
        let (conn_index, _slot, ud) = stage_send(&mut el, &[7u8; 100]);
        let poll = pollout_ud(&el, conn_index);

        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        assert_waits_on_poll(&el, conn_index, false);
        el.test_dispatch_cqe(poll, libc::POLLOUT as i32, 0);
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        assert_waits_on_poll(&el, conn_index, true);
    }

    /// A multishot poll that ends with the send still waiting is armed again,
    /// or the send would rest on the backstop alone.
    #[test]
    fn a_multishot_poll_that_ends_is_armed_again() {
        let mut el = make_test_loop();
        let (conn_index, _slot, ud) = stage_send(&mut el, &[7u8; 100]);
        let poll = pollout_ud(&el, conn_index);
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        el.test_dispatch_cqe(poll, libc::POLLRDHUP as i32, 0);
        assert_waits_on_poll(&el, conn_index, true);

        // No IORING_CQE_F_MORE.
        el.test_dispatch_cqe(poll, libc::POLLRDHUP as i32, 0);
        assert_waits_on_poll(&el, conn_index, false);
    }

    /// `POLLHUP` without `POLLOUT` on a multishot poll is a Unix peer's full
    /// shutdown. The resubmit reports `EPIPE` without waiting for the backstop.
    #[test]
    fn a_multishot_hangup_resubmits() {
        const F_MORE: u32 = 2; // IORING_CQE_F_MORE
        let mut el = make_test_loop();
        let (conn_index, _slot, ud) = stage_send(&mut el, &[7u8; 100]);
        let poll = pollout_ud(&el, conn_index);
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        el.test_dispatch_cqe(poll, libc::POLLRDHUP as i32, 0);
        el.test_dispatch_cqe(poll, (libc::POLLHUP | libc::POLLRDHUP) as i32, F_MORE);
        assert!(matches!(
            last_pushed_op(&el),
            crate::backend::uring::sqe::Op::Send { .. }
        ));
    }

    /// The `Close` of a connection with an armed poll cancels it first: a
    /// multishot poll keeps the socket open past the `Close` otherwise.
    #[test]
    fn close_cancels_an_armed_poll() {
        const F_MORE: u32 = 2; // IORING_CQE_F_MORE
        let mut el = make_test_loop();
        let (conn_index, slot, ud) = stage_send(&mut el, &[7u8; 100]);
        let poll = pollout_ud(&el, conn_index);
        el.test_dispatch_cqe(ud.raw(), 40, 0);
        el.test_dispatch_cqe(poll, libc::POLLRDHUP as i32, 0);
        el.test_dispatch_cqe(poll, libc::POLLOUT as i32, F_MORE);
        el.driver.close_connection(conn_index);
        assert!(
            el.driver.ring.pushed_cancels.is_empty(),
            "a send is in flight"
        );

        // The send's CQE registers the close; the end-of-iteration drain
        // commits it, cancelling the poll first.
        el.test_dispatch_cqe(ud.raw(), 60, 0);
        assert!(!el.driver.send_copy_pool.in_use(slot));
        el.finalize_pending_closes();
        assert_eq!(el.driver.ring.pushed_cancels, vec![poll]);
        assert_eq!(
            el.driver.send_queues[conn_index as usize].send_poll,
            SendPoll::None
        );

        // The cancelled poll's CQE finds nothing to do.
        el.test_dispatch_cqe(poll, -libc::ECANCELED, 0);
    }

    /// With no room for the cancel, the close stays committed and the retry
    /// submits both. Nothing re-drives a close left uncommitted on an idle
    /// connection.
    #[test]
    fn a_failed_cancel_keeps_the_close_committed() {
        let mut el = make_test_loop();
        let (conn_index, _slot, ud) = stage_send(&mut el, &[7u8; 100]);
        let poll = pollout_ud(&el, conn_index);
        el.test_dispatch_cqe(ud.raw(), 40, 0);
        el.test_dispatch_cqe(poll, libc::POLLOUT as i32, 0);
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        assert_waits_on_poll(&el, conn_index, true);
        el.test_dispatch_cqe(poll, libc::POLLOUT as i32, 2);
        el.test_dispatch_cqe(ud.raw(), 60, 0);

        el.driver.close_connection(conn_index);
        el.driver.ring.force_push_failures(1);
        for c in std::mem::take(&mut el.driver.pending_finalize_closes) {
            el.driver.try_finalize_close(c);
        }
        assert!(el.driver.send_queues[conn_index as usize].close_submitted);
        assert_eq!(el.driver.pending_close_retries, vec![(conn_index, 0)]);
        assert!(el.driver.ring.pushed_cancels.is_empty());

        el.driver.tick_count = 4;
        el.drain_close_retries();
        assert!(el.driver.pending_close_retries.is_empty());
        assert_eq!(el.driver.ring.pushed_cancels, vec![poll]);
    }

    /// `-EAGAIN` on a send's first issue, after an earlier send's resubmit on a
    /// `POLLOUT`, is an ordinary full socket and takes the one-shot poll.
    #[test]
    fn a_finished_send_leaves_no_wait_state() {
        let mut el = make_test_loop();
        let (conn_index, slot, ud) = stage_send(&mut el, &[7u8; 100]);
        let poll = pollout_ud(&el, conn_index);
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        el.test_dispatch_cqe(poll, libc::POLLOUT as i32, 0);
        el.test_dispatch_cqe(ud.raw(), 100, 0);
        assert!(!el.driver.send_copy_pool.in_use(slot));

        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, &[7u8; 100])
            .unwrap();
        let generation = el.driver.connections.generation(conn_index);
        let payload = UserData::send_payload(slot, generation);
        let next = UserData::encode(OpTag::Send, conn_index, payload);
        el.driver.send_queues[conn_index as usize].in_flight = true;
        el.test_dispatch_cqe(next.raw(), -libc::EAGAIN, 0);
        assert_waits_on_poll(&el, conn_index, false);
    }

    /// A forced close leaves a waiting send to the cancel of its poll. That
    /// CQE fails the send through its own completion path.
    #[test]
    fn a_forced_close_fails_the_waiting_send() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (id, slot) = bounded_slot(&mut el, conn_index, generation, b"blocked", 7);
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let payload = UserData::send_payload(slot, generation);
        let ud = UserData::encode(OpTag::Send, conn_index, payload);
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);

        el.driver.close_connection(conn_index);
        el.driver.force_finalize_close(conn_index);
        assert_eq!(el.driver.ring.pushed_cancels.len(), 1);

        let poll = UserData::encode(OpTag::SendPollOut, conn_index, generation);
        el.test_dispatch_cqe(poll.raw(), -libc::ECANCELED, 0);
        let err = el
            .executor
            .take_send_result(id)
            .expect("the send must settle")
            .expect_err("the send never finished");
        assert_eq!(err.raw_os_error(), Some(libc::ECANCELED));
        assert!(!el.driver.send_copy_pool.in_use(slot));
    }

    /// A poll's CQE can land after the `Close` CQE, which releases the slot.
    /// The `Close` handles the send, so the poll's mismatched generation
    /// cannot leak it.
    #[test]
    fn the_close_cqe_fails_a_send_still_waiting() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (id, slot) = bounded_slot(&mut el, conn_index, generation, b"blocked", 7);
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let payload = UserData::send_payload(slot, generation);
        let ud = UserData::encode(OpTag::Send, conn_index, payload);
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        el.driver.close_connection(conn_index);
        el.driver.force_finalize_close(conn_index);

        let close = UserData::encode(OpTag::Close, conn_index, 0);
        el.test_dispatch_cqe(close.raw(), 0, 0);
        assert!(!el.driver.send_copy_pool.in_use(slot));
        assert!(
            el.executor.take_send_result(id).is_some_and(|r| r.is_err()),
            "the send must settle with an error"
        );

        let poll = UserData::encode(OpTag::SendPollOut, conn_index, generation);
        el.test_dispatch_cqe(poll.raw(), -libc::ECANCELED, 0);
    }

    /// The backstop resubmits a waiting send and keeps the connection on its
    /// list, and takes it off when nothing waits.
    #[test]
    fn the_backstop_resubmits_a_waiting_send() {
        let mut el = make_test_loop();
        let (conn_index, _slot, ud) = stage_send(&mut el, &[7u8; 100]);
        el.test_dispatch_cqe(ud.raw(), 40, 0);
        assert_eq!(el.driver.send_backstop_list.len(), 1);

        el.handle_send_backstop();
        assert!(matches!(
            last_pushed_op(&el),
            crate::backend::uring::sqe::Op::Send { len: 60, .. }
        ));
        assert_eq!(el.driver.send_backstop_list.len(), 1);
        assert!(
            el.driver.send_queues[conn_index as usize]
                .waiting_send
                .is_none()
        );

        // `-EAGAIN`: the one-shot poll is still armed, so no second one.
        el.driver.ring.last_pushed = None;
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        assert!(el.driver.ring.last_pushed.is_none());
        assert_eq!(el.driver.send_backstop_list.len(), 1);

        el.handle_send_backstop();
        el.test_dispatch_cqe(ud.raw(), 60, 0);
        el.handle_send_backstop();
        assert!(el.driver.send_backstop_list.is_empty());
        assert!(!el.driver.send_queues[conn_index as usize].on_send_backstop);
    }

    /// A waiting send arms the backstop one interval ahead, that deadline
    /// bounds the wait, and once it passes the backstop runs and the next
    /// iteration arms it again while the send still waits.
    #[test]
    fn the_backstop_deadline_bounds_the_wait_and_runs_when_due() {
        let mut el = make_test_loop();
        let (conn_index, _slot, ud) = stage_send(&mut el, &[7u8; 100]);
        el.test_dispatch_cqe(ud.raw(), 40, 0);
        assert!(el.driver.send_backstop_at.is_none());
        let before = Instant::now();
        el.arm_send_backstop();
        let at = el.driver.send_backstop_at.expect("a waiting send arms it");
        assert!(at >= before + super::super::driver::SEND_BACKSTOP_INTERVAL);
        assert_eq!(el.driver.next_deadline(), Some(at));

        // Not due: nothing runs.
        el.driver.ring.last_pushed = None;
        el.run_send_backstop_if_due();
        assert!(el.driver.ring.last_pushed.is_none());
        assert_eq!(el.driver.send_backstop_at, Some(at));

        // Due: the waiting send is resubmitted.
        el.driver.send_backstop_at = Some(Instant::now());
        el.run_send_backstop_if_due();
        assert!(el.driver.send_backstop_at.is_none());
        assert!(matches!(
            last_pushed_op(&el),
            crate::backend::uring::sqe::Op::Send { len: 60, .. }
        ));
        assert!(
            el.driver.send_queues[conn_index as usize]
                .waiting_send
                .is_none()
        );
        el.arm_send_backstop();
        assert!(el.driver.send_backstop_at.is_some(), "still on the list");

        // Once nothing waits the list empties and nothing is armed.
        el.test_dispatch_cqe(ud.raw(), 60, 0);
        el.driver.send_backstop_at = Some(Instant::now());
        el.run_send_backstop_if_due();
        assert!(el.driver.send_backstop_list.is_empty());
        el.arm_send_backstop();
        assert!(el.driver.send_backstop_at.is_none());
    }

    /// A poll the SQ had no room for is armed by the next drain, with no limit
    /// on the wait. An entry whose wait ended without it is dropped.
    #[test]
    fn a_pending_poll_is_armed_or_dropped() {
        let mut el = make_test_loop();
        let (conn_index, _slot, ud) = stage_send(&mut el, &[7u8; 100]);
        let generation = el.driver.connections.generation(conn_index);
        let state = &mut el.driver.send_queues[conn_index as usize];
        state.waiting_send = Some(ud.raw());
        state.send_poll = SendPoll::Pending;
        el.driver
            .pending_send_pollout_retries
            .push((conn_index, generation, true));
        el.drain_send_pollout_retries();
        assert_waits_on_poll(&el, conn_index, true);
        assert_eq!(
            el.driver.send_queues[conn_index as usize].send_poll,
            SendPoll::Multi
        );

        let state = &mut el.driver.send_queues[conn_index as usize];
        state.waiting_send = None;
        state.send_poll = SendPoll::Pending;
        el.driver.ring.last_pushed = None;
        el.driver
            .pending_send_pollout_retries
            .push((conn_index, generation, false));
        el.drain_send_pollout_retries();
        assert!(el.driver.ring.last_pushed.is_none());
        assert_eq!(
            el.driver.send_queues[conn_index as usize].send_poll,
            SendPoll::None
        );
    }

    /// After the Close is submitted, a zero-copy send that comes back
    /// `-EAGAIN` or `-ENOMEM` is not retried, and its awaiter is told
    /// `ECANCELED`, as the plain, coalesced and TLS handlers tell theirs.
    #[test]
    fn a_zc_send_refused_after_the_close_is_submitted_settles_cancelled() {
        for errno in [libc::EAGAIN, libc::ENOMEM] {
            let mut el = make_test_loop();
            let conn_index = accept_connection(&mut el);
            let generation = el.driver.connections.generation(conn_index);
            let data = Box::new([7u8; 100]);
            let iovecs = [
                libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0,
                },
                libc::iovec {
                    iov_base: data.as_ptr() as *mut _,
                    iov_len: 100,
                },
            ];
            let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
            let (slab_idx, _) = el
                .driver
                .send_slab
                .allocate(conn_index, generation, &iovecs, u16::MAX, guards, 0, 100)
                .unwrap();
            let id = el.executor.register_send(conn_index);
            el.driver.send_slab.set_send_id(slab_idx, id, 100);
            el.driver.send_queues[conn_index as usize].in_flight = true;

            // The close waits behind the in-flight send, and is then forced
            // past it (the close_notify deadline path), which submits the
            // Close.
            el.driver.close_connection(conn_index);
            el.driver.force_finalize_close(conn_index);
            assert!(el.driver.send_queues[conn_index as usize].close_submitted);

            let zc = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
            el.test_dispatch_cqe(zc.raw(), -errno, 0);
            el.drain_settled_sends();
            let err = el
                .executor
                .take_send_result(id)
                .expect("the send settled")
                .expect_err("the send was refused");
            assert_eq!(
                err.raw_os_error(),
                Some(libc::ECANCELED),
                "errno {errno}: {err}"
            );
            assert!(
                !el.driver.send_slab.in_use(slab_idx),
                "errno {errno}: the entry was released"
            );
        }
    }

    /// A zero-copy send that gets `-EAGAIN` waits for room and keeps the entry
    /// until every notification has landed.
    #[test]
    fn zc_eagain_waits_and_holds_for_its_notifications() {
        const F_MORE: u32 = 2; // IORING_CQE_F_MORE
        const F_NOTIF: u32 = 8; // IORING_CQE_F_NOTIF
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let data = Box::new([7u8; 100]);
        let iovecs = [
            libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            },
            libc::iovec {
                iov_base: data.as_ptr() as *mut _,
                iov_len: 100,
            },
        ];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _) = el
            .driver
            .send_slab
            .allocate(
                conn_index,
                el.driver.connections.generation(conn_index),
                &iovecs,
                u16::MAX,
                guards,
                0,
                100,
            )
            .unwrap();
        assert_eq!(slab_idx, 0);
        el.driver.send_queues[conn_index as usize].in_flight = true;

        // EAGAIN, with a notification to follow.
        let zc = UserData::encode(OpTag::SendMsgZc, conn_index, 0);
        el.test_dispatch_cqe(zc.raw(), -libc::EAGAIN, F_MORE);
        assert_waits_on_poll(&el, conn_index, false);

        // A short result waits too, and the rest stays zero-copy.
        let poll = pollout_ud(&el, conn_index);
        el.test_dispatch_cqe(poll, libc::POLLOUT as i32, 0);
        el.test_dispatch_cqe(zc.raw(), 40, 0);
        assert_waits_on_poll(&el, conn_index, false);
        el.test_dispatch_cqe(poll, libc::POLLOUT as i32, 0);
        assert!(matches!(
            last_pushed_op(&el),
            crate::backend::uring::sqe::Op::SendMsgZc { .. }
        ));
        assert!(el.driver.send_queues[conn_index as usize].in_flight);

        // The rest completes; the EAGAIN's notification is still owed.
        el.test_dispatch_cqe(zc.raw(), 60, 0);
        assert!(
            !el.driver.send_queues[conn_index as usize].in_flight,
            "the send is complete"
        );
        assert!(
            el.driver.send_slab.in_use(0),
            "the entry must wait for the owed notification"
        );
        el.test_dispatch_cqe(zc.raw(), 0, F_NOTIF);
        assert!(
            !el.driver.send_slab.in_use(0),
            "released after the notification"
        );
    }

    /// A zero-copy resubmit the ring keeps refusing stays on
    /// `pending_resubmit_retries` with its slab entry and its send, the connection
    /// open, until the ring takes it; the completion and notification of the
    /// pushed send then settle it and release the entry (#830). Before #830
    /// a third refusal failed the send and closed the connection.
    #[test]
    fn zc_retry_keeps_the_resubmit_until_the_ring_takes_it() {
        const F_MORE: u32 = 2; // IORING_CQE_F_MORE
        const F_NOTIF: u32 = 8; // IORING_CQE_F_NOTIF
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let data = Box::new([7u8; 100]);
        let iovecs = [libc::iovec {
            iov_base: data.as_ptr() as *mut _,
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _) = el
            .driver
            .send_slab
            .allocate(conn_index, generation, &iovecs, u16::MAX, guards, 0, 100)
            .unwrap();
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let id = await_slab(&mut el, conn_index, slab_idx, 100);

        el.driver.push_zc_retry(conn_index, generation, slab_idx);
        el.driver.ring.force_push_failures(3);
        el.driver.ring.last_pushed = None;
        for retry in 1..=3 {
            el.drain_resubmit_retries();
            assert_eq!(
                el.driver.zc_retries(),
                vec![(conn_index, generation, slab_idx)],
                "retry {retry}: the entry stays"
            );
            assert!(el.driver.send_slab.in_use(slab_idx), "retry {retry}");
            assert!(el.driver.ring.last_pushed.is_none(), "retry {retry}");
            assert!(send_result(&mut el, id).is_none(), "retry {retry}");
            assert!(
                !el.driver
                    .connections
                    .get(conn_index)
                    .expect("the connection stays open")
                    .close_requested(),
                "retry {retry}: a refused push closes nothing"
            );
        }

        el.drain_resubmit_retries();
        assert!(el.driver.zc_retries().is_empty());
        let pushed = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        assert_eq!(pushed.tag(), Some(OpTag::SendMsgZc));
        assert_eq!(pushed.payload() as u16, slab_idx);
        el.test_dispatch_cqe(pushed.raw(), 100, F_MORE);
        el.test_dispatch_cqe(pushed.raw(), 0, F_NOTIF);
        assert_eq!(
            send_result(&mut el, id)
                .expect("the send completed")
                .expect("the send succeeded"),
            100
        );
        assert!(!el.driver.send_slab.in_use(slab_idx));
        assert!(!el.driver.send_queues[conn_index as usize].in_flight);
    }

    /// A zero-copy send that gets `-ENOMEM` (its pages do not fit under
    /// `RLIMIT_MEMLOCK`) sends the whole entry with plain `send`s, one iovec
    /// at a time, including a resubmission that waited on a full SQ, and
    /// keeps the entry until the notification lands (#642).
    #[test]
    fn zc_enomem_sends_the_rest_of_the_entry_plain() {
        const F_MORE: u32 = 2; // IORING_CQE_F_MORE
        const F_NOTIF: u32 = 8; // IORING_CQE_F_NOTIF
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let data = Box::new([7u8; 300]);
        let iovecs: Vec<libc::iovec> = (0..3)
            .map(|i| libc::iovec {
                iov_base: data[i * 100..].as_ptr() as *mut _,
                iov_len: 100,
            })
            .collect();
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _) = el
            .driver
            .send_slab
            .allocate(conn_index, generation, &iovecs, u16::MAX, guards, 0, 300)
            .unwrap();
        assert_eq!(slab_idx, 0);
        el.driver.send_queues[conn_index as usize].in_flight = true;

        let zc = UserData::encode(OpTag::SendMsgZc, conn_index, 0);
        let drain = UserData::encode(OpTag::SendMsgZcDrain, conn_index, 0);
        el.test_dispatch_cqe(zc.raw(), -libc::ENOMEM, F_MORE);
        assert_plain_drain(&el, conn_index);
        assert_eq!(
            el.driver.send_slab.first_unsent(0),
            Some((data.as_ptr(), 100))
        );

        // The first iovec is sent: the rest waits, and goes out plain.
        el.test_dispatch_cqe(drain.raw(), 100, 0);
        assert_waits_on_poll(&el, conn_index, false);
        let poll = pollout_ud(&el, conn_index);
        el.test_dispatch_cqe(poll, libc::POLLOUT as i32, 0);
        assert_plain_drain(&el, conn_index);

        // A short write of the second; its resubmission is a plain send. A
        // retry parked by a full SQ, injected here, is a plain send as well.
        el.test_dispatch_cqe(drain.raw(), 50, 0);
        assert_waits_on_poll(&el, conn_index, false);
        el.test_dispatch_cqe(poll, libc::POLLOUT as i32, 0);
        assert_plain_drain(&el, conn_index);
        el.driver.ring.last_pushed = None;
        el.driver.push_zc_retry(conn_index, generation, slab_idx);
        el.drain_resubmit_retries();
        assert_plain_drain(&el, conn_index);
        assert_eq!(
            el.driver.send_slab.first_unsent(0),
            Some((data[150..].as_ptr(), 50))
        );

        // The rest of the second, then the third after its own wait.
        el.test_dispatch_cqe(drain.raw(), 50, 0);
        assert_waits_on_poll(&el, conn_index, false);
        el.test_dispatch_cqe(poll, libc::POLLOUT as i32, 0);
        el.test_dispatch_cqe(drain.raw(), 100, 0);
        assert!(
            !el.driver.send_queues[conn_index as usize].in_flight,
            "the send is complete"
        );
        assert!(
            el.driver.send_slab.in_use(0),
            "the entry must wait for the ENOMEM's notification"
        );
        el.test_dispatch_cqe(zc.raw(), 0, F_NOTIF);
        assert!(
            !el.driver.send_slab.in_use(0),
            "released after the notification"
        );
    }

    /// `-ENOMEM` from the plain drain is a send error: only a `SendMsgZc`'s
    /// `-ENOMEM` means its pages did not fit under `RLIMIT_MEMLOCK`.
    #[test]
    fn a_drain_enomem_fails_the_send() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let data = Box::new([7u8; 100]);
        let iovecs = [libc::iovec {
            iov_base: data.as_ptr() as *mut _,
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _) = el
            .driver
            .send_slab
            .allocate(conn_index, generation, &iovecs, u16::MAX, guards, 0, 100)
            .unwrap();
        el.driver.send_queues[conn_index as usize].in_flight = true;

        let zc = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
        el.test_dispatch_cqe(zc.raw(), -libc::ENOMEM, 0);
        assert_plain_drain(&el, conn_index);

        el.driver.ring.last_pushed = None;
        let drain = UserData::encode(OpTag::SendMsgZcDrain, conn_index, slab_idx as u32);
        el.test_dispatch_cqe(drain.raw(), -libc::ENOMEM, 0);
        // The only SQE is the receive that reads the socket before the
        // close (`begin_abort_drain`).
        abort_drain_receive(&el, conn_index);
        assert!(
            !el.driver.send_slab.in_use(slab_idx),
            "the entry is released"
        );
    }

    /// An entry parked on a retry list has no operation in flight, so no CQE
    /// will release it; shutdown must release it itself rather than wait out
    /// its bound.
    #[test]
    fn shutdown_releases_entries_parked_on_retry_lists() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let mut parked = Vec::new();
        for list in 0..2 {
            let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
            let (slab_idx, _) = el
                .driver
                .send_slab
                .allocate(conn_index, generation, &iovecs, u16::MAX, guards, 0, 100)
                .unwrap();
            let entry = (conn_index, generation, slab_idx);
            match list {
                0 => el.driver.push_coalesced_retry(entry.0, entry.1, entry.2),
                _ => el.driver.push_zc_retry(entry.0, entry.1, entry.2),
            }
            parked.push(slab_idx);
        }

        let start = std::time::Instant::now();
        el.driver.run_shutdown();
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "shutdown waited {:?} for parked entries",
            start.elapsed()
        );
        for slab_idx in parked {
            assert!(
                !el.driver.send_slab.in_use(slab_idx),
                "entry {slab_idx} not released"
            );
        }
    }

    /// A plain `Close` the ring refuses at exit is retried, as a refused
    /// cancel or a refused close of a connection holding slab entries
    /// already is; otherwise the connection never closes and exit waits out
    /// its whole 10 s bound for it.
    #[test]
    fn shutdown_retries_a_close_the_ring_refused() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        assert!(el.driver.connections.get(conn_index).is_some());

        // Step 2's first push is this connection's Close.
        el.driver.ring.force_push_failures(1);
        let start = std::time::Instant::now();
        el.driver.run_shutdown();
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "shutdown waited {:?} for a close the ring refused",
            start.elapsed()
        );
        assert_eq!(
            el.driver.connections.active_count(),
            0,
            "the refused close was retried and completed"
        );
    }

    #[test]
    fn handle_tls_send_stale_slot_ignored() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Allocate and immediately release a slot, then deliver a stale
        // TlsSend CQE for it (Close CQE processed earlier in the same batch).
        let data = b"ciphertext";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();
        el.driver.send_copy_pool.release(slot);
        let free_before = el.driver.send_copy_pool.free_count();

        let ud = UserData::encode(OpTag::TlsSend, conn_index, slot as u32);
        el.test_dispatch_cqe(ud.raw(), -104, 0);

        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            free_before,
            "stale CQE must not double-release the slot"
        );
        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_some() && !conn.unwrap().close_requested(),
            "stale TlsSend CQE must not close the connection"
        );
    }

    // ── UDP send completions ───────────────────────────────────────

    /// A test loop with one unconnected UDP socket.
    fn udp_loop() -> AsyncEventLoop<NoopHandler> {
        let mut cfg = test_config();
        cfg.udp_bind = vec!["127.0.0.1:0".parse().unwrap()];
        let el = make_test_loop_with_config(cfg);
        assert_eq!(el.driver.udp_sockets.len(), 1);
        el
    }

    /// A failed UDP send CQE returns the send's copy-pool slot and its socket
    /// send slot.
    #[test]
    fn handle_send_msg_udp_error_releases_pool_slot() {
        let mut el = udp_loop();

        let data = b"datagram";
        let free_before = el.driver.send_copy_pool.free_count();
        let (pool_slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();

        // Pop the send slot we'll "simulate" — so the CQE pushes it back cleanly
        // (mirrors the real submit path).
        let slot_idx = el.driver.udp_sockets[0].send_freelist.pop().unwrap();

        let payload = crate::backend::uring::driver::encode_udp_send_payload(slot_idx, pool_slot);
        let ud = UserData::encode(OpTag::SendMsgUdp, 0u32, payload);
        el.test_dispatch_cqe(ud.raw(), -libc::EIO, 0);

        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            free_before,
            "pool slot not released after a failed UDP send"
        );
        assert!(
            el.driver.udp_sockets[0].send_freelist.contains(&slot_idx),
            "send slot not returned to freelist after CQE"
        );
    }

    #[test]
    fn handle_send_msg_udp_wakes_send_ready_waiter() {
        let mut el = udp_loop();

        // Register a waiter as though a task had polled UdpSendHalf::send_ready.
        el.executor.udp_send_ready_waiters[0] = Some(42);

        let data = b"wake";
        let (pool_slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();
        let slot_idx = el.driver.udp_sockets[0].send_freelist.pop().unwrap();

        let payload = crate::backend::uring::driver::encode_udp_send_payload(slot_idx, pool_slot);
        let ud = UserData::encode(OpTag::SendMsgUdp, 0u32, payload);
        el.test_dispatch_cqe(ud.raw(), data.len() as i32, 0);

        assert!(
            el.executor.udp_send_ready_waiters[0].is_none(),
            "send_ready waiter not cleared after CQE"
        );
    }

    /// A UDP send that fails in its completion is reported by the socket's
    /// next `send_to`, which sends nothing, or by `take_error`. Only the
    /// first error since the last report is kept, and a report clears it.
    #[test]
    fn a_failed_udp_send_is_reported_by_the_next_send_to_or_take_error() {
        let mut el = udp_loop();
        let peer: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
        let free_slots = el.driver.udp_sockets[0].send_freelist.len();

        // Two sends in flight, both failing: the first error is kept.
        el.driver.udp_send_to(0, peer, b"datagram", None).unwrap();
        let first = last_udp_send(&el);
        el.driver.udp_send_to(0, peer, b"datagram", None).unwrap();
        let second = last_udp_send(&el);
        el.test_dispatch_cqe(first, -libc::EAFNOSUPPORT, 0);
        el.test_dispatch_cqe(second, -libc::EIO, 0);
        let err = el.driver.take_udp_send_error(0).expect("an error");
        assert_eq!(err.raw_os_error(), Some(libc::EAFNOSUPPORT));
        assert!(el.driver.take_udp_send_error(0).is_none(), "cleared");

        // The next `send_to` returns it and pushes nothing.
        el.driver.udp_send_to(0, peer, b"datagram", None).unwrap();
        let ud = last_udp_send(&el);
        el.test_dispatch_cqe(ud, -libc::EACCES, 0);
        el.driver.ring.last_pushed = None;
        match el.driver.udp_send_to(0, peer, b"datagram", None) {
            Err(crate::error::UdpSendError::Io(e)) => {
                assert_eq!(e.raw_os_error(), Some(libc::EACCES))
            }
            other => panic!("expected the stored error, got {other:?}"),
        }
        assert!(el.driver.ring.last_pushed.is_none(), "nothing was sent");
        assert_eq!(el.driver.udp_sockets[0].send_freelist.len(), free_slots);
        assert!(el.driver.take_udp_send_error(0).is_none(), "cleared");
        el.driver.udp_send_to(0, peer, b"datagram", None).unwrap();

        // A success stores nothing.
        let ud = last_udp_send(&el);
        el.test_dispatch_cqe(ud, 8, 0);
        assert!(el.driver.take_udp_send_error(0).is_none());
    }

    /// An `ECONNREFUSED` on a send to the connected peer that is sent again
    /// stores no error; the resend's failure does.
    #[test]
    fn a_udp_send_error_is_stored_only_for_the_final_attempt() {
        let (mut el, _) = udp_connected_loop();
        let peer = el.driver.udp_sockets[0].connected_peer.unwrap();
        el.driver.udp_send_to(0, peer, b"datagram", None).unwrap();
        let ud = last_udp_send(&el);
        el.test_dispatch_cqe(ud, -libc::ECONNREFUSED, 0);
        assert_eq!(el.driver.udp_sockets[0].send_error, None, "being resent");
        el.test_dispatch_cqe(ud, -libc::ECONNREFUSED, 0);
        assert_eq!(
            el.driver.udp_sockets[0].send_error,
            Some(libc::ECONNREFUSED)
        );
    }

    /// A payload longer than a UDP datagram can carry is refused with
    /// `EMSGSIZE` by `send_to`, even when it fits a send-pool slot.
    #[test]
    fn an_oversized_udp_datagram_is_refused_with_emsgsize() {
        let mut cfg = test_config();
        cfg.udp_bind = vec!["127.0.0.1:0".parse().unwrap()];
        cfg.send_copy_slot_size = 70_000;
        cfg.send_copy_count = 4;
        let mut el = make_test_loop_with_config(cfg);
        let peer: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
        el.driver.ring.last_pushed = None;
        match el.driver.udp_send_to(0, peer, &[0; 65_508], None) {
            Err(crate::error::UdpSendError::Io(e)) => {
                assert_eq!(e.raw_os_error(), Some(libc::EMSGSIZE))
            }
            other => panic!("expected EMSGSIZE, got {other:?}"),
        }
        assert!(el.driver.ring.last_pushed.is_none());
        el.driver.udp_send_to(0, peer, &[0; 65_507], None).unwrap();
    }

    // ── UDP at worker exit ─────────────────────────────────────────

    /// Exit waits for a UDP send in the kernel and returns its slots.
    #[test]
    fn shutdown_waits_for_an_in_flight_udp_send() {
        let mut el = udp_loop();
        let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let free_slots = el.driver.udp_sockets[0].send_freelist.len();
        let free_pool = el.driver.send_copy_pool.free_count();
        el.driver
            .udp_send_to(0, rx.local_addr().unwrap(), b"datagram", None)
            .unwrap();
        assert_eq!(el.driver.udp_sockets[0].sends_in_flight(), 1);

        el.driver.run_shutdown();
        assert_eq!(el.driver.udp_sockets[0].send_freelist.len(), free_slots);
        assert_eq!(el.driver.send_copy_pool.free_count(), free_pool);
    }

    /// Exit cancels each UDP socket's multishot receive and waits for its
    /// last completion, so the provided buffer ring is unregistered with no
    /// receive armed on it.
    #[test]
    fn shutdown_cancels_the_udp_multishot_receive() {
        let mut el = udp_loop();
        el.driver.ring.flush().unwrap();
        assert!(el.driver.udp_sockets[0].recv_armed);

        let start = std::time::Instant::now();
        el.driver.run_shutdown();
        assert!(
            !el.driver.udp_sockets[0].recv_armed,
            "the receive is still armed"
        );
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "shutdown waited {:?} for the receive",
            start.elapsed()
        );
    }

    /// A UDP resend the ring refused has nothing in the kernel: exit returns
    /// its slots at once instead of waiting for a completion.
    #[test]
    fn shutdown_releases_a_udp_resend_waiting_for_a_push() {
        let (mut el, _) = udp_connected_loop();
        let peer = el.driver.udp_sockets[0].connected_peer.unwrap();
        let free_slots = el.driver.udp_sockets[0].send_freelist.len();
        let free_pool = el.driver.send_copy_pool.free_count();
        el.driver.udp_send_to(0, peer, b"datagram", None).unwrap();
        let ud = last_udp_send(&el);
        // Take the send's own CQE out of the ring, then fail it as if it
        // had picked up an ICMP error, with the resend's push refused.
        el.driver.ring.flush().unwrap();
        let mut cqes = Vec::new();
        for _ in 0..100 {
            el.driver.ring.reap(&mut cqes);
            if cqes.iter().any(|(u, _, _)| *u == ud) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(cqes.iter().any(|(u, _, _)| *u == ud), "no send CQE");
        // The receive's completions (an ICMP error ends it) are handled as
        // the loop would, so its armed state stays true to the kernel's.
        for &(u, res, flags) in cqes.iter().filter(|(u, _, _)| *u != ud) {
            el.test_dispatch_cqe(u, res, flags);
        }
        el.driver.ring.force_push_failures(1);
        el.test_dispatch_cqe(ud, -libc::ECONNREFUSED, 0);
        assert_eq!(el.driver.udp_resend_retries.len(), 1);

        let start = std::time::Instant::now();
        el.driver.run_shutdown();
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "shutdown waited {:?} for a resend with nothing in the kernel",
            start.elapsed()
        );
        assert!(el.driver.udp_resend_retries.is_empty());
        assert_eq!(el.driver.udp_sockets[0].send_freelist.len(), free_slots);
        assert_eq!(el.driver.send_copy_pool.free_count(), free_pool);
    }

    /// `send_ready` waits for a copy-pool slot as well as a socket send slot,
    /// since `send_to` returns `PoolExhausted` without one, and a pool
    /// release wakes it.
    #[test]
    fn udp_send_ready_waits_for_a_copy_pool_slot() {
        let mut cfg = test_config();
        cfg.udp_bind = vec!["127.0.0.1:0".parse().unwrap()];
        let mut el = make_test_loop_with_config(cfg);
        assert!(!el.driver.udp_sockets[0].send_freelist.is_empty());
        let mut held = exhaust_send_pool(&mut el);

        let mut sock = crate::runtime::io::UdpSocket::new(0);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut fut = std::pin::pin!(sock.send_ready());
        let polled = with_driver_state(&mut el, || fut.as_mut().poll(&mut cx));
        assert!(polled.is_pending(), "no copy-pool slot is free");
        assert!(el.executor.udp_send_ready_waiters[0].is_some());

        el.release_pool_slot(held.pop().unwrap());
        el.wake_capacity_if_released();
        assert!(
            el.executor.udp_send_ready_waiters[0].is_none(),
            "a pool release wakes the waiter"
        );
        let polled = with_driver_state(&mut el, || fut.as_mut().poll(&mut cx));
        assert!(polled.is_ready(), "a pool slot is free");
    }

    /// `recv_ready` does not resolve on bytes a direct receive holds
    /// (`recv_direct_held`): a read cannot take them until it completes.
    #[test]
    fn recv_ready_ignores_bytes_a_direct_receive_holds() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .recv_direct_held = 5;
        let generation = el.driver.connections.generation(conn_index);
        let ctx = ConnCtx::new(conn_index, generation);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut fut = std::pin::pin!(ctx.recv_ready());
        let polled = with_driver_state(&mut el, || fut.as_mut().poll(&mut cx));
        assert!(polled.is_pending(), "held bytes are not readable");
    }

    #[test]
    fn udp_send_payload_roundtrip() {
        use crate::backend::uring::driver::{decode_udp_send_payload, encode_udp_send_payload};
        for slot_idx in [0u16, 1, 63, 255, u16::MAX] {
            for pool_slot in [0u16, 1, 511, 1023, u16::MAX] {
                let p = encode_udp_send_payload(slot_idx, pool_slot);
                assert_eq!(decode_udp_send_payload(p), (slot_idx, pool_slot));
            }
        }
    }

    // ── Partial send retry queue tests ─────────────────────────────

    #[test]
    fn handle_send_partial_queues_or_resubmits() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Allocate a pool slot with 10 bytes.
        let data = b"0123456789";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();

        // Mark send as in-flight.
        el.driver.send_queues[conn_index as usize].in_flight = true;

        // Simulate partial send: only 5 of 10 bytes sent.
        let ud = UserData::encode(OpTag::Send, conn_index, slot as u32);
        el.test_dispatch_cqe(ud.raw(), 5, 0);

        // The pool slot should still be in use (resubmitted or queued for retry).
        assert!(
            el.driver.send_copy_pool.in_use(slot),
            "pool slot released prematurely on partial send"
        );
    }

    #[test]
    fn handle_send_error_settles_the_awaited_send_with_the_error() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        el.driver.send_queues[conn_index as usize].in_flight = true;

        let data = b"hello";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();
        let id = await_slot(&mut el, conn_index, slot, data.len() as u32);

        // Simulate send error (ECONNRESET).
        let ud = UserData::encode(OpTag::Send, conn_index, slot as u32);
        el.test_dispatch_cqe(ud.raw(), -104, 0);

        assert_eq!(
            send_result(&mut el, id)
                .expect("send error result not stored")
                .expect_err("the send failed")
                .raw_os_error(),
            Some(libc::ECONNRESET)
        );
    }

    /// A zero-copy send that completes with 0 settles `WriteZero` and closes
    /// the connection, so the sends queued behind it do not go out after
    /// the unsent bytes (PL6), as `handle_send` does for a plain send.
    #[test]
    fn handle_send_msg_zc_result_zero_closes_the_connection() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _ptr) = el
            .driver
            .send_slab
            .allocate(
                conn_index,
                el.driver.connections.generation(conn_index),
                &iovecs,
                u16::MAX,
                guards,
                0,
                100,
            )
            .unwrap();
        let id = await_slab(&mut el, conn_index, slab_idx, 100);

        // The kernel sets IORING_CQE_F_MORE on every zero-copy main CQE.
        let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
        el.test_dispatch_cqe(ud.raw(), 0, 1 << 1);

        assert_eq!(
            send_result(&mut el, id)
                .expect("send result not stored")
                .expect_err("the send failed")
                .kind(),
            io::ErrorKind::WriteZero
        );
        finish_abort_drain_empty(&mut el, conn_index);
        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_none_or(|c| c.close_requested()),
            "a zero-byte zero-copy send completion closes the connection"
        );
        // The notification releases the entry.
        el.test_dispatch_cqe(ud.raw(), 0, 1 << 3);
        assert!(!el.driver.send_slab.in_use(slab_idx));
    }

    #[test]
    fn handle_send_msg_zc_error_settles_the_awaited_send() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _ptr) = el
            .driver
            .send_slab
            .allocate(
                conn_index,
                el.driver.connections.generation(conn_index),
                &iovecs,
                u16::MAX,
                guards,
                0,
                100,
            )
            .unwrap();
        let id = await_slab(&mut el, conn_index, slab_idx, 100);

        // Simulate ZC send error (ECONNRESET).
        let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
        el.test_dispatch_cqe(ud.raw(), -104, 0);

        assert_eq!(
            send_result(&mut el, id)
                .expect("send error result not stored")
                .expect_err("the send failed")
                .raw_os_error(),
            Some(libc::ECONNRESET)
        );
    }

    // ── DiskIoFuture Drop test ─────────────────────────────────────

    #[test]
    fn disk_io_future_drop_clears_waiter() {
        let mut el = make_test_loop();

        // Hold the key as a future's creation does.
        let seq = el.executor.begin_disk_io(0);
        assert!(el.executor.disk_io.contains(seq));

        // Set up thread-local so DiskIoFuture::drop can access executor.
        let driver_ptr = &mut el.driver as *mut Driver;
        let executor_ptr = &mut el.executor as *mut Executor;

        // Safety: NonNull::new_unchecked is safe because we have valid pointers
        // from &mut el.driver and &mut el.executor above.
        let mut driver_state = DriverState {
            driver: unsafe { NonNull::new_unchecked(driver_ptr) },
            executor: unsafe { NonNull::new_unchecked(executor_ptr) },
        };
        let guard = unsafe { set_driver_state_guarded(&mut driver_state) };

        // Create and immediately drop a DiskIoFuture.
        {
            let _fut = crate::runtime::io::DiskIoFuture::new(seq, false);
        }

        drop(guard);

        // The entry should be gone.
        assert!(
            !el.executor.disk_io.contains(seq),
            "the key's entry was not released on DiskIoFuture drop"
        );
    }

    // ── NOP error injection tests (real io_uring pipeline) ─────────
    //
    // These tests use IORING_NOP_INJECT_RESULT to send CQEs through
    // the full submit_and_wait → drain_completions → dispatch_cqe path.
    // Below Linux 6.10 `inject` queues the completion for `reap` instead.

    #[test]
    fn nop_inject_send_complete() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let data = b"hello";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();
        let free_before = el.driver.send_copy_pool.free_count();

        let ud = UserData::encode(OpTag::Send, conn_index, slot as u32);
        el.inject_and_dispatch(ud.raw(), data.len() as i32);

        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            free_before + 1,
            "pool slot not released via NOP inject path"
        );
    }

    #[test]
    fn nop_inject_send_error_releases_and_settles() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver.send_queues[conn_index as usize].in_flight = true;

        let data = b"hello";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();
        let id = await_slot(&mut el, conn_index, slot, data.len() as u32);

        // Inject ECONNRESET through real io_uring.
        let ud = UserData::encode(OpTag::Send, conn_index, slot as u32);
        el.inject_and_dispatch(ud.raw(), -104);

        // Pool slot released, waiter woken with error.
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "pool slot not released on injected send error"
        );
        assert_eq!(
            send_result(&mut el, id)
                .expect("send error result not stored")
                .expect_err("the send failed")
                .raw_os_error(),
            Some(libc::ECONNRESET)
        );
    }

    #[test]
    fn nop_inject_zc_send_error_no_slab_leak() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _ptr) = el
            .driver
            .send_slab
            .allocate(
                conn_index,
                el.driver.connections.generation(conn_index),
                &iovecs,
                u16::MAX,
                guards,
                0,
                100,
            )
            .unwrap();

        // Inject ZC send error through real pipeline.
        let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
        el.inject_and_dispatch(ud.raw(), -104);

        // Slab should be releasable (no notification expected on error).
        assert!(
            !el.driver.send_slab.in_use(slab_idx) || el.driver.send_slab.should_release(slab_idx),
            "slab entry leaked on injected ZC error"
        );
    }

    #[test]
    fn nop_inject_send_settles_the_awaited_send() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver.send_queues[conn_index as usize].in_flight = true;

        let data = b"hello";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();
        let id = await_slot(&mut el, conn_index, slot, data.len() as u32);

        let ud = UserData::encode(OpTag::Send, conn_index, slot as u32);
        el.inject_and_dispatch(ud.raw(), data.len() as i32);

        assert_eq!(
            send_result(&mut el, id)
                .expect("send result not stored")
                .expect("the send succeeded"),
            data.len() as u32
        );
    }

    #[test]
    fn nop_inject_zc_notif_releases_slab() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _ptr) = el
            .driver
            .send_slab
            .allocate(
                conn_index,
                el.driver.connections.generation(conn_index),
                &iovecs,
                u16::MAX,
                guards,
                0,
                100,
            )
            .unwrap();
        let free_before = el.driver.send_slab.free_count();

        // Set up as if operation CQE already processed.
        el.driver.send_slab.inc_pending_notifs(slab_idx);
        el.driver.send_slab.mark_awaiting_notifications(slab_idx);

        // Inject notification CQE (IORING_CQE_F_NOTIF = 8).
        let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
        // NOP inject only sets result, not flags. The notif flag is in CQE flags.
        // We can't inject CQE flags via NOP — use synthetic for this.
        // Fall back to test_dispatch_cqe for the notif path.
        el.test_dispatch_cqe(ud.raw(), 0, 8); // IORING_CQE_F_NOTIF

        assert_eq!(el.driver.send_slab.free_count(), free_before + 1);
    }

    #[test]
    fn nop_inject_zc_result_zero() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _ptr) = el
            .driver
            .send_slab
            .allocate(
                conn_index,
                el.driver.connections.generation(conn_index),
                &iovecs,
                u16::MAX,
                guards,
                0,
                100,
            )
            .unwrap();

        let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
        el.inject_and_dispatch(ud.raw(), 0);

        assert!(
            !el.driver.send_slab.in_use(slab_idx) || el.driver.send_slab.should_release(slab_idx),
        );
    }

    #[test]
    fn nop_inject_connect_success() {
        let mut el = make_test_loop();
        let conn_index = el
            .driver
            .connections
            .allocate_outbound()
            .expect("no free slots");
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .recv_direct = true;
        el.executor.connect_waiters[conn_index as usize] = true;

        let ud = UserData::encode(
            OpTag::Connect,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.inject_and_dispatch(ud.raw(), 0);

        assert!(!el.executor.connect_waiters[conn_index as usize]);
        assert!(el.executor.io_results[conn_index as usize].is_some());
        let conn = el.driver.connections.get(conn_index).unwrap();
        assert!(conn.established);
        assert!(matches!(conn.lifecycle, Lifecycle::Open));
    }

    #[test]
    fn nop_inject_connect_error() {
        let mut el = make_test_loop();
        let conn_index = el
            .driver
            .connections
            .allocate_outbound()
            .expect("no free slots");
        el.executor.connect_waiters[conn_index as usize] = true;

        let ud = UserData::encode(
            OpTag::Connect,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.inject_and_dispatch(ud.raw(), -111); // ECONNREFUSED

        assert!(!el.executor.connect_waiters[conn_index as usize]);
        assert!(el.executor.io_results[conn_index as usize].is_some());
    }

    #[test]
    fn nop_inject_tls_send_complete() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let data = b"ciphertext";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();
        let free_before = el.driver.send_copy_pool.free_count();

        let ud = UserData::encode(OpTag::TlsSend, conn_index, slot as u32);
        el.inject_and_dispatch(ud.raw(), data.len() as i32);

        assert_eq!(el.driver.send_copy_pool.free_count(), free_before + 1);
    }

    #[test]
    fn nop_inject_tls_send_error_closes() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let data = b"ciphertext";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();

        let ud = UserData::encode(OpTag::TlsSend, conn_index, slot as u32);
        el.inject_and_dispatch(ud.raw(), -104);

        assert!(!el.driver.send_copy_pool.in_use(slot));
        finish_abort_drain_empty(&mut el, conn_index);
        let conn = el.driver.connections.get(conn_index);
        assert!(conn.is_none() || conn.unwrap().close_requested());
    }

    #[test]
    fn nop_inject_close_releases_slot() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        el.driver.close_connection(conn_index);

        let ud = UserData::encode(OpTag::Close, conn_index, 0);
        el.inject_and_dispatch(ud.raw(), 0);

        assert!(el.driver.connections.get(conn_index).is_none());
    }

    // ── Batch interaction tests (multi-CQE in one drain) ───────────
    //
    // These test cross-CQE interactions where one handler's side effects
    // affect subsequent handlers in the same drain_completions() call.

    #[test]
    fn batch_send_error_then_recv_on_same_conn() {
        // A send error and recv EOF arrive in the same batch for the
        // same connection. Both handlers should process without panic.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver.send_queues[conn_index as usize].in_flight = true;

        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"data")
            .unwrap();
        let id = await_slot(&mut el, conn_index, slot, 4);

        let send_ud = UserData::encode(OpTag::Send, conn_index, slot as u32);
        assert!(!el.driver.arm_direct_recv_or_close(conn_index, None));
        let recv_slot = el
            .driver
            .connections
            .get(conn_index)
            .unwrap()
            .recv_direct_slot;
        let recv_ud = UserData::encode(OpTag::RecvDirect, conn_index, recv_slot);

        el.inject_batch_and_dispatch(&[
            (send_ud.raw(), -104), // send error
            (recv_ud.raw(), 0),    // recv EOF
        ]);

        // Both should have processed. Pool slot released, connection closing.
        assert!(!el.driver.send_copy_pool.in_use(slot));
        assert!(matches!(send_result(&mut el, id), Some(Err(_))));
        let conn = el.driver.connections.get(conn_index);
        assert!(conn.is_none() || conn.unwrap().close_requested());
    }

    #[test]
    fn batch_recv_eof_then_send_cqe() {
        // Recv EOF finishes the read half and requests no close, then the
        // in-flight send's CQE arrives in the same batch. The send handler
        // releases its slot on the open connection, and nothing is left for
        // the end-of-iteration drain.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        // A real socket behind the fixed file: the receive armed below stays
        // in the kernel instead of failing with `EBADF`, which would land as
        // a read error on the connection the injected EOF leaves open.
        let (_ours, _peer) = attach_socketpair(&mut el, conn_index);
        el.driver.send_queues[conn_index as usize].in_flight = true;

        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"data")
            .unwrap();

        // Recv EOF + stale send in the same batch.
        assert!(!el.driver.arm_direct_recv_or_close(conn_index, None));
        let recv_slot = el
            .driver
            .connections
            .get(conn_index)
            .unwrap()
            .recv_direct_slot;
        let recv_ud = UserData::encode(OpTag::RecvDirect, conn_index, recv_slot);
        let send_ud = UserData::encode(OpTag::Send, conn_index, slot as u32);

        el.inject_batch_and_dispatch(&[
            (recv_ud.raw(), 0), // EOF: the read half is finished
            (send_ud.raw(), 4), // the in-flight send completes (4 bytes = b"data")
        ]);

        assert!(!el.driver.send_copy_pool.in_use(slot));
        assert_half_open(&el, conn_index, false);
    }

    #[test]
    fn batch_two_sends_on_same_conn() {
        // Two send completions arrive in the same batch. The first should
        // release its pool slot and advance the queue. The second should
        // also release cleanly.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver.send_queues[conn_index as usize].in_flight = true;

        let (slot1, _p, _l) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"aaa")
            .unwrap();
        let (slot2, _p, _l) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"bbb")
            .unwrap();
        let free_before = el.driver.send_copy_pool.free_count();

        let ud1 = UserData::encode(OpTag::Send, conn_index, slot1 as u32);
        let ud2 = UserData::encode(OpTag::Send, conn_index, slot2 as u32);

        el.inject_batch_and_dispatch(&[(ud1.raw(), 3), (ud2.raw(), 3)]);

        // Both pool slots should be released.
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            free_before + 2,
            "both pool slots should be released"
        );
    }

    #[test]
    fn batch_multiple_connections_interleaved() {
        // CQEs for different connections arrive interleaved in one batch.
        let mut el = make_test_loop();
        let c1 = accept_connection(&mut el);
        let c2 = accept_connection(&mut el);
        el.driver.send_queues[c1 as usize].in_flight = true;
        el.driver.send_queues[c2 as usize].in_flight = true;

        let (s1, _p, _l) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"hello")
            .unwrap();
        let (s2, _p, _l) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"world")
            .unwrap();
        let id1 = await_slot(&mut el, c1, s1, 5);
        let id2 = await_slot(&mut el, c2, s2, 5);

        let ud1 = UserData::encode(OpTag::Send, c1, s1 as u32);
        let ud2 = UserData::encode(OpTag::Send, c2, s2 as u32);

        el.inject_batch_and_dispatch(&[
            (ud1.raw(), 5),    // c1 send complete
            (ud2.raw(), -104), // c2 send error
        ]);

        // c1 succeeded, c2 failed: each settled with its own result.
        assert_eq!(send_result(&mut el, id1).unwrap().unwrap(), 5);
        assert!(matches!(send_result(&mut el, id2), Some(Err(_))));
        // Both pool slots released.
        assert!(!el.driver.send_copy_pool.in_use(s1));
        assert!(!el.driver.send_copy_pool.in_use(s2));
    }

    // ── Retry drain tests ──────────────────────────────────────────
    //
    // Test the pending retry mechanism by manually populating the
    // retry queues and draining them.

    #[test]
    fn retry_drain_copy_send_releases_on_closed_connection() {
        // Queue a copy retry for a connection that has since been closed.
        // The retry drain should release the pool slot and skip.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let data = b"retry-data";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();
        let generation = el.driver.connections.generation(conn_index);

        // Queue the retry.
        el.driver
            .push_copy_retry(conn_index, generation, slot, OpTag::Send);

        // Close the connection before the retry fires.
        el.driver.close_connection(conn_index);
        // Simulate the Close CQE to fully release the slot.
        let close_ud = UserData::encode(OpTag::Close, conn_index, 0);
        el.inject_and_dispatch(close_ud.raw(), 0);

        // Now drain retries — the connection is gone.
        el.drain_resubmit_retries();

        // Retry queue should be empty.
        assert!(el.driver.copy_retries().is_empty());
        // Pool slot should be released (not leaked).
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "pool slot leaked on retry with closed connection"
        );
    }

    #[test]
    fn retry_drain_copy_send_with_reused_connection() {
        // Queue a copy retry, then close and reuse the connection slot.
        // The generation check should prevent resubmission to the new connection.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let old_generation = el.driver.connections.generation(conn_index);

        let data = b"retry-data";
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .unwrap();

        // Queue the retry with the old generation.
        el.driver
            .push_copy_retry(conn_index, old_generation, slot, OpTag::Send);

        // Close the connection.
        el.driver.close_connection(conn_index);
        let close_ud = UserData::encode(OpTag::Close, conn_index, 0);
        el.inject_and_dispatch(close_ud.raw(), 0);

        // Reuse the slot with a new connection.
        let new_conn_index = accept_connection(&mut el);
        assert_eq!(
            new_conn_index, conn_index,
            "expected slot reuse for generation test"
        );
        let new_generation = el.driver.connections.generation(conn_index);
        assert_ne!(old_generation, new_generation);

        // Drain retries — should detect generation mismatch.
        el.drain_resubmit_retries();

        // Pool slot should be released (not resubmitted to new connection).
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "pool slot should be released on generation mismatch"
        );
        // New connection should be unaffected.
        assert!(el.driver.connections.get(new_conn_index).is_some());
    }

    /// A parked copy retry whose connection was closed and its slot reused
    /// does not settle its send: teardown already resolved it
    /// `ConnectionAborted`, and an `ECANCELED` from the drain would override
    /// that on behalf of a connection that is gone (#381).
    #[test]
    fn retry_drain_does_not_settle_a_dead_occupants_send() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let old_generation = el.driver.connections.generation(conn_index);
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"retry-data")
            .unwrap();
        let id = await_slot(&mut el, conn_index, slot, 10);
        el.driver
            .push_copy_retry(conn_index, old_generation, slot, OpTag::Send);

        el.driver.close_connection(conn_index);
        let close_ud = UserData::encode(OpTag::Close, conn_index, 0);
        el.inject_and_dispatch(close_ud.raw(), 0);
        assert_eq!(accept_connection(&mut el), conn_index, "the slot is reused");

        el.drain_resubmit_retries();
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "the slot is released"
        );
        let err = send_result(&mut el, id)
            .expect("teardown resolved the send")
            .expect_err("it never went out");
        assert_eq!(
            err.kind(),
            io::ErrorKind::ConnectionAborted,
            "the drain overrode teardown's result: {err}"
        );
    }

    #[test]
    fn retry_drain_zc_send_releases_on_closed_connection() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _ptr) = el
            .driver
            .send_slab
            .allocate(
                conn_index,
                el.driver.connections.generation(conn_index),
                &iovecs,
                u16::MAX,
                guards,
                0,
                100,
            )
            .unwrap();

        // Simulate: operation CQE already incremented pending_notifs.
        el.driver.send_slab.inc_pending_notifs(slab_idx);

        // Queue the ZC retry.
        el.driver.push_zc_retry(conn_index, generation, slab_idx);

        // Close the connection.
        el.driver.close_connection(conn_index);
        let close_ud = UserData::encode(OpTag::Close, conn_index, 0);
        el.inject_and_dispatch(close_ud.raw(), 0);

        // Drain retries — connection is gone.
        el.drain_resubmit_retries();

        assert!(el.driver.zc_retries().is_empty());
        // Slab should be marked for release (awaiting_notifications set,
        // and pending_notifs is still 1 — will be released when the
        // notification CQE arrives).
        // The key assertion: no panic, no hang, retry was handled.
    }

    /// A key abandoned outside the executor (a future dropped with its
    /// connection's task) is queued, and `release_orphans` frees it and drops
    /// its result. Without the release the key and its result stay in the
    /// table for the life of the worker.
    #[test]
    fn a_key_abandoned_outside_the_executor_is_released() {
        let mut el = make_test_loop();
        let key = el.executor.begin_disk_io(0);
        // Its result has arrived and nothing will take it.
        el.executor.wake_disk_io(key, 0);

        // CURRENT_DRIVER is unset here, as during connection teardown.
        crate::fs::abandon_disk_io_key(key);
        assert!(
            el.executor.disk_io.contains(key),
            "the key is queued, not yet released"
        );

        crate::fs::release_orphans(&mut el.driver, &mut el.executor);
        assert!(!el.executor.disk_io.contains(key));
    }

    #[test]
    fn disk_op_ids_are_unique_per_op() {
        // An operation's user_data differs from that of the earlier
        // operation in the same slab slot, which a late cancel targets, and
        // the low 16 bits carry the slab index the CQE handler reads.
        use crate::handler::DiskIoKind;
        let mut el = make_test_loop();
        let mut ctx = el.driver.make_ctx();
        let k1 = ctx.disk_op_id(DiskIoKind::Fs, 3);
        let k2 = ctx.disk_op_id(DiskIoKind::Fs, 3);
        assert_ne!(k1, k2, "same slab index must map to distinct ids");
        assert_eq!(k1 & 0xFFFF, 3, "low 16 bits must carry the slab index");
        assert_eq!(k2 & 0xFFFF, 3);
    }

    /// An outbound slot whose Connect is in the kernel and a task waiting on
    /// the connect, with no timeout armed. The slot is used once first so its
    /// generation is not 0, the value a payload that carries no generation
    /// would match by accident.
    fn connecting_slot(el: &mut AsyncEventLoop<NoopHandler>) -> (u32, u32) {
        let first = el
            .driver
            .connections
            .allocate_outbound()
            .expect("no free slots");
        el.driver.connections.release(first);
        let conn_index = el
            .driver
            .connections
            .allocate_outbound()
            .expect("no free slots");
        assert_eq!(conn_index, first, "precondition: the slot is reused");
        let generation = el.driver.connections.generation(conn_index);
        assert_ne!(generation, 0);
        let cs = el.driver.connections.get_mut(conn_index).unwrap();
        cs.recv_direct = true;
        el.executor.connect_waiters[conn_index as usize] = true;
        (conn_index, generation)
    }

    /// The kind of the error `conn_index`'s connect resolved with, if it
    /// resolved with one.
    fn connect_error_kind(
        el: &AsyncEventLoop<NoopHandler>,
        conn_index: u32,
    ) -> Option<io::ErrorKind> {
        match &el.executor.io_results[conn_index as usize] {
            Some(crate::runtime::IoResult::Connect(Err(e))) => Some(e.kind()),
            _ => None,
        }
    }

    /// Arm `conn_index`'s connect timeout to expire `after` from now, as
    /// `arm_connect_timeout` does.
    fn arm_connect_deadline(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
        after: std::time::Duration,
    ) -> Instant {
        let deadline = Instant::now() + after;
        let cs = el.driver.connections.get_mut(conn_index).unwrap();
        cs.connect_deadline = Some(deadline);
        let generation = cs.generation;
        el.driver
            .connect_deadlines
            .arm(conn_index, generation, deadline, &el.driver.connections);
        deadline
    }

    /// A Connect CQE whose payload is not the slot's generation belongs to
    /// an earlier occupant and changes nothing: the connect in progress keeps
    /// its waiter, its state and its deadline, and nothing is cancelled.
    #[test]
    fn a_stale_connect_cqe_leaves_the_reused_slot_alone() {
        let mut el = make_test_loop();
        let (conn_index, generation) = connecting_slot(&mut el);
        let deadline =
            arm_connect_deadline(&mut el, conn_index, std::time::Duration::from_secs(60));
        let stale = UserData::encode(OpTag::Connect, conn_index, generation.wrapping_sub(1));
        for result in [0, -libc::ECANCELED, -libc::ECONNREFUSED] {
            el.test_dispatch_cqe(stale.raw(), result, 0);
            let conn = el
                .driver
                .connections
                .get(conn_index)
                .expect("a stale Connect CQE closed the occupant");
            assert!(
                matches!(conn.lifecycle, Lifecycle::Connecting),
                "result {result}: the occupant left Connecting"
            );
            assert_eq!(conn.connect_deadline, Some(deadline));
            assert!(el.executor.connect_waiters[conn_index as usize]);
            assert!(el.executor.io_results[conn_index as usize].is_none());
            assert!(el.driver.ring.pushed_cancels.is_empty());
        }
    }

    /// Mark `conn_index` as a Unix connect to `path`, as `start_connect_unix`
    /// leaves it.
    fn make_unix_connect(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32, path: &str) {
        let addr = crate::backend::UnixAddr::Path(std::path::PathBuf::from(path));
        make_unix_connect_to(el, conn_index, &addr);
    }

    /// Mark `conn_index` as a Unix connect to `addr` (a path or an abstract
    /// name), as `start_connect_unix` leaves it.
    fn make_unix_connect_to(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
        addr: &crate::backend::UnixAddr,
    ) {
        el.driver.connect_addr_lens[conn_index as usize] = addr
            .to_sockaddr(&mut el.driver.connect_addrs[conn_index as usize])
            .unwrap();
        el.driver.connections.get_mut(conn_index).unwrap().peer_addr = Some(addr.peer_addr());
    }

    /// A Unix connect with a timeout that a full backlog refuses with EAGAIN
    /// is not resolved: it is scheduled for a resubmit that bounds the
    /// worker's wait, and once due the drain pushes a Connect for the same
    /// slot and generation, with the address's length, for a path and for an
    /// abstract name. A second EAGAIN doubles the wait (L17.1).
    #[test]
    fn a_unix_connect_with_a_timeout_retries_eagain() {
        use crate::backend::UnixAddr;
        for addr in [
            UnixAddr::Path(std::path::PathBuf::from("/tmp/ringline-l17.sock")),
            UnixAddr::Abstract(b"ringline-l17\0abstract".to_vec()),
        ] {
            unix_connect_with_a_timeout_retries_eagain(&addr);
        }
    }

    fn unix_connect_with_a_timeout_retries_eagain(addr: &crate::backend::UnixAddr) {
        use crate::backend::uring::driver::PUSH_RETRY_BACKOFF_MIN;
        let mut el = make_test_loop();
        let (conn_index, generation) = connecting_slot(&mut el);
        make_unix_connect_to(&mut el, conn_index, addr);
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let expected_len = addr.to_sockaddr(&mut storage).unwrap();
        arm_connect_deadline(&mut el, conn_index, std::time::Duration::from_secs(60));
        let ud = UserData::encode(OpTag::Connect, conn_index, generation);

        let before = Instant::now();
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        assert!(el.executor.connect_waiters[conn_index as usize]);
        assert!(el.executor.io_results[conn_index as usize].is_none());
        let conn = el.driver.connections.get(conn_index).unwrap();
        assert!(matches!(conn.lifecycle, Lifecycle::Connecting));
        assert_eq!(el.driver.connect_retries.len(), 1);
        let due = el.driver.connect_retries[0].next_at.expect("scheduled");
        assert!(due >= before + PUSH_RETRY_BACKOFF_MIN);
        assert!(
            el.driver.next_deadline().is_some_and(|d| d <= due),
            "the retry bounds the wait"
        );

        // Not yet due: nothing is pushed.
        el.driver.ring.last_pushed = None;
        el.retry_connects(before);
        assert!(el.driver.ring.last_pushed.is_none());
        // Due: the Connect is resubmitted under the same user_data and
        // with the address's length.
        el.retry_connects(due);
        let pushed = el.driver.ring.last_pushed.expect("a Connect was pushed");
        assert_eq!(pushed.user_data, ud.raw());
        assert!(
            matches!(
                pushed.op,
                crate::backend::uring::sqe::Op::Connect { addrlen, .. } if addrlen == expected_len
            ),
            "{addr:?}: expected addrlen {expected_len}, got {:?}",
            pushed.op
        );
        assert!(el.driver.connect_retries[0].next_at.is_none());

        // A second EAGAIN waits twice as long.
        let again = Instant::now();
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        let due = el.driver.connect_retries[0].next_at.expect("scheduled");
        assert!(due >= again + 2 * PUSH_RETRY_BACKOFF_MIN);

        // Success resolves the connect and the entry is dropped.
        el.test_dispatch_cqe(ud.raw(), 0, 0);
        assert!(!el.executor.connect_waiters[conn_index as usize]);
        el.retry_connects(Instant::now());
        assert!(el.driver.connect_retries.is_empty());
    }

    /// Without a timeout, or on a TCP connect, EAGAIN resolves the connect
    /// with `WouldBlock` at once and schedules nothing.
    #[test]
    fn a_connect_eagain_resolves_would_block_without_a_timeout_or_on_tcp() {
        for (unix, timeout) in [(true, false), (false, true)] {
            let mut el = make_test_loop();
            let (conn_index, generation) = connecting_slot(&mut el);
            if unix {
                make_unix_connect(&mut el, conn_index, "/tmp/ringline-l17.sock");
            }
            if timeout {
                arm_connect_deadline(&mut el, conn_index, std::time::Duration::from_secs(60));
            }
            let ud = UserData::encode(OpTag::Connect, conn_index, generation);
            el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
            assert_eq!(
                connect_error_kind(&el, conn_index),
                Some(io::ErrorKind::WouldBlock),
                "unix={unix} timeout={timeout}"
            );
            assert!(el.driver.connect_retries.is_empty());
        }
    }

    /// A retrying Unix connect whose deadline passes is not resubmitted; the
    /// deadline check drops it from the retry list, cancels nothing and
    /// resolves it `TimedOut`. One whose `ConnectFuture` was dropped closes
    /// its connection.
    #[test]
    fn a_retrying_unix_connect_stops_at_its_deadline_or_when_abandoned() {
        let mut el = make_test_loop();
        let (conn_index, generation) = connecting_slot(&mut el);
        make_unix_connect(&mut el, conn_index, "/tmp/ringline-l17.sock");
        arm_connect_deadline(&mut el, conn_index, std::time::Duration::ZERO);
        let ud = UserData::encode(OpTag::Connect, conn_index, generation);
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        el.driver.ring.last_pushed = None;
        el.retry_connects(Instant::now() + std::time::Duration::from_secs(1));
        assert!(
            el.driver.ring.last_pushed.is_none(),
            "resubmitted past the deadline"
        );
        el.check_connect_deadlines();
        assert!(el.driver.connect_retries.is_empty());
        assert!(
            el.driver.ring.pushed_cancels.is_empty(),
            "cancelled a Connect that is not in the kernel"
        );
        assert_eq!(
            connect_error_kind(&el, conn_index),
            Some(io::ErrorKind::TimedOut)
        );

        let mut el = make_test_loop();
        let (conn_index, generation) = connecting_slot(&mut el);
        make_unix_connect(&mut el, conn_index, "/tmp/ringline-l17.sock");
        arm_connect_deadline(&mut el, conn_index, std::time::Duration::from_secs(60));
        let ud = UserData::encode(OpTag::Connect, conn_index, generation);
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        el.executor.connect_waiters[conn_index as usize] = false;
        el.retry_connects(Instant::now());
        assert!(el.driver.connect_retries.is_empty());
        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_none_or(|c| c.close_requested()),
            "an abandoned retrying connect is closed"
        );
    }

    /// The targets the refused-push tests start: a TCP connect to a local
    /// listener, a TLS connect to the same listener, a Unix connect to a
    /// path, and a Unix connect to an abstract name. The connect never runs,
    /// since no test here submits the ring.
    enum PushTarget {
        Tcp(std::net::SocketAddr),
        /// A TCP connect that sets up TLS client state first
        /// (`start_connect_tls`); needs a loop from `make_push_loop`.
        Tls(std::net::SocketAddr),
        Unix(std::path::PathBuf),
        UnixAbstract(Vec<u8>),
    }

    /// The address length a Connect for `target` must carry, computed apart
    /// from the driver.
    fn push_target_addrlen(target: &PushTarget) -> libc::socklen_t {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        match target {
            PushTarget::Tcp(addr) | PushTarget::Tls(addr) => {
                crate::backend::sockaddr::socket_addr_to_sockaddr(*addr, &mut storage)
            }
            PushTarget::Unix(path) => crate::backend::UnixAddr::Path(path.clone())
                .to_sockaddr(&mut storage)
                .unwrap(),
            PushTarget::UnixAbstract(name) => crate::backend::UnixAddr::Abstract(name.clone())
                .to_sockaddr(&mut storage)
                .unwrap(),
        }
    }

    /// Assert that `sqe` is a Connect whose address length is `target`'s.
    fn assert_connect_addrlen(sqe: &crate::backend::uring::sqe::Sqe, target: &PushTarget) {
        let expected = push_target_addrlen(target);
        assert!(
            matches!(
                sqe.op,
                crate::backend::uring::sqe::Op::Connect { addrlen, .. } if addrlen == expected
            ),
            "expected a Connect with addrlen {expected}, got {:?}",
            sqe.op
        );
    }

    /// A test loop for `target`: one with a TLS client config when the target
    /// is TLS.
    fn make_push_loop(target: &PushTarget) -> AsyncEventLoop<NoopHandler> {
        match target {
            PushTarget::Tls(_) => make_test_loop_with_config(
                test_config_builder()
                    // A TLS client config needs a slot that holds a whole
                    // record (`Config::validate`).
                    .send_pool(16, 16448)
                    .tls_client(
                        ringline_tls_config::TlsClientConfig::builder()
                            .build()
                            .expect("a default client config builds"),
                    )
                    .build()
                    .expect("valid config"),
            ),
            _ => make_test_loop(),
        }
    }

    fn push_targets(listener: &std::net::TcpListener) -> [PushTarget; 3] {
        [
            PushTarget::Tcp(listener.local_addr().unwrap()),
            PushTarget::Unix(std::path::PathBuf::from("/tmp/ringline-39.sock")),
            PushTarget::UnixAbstract(b"ringline-39\0abstract".to_vec()),
        ]
    }

    /// Start `target`'s connect through the driver, as `ConnectFuture::submit`
    /// does, and register its waiter on success.
    fn start_push_target(
        el: &mut AsyncEventLoop<NoopHandler>,
        target: &PushTarget,
        timeout: Option<std::time::Duration>,
    ) -> Result<crate::handler::ConnId, crate::error::Error> {
        let mut ctx = el.driver.make_ctx();
        let token = match target {
            PushTarget::Tcp(addr) => ctx.start_connect(*addr, timeout),
            PushTarget::Tls(addr) => ctx.start_connect_tls(*addr, "localhost", timeout),
            PushTarget::Unix(path) => {
                ctx.start_connect_unix(&crate::backend::UnixAddr::Path(path.clone()), timeout)
            }
            PushTarget::UnixAbstract(name) => {
                ctx.start_connect_unix(&crate::backend::UnixAddr::Abstract(name.clone()), timeout)
            }
        }?;
        // A plaintext target is marked direct, as `ConnectFuture::submit`
        // does; a TLS one is not.
        if !matches!(target, PushTarget::Tls(_)) {
            el.driver
                .connections
                .get_mut(token.index)
                .unwrap()
                .recv_direct = true;
        }
        el.executor.connect_waiters[token.index as usize] = true;
        Ok(token)
    }

    /// The index the next outbound connect is given.
    fn next_outbound_index(el: &mut AsyncEventLoop<NoopHandler>) -> u32 {
        let index = el.driver.connections.allocate_outbound().unwrap();
        el.driver.connections.release(index);
        index
    }

    /// With a timeout, a Connect push the ring refuses keeps its slot and is
    /// scheduled for another push that bounds the worker's wait. A second
    /// refusal doubles the wait; once the ring takes the push, the Connect is
    /// in the kernel under the slot's user_data and the connect proceeds.
    #[test]
    fn a_refused_connect_push_with_a_timeout_is_retried() {
        use crate::backend::uring::driver::PUSH_RETRY_BACKOFF_MIN;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        for target in push_targets(&listener) {
            let mut el = make_test_loop();
            el.driver.ring.force_push_failures(1);
            let before = Instant::now();
            let token =
                start_push_target(&mut el, &target, Some(std::time::Duration::from_secs(60)))
                    .expect("a refused push with a timeout is not an error");
            let ci = token.index;
            let conn = el.driver.connections.get(ci).expect("the slot is kept");
            assert!(matches!(conn.lifecycle, Lifecycle::Connecting));
            assert!(conn.connect_deadline.is_some(), "the deadline is armed");
            assert!(el.executor.io_results[ci as usize].is_none());
            assert_eq!(el.driver.connect_retries.len(), 1);
            let due = el.driver.connect_retries[0].next_at.expect("scheduled");
            assert!(due >= before + PUSH_RETRY_BACKOFF_MIN);
            assert!(
                el.driver.next_deadline().is_some_and(|d| d <= due),
                "the retry bounds the wait"
            );

            // Not yet due: nothing is pushed.
            el.driver.ring.last_pushed = None;
            el.retry_connects(before);
            assert!(el.driver.ring.last_pushed.is_none());

            // Due, and refused again: the next wait is twice as long.
            el.driver.ring.force_push_failures(1);
            el.retry_connects(due);
            assert!(el.driver.ring.last_pushed.is_none());
            let again = el.driver.connect_retries[0].next_at.expect("rescheduled");
            assert!(again >= due + 2 * PUSH_RETRY_BACKOFF_MIN);

            // Due, and taken: the Connect is in the kernel, with the
            // target's address length.
            el.retry_connects(again);
            let pushed = el.driver.ring.last_pushed.expect("a Connect was pushed");
            let ud = UserData::encode(OpTag::Connect, ci, token.generation);
            assert_eq!(pushed.user_data, ud.raw());
            assert_connect_addrlen(&pushed, &target);
            assert!(el.driver.connect_retries[0].next_at.is_none());

            // Its completion connects it, and the entry is dropped.
            el.test_dispatch_cqe(ud.raw(), 0, 0);
            assert!(matches!(
                el.executor.io_results[ci as usize],
                Some(crate::runtime::IoResult::Connect(Ok(())))
            ));
            el.retry_connects(Instant::now());
            assert!(el.driver.connect_retries.is_empty());
        }
    }

    /// A connect whose push is still refused when its deadline passes is not
    /// pushed, cancels nothing (no Connect is in the kernel), resolves
    /// `TimedOut`, and is closed: the Close releases the fixed file and its
    /// completion the slot.
    #[test]
    fn a_refused_connect_push_times_out_at_its_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        for target in push_targets(&listener) {
            let mut el = make_test_loop();
            el.driver.ring.force_push_failures(1);
            let token = start_push_target(&mut el, &target, Some(std::time::Duration::ZERO))
                .expect("a refused push with a timeout is not an error");
            let ci = token.index;
            el.driver.ring.last_pushed = None;
            el.retry_connects(Instant::now() + std::time::Duration::from_secs(1));
            assert!(
                el.driver.ring.last_pushed.is_none(),
                "pushed past the deadline"
            );

            el.check_connect_deadlines();
            assert_eq!(connect_error_kind(&el, ci), Some(io::ErrorKind::TimedOut));
            assert!(
                el.driver.ring.pushed_cancels.is_empty(),
                "cancelled a Connect that is not in the kernel"
            );
            assert!(el.driver.connect_retries.is_empty());

            el.finalize_pending_closes();
            assert!(
                el.driver.ring.pushed_closes.iter().any(|&(i, _)| i == ci),
                "the fixed file is closed"
            );
            let close = UserData::encode(OpTag::Close, ci, token.generation);
            el.test_dispatch_cqe(close.raw(), 0, 0);
            assert!(el.driver.connections.get(ci).is_none(), "the slot is freed");
        }
    }

    /// Without a timeout, a Connect push the ring refuses resolves
    /// `WouldBlock` at once, schedules nothing, clears the slot's fixed file
    /// and releases the slot.
    #[test]
    fn a_refused_connect_push_without_a_timeout_is_would_block() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut targets = Vec::from(push_targets(&listener));
        targets.push(PushTarget::Tls(listener.local_addr().unwrap()));
        for target in targets {
            let mut el = make_push_loop(&target);
            let ci = next_outbound_index(&mut el);
            el.driver.ring.force_push_failures(1);
            let err = match start_push_target(&mut el, &target, None) {
                Err(crate::error::Error::Io(e)) => e,
                other => panic!("expected an io error, got {other:?}"),
            };
            assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
            assert!(el.driver.connect_retries.is_empty());
            assert!(el.driver.connections.get(ci).is_none(), "the slot is kept");
            let updates = el.driver.ring.files_updates.lock().unwrap();
            assert_eq!(
                updates.last(),
                Some(&(ci, vec![-1])),
                "the fixed file is not cleared"
            );
            if matches!(target, PushTarget::Tls(_)) {
                let tls = el
                    .driver
                    .tls_table
                    .as_ref()
                    .expect("a TLS loop has a table");
                assert!(!tls.has(ci), "the TLS state is not removed");
            }
        }
    }

    /// A connect whose retry was pushed (a Connect is in the kernel) and
    /// whose deadline then passes is cancelled by user_data, like any other
    /// connect in the kernel, and resolves `TimedOut`.
    #[test]
    fn a_pushed_connect_retry_is_cancelled_at_its_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        for target in push_targets(&listener) {
            let mut el = make_test_loop();
            el.driver.ring.force_push_failures(1);
            let timeout = std::time::Duration::from_millis(100);
            let token = start_push_target(&mut el, &target, Some(timeout))
                .expect("a refused push with a timeout is not an error");
            let ci = token.index;
            let due = el.driver.connect_retries[0].next_at.expect("scheduled");

            // The retry is taken: the Connect is in the kernel.
            el.driver.ring.last_pushed = None;
            el.retry_connects(due);
            let ud = UserData::encode(OpTag::Connect, ci, token.generation);
            assert_eq!(
                el.driver
                    .ring
                    .last_pushed
                    .expect("a Connect was pushed")
                    .user_data,
                ud.raw()
            );
            assert!(el.driver.connect_retries[0].next_at.is_none());

            // The deadline passes before the Connect completes.
            std::thread::sleep(timeout + std::time::Duration::from_millis(20));
            el.driver.ring.pushed_cancels.clear();
            el.check_connect_deadlines();
            assert!(el.driver.connect_retries.is_empty());
            assert_eq!(el.driver.ring.pushed_cancels, vec![ud.raw()]);
            assert_eq!(connect_error_kind(&el, ci), Some(io::ErrorKind::TimedOut));
        }
    }

    /// A close requested while the Connect is in the kernel (here by the
    /// connect timeout) is committed by the end-of-iteration drain without
    /// waiting for the Connect's CQE. That CQE, matched to this occupant by
    /// its generation, changes nothing when it lands before the Close CQE,
    /// and is ignored when it lands after. The connect's result stays
    /// `TimedOut`; `wake_connect` writes a result only while a waiter is
    /// registered, so that part held before #838 too.
    #[test]
    fn a_close_on_a_connecting_slot_commits_without_the_connect_cqe() {
        let mut el = make_test_loop();
        let (conn_index, generation) = connecting_slot(&mut el);
        arm_connect_deadline(&mut el, conn_index, std::time::Duration::ZERO);
        el.check_connect_deadlines();
        assert_eq!(
            el.driver.ring.pushed_cancels.len(),
            1,
            "the Connect is cancelled"
        );
        assert!(!el.executor.connect_waiters[conn_index as usize]);
        assert!(el.driver.send_queues[conn_index as usize].close_pending);

        el.finalize_pending_closes();
        assert!(el.driver.send_queues[conn_index as usize].close_submitted);

        let connect = UserData::encode(OpTag::Connect, conn_index, generation);
        for result in [-libc::ECANCELED, -libc::ECONNREFUSED, 0] {
            el.test_dispatch_cqe(connect.raw(), result, 0);
            let conn = el
                .driver
                .connections
                .get(conn_index)
                .expect("the slot is freed by the Close CQE, not before");
            assert!(conn.connect_timed_out);
            assert!(conn.close_requested());
            let err = connect_error_kind(&el, conn_index);
            assert_eq!(
                err,
                Some(io::ErrorKind::TimedOut),
                "result {result} replaced the timeout's result"
            );
        }

        let close = UserData::encode(OpTag::Close, conn_index, generation);
        el.test_dispatch_cqe(close.raw(), 0, 0);
        assert!(el.driver.connections.get(conn_index).is_none());

        // After it: the slot is inactive and the CQE is ignored.
        el.test_dispatch_cqe(connect.raw(), -libc::ECANCELED, 0);
        assert!(el.driver.connections.get(conn_index).is_none());
    }

    /// The connect timeout cancels the Connect by the user_data the Connect
    /// was submitted with, which carries the slot's generation, and the
    /// connect resolves `TimedOut`.
    #[test]
    fn the_connect_timeout_cancels_the_connect_by_its_generation() {
        let mut el = make_test_loop();
        let (conn_index, generation) = connecting_slot(&mut el);
        arm_connect_deadline(&mut el, conn_index, std::time::Duration::ZERO);
        el.check_connect_deadlines();
        let connect = UserData::encode(OpTag::Connect, conn_index, generation);
        assert_eq!(el.driver.ring.pushed_cancels, vec![connect.raw()]);
        let err = connect_error_kind(&el, conn_index);
        assert_eq!(err, Some(io::ErrorKind::TimedOut));
    }

    /// A connect cancel the SQ has no room for is kept and pushed on the next
    /// iteration's check; the connect resolves `TimedOut` at once either way.
    #[test]
    fn a_connect_cancel_that_cannot_be_pushed_is_retried() {
        let mut el = make_test_loop();
        let (conn_index, generation) = connecting_slot(&mut el);
        arm_connect_deadline(&mut el, conn_index, std::time::Duration::ZERO);
        el.driver.ring.force_push_failures(1);
        el.check_connect_deadlines();
        assert!(el.driver.ring.pushed_cancels.is_empty());
        assert_eq!(
            el.driver.pending_connect_cancels,
            vec![(conn_index, generation)]
        );
        assert!(!el.executor.connect_waiters[conn_index as usize]);
        el.check_connect_deadlines();
        let connect = UserData::encode(OpTag::Connect, conn_index, generation);
        assert_eq!(el.driver.ring.pushed_cancels, vec![connect.raw()]);
        assert!(el.driver.pending_connect_cancels.is_empty());
    }

    /// A Connect that completes, or fails, before its deadline pushes no
    /// cancel for its timeout, and the deadline no longer fires or bounds the
    /// wait once it passes.
    #[test]
    fn a_completed_connect_pushes_nothing_for_its_timeout() {
        for result in [0, -libc::ECONNREFUSED] {
            let mut el = make_test_loop();
            let (conn_index, generation) = connecting_slot(&mut el);
            arm_connect_deadline(&mut el, conn_index, std::time::Duration::from_millis(20));
            el.driver.ring.last_pushed = None;
            let connect = UserData::encode(OpTag::Connect, conn_index, generation);
            el.test_dispatch_cqe(connect.raw(), result, 0);
            // A plaintext connect that completes arms its hangup poll, and
            // nothing else.
            if result == 0 {
                assert!(
                    el.driver
                        .ring
                        .last_pushed
                        .as_ref()
                        .is_none_or(|sqe| matches!(
                            sqe.op,
                            crate::backend::uring::sqe::Op::PollAdd { .. }
                        )),
                    "result {result}: pushed {:?}",
                    el.driver.ring.last_pushed.as_ref().map(|sqe| sqe.op)
                );
            }
            assert!(
                el.driver.ring.pushed_cancels.is_empty(),
                "result {result}: a cancel was pushed"
            );
            let conn = el.driver.connections.get(conn_index).unwrap();
            assert!(conn.connect_deadline.is_none());
            assert_eq!(
                el.driver
                    .connect_deadlines
                    .next_deadline(&el.driver.connections),
                None
            );
            std::thread::sleep(std::time::Duration::from_millis(25));
            el.check_connect_deadlines();
            assert!(el.driver.ring.pushed_cancels.is_empty());
            let err = connect_error_kind(&el, conn_index);
            assert_ne!(err, Some(io::ErrorKind::TimedOut), "result {result}");
        }
    }

    /// The expired deadline of a slot's earlier occupant does not time out
    /// the connect of its next occupant.
    #[test]
    fn a_stale_connect_deadline_spares_the_reused_slot() {
        let mut el = make_test_loop();
        let conn_index = el.driver.connections.allocate_outbound().unwrap();
        arm_connect_deadline(&mut el, conn_index, std::time::Duration::ZERO);

        // Close + reuse: a new outbound connect in the same slot.
        el.driver.close_connection(conn_index);
        let close_ud = UserData::encode(OpTag::Close, conn_index, 0);
        el.inject_and_dispatch(close_ud.raw(), 0);
        let reused = el.driver.connections.allocate_outbound().unwrap();
        assert_eq!(reused, conn_index);
        el.executor.connect_waiters[conn_index as usize] = true;
        let deadline =
            arm_connect_deadline(&mut el, conn_index, std::time::Duration::from_secs(60));

        el.check_connect_deadlines();
        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_some_and(|c| matches!(c.lifecycle, Lifecycle::Connecting)),
            "a stale connect deadline killed the reused slot's connect"
        );
        assert!(el.driver.ring.pushed_cancels.is_empty());
        assert!(el.executor.connect_waiters[conn_index as usize]);
        assert_eq!(
            el.driver
                .connect_deadlines
                .next_deadline(&el.driver.connections),
            Some(deadline)
        );
    }

    #[test]
    fn close_retry_backoff_preserves_entry() {
        // On a backoff tick (tick_count % 4 != 0) the entry must stay
        // queued — it used to be silently dropped, leaking the fd + slot.
        let mut el = make_test_loop();
        el.driver.tick_count = 1;
        el.driver.pending_close_retries.push((7, 2));

        el.drain_close_retries();

        assert_eq!(
            el.driver.pending_close_retries,
            vec![(7, 2)],
            "backoff tick must preserve the close-retry entry unchanged"
        );
    }

    /// A partial-send resubmit the ring keeps refusing stays on
    /// `pending_resubmit_retries` with its pool slot and its send, the connection
    /// open, until the ring takes it; the send then completes (#830). Before
    /// #830 a third refusal released the slot, failed the send and closed the
    /// connection.
    #[test]
    fn copy_retry_keeps_the_resubmit_until_the_ring_takes_it() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (_ours, peer) = attach_socketpair(&mut el, conn_index);
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"data")
            .unwrap();
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let id = await_slot(&mut el, conn_index, slot, 4);

        el.driver
            .push_copy_retry(conn_index, generation, slot, OpTag::Send);
        el.driver.ring.force_push_failures(3);
        for retry in 1..=3 {
            el.drain_resubmit_retries();
            assert_eq!(
                el.driver.copy_retries(),
                vec![(conn_index, generation, slot, OpTag::Send)],
                "retry {retry}: the entry stays"
            );
            assert!(el.driver.send_copy_pool.in_use(slot), "retry {retry}");
            assert!(send_result(&mut el, id).is_none(), "retry {retry}");
            assert!(
                !el.driver
                    .connections
                    .get(conn_index)
                    .expect("the connection stays open")
                    .close_requested(),
                "retry {retry}: a refused push closes nothing"
            );
        }

        el.drain_resubmit_retries();
        assert!(el.driver.copy_retries().is_empty());
        el.driver
            .ring
            .submit_and_wait(1)
            .expect("submit_and_wait failed");
        el.drain_completions();
        assert_eq!(
            send_result(&mut el, id)
                .expect("the send completed")
                .expect("the send succeeded"),
            4
        );
        assert!(!el.driver.send_copy_pool.in_use(slot));
        let mut buf = [0u8; 16];
        assert_eq!(try_recv(&peer, &mut buf), Some(4));
        assert_eq!(&buf[..4], b"data");
    }

    #[test]
    fn submit_next_queued_empty_registers_deferred_close_for_the_drain() {
        // A close deferred behind an in-flight ZC send is registered for the
        // end-of-iteration drain when the queue empties, even though that
        // completion path calls nothing else on the close.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Simulate an in-flight send, then close: the Close SQE is deferred.
        el.driver.send_queues[conn_index as usize].in_flight = true;
        el.driver.close_connection(conn_index);
        assert!(
            el.driver.send_queues[conn_index as usize].close_pending,
            "close must defer while a send is in flight"
        );
        assert!(
            !el.driver.pending_finalize_closes.contains(&conn_index),
            "nothing to drain while the send is in flight"
        );

        // The send's CQE path ends in submit_next_queued with an empty
        // queue — this registers the close; the drain commits it.
        el.driver.submit_next_queued(conn_index);
        assert!(
            el.driver.send_queues[conn_index as usize].close_pending,
            "the close stays pending until the drain"
        );
        assert!(el.driver.pending_finalize_closes.contains(&conn_index));
        el.finalize_pending_closes();
        assert!(
            !el.driver.send_queues[conn_index as usize].close_pending,
            "deferred close must finalize in the drain once the queue drains"
        );
        assert!(el.driver.send_queues[conn_index as usize].close_submitted);
    }

    #[test]
    fn drain_conn_send_queue_registers_deferred_close_for_the_drain() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        el.driver.send_queues[conn_index as usize].in_flight = true;
        el.driver.close_connection(conn_index);
        assert!(el.driver.send_queues[conn_index as usize].close_pending);

        el.driver.drain_conn_send_queue(conn_index);
        assert!(
            el.driver.send_queues[conn_index as usize].close_pending,
            "the close stays pending until the drain"
        );
        assert!(el.driver.pending_finalize_closes.contains(&conn_index));
        el.finalize_pending_closes();
        assert!(
            !el.driver.send_queues[conn_index as usize].close_pending,
            "deferred close must finalize in the drain once the queue is force-drained"
        );
    }

    // ── Executor wake-path regression tests ────────────────────────

    #[test]
    fn self_wake_via_channel_completes() {
        // join(rx.recv(), try_send) inside ONE task: recv registers its
        // waiter, try_send wakes it while the task is mid-poll (slot
        // `Polling`). The wake used to be dropped -> permanent deadlock.
        use crate::runtime::{channel::mpsc, join::join};
        let mut el = make_test_loop();
        let (tx, rx) = mpsc::channel::<u32>(4);
        let done = std::rc::Rc::new(std::cell::Cell::new(false));
        let done2 = done.clone();

        let idx = el
            .executor
            .standalone_slab
            .spawn(Box::pin(async move {
                let (v, _) = join(rx.recv(), async move {
                    tx.try_send(7).unwrap();
                })
                .await;
                assert_eq!(v, Some(7));
                done2.set(true);
            }))
            .unwrap();
        el.executor.ready_queue.push_back(idx | STANDALONE_BIT);

        for _ in 0..4 {
            el.poll_ready_tasks();
        }
        assert!(
            done.get(),
            "self-wake during poll was lost — task deadlocked"
        );
    }

    #[test]
    fn stored_std_waker_wakes_parked_task() {
        // A future that stashes cx.waker() and is woken later from outside
        // its own poll. The drain path used to skip the Parked->Ready
        // transition, so the wake was lost forever.
        use std::cell::RefCell;
        use std::rc::Rc;
        use std::task::{Poll, Waker};

        struct StashWaker {
            slot: Rc<RefCell<Option<Waker>>>,
            polls: u32,
        }
        impl std::future::Future for StashWaker {
            type Output = ();
            fn poll(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> Poll<()> {
                self.polls += 1;
                if self.polls == 1 {
                    *self.slot.borrow_mut() = Some(cx.waker().clone());
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            }
        }

        let mut el = make_test_loop();
        let slot = Rc::new(RefCell::new(None));
        let done = std::rc::Rc::new(std::cell::Cell::new(false));
        let (slot2, done2) = (slot.clone(), done.clone());

        let idx = el
            .executor
            .standalone_slab
            .spawn(Box::pin(async move {
                StashWaker {
                    slot: slot2,
                    polls: 0,
                }
                .await;
                done2.set(true);
            }))
            .unwrap();
        el.executor.ready_queue.push_back(idx | STANDALONE_BIT);
        el.poll_ready_tasks();
        assert!(!done.get(), "future must park on first poll");

        // Wake from "outside" (e.g. another task) via the stored waker.
        slot.borrow().as_ref().unwrap().wake_by_ref();
        el.executor.collect_wakeups();
        el.poll_ready_tasks();

        assert!(done.get(), "stored-waker wake of a parked task was lost");
    }

    #[test]
    fn mpsc_two_blocked_senders_both_complete() {
        // Two producers blocked on a capacity-1 channel: the single-slot
        // send_waiter used to let the second registration overwrite the
        // first, hanging it forever.
        use crate::runtime::channel::mpsc;
        let mut el = make_test_loop();
        let (tx, rx) = mpsc::channel::<u32>(1);
        tx.try_send(0).unwrap(); // fill the queue
        let completed = std::rc::Rc::new(std::cell::Cell::new(0u32));

        for _ in 0..2 {
            let tx = tx.clone();
            let completed = completed.clone();
            let idx = el
                .executor
                .standalone_slab
                .spawn(Box::pin(async move {
                    tx.send(1).await.unwrap();
                    completed.set(completed.get() + 1);
                }))
                .unwrap();
            el.executor.ready_queue.push_back(idx | STANDALONE_BIT);
        }
        // Park both senders on the full queue.
        el.poll_ready_tasks();
        assert_eq!(completed.get(), 0);

        // Drain three values (the prefill + both sends), interleaving polls
        // so each freed slot wakes exactly one blocked sender.
        let drainer_done = std::rc::Rc::new(std::cell::Cell::new(false));
        let dd = drainer_done.clone();
        let idx = el
            .executor
            .standalone_slab
            .spawn(Box::pin(async move {
                for _ in 0..3 {
                    assert!(rx.recv().await.is_some());
                }
                dd.set(true);
            }))
            .unwrap();
        el.executor.ready_queue.push_back(idx | STANDALONE_BIT);

        for _ in 0..8 {
            el.poll_ready_tasks();
        }
        assert!(drainer_done.get(), "drainer did not finish");
        assert_eq!(
            completed.get(),
            2,
            "a blocked sender's wake was lost (single-slot send_waiter)"
        );
    }

    // ── Bounded-send settlement, teardown and identity ─────────────
    //
    // Series PR 7b (`docs/uring-bounded-send-design.md`). A bounded send
    // (`ConnCtx::send_backpressured`, series PR 9) must resolve with the
    // exact result of *its own* operation. On io_uring its id rides the
    // final pool slot — lifted onto the slab entry when the run is
    // coalesced — and every completion and teardown site takes the id and
    // settles it.
    //
    // A site that drops a settle and a site that drops the *take* fail
    // differently, on purpose: the first leaves the operation unresolved and
    // fails an assertion here; the second trips `SendCopyPool::release`'s
    // debug tripwire ("released while still carrying bounded send") and
    // panics inside the production code instead.

    /// Spawn a standalone task and park it, returning its full task id.
    ///
    /// Every bounded send in this section is owned by a standalone task, as
    /// mio's equivalents are: an entry owned by its own connection's task is
    /// *dropped* by teardown rather than resolved (`SendCompletions`'s
    /// dead-owner rule), because that task's future is already gone. Parked
    /// rather than left Ready so that waking it is a real transition.
    fn parked_standalone(executor: &mut Executor) -> u32 {
        let idx = executor
            .standalone_slab
            .spawn(Box::pin(std::future::pending::<()>()))
            .expect("free standalone slot");
        let future = executor
            .standalone_slab
            .take_ready(idx)
            .expect("a freshly spawned task is Ready");
        executor.standalone_slab.park(idx, future);
        idx | STANDALONE_BIT
    }

    /// A loop with the SQ-pressure tests' tiny 8 x 64-byte send pool, so a
    /// 100-byte message is genuinely more than one slot.
    fn bounded_test_loop() -> AsyncEventLoop<NoopHandler> {
        make_test_loop_with_config(
            test_config_builder()
                .send_pool(8, 64)
                .build()
                .expect("valid config"),
        )
    }

    /// Take an id from the capacity FIFO and mark it submitted, for the
    /// handler tests that build the pool slot (or slab entry) by hand the
    /// way the existing send tests do. `SendId` has no constructor
    /// but `enqueue`, which is how the real caller gets one too.
    fn submitted_id(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
        generation: u32,
    ) -> SendId {
        let task_id = parked_standalone(&mut el.executor);
        let id = el
            .executor
            .enqueue_send_capacity(conn_index, generation, 1, task_id);
        el.executor.mark_send_submitted(id);
        id
    }

    /// Admit one bounded send end to end, the way series PR 9's future
    /// will: park an owner, take an id, hand the message to
    /// `DriverCtx::send_bounded`, mark it submitted.
    fn admit_bounded_send(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn: crate::handler::ConnId,
        data: &[u8],
        required_slots: usize,
    ) -> SendId {
        let task_id = parked_standalone(&mut el.executor);
        let id =
            el.executor
                .enqueue_send_capacity(conn.index, conn.generation, required_slots, task_id);
        {
            let mut ctx = el.driver.make_ctx();
            ctx.send_bounded(conn, data, id).expect("admitted");
        }
        el.executor.mark_send_submitted(id);
        id
    }

    /// Submit what is in the SQ, wait for a completion, and dispatch the
    /// batch — one real CQE round-trip against the attached socketpair.
    fn complete_one_cqe(el: &mut AsyncEventLoop<NoopHandler>) {
        el.driver
            .ring
            .submit_and_wait(1)
            .expect("submit_and_wait failed");
        el.drain_completions();
    }

    /// Drain everything the peer can read right now.
    fn drain_peer(peer: &std::os::fd::OwnedFd, buf: &mut [u8]) -> usize {
        let mut got = 0;
        while got < buf.len() {
            match try_recv(peer, &mut buf[got..]) {
                Some(0) | None => break,
                Some(n) => got += n,
            }
        }
        got
    }

    /// A test loop whose slots can hold one whole worst-case TLS record, so
    /// the ciphertext bound is expressible. The 64-byte slots the other
    /// bounded tests use cannot.
    fn tls_bounded_test_loop() -> AsyncEventLoop<NoopHandler> {
        make_test_loop_with_config(
            test_config_builder()
                .send_pool(8, 16448)
                .build()
                .expect("valid config"),
        )
    }

    /// Install an already-handshaked TLS connection at `conn_index`, driven by
    /// whichever record-layer engine this build compiled in. `accept_connection`
    /// deliberately does not create one (the table has no server config), so
    /// this is the only TLS a bounded-send test sees.
    fn install_handshaked_tls(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) {
        let _peer = install_handshaked_tls_with_peer(el, conn_index);
    }

    /// The client end of a connection installed by
    /// [`install_handshaked_tls_with_peer`], able to decrypt what the server
    /// end sends.
    struct TlsTestPeer {
        #[cfg(not(feature = "tls-buffered"))]
        conn: crate::tls::TlsConn,
        #[cfg(feature = "tls-buffered")]
        conn: crate::tls::buffered::BufferedKind,
    }

    impl TlsTestPeer {
        /// The plaintext `ciphertext` carries, or the record layer's error. A
        /// record sealed and then dropped leaves a sequence gap, which the
        /// next record reports as `bad_record_mac`.
        fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
            #[cfg(not(feature = "tls-buffered"))]
            return crate::tls::unbuffered::tests::decrypt_at(&mut self.conn, ciphertext);
            #[cfg(feature = "tls-buffered")]
            return crate::tls::buffered::test_support::decrypt_at(&mut self.conn, ciphertext);
        }
    }

    /// As [`install_handshaked_tls`], keeping the client end.
    fn install_handshaked_tls_with_peer(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
    ) -> TlsTestPeer {
        let max = el.driver.connections.max_slots();
        let mut table = crate::tls::TlsTable::with_listener_configs(max, None, None, Vec::new());
        #[cfg(not(feature = "tls-buffered"))]
        let peer = {
            let (server, client) = crate::tls::unbuffered::tests::handshaked_pair();
            table.insert_for_test(conn_index, server);
            TlsTestPeer { conn: client }
        };
        #[cfg(feature = "tls-buffered")]
        let peer = {
            let (server, client) = crate::tls::buffered::test_support::handshaked();
            table.insert_for_test(
                conn_index,
                crate::tls::buffered::test_support::wrap_server(server),
            );
            TlsTestPeer { conn: client }
        };
        el.driver.tls_table = Some(table);
        // A TLS connection receives into its TLS engine's buffer, not its
        // accumulator.
        if let Some(cs) = el.driver.connections.get_mut(conn_index) {
            cs.recv_direct = false;
        }
        peer
    }

    // ---- Zero-copy TLS ciphertext runs (RINGLINE-62) ----

    const ZC_F_MORE: u32 = 2; // IORING_CQE_F_MORE
    const ZC_F_NOTIF: u32 = 8; // IORING_CQE_F_NOTIF
    /// Three records' worth: three send-pool slots of 16448 bytes.
    const ZC_PLAINTEXT: usize = 40_000;

    /// A loop with 16448-byte slots, room for several three-record sends,
    /// and TLS runs of at least `threshold` bytes sent zero-copy.
    fn tls_zc_test_loop(threshold: u32) -> AsyncEventLoop<NoopHandler> {
        make_test_loop_with_config(
            test_config_builder()
                .send_pool(32, 16448)
                .tls_send_zc_threshold(threshold)
                .build()
                .expect("valid config"),
        )
    }

    /// An established TLS connection on `el`, with its token and peer.
    fn tls_zc_conn(
        el: &mut AsyncEventLoop<NoopHandler>,
    ) -> (u32, crate::handler::ConnId, TlsTestPeer) {
        let conn_index = accept_connection(el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let peer = install_handshaked_tls_with_peer(el, conn_index);
        (conn_index, token, peer)
    }

    /// Admit an awaited TLS send of `len` bytes of `byte` against its
    /// ciphertext bound.
    fn admit_tls_send(
        el: &mut AsyncEventLoop<NoopHandler>,
        token: crate::handler::ConnId,
        byte: u8,
        len: usize,
    ) -> SendId {
        let slots = el
            .driver
            .tls_table
            .as_ref()
            .unwrap()
            .ciphertext_capacity(token.index, len)
            .expect("TLS state")
            .slots(16448)
            .expect("a bound");
        admit_bounded_send(el, token, &vec![byte; len], slots)
    }

    /// The bytes the iovecs of slab entry `slab_idx` describe, in order.
    fn slab_entry_bytes(el: &AsyncEventLoop<NoopHandler>, slab_idx: u16, iovs: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..iovs {
            let iov = el.driver.send_slab.iovec(slab_idx, i);
            // SAFETY: the entry is in use and its iovecs point into pool
            // slots it holds.
            out.extend_from_slice(unsafe {
                std::slice::from_raw_parts(iov.iov_base as *const u8, iov.iov_len)
            });
        }
        out
    }

    /// A TLS send whose run reaches the threshold goes out as one
    /// `SENDMSG_ZC` over its slots, in record order. The send settles at the
    /// operation CQE, and the slots stay held until the notification lands.
    #[test]
    fn a_tls_run_at_the_threshold_is_sent_zero_copy_and_holds_its_slots_until_notified() {
        let mut el = tls_zc_test_loop(1);
        let (conn_index, token, mut peer) = tls_zc_conn(&mut el);
        let free_before = el.driver.send_copy_pool.free_count();
        let zc_before = metrics::RING.value(metrics::ring::TLS_SEND_ZC).unwrap_or(0);

        let id = admit_tls_send(&mut el, token, b'q', ZC_PLAINTEXT);
        let pushed = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        assert_eq!(pushed.tag(), Some(OpTag::SendMsgZc));
        assert!(matches!(
            last_pushed_op(&el),
            crate::backend::uring::sqe::Op::SendMsgZc { .. }
        ));
        assert!(metrics::RING.value(metrics::ring::TLS_SEND_ZC).unwrap_or(0) > zc_before);
        let slab_idx = pushed.payload() as u16;
        let held = free_before - el.driver.send_copy_pool.free_count();
        assert_eq!(held, 3, "three records, three slots");
        let total = el.driver.send_slab.total_len(slab_idx);
        let wire = slab_entry_bytes(&el, slab_idx, held);
        assert_eq!(wire.len(), total as usize);
        assert_eq!(
            peer.decrypt(&wire).as_deref(),
            Ok(&vec![b'q'; ZC_PLAINTEXT][..]),
            "the run's records decrypt in order"
        );

        el.test_dispatch_cqe(pushed.raw(), total as i32, ZC_F_MORE);
        el.drain_settled_sends();
        assert_eq!(
            el.executor
                .take_send_result(id)
                .expect("settled at the operation CQE")
                .expect("succeeded"),
            ZC_PLAINTEXT as u32
        );
        assert!(!el.driver.send_queues[conn_index as usize].in_flight);
        assert!(el.driver.send_slab.in_use(slab_idx));
        assert_eq!(
            free_before - el.driver.send_copy_pool.free_count(),
            3,
            "the slots wait for the notification"
        );

        el.test_dispatch_cqe(pushed.raw(), 0, ZC_F_NOTIF);
        assert!(!el.driver.send_slab.in_use(slab_idx));
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            free_before,
            "every slot of the run is released with the entry"
        );
    }

    /// A short zero-copy run waits for room and goes on zero-copy; a send
    /// whose bytes were all in the short part settles at once, and the slots
    /// are released only after the notification of each operation.
    #[test]
    fn a_short_zero_copy_tls_run_settles_what_it_sent_and_waits_for_every_notification() {
        let mut el = tls_zc_test_loop(1);
        let (conn_index, token, _peer) = tls_zc_conn(&mut el);
        let free_before = el.driver.send_copy_pool.free_count();
        // Two sends queued behind an in-flight one go out as one run.
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let first = admit_tls_send(&mut el, token, b'a', ZC_PLAINTEXT);
        let second = admit_tls_send(&mut el, token, b'b', ZC_PLAINTEXT);
        assert_eq!(el.driver.send_queues[conn_index as usize].queue.len(), 6);
        assert!(el.driver.submit_next_queued(conn_index));
        let pushed = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        assert_eq!(pushed.tag(), Some(OpTag::SendMsgZc));
        let slab_idx = pushed.payload() as u16;
        let total = el.driver.send_slab.total_len(slab_idx);
        let first_len = slab_entry_bytes(&el, slab_idx, 3).len() as i32;

        // The first send's records and nothing more.
        el.test_dispatch_cqe(pushed.raw(), first_len, ZC_F_MORE);
        el.drain_settled_sends();
        assert_eq!(
            el.executor.take_send_result(first).unwrap().unwrap(),
            ZC_PLAINTEXT as u32
        );
        assert!(el.executor.take_send_result(second).is_none());
        assert_waits_on_poll(&el, conn_index, false);
        let poll = pollout_ud(&el, conn_index);
        el.test_dispatch_cqe(poll, libc::POLLOUT as i32, 0);
        assert!(
            matches!(
                last_pushed_op(&el),
                crate::backend::uring::sqe::Op::SendMsgZc { .. }
            ),
            "the rest goes zero-copy too"
        );
        el.test_dispatch_cqe(pushed.raw(), total as i32 - first_len, ZC_F_MORE);
        el.drain_settled_sends();
        assert_eq!(
            el.executor.take_send_result(second).unwrap().unwrap(),
            ZC_PLAINTEXT as u32
        );
        el.test_dispatch_cqe(pushed.raw(), 0, ZC_F_NOTIF);
        assert!(
            el.driver.send_slab.in_use(slab_idx),
            "one notification is still owed"
        );
        assert_eq!(free_before - el.driver.send_copy_pool.free_count(), 6);
        el.test_dispatch_cqe(pushed.raw(), 0, ZC_F_NOTIF);
        assert!(!el.driver.send_slab.in_use(slab_idx));
        assert_eq!(el.driver.send_copy_pool.free_count(), free_before);
    }

    /// A zero-copy run whose completions outlive the connection (closed and
    /// its slot reused) releases its entry and every slot once the
    /// notification lands, and touches nothing of the new occupant.
    #[test]
    fn a_zero_copy_tls_run_that_outlives_its_connection_releases_its_slots() {
        let mut el = tls_zc_test_loop(1);
        let (conn_index, token, _peer) = tls_zc_conn(&mut el);
        let free_before = el.driver.send_copy_pool.free_count();
        let _id = admit_tls_send(&mut el, token, b'c', ZC_PLAINTEXT);
        let pushed = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        assert_eq!(pushed.tag(), Some(OpTag::SendMsgZc));
        let slab_idx = pushed.payload() as u16;
        let total = el.driver.send_slab.total_len(slab_idx);

        el.driver.connections.release(conn_index);
        assert_eq!(el.driver.connections.allocate(), Some(conn_index));

        el.test_dispatch_cqe(pushed.raw(), total as i32, ZC_F_MORE);
        assert!(el.driver.send_slab.in_use(slab_idx));
        assert_eq!(free_before - el.driver.send_copy_pool.free_count(), 3);
        el.test_dispatch_cqe(pushed.raw(), 0, ZC_F_NOTIF);
        assert!(!el.driver.send_slab.in_use(slab_idx));
        assert_eq!(el.driver.send_copy_pool.free_count(), free_before);
    }

    /// An abort while a zero-copy run is in the kernel fails nothing twice
    /// and leaks nothing: the run's error completion settles its send, and
    /// the notification releases the slots.
    #[test]
    fn an_abort_during_a_zero_copy_tls_run_releases_its_slots_after_the_notification() {
        let mut el = tls_zc_test_loop(1);
        let (conn_index, token, _peer) = tls_zc_conn(&mut el);
        let free_before = el.driver.send_copy_pool.free_count();
        let id = admit_tls_send(&mut el, token, b'd', ZC_PLAINTEXT);
        let pushed = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        let slab_idx = pushed.payload() as u16;

        assert!(el.driver.abort(conn_index));
        el.test_dispatch_cqe(pushed.raw(), -libc::ECANCELED, ZC_F_MORE);
        el.drain_settled_sends();
        assert!(el.executor.take_send_result(id).expect("settled").is_err());
        assert!(el.driver.send_slab.in_use(slab_idx));
        el.test_dispatch_cqe(pushed.raw(), 0, ZC_F_NOTIF);
        assert!(!el.driver.send_slab.in_use(slab_idx));
        assert_eq!(el.driver.send_copy_pool.free_count(), free_before);
    }

    /// At worker exit a zero-copy run's slots are released once its
    /// notification lands, as a guarded send's entry is.
    #[test]
    fn a_zero_copy_tls_run_at_shutdown_releases_its_slots_after_the_notification() {
        let mut el = tls_zc_test_loop(1);
        let (_conn_index, token, _peer) = tls_zc_conn(&mut el);
        let free_before = el.driver.send_copy_pool.free_count();
        let _id = admit_tls_send(&mut el, token, b'e', ZC_PLAINTEXT);
        let pushed = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        let slab_idx = pushed.payload() as u16;
        let total = el.driver.send_slab.total_len(slab_idx);
        el.driver
            .handle_shutdown_cqe(pushed.raw(), total as i32, ZC_F_MORE);
        assert!(el.driver.send_slab.in_use(slab_idx));
        el.driver.handle_shutdown_cqe(pushed.raw(), 0, ZC_F_NOTIF);
        assert!(!el.driver.send_slab.in_use(slab_idx));
        assert_eq!(el.driver.send_copy_pool.free_count(), free_before);
    }

    /// Slots held by other sends do not turn zero-copy off: with 15 of 32
    /// slots free the run still goes zero-copy, since the rule counts only
    /// the slots zero-copy runs hold.
    #[test]
    fn other_pool_slots_do_not_turn_zero_copy_off() {
        let mut el = tls_zc_test_loop(1);
        let (_conn_index, token, _peer) = tls_zc_conn(&mut el);
        let owner = crate::buffer::send_copy::SlotOwner::NONE;
        let _hoard: Vec<u16> = (0..14)
            .map(|_| {
                el.driver
                    .send_copy_pool
                    .copy_in(owner, &[0u8; 8])
                    .expect("a free slot")
                    .0
            })
            .collect();
        let _a = admit_tls_send(&mut el, token, b'g', ZC_PLAINTEXT);
        let first = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        assert_eq!(first.tag(), Some(OpTag::SendMsgZc));
        assert_eq!(el.driver.send_slab.zc_slots(), 3);
    }

    /// A peer that stops reading cannot take the pool from other connections:
    /// its zero-copy runs, whose notifications never land, hold at most half
    /// the pool, its later runs go out copying and return their slots at their
    /// completion, and another connection can then take the other half.
    #[test]
    fn a_peer_that_does_not_read_holds_at_most_half_the_pool() {
        let mut el = tls_zc_test_loop(1);
        let (_conn_index, token, _peer) = tls_zc_conn(&mut el);
        let mut zero_copy = 0;
        let mut copied = 0;
        // Eight three-slot sends, 24 slots: more than half of the 32.
        for byte in 0..8u8 {
            let _id = admit_tls_send(&mut el, token, b'a' + byte, ZC_PLAINTEXT);
            let pushed = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
            let total = el.driver.send_slab.total_len(pushed.payload() as u16);
            // The operation completes; for a zero-copy run the notification
            // never comes, as for a peer that leaves the bytes unacknowledged.
            match pushed.tag() {
                Some(OpTag::SendMsgZc) => {
                    zero_copy += 1;
                    el.test_dispatch_cqe(pushed.raw(), total as i32, ZC_F_MORE);
                }
                Some(OpTag::SendMsgCoalesced) => {
                    copied += 1;
                    el.test_dispatch_cqe(pushed.raw(), total as i32, 0);
                }
                other => panic!("unexpected op {other:?}"),
            }
            el.drain_settled_sends();
            assert!(
                el.driver.send_slab.zc_slots() * 2 <= el.driver.send_copy_pool.slot_count(),
                "zero-copy runs hold {} of {} slots",
                el.driver.send_slab.zc_slots(),
                el.driver.send_copy_pool.slot_count()
            );
        }
        assert_eq!(
            (zero_copy, copied),
            (5, 3),
            "15 slots zero-copy, then copying"
        );
        assert_eq!(el.driver.send_slab.zc_notif_slots(), 15);
        assert!(el.driver.send_copy_pool.free_count() >= 16);
        // Another connection's 16-slot send is admitted.
        let other = accept_connection(&mut el);
        let other = crate::handler::ConnId::new(other, el.driver.connections.generation(other));
        let free = el.driver.send_copy_pool.free_count();
        let _b = admit_bounded_send(&mut el, other, &vec![b'z'; 16 * 16448], 16);
        assert_eq!(free - el.driver.send_copy_pool.free_count(), 16);
    }

    /// The path that submits a queued run (`Driver::submit_next_queued`)
    /// also sends a Unix-domain connection's run copying.
    #[test]
    fn a_queued_tls_run_on_a_unix_connection_is_copied() {
        let mut el = tls_zc_test_loop(1);
        let (conn_index, token, _peer) = tls_zc_conn(&mut el);
        el.driver.connections.get_mut(conn_index).unwrap().peer_addr =
            Some(crate::connection::PeerAddr::Unix("/tmp/rl62".into()));
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let _a = admit_tls_send(&mut el, token, b'a', ZC_PLAINTEXT);
        let _b = admit_tls_send(&mut el, token, b'b', ZC_PLAINTEXT);
        assert!(el.driver.submit_next_queued(conn_index));
        assert_eq!(
            UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data).tag(),
            Some(OpTag::SendMsgCoalesced)
        );
    }

    /// `-ENOMEM` on a zero-copy TLS run (with `F_MORE`, as the kernel can
    /// post it) sends the rest with one copying `sendmsg`, settles both sends
    /// in order, and frees all six slots once the notification lands.
    #[test]
    fn a_zero_copy_tls_run_refused_with_enomem_is_sent_with_one_copying_sendmsg() {
        let mut el = tls_zc_test_loop(1);
        let (conn_index, token, _peer) = tls_zc_conn(&mut el);
        let free_before = el.driver.send_copy_pool.free_count();
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let first = admit_tls_send(&mut el, token, b'a', ZC_PLAINTEXT);
        let second = admit_tls_send(&mut el, token, b'b', ZC_PLAINTEXT);
        assert!(el.driver.submit_next_queued(conn_index));
        let pushed = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        assert_eq!(pushed.tag(), Some(OpTag::SendMsgZc));
        let slab_idx = pushed.payload() as u16;
        let total = el.driver.send_slab.total_len(slab_idx);
        let enomem_before = metrics::POOL
            .value(metrics::pool::SEND_ZC_ENOMEM)
            .unwrap_or(0);

        el.test_dispatch_cqe(pushed.raw(), -libc::ENOMEM, ZC_F_MORE);
        assert!(
            matches!(
                last_pushed_op(&el),
                crate::backend::uring::sqe::Op::SendMsg { .. }
            ),
            "one plain sendmsg of the whole run"
        );
        assert!(
            metrics::POOL
                .value(metrics::pool::SEND_ZC_ENOMEM)
                .unwrap_or(0)
                > enomem_before
        );
        assert!(!el.driver.send_queues[conn_index as usize].room_waited);

        el.test_dispatch_cqe(pushed.raw(), total as i32, 0);
        el.drain_settled_sends();
        assert_eq!(
            el.executor.take_send_result(first).unwrap().unwrap(),
            ZC_PLAINTEXT as u32
        );
        assert_eq!(
            el.executor.take_send_result(second).unwrap().unwrap(),
            ZC_PLAINTEXT as u32
        );
        assert!(
            el.driver.send_slab.in_use(slab_idx),
            "the notification of the refused attempt is still owed"
        );
        assert_eq!(free_before - el.driver.send_copy_pool.free_count(), 6);
        el.test_dispatch_cqe(pushed.raw(), 0, ZC_F_NOTIF);
        assert!(!el.driver.send_slab.in_use(slab_idx));
        assert_eq!(el.driver.send_copy_pool.free_count(), free_before);
    }

    /// A run goes out with a copying `sendmsg` below the threshold, with the
    /// threshold off, on a Unix-domain connection, and on a connection at
    /// `zero_copy_hold_cap`, and so does a plaintext run at the threshold.
    #[test]
    fn tls_runs_below_the_threshold_on_unix_or_at_the_cap_are_copied() {
        let run_tag = |el: &mut AsyncEventLoop<NoopHandler>, token| {
            let _id = admit_tls_send(el, token, b'f', ZC_PLAINTEXT);
            UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data).tag()
        };
        // Below the threshold, and off.
        for threshold in [ZC_PLAINTEXT as u32 * 2, 0] {
            let mut el = tls_zc_test_loop(threshold);
            let (_c, token, _peer) = tls_zc_conn(&mut el);
            assert_eq!(
                run_tag(&mut el, token),
                Some(OpTag::SendMsgCoalesced),
                "threshold {threshold}"
            );
        }
        // Unix-domain.
        {
            let mut el = tls_zc_test_loop(1);
            let (conn_index, token, _peer) = tls_zc_conn(&mut el);
            el.driver.connections.get_mut(conn_index).unwrap().peer_addr =
                Some(crate::connection::PeerAddr::Unix("/tmp/rl62".into()));
            assert_eq!(run_tag(&mut el, token), Some(OpTag::SendMsgCoalesced));
        }
        // At the cap: the slab (8 entries) over half used, all of them this
        // connection's.
        {
            let mut el = make_test_loop_with_config(
                test_config_builder()
                    .send_pool(32, 16448)
                    .tls_send_zc_threshold(1)
                    .zero_copy_hold_cap(1)
                    .build()
                    .expect("valid config"),
            );
            let (conn_index, token, _peer) = tls_zc_conn(&mut el);
            let generation = token.generation;
            let iov = [libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 1,
            }];
            for _ in 0..5 {
                el.driver
                    .send_slab
                    .allocate(
                        conn_index,
                        generation,
                        &iov,
                        u16::MAX,
                        [const { None }; crate::buffer::send_slab::MAX_GUARDS],
                        0,
                        1,
                    )
                    .expect("a free entry");
            }
            assert_eq!(run_tag(&mut el, token), Some(OpTag::SendMsgCoalesced));
        }
        // Plaintext.
        {
            let mut el = tls_zc_test_loop(1);
            let conn_index = accept_connection(&mut el);
            let generation = el.driver.connections.generation(conn_index);
            let token = crate::handler::ConnId::new(conn_index, generation);
            el.driver
                .make_ctx()
                .send(token, &[b'p'; ZC_PLAINTEXT])
                .expect("send");
            assert_eq!(
                UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data).tag(),
                Some(OpTag::SendMsgCoalesced)
            );
        }
    }

    /// End to end over loopback TCP: two TLS sends sent as zero-copy runs
    /// reach a rustls peer in order, every record decrypts, and every slot
    /// comes back once the kernel's notifications land.
    #[test]
    fn zero_copy_tls_runs_reach_a_tcp_peer_in_order_and_return_every_slot() {
        zero_copy_tls_runs_reach_a_tcp_peer(tls_zc_test_loop(1));
    }

    /// The loopback test of
    /// `zero_copy_tls_runs_reach_a_tcp_peer_in_order_and_return_every_slot`
    /// on `el`. A run names the registered send pool when `el` has one
    /// (`tls_zc_fixed_buf`), so the kernel took the fixed-buffer
    /// `SENDMSG_ZC` if the records arrive.
    fn zero_copy_tls_runs_reach_a_tcp_peer(mut el: AsyncEventLoop<NoopHandler>) {
        use std::os::fd::{AsRawFd, OwnedFd};
        let (conn_index, token, mut peer) = tls_zc_conn(&mut el);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        el.driver
            .ring
            .register_files_update(conn_index, &[server.as_raw_fd()])
            .expect("register_files_update failed");
        let peer_fd = OwnedFd::from(client);
        let free_before = el.driver.send_copy_pool.free_count();

        let first = admit_tls_send(&mut el, token, b'x', ZC_PLAINTEXT);
        assert_eq!(
            UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data).tag(),
            Some(OpTag::SendMsgZc)
        );
        match el.driver.tls_zc_fixed_buf {
            Some(buf) => assert!(
                matches!(
                    last_pushed_op(&el),
                    crate::backend::uring::sqe::Op::SendMsgZcFixed { buf_index, .. } if buf_index == buf
                ),
                "the run names the registered send pool"
            ),
            None => assert!(matches!(
                last_pushed_op(&el),
                crate::backend::uring::sqe::Op::SendMsgZc { .. }
            )),
        }
        let second = admit_tls_send(&mut el, token, b'y', ZC_PLAINTEXT);
        let mut wire = Vec::new();
        let mut buf = vec![0u8; 1 << 16];
        for _ in 0..256 {
            if !el.driver.send_queues[conn_index as usize].in_flight
                && el.driver.send_copy_pool.free_count() == free_before
            {
                break;
            }
            while let Some(n) = try_recv(&peer_fd, &mut buf) {
                if n == 0 {
                    break;
                }
                wire.extend_from_slice(&buf[..n]);
            }
            el.driver
                .ring
                .submit_and_wait_timeout(1, std::time::Duration::from_millis(10))
                .ok();
            el.drain_completions();
        }
        while let Some(n) = try_recv(&peer_fd, &mut buf) {
            if n == 0 {
                break;
            }
            wire.extend_from_slice(&buf[..n]);
        }
        el.drain_settled_sends();
        for id in [first, second] {
            assert_eq!(
                el.executor
                    .take_send_result(id)
                    .expect("settled")
                    .expect("ok"),
                ZC_PLAINTEXT as u32
            );
        }
        let mut expect = vec![b'x'; ZC_PLAINTEXT];
        expect.extend_from_slice(&[b'y'; ZC_PLAINTEXT]);
        assert_eq!(peer.decrypt(&wire).as_deref(), Ok(&expect[..]));
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            free_before,
            "every slot came back after the notifications"
        );
        assert_eq!(el.driver.send_slab.free_count(), 8);
        drop(server);
    }

    /// A loop as `tls_zc_test_loop(1)` that registers its send pool
    /// (`tls_send_zc_registered`, RINGLINE-64), after the fixed-buffer send
    /// probe has run, as launch runs it before the workers start.
    fn tls_zc_registered_test_loop() -> AsyncEventLoop<NoopHandler> {
        let _ = crate::backend::uring::fixed_send::probe_once();
        make_test_loop_with_config(
            test_config_builder()
                .send_pool(32, 16448)
                .tls_send_zc_threshold(1)
                .tls_send_zc_registered(true)
                .tls_client(
                    ringline_tls_config::TlsClientConfig::builder()
                        .build()
                        .unwrap(),
                )
                .max_registered_regions(4)
                .build()
                .expect("valid config"),
        )
    }

    /// With `tls_send_zc_registered`, a worker whose probe passed a fixed
    /// `SENDMSG_ZC` from base pages (Linux 6.15 and later) registers its send
    /// pool in the slot past `max_registered_regions`, in base pages, and runs
    /// name it; on a kernel where the probe did not pass, the pool is not
    /// registered. Without the setting nothing is added to the table.
    #[test]
    fn tls_send_zc_registered_registers_the_send_pool_in_base_pages() {
        let el = tls_zc_registered_test_loop();
        let (start, len) = el.driver.send_copy_pool.backing_range();
        assert_eq!(len, 32 * 16448);
        if !crate::smaps::small_folios_always() {
            let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
            assert!(
                crate::smaps::base_pages_in(&smaps, start, len, crate::smaps::thp_configured()),
                "the pool was advised MADV_NOHUGEPAGE before it was touched"
            );
        }
        let multi = crate::backend::uring::fixed_send::allowed().base.multi;
        let iovecs = el.driver.fixed_buffers.iovecs();
        if multi {
            assert_eq!(iovecs.len(), 5, "four region slots and the pool's");
            assert_eq!(
                iovecs[4].iov_base as usize, start,
                "slot 4 is the send pool"
            );
            assert_eq!(iovecs[4].iov_len, len);
            assert!(el.driver.fixed_buffers.base_pages(4));
            assert_eq!(el.driver.tls_zc_fixed_buf, Some(4));
        } else {
            assert_eq!(
                iovecs.len(),
                4,
                "a pool no run would name is not registered"
            );
            assert_eq!(el.driver.tls_zc_fixed_buf, None);
        }
        eprintln!(
            "probe: fixed SENDMSG_ZC from the pool {}",
            if multi { "passes" } else { "does not pass" }
        );

        let plain = tls_zc_test_loop(1);
        assert_eq!(plain.driver.fixed_buffers.iovecs().len(), 64);
        assert_eq!(plain.driver.tls_zc_fixed_buf, None);
    }

    /// With `tls_send_zc_pool_huge_pages`, the pool is mapped 2 MiB-aligned
    /// and rounded up to 2 MiB, and where THP is `madvise` or `always` smaps
    /// shows huge pages in it. It is registered and named exactly when the
    /// probe passed a fixed `SENDMSG_ZC` from huge pages, which needs a kernel
    /// with the charge fix (`docs/fixed-buffer-sends.md`).
    #[test]
    fn a_huge_page_send_pool_is_in_huge_pages_and_named_only_where_the_probe_passes() {
        let _ = crate::backend::uring::fixed_send::probe_once();
        let el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(256, 16448)
                .tls_send_zc_threshold(1)
                .tls_send_zc_registered(true)
                .tls_client(
                    ringline_tls_config::TlsClientConfig::builder()
                        .build()
                        .unwrap(),
                )
                .tls_send_zc_pool_huge_pages(true)
                .max_registered_regions(4)
                .build()
                .expect("valid config"),
        );
        let (start, len) = el.driver.send_copy_pool.backing_range();
        assert_eq!(start % (2 << 20), 0, "2 MiB-aligned");
        assert_eq!(len, (256usize * 16448).next_multiple_of(2 << 20));
        let enabled = std::fs::read_to_string("/sys/kernel/mm/transparent_hugepage/enabled")
            .unwrap_or_default();
        let thp = enabled.contains("[always]") || enabled.contains("[madvise]");
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let kib = crate::smaps::anon_huge_kib_in(&smaps, start, len);
        eprintln!(
            "THP enabled: {}; pool AnonHugePages {kib} kB of {} kB",
            enabled.trim(),
            len / 1024
        );
        if thp {
            assert!(kib > 0, "THP {enabled} backs the pool with huge pages");
        }
        let multi = crate::backend::uring::fixed_send::allowed().huge.multi;
        let base_pages =
            crate::smaps::base_pages_in(&smaps, start, len, crate::smaps::thp_configured());
        assert!(!base_pages);
        assert_eq!(el.driver.tls_zc_fixed_buf, multi.then_some(4));
        assert_eq!(
            el.driver.fixed_buffers.iovecs().len(),
            if multi { 5 } else { 4 }
        );
        eprintln!(
            "probe: fixed SENDMSG_ZC from huge pages {}",
            if multi { "passes" } else { "does not pass" }
        );
    }

    /// The loopback test with the registered send pool: on a kernel whose
    /// probe passes a fixed `SENDMSG_ZC` the runs name the pool and the
    /// kernel sends them; on one where it does not they go out from plain
    /// iovecs, as without the setting.
    #[test]
    fn zero_copy_tls_runs_from_the_registered_pool_reach_a_tcp_peer_in_order() {
        zero_copy_tls_runs_reach_a_tcp_peer(tls_zc_registered_test_loop());
    }

    /// Over loopback with small socket buffers, a fixed-buffer run goes short
    /// (or waits on `EAGAIN`) while the peer does not read; once it reads,
    /// the rest is resent naming the pool from where the short send stopped,
    /// partway into a slot, and every record arrives in order. Skipped where
    /// the probe does not pass a fixed `SENDMSG_ZC` from base pages.
    #[test]
    fn a_short_fixed_tls_run_is_resent_from_the_pool_and_arrives_in_order() {
        use crate::backend::uring::sqe::Op;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let mut el = tls_zc_registered_test_loop();
        let Some(buf) = el.driver.tls_zc_fixed_buf else {
            eprintln!("skipped: the probe did not pass a fixed SENDMSG_ZC from base pages");
            return;
        };
        let (conn_index, token, mut peer) = tls_zc_conn(&mut el);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let small: libc::c_int = 4096;
        // SAFETY: plain socket calls on a descriptor this test owns; the
        // receive buffer is set before `connect` so the window starts small.
        let client = unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            assert!(fd >= 0, "socket");
            let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&small as *const libc::c_int).cast(),
                len,
            );
            let mut sa: libc::sockaddr_in = std::mem::zeroed();
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = port.to_be();
            sa.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
            let rc = libc::connect(
                fd,
                (&sa as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            );
            assert_eq!(rc, 0, "connect: {}", std::io::Error::last_os_error());
            OwnedFd::from_raw_fd(fd)
        };
        let (server, _) = listener.accept().expect("accept");
        // SAFETY: as above, on the accepted socket.
        unsafe {
            let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            libc::setsockopt(
                server.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&small as *const libc::c_int).cast(),
                len,
            );
        }
        el.driver
            .ring
            .register_files_update(conn_index, &[server.as_raw_fd()])
            .expect("register_files_update failed");
        let free_before = el.driver.send_copy_pool.free_count();

        let first = admit_tls_send(&mut el, token, b'm', ZC_PLAINTEXT);
        assert!(
            matches!(last_pushed_op(&el), Op::SendMsgZcFixed { buf_index, .. } if buf_index == buf)
        );
        let second = admit_tls_send(&mut el, token, b'n', ZC_PLAINTEXT);
        // The peer does not read yet: the run cannot all go.
        let mut short = false;
        for _ in 0..100 {
            el.driver
                .ring
                .submit_and_wait_timeout(1, std::time::Duration::from_millis(10))
                .ok();
            el.drain_completions();
            if el.driver.send_queues[conn_index as usize]
                .waiting_send
                .is_some()
            {
                short = true;
                break;
            }
        }
        assert!(short, "a run waits for room behind a full socket");
        let mut wire = Vec::new();
        let mut rbuf = vec![0u8; 1 << 16];
        let mut resent_fixed = false;
        let mut resent_plain = false;
        for _ in 0..2000 {
            if !el.driver.send_queues[conn_index as usize].in_flight
                && el.driver.send_copy_pool.free_count() == free_before
            {
                break;
            }
            while let Some(n) = try_recv(&client, &mut rbuf) {
                if n == 0 {
                    break;
                }
                wire.extend_from_slice(&rbuf[..n]);
            }
            el.driver
                .ring
                .submit_and_wait_timeout(1, std::time::Duration::from_millis(5))
                .ok();
            el.drain_completions();
            resent_fixed |= matches!(last_pushed_op(&el), Op::SendMsgZcFixed { buf_index, .. } if buf_index == buf);
            resent_plain |= matches!(last_pushed_op(&el), Op::SendMsgZc { .. });
        }
        while let Some(n) = try_recv(&client, &mut rbuf) {
            if n == 0 {
                break;
            }
            wire.extend_from_slice(&rbuf[..n]);
        }
        assert!(resent_fixed, "the rest is resent naming the pool");
        assert!(!resent_plain, "no resend fell back to plain iovecs");
        el.drain_settled_sends();
        for id in [first, second] {
            assert_eq!(
                el.executor
                    .take_send_result(id)
                    .expect("settled")
                    .expect("ok"),
                ZC_PLAINTEXT as u32
            );
        }
        let mut expect = vec![b'm'; ZC_PLAINTEXT];
        expect.extend_from_slice(&[b'n'; ZC_PLAINTEXT]);
        assert_eq!(peer.decrypt(&wire).as_deref(), Ok(&expect[..]));
        assert_eq!(el.driver.send_copy_pool.free_count(), free_before);
        drop(server);
    }

    /// A zero-copy run on a worker whose send pool is registered names its
    /// buffer, and the rest of a short send is resent naming it too. A run
    /// refused with `ENOMEM` still goes out as a copying `sendmsg`.
    #[test]
    fn a_zero_copy_tls_run_names_the_registered_pool_and_resends_its_rest_from_it() {
        use crate::backend::uring::sqe::Op;
        let mut el = tls_zc_test_loop(1);
        // A buffer index the kernel never sees: nothing here is submitted.
        el.driver.tls_zc_fixed_buf = Some(7);
        let (conn_index, token, _peer) = tls_zc_conn(&mut el);
        let fixed_before = metrics::RING
            .value(metrics::ring::TLS_SEND_ZC_FIXED)
            .unwrap_or(0);
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let first = admit_tls_send(&mut el, token, b'a', ZC_PLAINTEXT);
        let _second = admit_tls_send(&mut el, token, b'b', ZC_PLAINTEXT);
        assert!(el.driver.submit_next_queued(conn_index));
        let pushed = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        assert_eq!(pushed.tag(), Some(OpTag::SendMsgZc));
        assert!(matches!(
            last_pushed_op(&el),
            Op::SendMsgZcFixed { buf_index: 7, .. }
        ));
        assert!(
            metrics::RING
                .value(metrics::ring::TLS_SEND_ZC_FIXED)
                .unwrap_or(0)
                > fixed_before
        );
        let slab_idx = pushed.payload() as u16;
        let first_len = slab_entry_bytes(&el, slab_idx, 3).len() as i32;
        el.test_dispatch_cqe(pushed.raw(), first_len, ZC_F_MORE);
        el.drain_settled_sends();
        assert_eq!(
            el.executor.take_send_result(first).unwrap().unwrap(),
            ZC_PLAINTEXT as u32
        );
        let poll = pollout_ud(&el, conn_index);
        el.test_dispatch_cqe(poll, libc::POLLOUT as i32, 0);
        assert!(
            matches!(last_pushed_op(&el), Op::SendMsgZcFixed { buf_index: 7, .. }),
            "the rest names the pool too"
        );
        // A memlock refusal of the rest: a copying `sendmsg`, never fixed.
        el.test_dispatch_cqe(pushed.raw(), -libc::ENOMEM, 0);
        assert!(matches!(last_pushed_op(&el), Op::SendMsg { .. }));
    }

    /// The `Close` of an established TLS connection whose read half is open
    /// goes behind a `CloseDrain` receive, so a peer's unread close_notify
    /// and FIN do not turn the close into an RST (RINGLINE-57). One whose
    /// read half has ended, a plaintext one, and one still in its handshake
    /// close without it.
    #[test]
    fn only_an_open_tls_read_half_drains_before_its_close() {
        for (tls, read_open, established, drains) in [
            (true, true, true, true),
            (true, false, true, false),
            (false, true, true, false),
            (true, true, false, false),
        ] {
            let mut el = make_test_loop();
            let conn_index = accept_connection(&mut el);
            if tls {
                install_handshaked_tls(&mut el, conn_index);
            }
            if let Some(cs) = el.driver.connections.get_mut(conn_index) {
                cs.established = established;
                if !read_open {
                    cs.note_eof(false);
                }
                cs.lifecycle = Lifecycle::Closing;
            }
            el.driver
                .submit_committed_close(conn_index)
                .expect("the close chain is pushed");
            assert_eq!(el.driver.ring.pushed_closes, vec![(conn_index, false)]);
            let expected: Vec<u32> = if drains { vec![conn_index] } else { vec![] };
            assert_eq!(
                el.driver.ring.pushed_close_drains, expected,
                "tls {tls}, read open {read_open}, established {established}"
            );
        }
    }

    /// A Close that completes before the TLS receive it cancelled moves the
    /// receive's buffer allocation out of the dropped TLS state into the
    /// receive's entry, which frees it when the receive completes. The
    /// receive's SQE is pushed but never submitted, so the kernel never writes
    /// into the allocation this test frees.
    #[cfg(not(feature = "tls-buffered"))]
    #[test]
    fn a_close_before_the_tls_receive_completes_moves_the_allocation() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let (_ours, _peer) = attach_socketpair(&mut el, conn_index);
        install_handshaked_tls(&mut el, conn_index);
        assert!(!el.driver.arm_direct_recv_or_close(conn_index, None));
        let slot = el
            .driver
            .connections
            .get(conn_index)
            .unwrap()
            .recv_direct_slot;
        el.test_dispatch_cqe(UserData::encode(OpTag::Close, conn_index, 0).raw(), 0, 0);
        assert!(matches!(
            &el.driver.direct_recvs[slot as usize],
            Some(crate::backend::uring::driver::DirectRecv {
                buf: crate::backend::uring::driver::DirectRecvBuf::Tls(Some(_)),
                ..
            })
        ));
        el.test_dispatch_cqe(
            UserData::encode(OpTag::RecvDirect, conn_index, slot).raw(),
            -libc::ECANCELED,
            0,
        );
        assert!(el.driver.direct_recvs[slot as usize].is_none());
    }

    /// Worker shutdown with a TLS receive in flight ends the receive in the TLS
    /// state before the Close drops it, so the Close finds none in flight.
    #[test]
    fn shutdown_ends_an_in_flight_tls_receive() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let (_ours, _peer) = attach_socketpair(&mut el, conn_index);
        install_handshaked_tls(&mut el, conn_index);
        assert!(!el.driver.arm_direct_recv_or_close(conn_index, None));
        el.driver.ring.flush().unwrap();
        el.driver.run_shutdown();
        assert!(el.driver.direct_recvs.iter().all(Option::is_none));
        assert!(el.driver.connections.get(conn_index).is_none());
        assert!(!el.driver.tls_table.as_ref().unwrap().has(conn_index));
    }

    /// Run `conn_index`'s queued sends through the real ring until it is idle,
    /// then return everything that reached `peer`.
    fn flush_sends_to_peer(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
        peer: &std::os::fd::OwnedFd,
    ) -> Vec<u8> {
        for _ in 0..64 {
            if !el.driver.send_queues[conn_index as usize].in_flight {
                break;
            }
            el.driver
                .ring
                .submit_and_wait(1)
                .expect("submit_and_wait failed");
            el.drain_completions();
        }
        assert!(
            !el.driver.send_queues[conn_index as usize].in_flight,
            "sends did not drain"
        );
        let mut wire = Vec::new();
        let mut buf = [0u8; 65536];
        while let Some(n) = try_recv(peer, &mut buf) {
            if n == 0 {
                break;
            }
            wire.extend_from_slice(&buf[..n]);
        }
        wire
    }

    /// Take free send-pool slots until only `leave` remain; hand them back
    /// with [`release_slots`].
    fn hold_all_but(el: &mut AsyncEventLoop<NoopHandler>, leave: usize) -> Vec<u16> {
        let mut held = Vec::new();
        while el.driver.send_copy_pool.free_count() > leave {
            let (slot, _p, _l) = el
                .driver
                .send_copy_pool
                .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"x")
                .unwrap();
            held.push(slot);
        }
        held
    }

    fn release_slots(el: &mut AsyncEventLoop<NoopHandler>, held: Vec<u16>) {
        for slot in held {
            el.driver.send_copy_pool.release(slot);
        }
    }

    /// A plain TLS send that the pool cannot cover must be refused *before*
    /// rustls seals a record. Encrypting first and running out partway left
    /// the sealed records' sequence numbers spent with no ciphertext on the
    /// wire, so every later record failed `bad_record_mac` at the peer —
    /// and the connection was left open to send them.
    ///
    /// One free slot holds the first record of a two-record send, which is
    /// exactly where the old path ran dry.
    #[test]
    fn plain_tls_send_refuses_before_encrypting_when_the_pool_is_short() {
        let mut el = tls_bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let (_ours, peer_fd) = attach_socketpair(&mut el, conn_index);
        let mut peer = install_handshaked_tls_with_peer(&mut el, conn_index);

        let held = hold_all_but(&mut el, 1);
        let err = {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, &[b'z'; 16448])
                .expect_err("one free slot cannot cover a two-record send")
        };
        assert_eq!(err.kind(), io::ErrorKind::Other, "{err}");
        assert_eq!(el.driver.send_copy_pool.free_count(), 1);
        assert!(
            !el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .close_requested(),
            "a pre-encryption refusal is backpressure, not a dead connection"
        );

        // The refusal spent no sequence number: once the pool frees up, the
        // next record decrypts.
        release_slots(&mut el, held);
        {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, b"hello").expect("the pool has room now");
        }
        let wire = flush_sends_to_peer(&mut el, conn_index, &peer_fd);
        assert_eq!(peer.decrypt(&wire).as_deref(), Ok(&b"hello"[..]));
    }

    /// A plain TLS send wider than the whole pool can never be admitted. It
    /// used to be discovered mid-encryption, after rustls had sealed records
    /// for it; now it is refused up front with `InvalidInput`, like the
    /// plaintext path, and the connection carries on.
    #[test]
    fn plain_tls_send_wider_than_the_pool_is_refused_up_front() {
        let mut el = tls_bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let (_ours, peer_fd) = attach_socketpair(&mut el, conn_index);
        let mut peer = install_handshaked_tls_with_peer(&mut el, conn_index);

        // Nine records into an eight-slot pool.
        let err = {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, &vec![b'z'; 9 * 16384])
                .expect_err("nine records cannot fit eight slots")
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        assert_eq!(el.driver.send_copy_pool.free_count(), 8);

        {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, b"hello").expect("a small send still fits");
        }
        let wire = flush_sends_to_peer(&mut el, conn_index, &peer_fd);
        assert_eq!(peer.decrypt(&wire).as_deref(), Ok(&b"hello"[..]));
    }

    /// `send_parts` on a TLS connection gathers and encrypts through the same
    /// path, so it gets the same pre-encryption refusal.
    #[test]
    fn tls_send_parts_refuses_before_encrypting_when_the_pool_is_short() {
        let mut el = tls_bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let (_ours, peer_fd) = attach_socketpair(&mut el, conn_index);
        let mut peer = install_handshaked_tls_with_peer(&mut el, conn_index);

        let held = hold_all_but(&mut el, 1);
        let big = [b'z'; 16448];
        let err = {
            let mut ctx = el.driver.make_ctx();
            ctx.send_parts(token)
                .unwrap()
                .copy(&big[..8000])
                .copy(&big[8000..])
                .submit()
                .expect_err("one free slot cannot cover a two-record send")
        };
        assert_eq!(err.kind(), io::ErrorKind::Other, "{err}");
        assert!(
            !el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .close_requested()
        );

        release_slots(&mut el, held);
        {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, b"hello").expect("the pool has room now");
        }
        let wire = flush_sends_to_peer(&mut el, conn_index, &peer_fd);
        assert_eq!(peer.decrypt(&wire).as_deref(), Ok(&b"hello"[..]));
    }

    /// A plain TLS send whose slot size has no ciphertext bound (the
    /// unbuffered engine with a slot too small to hold one whole record) is
    /// refused with `InvalidInput` before rustls mutates: nothing is taken
    /// from the pool and the connection stays open. `Config::validate`
    /// rejects such a slot for every configured rustls config, so this test
    /// installs TLS state directly, after validation.
    #[cfg(not(feature = "tls-buffered"))]
    #[test]
    fn plain_tls_send_whose_slot_size_has_no_bound_is_refused_before_encrypting() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(8, 4096)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let (_ours, _peer_fd) = attach_socketpair(&mut el, conn_index);
        install_handshaked_tls(&mut el, conn_index);
        assert_eq!(
            el.driver
                .tls_table
                .as_ref()
                .unwrap()
                .ciphertext_capacity(conn_index, 16384)
                .unwrap()
                .slots(4096),
            None,
            "the premise: this slot size has no expressible bound"
        );
        let free_before = el.driver.send_copy_pool.free_count();

        let err = {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, &[b'z'; 16384])
        }
        .expect_err("a 4 KiB slot cannot bound a TLS send");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("send_copy_slot_size"),
            "the refusal names the slot size: {err}"
        );
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            free_before,
            "nothing was encrypted"
        );
        let conn = el.driver.connections.get(conn_index).expect("still open");
        assert!(
            !conn.close_requested(),
            "a refusal before rustls mutates closes nothing"
        );
    }

    /// A bounded TLS send whose slot size has no ciphertext bound is refused
    /// with `InvalidInput`, naming the knob, before rustls mutates: nothing
    /// is taken from the pool and the connection stays open. `Config::validate`
    /// rejects such a slot size, so this installs TLS state after validation,
    /// as the test above does.
    #[cfg(not(feature = "tls-buffered"))]
    #[test]
    fn send_bounded_refuses_a_tls_send_whose_slot_size_has_no_bound() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(8, 4096)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let (_ours, _peer_fd) = attach_socketpair(&mut el, conn_index);
        install_handshaked_tls(&mut el, conn_index);
        let id = el.executor.register_send(conn_index);
        let free_before = el.driver.send_copy_pool.free_count();

        let err = {
            let mut ctx = el.driver.make_ctx();
            ctx.send_bounded(token, &[b'z'; 100], id)
        }
        .expect_err("a 4 KiB slot cannot bound a TLS send");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("send_copy_slot_size"),
            "the refusal names the slot size: {err}"
        );
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            free_before,
            "nothing was encrypted"
        );
        let conn = el.driver.connections.get(conn_index).expect("still open");
        assert!(
            !conn.close_requested(),
            "a refusal before rustls mutates closes nothing"
        );
    }

    /// Departure 1, end to end on the path the series was built for: a
    /// bounded **TLS** send whose SQE cannot be pushed.
    ///
    /// This is the case #318's original design got wrong. Its fix was to
    /// return `WouldBlock` and let the future retry the whole logical send —
    /// but by then rustls has advanced its record sequence for ciphertext
    /// that never reached the wire, so the re-encrypted records carry
    /// sequence numbers the peer is not expecting and it fails the connection
    /// with `bad_record_mac`. PR 4 refined the rule: park the *built* SQE and
    /// re-push the same bytes, which re-runs no encryption at all.
    ///
    /// What this pins is that a bounded TLS send takes that path for as long
    /// as the ring refuses it: it never re-encrypts, nothing resolves, the
    /// connection stays open, and once the push goes through the peer
    /// decrypts the records (#830 removed the cap that failed the send and
    /// closed the connection after two refused retries).
    #[test]
    fn bounded_tls_send_parks_and_goes_out_without_re_encrypting() {
        let mut el = tls_bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let (_ours, peer_fd) = attach_socketpair(&mut el, conn_index);
        let mut peer = install_handshaked_tls_with_peer(&mut el, conn_index);

        let free_before = el.driver.send_copy_pool.free_count();

        // The initial push and three retries are refused.
        el.driver.ring.force_push_failures(4);
        let id = admit_bounded_send(&mut el, token, &[b'z'; 512], 2);

        // Parked, not failed, and nothing resolved yet: the bytes are still
        // committed to this connection's stream.
        assert_eq!(
            el.driver.pending_send_retries,
            vec![(conn_index, generation)],
            "a full SQ parks the built SQE rather than failing the send"
        );
        for retry in 1..=3 {
            el.drain_send_retries();
            el.drain_settled_sends();
            assert!(
                el.executor.take_send_result(id).is_none(),
                "retry {retry}: nothing resolves while the entry is parked"
            );
            assert!(
                !el.driver
                    .connections
                    .get(conn_index)
                    .expect("the connection stays open")
                    .close_requested(),
                "retry {retry}: a refused push closes nothing"
            );
        }

        el.drain_send_retries();
        assert!(el.driver.pending_send_retries.is_empty());
        let wire = flush_sends_to_peer(&mut el, conn_index, &peer_fd);
        assert_eq!(
            peer.decrypt(&wire).as_deref(),
            Ok(&[b'z'; 512][..]),
            "the parked records decrypt: none was re-encrypted or dropped"
        );
        el.drain_settled_sends();
        assert_eq!(
            el.executor
                .take_send_result(id)
                .expect("the send completed")
                .expect("the send succeeded"),
            512
        );
        assert_eq!(el.driver.send_copy_pool.free_count(), free_before);
    }

    /// Series PR 8 on the io_uring side: a bounded TLS send is admitted
    /// against the *ciphertext* bound before `encrypt_to_sends` runs, and the
    /// encryption never beats that bound.
    #[test]
    fn bounded_tls_send_is_admitted_against_the_ciphertext_bound() {
        let mut el = tls_bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let (_ours, _peer) = attach_socketpair(&mut el, conn_index);
        install_handshaked_tls(&mut el, conn_index);

        // Fits in one slot as plaintext but spans two records, so plaintext
        // sizing and ciphertext sizing give different answers.
        const PLAINTEXT: usize = 16448;
        let bound = el
            .driver
            .tls_table
            .as_ref()
            .unwrap()
            .ciphertext_capacity(conn_index, PLAINTEXT)
            .expect("the connection has TLS state");
        assert_eq!(bound.records(), 3);
        assert_eq!(bound.slots(16448), Some(3));

        let free_before = el.driver.send_copy_pool.free_count();
        assert_eq!(free_before, 8);
        let _id = admit_bounded_send(
            &mut el,
            token,
            &[b'z'; PLAINTEXT],
            bound.slots(16448).unwrap(),
        );

        let used = free_before - el.driver.send_copy_pool.free_count();
        assert!(
            used > PLAINTEXT.div_ceil(16448),
            "the ciphertext genuinely costs more slots than the plaintext \
             would have reserved ({used} used)"
        );
        assert!(
            used <= 3,
            "encryption must never beat the bound it was admitted against \
             ({used} used against a bound of 3)"
        );
    }

    /// The refusal has to happen *before* rustls mutates. Once a record is
    /// sealed the sequence number is spent, so by departure 1 a shortfall
    /// discovered mid-encryption closes the connection instead of applying
    /// backpressure. With only enough free slots for the plaintext, admission
    /// must still refuse.
    #[test]
    fn bounded_tls_send_refuses_before_encrypting_when_the_bound_does_not_fit() {
        let mut el = tls_bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let (_ours, _peer) = attach_socketpair(&mut el, conn_index);
        install_handshaked_tls(&mut el, conn_index);

        // Leave two free slots: enough for one slot of plaintext, short of the
        // three-slot ciphertext bound.
        let mut held = Vec::new();
        while el.driver.send_copy_pool.free_count() > 2 {
            let (slot, _p, _l) = el
                .driver
                .send_copy_pool
                .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"x")
                .unwrap();
            held.push(slot);
        }

        const PLAINTEXT: usize = 16448;
        let task_id = parked_standalone(&mut el.executor);
        let id = el
            .executor
            .enqueue_send_capacity(conn_index, generation, 3, task_id);
        let err = {
            let mut ctx = el.driver.make_ctx();
            ctx.send_bounded(token, &[b'z'; PLAINTEXT], id)
                .expect_err("two free slots cannot cover a three-slot bound")
        };
        assert_eq!(err.kind(), std::io::ErrorKind::Other, "{err}");

        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            2,
            "a refusal must not have encrypted anything"
        );
        assert!(
            el.driver.connections.get(conn_index).is_some(),
            "backpressure, not a closed connection"
        );

        for slot in held {
            el.driver.send_copy_pool.release(slot);
        }
    }

    /// One id, one settle: a single-slot bounded send resolves `Ok` with the
    /// length its caller passed, when its own CQE lands and not before.
    #[test]
    fn bounded_send_single_slot_settles_ok_with_the_logical_length() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let (_ours, peer) = attach_socketpair(&mut el, conn_index);

        let id = admit_bounded_send(&mut el, token, b"hello", 1);
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            7,
            "the message took exactly one slot"
        );
        assert!(
            el.executor.take_send_result(id).is_none(),
            "nothing may resolve before the completion"
        );

        complete_one_cqe(&mut el);

        let result = el
            .executor
            .take_send_result(id)
            .expect("the send CQE must settle the operation");
        assert_eq!(
            result.expect("the send succeeded"),
            5,
            "a bounded send reports the length its caller passed"
        );
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            8,
            "the completion returned the slot"
        );
        let mut buf = [0u8; 16];
        assert_eq!(drain_peer(&peer, &mut buf), 5);
        assert_eq!(&buf[..5], b"hello");
    }

    /// A message wider than one pool slot goes to the kernel as one
    /// `sendmsg` over its slots, and its one completion reports the logical
    /// length and returns every slot.
    #[test]
    fn a_multi_slot_bounded_send_is_one_sendmsg_and_settles_once() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let (_ours, peer) = attach_socketpair(&mut el, conn_index);

        // 100 bytes over 64-byte slots: chunks of 64 and 36.
        let payload = vec![b'm'; 100];
        let id = admit_bounded_send(&mut el, token, &payload, 2);
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            6,
            "the premise of this test: the message really is two slots"
        );
        assert!(
            el.driver.send_queues[conn_index as usize].queue.is_empty(),
            "both chunks went to the ring as one sendmsg; nothing is queued"
        );

        // The one completion carries both chunks and settles the operation.
        complete_one_cqe(&mut el);
        let result = el
            .executor
            .take_send_result(id)
            .expect("the run's completion settles the operation");
        assert_eq!(
            result.expect("the send succeeded"),
            100,
            "the logical length, not a chunk's"
        );
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            8,
            "both slots came back"
        );

        let mut buf = [0u8; 128];
        assert_eq!(drain_peer(&peer, &mut buf), 100);
    }

    /// A plain `send` wider than one pool slot also goes to the kernel as one
    /// `sendmsg`, whose completion returns every slot.
    #[test]
    fn a_multi_slot_send_is_one_sendmsg() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let (_ours, peer) = attach_socketpair(&mut el, conn_index);

        // 150 bytes over 64-byte slots: chunks of 64, 64 and 22.
        let payload = vec![b'n'; 150];
        el.driver.make_ctx().send(token, &payload).expect("send");
        assert_eq!(el.driver.send_copy_pool.free_count(), 5, "three slots");
        assert!(
            el.driver.send_queues[conn_index as usize].queue.is_empty(),
            "all three chunks went to the ring as one sendmsg"
        );

        complete_one_cqe(&mut el);
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            8,
            "one completion returned every slot"
        );
        let mut buf = [0u8; 256];
        assert_eq!(drain_peer(&peer, &mut buf), 150);
    }

    /// A zero-length bounded send queues no SQE, so no CQE will ever settle
    /// it: `send_bounded` settles it itself, synchronously, through
    /// `Driver::settled_sends`. This is why that queue's payload
    /// is an `io::Result` and not an `io::Error` — its defining property is
    /// the *missing completion*, not failure.
    #[test]
    fn zero_length_bounded_send_settles_ok_without_a_cqe() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);

        let id = admit_bounded_send(&mut el, token, b"", 0);
        assert!(
            el.driver.send_queues[conn_index as usize].queue.is_empty()
                && !el.driver.send_queues[conn_index as usize].in_flight,
            "an empty message produces no SQE at all"
        );
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            8,
            "and takes no slot"
        );
        assert_eq!(
            el.driver.settled_sends.len(),
            1,
            "so the driver settles it itself"
        );

        el.drain_settled_sends();
        let result = el
            .executor
            .take_send_result(id)
            .expect("the synchronous settle reached the executor");
        assert_eq!(result.expect("an empty send succeeds"), 0);
    }

    /// A partial write resubmits the remainder in place; the id stays on the
    /// slot and is settled exactly once, by the completion that finishes the
    /// message and with the whole length — never the partial count.
    #[test]
    fn bounded_send_partial_write_settles_once_with_the_whole_length() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        let id = submitted_id(&mut el, conn_index, generation);
        let data = [b'p'; 20];
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, &data)
            .unwrap();
        el.driver.send_copy_pool.set_send_id(slot, id, 20);
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );

        // 8 of 20 bytes: the handler keeps the slot (and its id) and
        // resubmits the remainder.
        el.test_dispatch_cqe(ud.raw(), 8, 0);
        assert!(
            el.driver.send_copy_pool.in_use(slot),
            "a partial write keeps its slot"
        );
        assert!(
            el.executor.take_send_result(id).is_none(),
            "a partial write must not settle the operation"
        );

        // The remaining 12 finish it.
        el.test_dispatch_cqe(ud.raw(), 12, 0);
        let result = el
            .executor
            .take_send_result(id)
            .expect("the finishing CQE settles the operation");
        assert_eq!(
            result.expect("the send succeeded"),
            20,
            "the whole message, not the 12 bytes of the finishing CQE"
        );
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "the finishing CQE returns the slot"
        );
    }

    /// A coalesced run settles the id that `submit_next_queued_inner` lifted
    /// off the run's final pool slot and onto the slab entry — with
    /// the carried logical length, not the run's wire total.
    #[test]
    fn coalesced_run_settles_the_id_lifted_onto_the_slab_entry() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (_ours, peer) = attach_socketpair(&mut el, conn_index);

        let id = submitted_id(&mut el, conn_index, generation);

        // Two chunks of one logical send behind an in-flight send: a
        // coalescable run.
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let c0 = built_copy_send(&mut el, conn_index, b"aa");
        let c1 = built_copy_send(&mut el, conn_index, b"bbb");
        // Deliberately neither chunk's length and not the run's 5 wire
        // bytes: under TLS the number the caller passed is a plaintext
        // length no completion handler can recompute, which is the whole
        // reason it travels with the id.
        el.driver.send_copy_pool.set_send_id(c1.pool_slot, id, 99);
        let last_slot = c1.pool_slot;
        {
            let q = &mut el.driver.send_queues[conn_index as usize].queue;
            q.push_back(c0);
            q.push_back(c1);
        }

        assert!(
            el.driver.submit_next_queued(conn_index),
            "the run must coalesce and push"
        );
        assert!(
            el.driver.send_queues[conn_index as usize].queue.is_empty(),
            "the whole run was popped"
        );
        assert_eq!(
            el.driver.send_copy_pool.take_send_id(last_slot),
            None,
            "the id moved off the pool slot onto the slab entry"
        );

        complete_one_cqe(&mut el);

        let result = el
            .executor
            .take_send_result(id)
            .expect("the coalesced CQE settles the operation");
        assert_eq!(
            result.expect("the send succeeded"),
            99,
            "the carried logical length, not the 5 bytes on the wire"
        );
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            8,
            "both slots came back with the coalesced completion"
        );
        let mut buf = [0u8; 16];
        assert_eq!(drain_peer(&peer, &mut buf), 5);
        assert_eq!(&buf[..5], b"aabbb");
    }

    /// An awaited send queued behind a send that fails is drained with the
    /// queue, and fails `ConnectionAborted`: its bytes never reach the wire.
    #[test]
    fn a_queued_awaited_send_fails_when_the_send_ahead_of_it_fails() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let (slot, _p, _l) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"ahead")
            .unwrap();
        let ahead = await_slot(&mut el, conn_index, slot, 5);
        let behind = built_copy_send(&mut el, conn_index, b"behind");
        let queued = await_slot(&mut el, conn_index, behind.pool_slot, 6);
        el.driver.send_queues[conn_index as usize]
            .queue
            .push_back(behind);
        el.driver.send_queues[conn_index as usize].in_flight = true;

        let ud = UserData::encode(OpTag::Send, conn_index, slot as u32);
        el.test_dispatch_cqe(ud.raw(), -libc::ECONNRESET, 0);

        assert_eq!(
            send_result(&mut el, ahead)
                .expect("the failed send settled")
                .expect_err("it failed")
                .raw_os_error(),
            Some(libc::ECONNRESET)
        );
        assert_eq!(
            send_result(&mut el, queued)
                .expect("the drained send settled")
                .expect_err("it never reached the wire")
                .kind(),
            io::ErrorKind::ConnectionAborted
        );
    }

    /// A queued zero-copy batch carries its send on its slab entry, and a
    /// drain of the queue fails it like a copied send.
    #[test]
    fn a_queued_zero_copy_send_fails_when_the_queue_is_drained() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, msg_ptr) = el
            .driver
            .send_slab
            .allocate(conn_index, generation, &iovecs, u16::MAX, guards, 0, 100)
            .expect("slab room");
        let id = await_slab(&mut el, conn_index, slab_idx, 100);
        let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
        let entry = crate::backend::uring::sqe::Sqe::send_msg_zc(conn_index, msg_ptr, ud.raw());
        let state = &mut el.driver.send_queues[conn_index as usize];
        state.queue.push_back(crate::handler::BuiltSend {
            entry,
            pool_slot: u16::MAX,
            slab_idx,
        });
        state.in_flight = true;

        el.driver.drain_conn_send_queue(conn_index);

        assert_eq!(
            send_result(&mut el, id)
                .expect("the drained zero-copy send settled")
                .expect_err("it never reached the wire")
                .kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert!(!el.driver.send_slab.in_use(slab_idx));
    }

    /// A zero-copy send settles on its operation CQE, before the
    /// notification that frees its guards.
    #[test]
    fn a_zero_copy_send_settles_before_its_notification() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _msg) = el
            .driver
            .send_slab
            .allocate(conn_index, generation, &iovecs, u16::MAX, guards, 0, 100)
            .expect("slab room");
        let id = await_slab(&mut el, conn_index, slab_idx, 100);
        let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);

        // The operation CQE, with a notification still to come.
        el.test_dispatch_cqe(ud.raw(), 100, CQE_F_MORE);
        assert_eq!(send_result(&mut el, id).unwrap().unwrap(), 100);
        assert!(
            el.driver.send_slab.in_use(slab_idx),
            "the entry waits for its notification"
        );

        el.test_dispatch_cqe(ud.raw(), 0, CQE_F_NOTIF);
        assert!(!el.driver.send_slab.in_use(slab_idx));
    }

    /// An awaited send that is refused, or submits nothing, leaves no entry
    /// in the completion table: no completion would ever free it.
    #[test]
    fn a_refused_awaited_send_leaves_no_entry() {
        use crate::handler::SendPart;
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let conn = ConnCtx::new(conn_index, generation);
        // Another send is in flight.
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let huge = vec![0u8; 1 << 24];
        let kind = |r: io::Result<crate::SendCompletion>| r.err().map(|e| e.kind());
        for _ in 0..10 {
            with_driver_state(&mut el, || {
                assert_eq!(kind(conn.send(&huge)), Some(io::ErrorKind::InvalidInput));

                // `build`: an empty batch, a closure that never submits, and
                // a copy batch wider than one pool slot.
                let empty = conn.send_parts().build(|b| b.submit());
                assert_eq!(kind(empty), Some(io::ErrorKind::InvalidInput));
                let unsubmitted = conn.send_parts().build(|b| {
                    let _unsubmitted = b.copy(b"x");
                    Ok(())
                });
                assert_eq!(kind(unsubmitted), Some(io::ErrorKind::InvalidInput));
                let oversize = conn.send_parts().build(|b| b.copy(&huge).submit());
                assert_eq!(kind(oversize), Some(io::ErrorKind::InvalidInput));

                // `submit_batch`: an empty batch, and an oversize copy batch.
                let empty = conn.send_parts().submit_batch(Vec::new());
                assert_eq!(
                    empty.err().map(|e| e.kind()),
                    Some(io::ErrorKind::InvalidInput)
                );
                let oversize = conn.send_parts().submit_batch(vec![SendPart::Copy(&huge)]);
                assert_eq!(
                    oversize.err().map(|e| e.kind()),
                    Some(io::ErrorKind::InvalidInput)
                );
            });
        }
        assert_eq!(el.executor.send_completions.live(), 0);

        // A whole-accumulator forward, which goes out zero-copy at this
        // size, refused because the send slab is full.
        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        while el
            .driver
            .send_slab
            .allocate(
                conn_index,
                generation,
                &iovecs,
                u16::MAX,
                [const { None }; crate::buffer::send_slab::MAX_GUARDS],
                0,
                100,
            )
            .is_some()
        {}
        let message = vec![9u8; 5000];
        assert!(el.driver.accumulators.append(conn_index, &message));
        let data = el.driver.accumulators.data(conn_index);
        // SAFETY: the accumulator is not touched before the call below.
        let view = unsafe { std::slice::from_raw_parts(data.as_ptr(), data.len()) };
        let refused = with_driver_state(&mut el, || {
            crate::runtime::io::as_reader_callback(conn_index, || {
                conn.forward_recv_buf(view).map(drop)
            })
        });
        assert_eq!(
            refused.err().map(|e| e.kind()),
            Some(io::ErrorKind::Other),
            "the slab is full"
        );
        assert_eq!(el.driver.accumulators.data(conn_index), &message[..]);
        assert_eq!(el.executor.send_completions.live(), 0);
    }

    /// A `build` closure that panics leaves no entry in the completion table:
    /// the id was registered before the closure ran.
    #[test]
    fn a_panicking_build_closure_leaves_no_entry() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let conn = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        for _ in 0..10 {
            let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                with_driver_state(&mut el, || {
                    conn.send_parts()
                        .build(|_b| -> io::Result<()> { panic!("a build closure panics") })
                })
            }));
            assert!(built.is_err(), "the panic reached the caller");
        }
        assert_eq!(el.executor.send_completions.live(), 0);
    }

    /// A `submit_batch` whose guard panics while the batch is built leaves no
    /// entry: the id was registered before the guard's code ran, and the
    /// slab entry the guard was moved into is released.
    #[test]
    fn a_panicking_guard_in_submit_batch_leaves_no_entry() {
        struct PanickingRegion(Vec<u8>);
        impl crate::SendGuard for PanickingRegion {
            fn as_bytes(&self) -> &[u8] {
                &self.0
            }
            fn region(&self) -> crate::RegionId {
                panic!("a guard's region panics")
            }
        }
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let conn = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let slab_free = el.driver.send_slab.free_count();
        for _ in 0..10 {
            let submitted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                with_driver_state(&mut el, || {
                    // At or above `send_zc_threshold`, so `build_with_guards`
                    // reads the guard's region.
                    let guard = crate::GuardBox::new(PanickingRegion(vec![7; 8192]));
                    conn.send_parts()
                        .submit_batch(vec![crate::handler::SendPart::Guard(guard)])
                })
            }));
            assert!(submitted.is_err(), "the panic reached the caller");
        }
        assert_eq!(el.executor.send_completions.live(), 0);
        assert_eq!(
            el.driver.send_slab.free_count(),
            slab_free,
            "the panic released the slab entry it ran in"
        );
    }

    /// A guard of 48 bytes held inside the guard value, in no registered
    /// region.
    struct InlineGuard([u8; 48]);

    impl crate::SendGuard for InlineGuard {
        fn as_bytes(&self) -> &[u8] {
            &self.0
        }
        fn region(&self) -> crate::RegionId {
            crate::RegionId::UNREGISTERED
        }
    }

    /// A zero-copy send of a guard whose bytes are inside the guard value
    /// names the bytes where the slab entry stores the guard, which it holds
    /// until the notification arrives, not where the guard was before it was
    /// moved there (F4).
    #[test]
    fn an_inline_guard_is_sent_from_where_the_slab_entry_stores_it() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_zc_threshold(16)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        let conn = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let sent = with_driver_state(&mut el, || {
            let guard = crate::GuardBox::new(InlineGuard([0xAB; 48]));
            conn.send_parts()
                .submit_batch(vec![crate::handler::SendPart::Guard(guard)])
        });
        assert!(sent.is_ok(), "{:?}", sent.err());
        let ud = el
            .driver
            .ring
            .last_pushed
            .as_ref()
            .expect("the send was pushed")
            .user_data;
        let ud = crate::completion::UserData(ud);
        assert_eq!(ud.tag(), Some(crate::completion::OpTag::SendMsgZc));
        let slab_idx = ud.payload() as u16;
        let stored = el
            .driver
            .send_slab
            .guard(slab_idx, 0)
            .expect("the entry holds the guard")
            .as_bytes();
        let iov = el.driver.send_slab.iovec(slab_idx, 0);
        assert_eq!(iov.iov_base as *const u8, stored.as_ptr());
        assert_eq!(iov.iov_len, 48);
        assert_eq!(el.driver.send_slab.total_len(slab_idx), 48);
    }

    /// A guard whose `as_bytes` panics on its third call. A `submit_batch`
    /// of one guard at or above `send_zc_threshold` calls it in
    /// `total_part_len`, in `SendBuilder::guard`, and then in
    /// `build_with_guards`, after the guard was moved into a slab entry.
    struct PanicsInItsEntry(std::cell::Cell<u32>, Vec<u8>);

    impl crate::SendGuard for PanicsInItsEntry {
        fn as_bytes(&self) -> &[u8] {
            let calls = self.0.get() + 1;
            self.0.set(calls);
            if calls == 3 {
                panic!("a guard's as_bytes panics in its slab entry");
            }
            &self.1
        }
        fn region(&self) -> crate::RegionId {
            crate::RegionId::UNREGISTERED
        }
    }

    /// A guard whose `as_bytes` panics when the slab entry reads it releases
    /// the entry: the panic reaches the caller and the slab has as many free
    /// entries as before.
    #[test]
    fn a_guard_that_panics_in_its_slab_entry_releases_the_entry() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let conn = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let slab_free = el.driver.send_slab.free_count();
        let len = el.driver.send_zc_threshold as usize;
        for _ in 0..slab_free + 2 {
            let submitted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                with_driver_state(&mut el, || {
                    let guard = crate::GuardBox::new(PanicsInItsEntry(
                        std::cell::Cell::new(0),
                        vec![7; len],
                    ));
                    conn.send_parts()
                        .submit_batch(vec![crate::handler::SendPart::Guard(guard)])
                })
            }));
            assert!(submitted.is_err(), "the panic reached the caller");
        }
        assert_eq!(el.executor.send_completions.live(), 0);
        assert_eq!(el.driver.send_slab.free_count(), slab_free);
    }

    /// A `build` closure that panics after its send was submitted leaves no
    /// entry, and the send's completion, when it arrives, settles nothing: not
    /// the withdrawn id, and not a later send that took its slot in the table.
    #[test]
    fn a_panic_after_a_submitted_build_settles_nothing() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let conn = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            with_driver_state(&mut el, || {
                let _ = conn.send_parts().build(|b| -> io::Result<()> {
                    b.copy(b"x").submit()?;
                    panic!("a build closure panics after submit")
                });
            })
        }));
        assert!(panicked.is_err(), "the panic reached the caller");
        assert_eq!(el.executor.send_completions.live(), 0);
        let ud = el
            .driver
            .ring
            .last_pushed
            .as_ref()
            .expect("the send was pushed")
            .user_data;

        // A later send takes the withdrawn id's slot in the table.
        let later = el.executor.register_send(conn_index);
        el.test_dispatch_cqe(ud, 1, 0);
        assert!(
            !el.driver.send_queues[conn_index as usize].in_flight,
            "the completion was handled"
        );
        assert!(
            el.executor.take_send_result(later).is_none(),
            "the completion settled a later send"
        );
        el.executor.withdraw_send(later);
        assert_eq!(el.executor.send_completions.live(), 0);
    }

    /// A send owned by its connection's own task is abandoned when the
    /// connection is torn down, and the completion that arrives after the
    /// slot is reused frees its entry without settling it.
    #[test]
    fn a_stale_completion_for_a_dropped_send_settles_nothing() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let old_gen = el.driver.connections.generation(conn_index);
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"orphaned")
            .unwrap();
        crate::runtime::CURRENT_TASK_ID.with(|c| c.set(conn_index));
        let id = await_slot(&mut el, conn_index, slot, 8);
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, old_gen),
        );

        // The future is dropped with the task (its `Drop` cancels the
        // entry), the release frees what it left, and the slot is reused.
        el.executor.cancel_send(id);
        el.executor.remove_connection(conn_index);
        el.driver.connections.release(conn_index);
        let reused = el.driver.connections.allocate().unwrap();
        assert_eq!(reused, conn_index, "test premise: index reused");
        assert_eq!(
            el.executor.send_completions.live(),
            0,
            "nothing left behind"
        );

        el.test_dispatch_cqe(ud.raw(), 8, 0);

        assert_eq!(el.executor.send_completions.live(), 0);
        assert!(send_result(&mut el, id).is_none());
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

    /// A connection task dropped by the Close CQE is dropped with the driver
    /// state installed, so the futures it holds clean up as they do inside a
    /// poll.
    #[test]
    fn a_connection_task_dropped_by_the_close_cqe_is_dropped_inside_the_executor() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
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
        let close_ud = UserData::encode(OpTag::Close, conn_index, 0);
        el.test_dispatch_cqe(close_ud.raw(), 0, 0);
        assert!(
            el.driver.connections.get(conn_index).is_none(),
            "the Close CQE released the slot"
        );
        assert_eq!(
            DROPPED_IN_EXECUTOR.with(|c| c.get()),
            Some(true),
            "the task's futures see the executor when they drop"
        );
    }

    /// A zero-copy retry dropped because its connection's Close is submitted
    /// fails the send it carries with `ECANCELED`.
    #[test]
    fn a_retry_dropped_at_close_fails_its_send() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _msg) = el
            .driver
            .send_slab
            .allocate(conn_index, generation, &iovecs, u16::MAX, guards, 0, 100)
            .expect("slab room");
        let id = await_slab(&mut el, conn_index, slab_idx, 100);
        el.driver.send_queues[conn_index as usize].close_submitted = true;
        el.driver.push_zc_retry(conn_index, generation, slab_idx);
        el.drain_resubmit_retries();
        assert_eq!(
            send_result(&mut el, id)
                .expect("the dropped retry settled its send")
                .expect_err("it never went out")
                .raw_os_error(),
            Some(libc::ECANCELED)
        );
    }

    /// A zero-copy send whose completion reports zero bytes fails
    /// `WriteZero`, as a copied send does.
    #[test]
    fn a_zero_byte_zero_copy_completion_settles_write_zero() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _msg) = el
            .driver
            .send_slab
            .allocate(conn_index, generation, &iovecs, u16::MAX, guards, 0, 100)
            .expect("slab room");
        let id = await_slab(&mut el, conn_index, slab_idx, 100);
        let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
        el.test_dispatch_cqe(ud.raw(), 0, 0);
        assert_eq!(
            send_result(&mut el, id)
                .expect("settled")
                .expect_err("no bytes went out")
                .kind(),
            io::ErrorKind::WriteZero
        );
    }

    /// A terminal send error settles `Err` with the errno and returns the
    /// slot.
    #[test]
    fn send_error_settles_err_and_releases_the_slot() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        let id = submitted_id(&mut el, conn_index, generation);
        let (slot, _p, _l) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"doomed")
            .unwrap();
        el.driver.send_copy_pool.set_send_id(slot, id, 6);
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );

        el.test_dispatch_cqe(ud.raw(), -libc::ECONNRESET, 0);

        let err = el
            .executor
            .take_send_result(id)
            .expect("the error CQE settles the operation")
            .expect_err("the send failed");
        assert_eq!(
            err.raw_os_error(),
            Some(libc::ECONNRESET),
            "the bounded send gets the real errno"
        );
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "the error path returns the slot"
        );
    }

    /// A zero-result send completion is a *failure*: a truncated count would
    /// read to the caller as a short write of its message.
    #[test]
    fn zero_length_send_completion_settles_write_zero() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        let id = submitted_id(&mut el, conn_index, generation);
        let (slot, _p, _l) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"nothing went")
            .unwrap();
        el.driver.send_copy_pool.set_send_id(slot, id, 12);
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );

        el.test_dispatch_cqe(ud.raw(), 0, 0);

        let err = el
            .executor
            .take_send_result(id)
            .expect("a zero-result CQE settles the operation")
            .expect_err("a bounded send never reports a truncated count");
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
    }

    /// The settled length is the one carried with the id, not the completing
    /// chunk's byte count. This is the shape a TLS send has: `send_awaited`
    /// and `send_bounded` attach the id to the final *ciphertext* chunk (the
    /// one `encrypt_to_sends` tags `OpTag::Send`) together with the
    /// *plaintext* length, because no handler can recompute it: the chunk
    /// itself is one TLS record.
    ///
    /// The slot here holds stand-in ciphertext, not a real record: this test
    /// module has no TLS harness (no `tls_table`, no handshake), so what is
    /// pinned is `handle_send`'s half of the rule, not `encrypt_to_sends`'s.
    #[test]
    fn a_send_settles_with_the_carried_length_not_the_wire_bytes() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        let id = submitted_id(&mut el, conn_index, generation);
        let ciphertext = [b'c'; 30];
        let (slot, _p, _l) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, &ciphertext)
            .unwrap();
        // 12 bytes of plaintext became 30 bytes on the wire.
        el.driver.send_copy_pool.set_send_id(slot, id, 12);
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );

        el.test_dispatch_cqe(ud.raw(), 30, 0);

        let result = el
            .executor
            .take_send_result(id)
            .expect("the operation resolved");
        assert_eq!(
            result.expect("the send succeeded"),
            12,
            "the caller's length, not the record's"
        );
    }

    /// A forced close of a connection whose `Shutdown` is in the kernel keeps
    /// `write = Shutdown`: a repeat `shutdown_write` submits no second
    /// `Shutdown`, and the Close still waits for the first one's CQE.
    #[test]
    fn a_forced_close_keeps_an_in_flight_shutdown_recorded() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        // As `shutdown_write` leaves an idle connection once its SQE is
        // accepted.
        el.driver.connections.get_mut(conn_index).unwrap().write =
            crate::connection::WriteHalf::Shutdown;
        el.driver.send_queues[conn_index as usize].shutdown_inflight = true;

        el.driver.close_connection(conn_index);
        el.driver.force_finalize_close(conn_index);
        let conn = el.driver.connections.get(conn_index).unwrap();
        assert!(
            matches!(conn.write, crate::connection::WriteHalf::Shutdown),
            "the forced close dropped the record of the Shutdown in the kernel"
        );
        assert!(!el.driver.send_queues[conn_index as usize].close_submitted);

        el.driver.ring.last_pushed = None;
        {
            let mut ctx = el.driver.make_ctx();
            ctx.shutdown_write(token);
        }
        assert!(
            el.driver.ring.last_pushed.is_none(),
            "a second Shutdown was submitted"
        );
        assert!(el.driver.send_queues[conn_index as usize].shutdown_inflight);

        let ud = UserData::encode(OpTag::Shutdown, conn_index, generation);
        el.test_dispatch_cqe(ud.raw(), 0, 0);
        el.finalize_pending_closes();
        assert!(el.driver.send_queues[conn_index as usize].close_submitted);
    }

    /// A `Shutdown` CQE that reports an error (here `ENOTCONN`, the socket
    /// already closed) is counted under `shutdown_failed`, and still
    /// releases the Close it held. A successful one is not counted.
    #[test]
    fn a_failed_shutdown_is_counted_and_releases_the_close() {
        let mut el = make_test_loop();
        let first = accept_connection(&mut el);
        let second = accept_connection(&mut el);
        for &c in &[first, second] {
            let state = &mut el.driver.send_queues[c as usize];
            state.close_pending = true;
            state.shutdown_inflight = true;
        }
        let count = || {
            metrics::CONNECTIONS
                .value(metrics::conn::SHUTDOWN_FAILED)
                .unwrap_or(0)
        };

        let before = count();
        let generation = el.driver.connections.generation(first);
        el.test_dispatch_cqe(
            UserData::encode(OpTag::Shutdown, first, generation).raw(),
            0,
            0,
        );
        assert_eq!(count(), before, "a successful Shutdown was counted");

        let generation = el.driver.connections.generation(second);
        el.test_dispatch_cqe(
            UserData::encode(OpTag::Shutdown, second, generation).raw(),
            -libc::ENOTCONN,
            0,
        );
        assert!(count() > before, "the failed Shutdown was not counted");
        assert!(
            !el.driver.send_queues[second as usize].shutdown_inflight,
            "the failed Shutdown still holds the Close"
        );
        el.finalize_pending_closes();
        assert!(
            el.driver.send_queues[second as usize].close_submitted,
            "the Close was never committed"
        );
    }

    /// `shutdown_write` on a connection whose close is requested submits
    /// nothing: the Close ends the write half, as on mio.
    #[test]
    fn shutdown_write_after_a_requested_close_submits_nothing() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        el.driver.close_connection(conn_index);

        el.driver.ring.last_pushed = None;
        {
            let mut ctx = el.driver.make_ctx();
            ctx.shutdown_write(token);
        }
        assert!(
            el.driver.ring.last_pushed.is_none(),
            "a Shutdown was submitted behind a requested close"
        );
        let conn = el.driver.connections.get(conn_index).unwrap();
        assert!(matches!(conn.write, crate::connection::WriteHalf::Open));
        assert!(!el.driver.send_queues[conn_index as usize].shutdown_inflight);
    }

    /// The #518 gate. `Shutdown` names its socket as the registered-file slot
    /// `Fixed(conn_index)`, so the `Close` that frees that slot for the next
    /// accept must not be submitted while the `Shutdown` is still in the kernel
    /// — otherwise the FIN can land on the slot's *next* occupant, half-closing
    /// a live connection whose next send then fails `EPIPE`.
    ///
    /// Measured before the fix at 49/400 rounds with 16 connections and 0/400
    /// with the handler's `shutdown_write()` removed, which is what identified
    /// the op.
    #[test]
    fn close_waits_for_the_shutdown_cqe_before_freeing_the_slot() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        // A deferred shutdown went out and its CQE has not landed.
        el.driver.send_queues[conn_index as usize].shutdown_inflight = true;
        el.driver.close_connection(conn_index);
        assert!(
            el.driver.send_queues[conn_index as usize].close_pending,
            "the close is requested"
        );
        assert!(
            !el.driver.send_queues[conn_index as usize].close_submitted,
            "Close must not be submitted while a Shutdown SQE names this slot"
        );
        el.driver.try_finalize_close(conn_index);
        assert!(
            !el.driver.send_queues[conn_index as usize].close_submitted,
            "re-driving the finalize must still hold off"
        );

        // The Shutdown CQE lands: the flag clears, the close is registered
        // again, and the end-of-iteration drain commits it.
        let ud = UserData::encode(OpTag::Shutdown, conn_index, generation);
        el.test_dispatch_cqe(ud.raw(), 0, 0);
        assert!(
            !el.driver.send_queues[conn_index as usize].shutdown_inflight,
            "its own CQE clears the flag"
        );
        el.finalize_pending_closes();
        assert!(
            el.driver.send_queues[conn_index as usize].close_submitted,
            "the Shutdown CQE re-registers the close for the drain"
        );
    }

    /// A `Shutdown` CQE whose slot has already been recycled must be rejected on
    /// its generation and counted, not allowed to clear the new occupant's flag
    /// (domain invariant 3). The gate above should make this unreachable, which
    /// is why `shutdown_stale` being nonzero is worth knowing about.
    #[test]
    fn stale_shutdown_cqe_is_rejected_on_its_generation() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        el.driver.send_queues[conn_index as usize].shutdown_inflight = true;
        let stale = UserData::encode(OpTag::Shutdown, conn_index, generation.wrapping_add(1));
        el.test_dispatch_cqe(stale.raw(), 0, 0);
        assert!(
            el.driver.send_queues[conn_index as usize].shutdown_inflight,
            "a CQE from a previous occupant must not clear this occupant's flag"
        );
    }

    /// `handle_send`'s `close_submitted` gate: a partial completion arriving
    /// after the Close SQE went out must not resubmit the remainder behind
    /// it. The slot goes back and the bounded send is cancelled rather than
    /// left waiting for a CQE that will never be asked for.
    #[test]
    fn partial_send_after_close_submitted_settles_the_bounded_send() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        let id = submitted_id(&mut el, conn_index, generation);
        let data = [b'x'; 20];
        let (slot, _p, _l) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, &data)
            .unwrap();
        el.driver.send_copy_pool.set_send_id(slot, id, 20);
        el.driver.send_queues[conn_index as usize].close_submitted = true;

        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );
        el.test_dispatch_cqe(ud.raw(), 8, 0);

        let err = el
            .executor
            .take_send_result(id)
            .expect("the close_submitted gate must settle the operation")
            .expect_err("the remainder was never sent");
        assert_eq!(err.raw_os_error(), Some(libc::ECANCELED));
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "the gate returns the slot"
        );
    }

    /// A `TlsSend` completion after the close is submitted settles the send
    /// its slot carries with `ECANCELED`. No id reaches a `TlsSend` slot by
    /// construction today (the id-carrying chunk is tagged `OpTag::Send`);
    /// the settle keeps that from becoming a hang if it ever does.
    #[test]
    fn tls_send_close_submitted_settles_instead_of_returning_silently() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        let id = submitted_id(&mut el, conn_index, generation);
        let ciphertext = [b'c'; 20];
        let (slot, _p, _l) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, &ciphertext)
            .unwrap();
        el.driver.send_copy_pool.set_send_id(slot, id, 20);
        el.driver.send_queues[conn_index as usize].close_submitted = true;

        let ud = UserData::encode(
            OpTag::TlsSend,
            conn_index,
            UserData::send_payload(slot, generation),
        );
        el.test_dispatch_cqe(ud.raw(), 8, 0);

        let err = el
            .executor
            .take_send_result(id)
            .expect("the silent return must still settle the operation")
            .expect_err("the remainder was never sent");
        assert_eq!(err.raw_os_error(), Some(libc::ECANCELED));
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "the gate returns the slot"
        );
    }

    /// `drain_resubmit_retries` keeps a bounded send's resubmit for as long as
    /// the ring refuses it, and the send settles with its length once the
    /// resubmit completes (#830; the retry cap used to settle it `Err` and
    /// close the connection).
    #[test]
    fn copy_retry_settles_the_bounded_send_once_the_resubmit_lands() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (_ours, peer) = attach_socketpair(&mut el, conn_index);

        let id = submitted_id(&mut el, conn_index, generation);
        let (slot, _p, _l) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"stuck")
            .unwrap();
        el.driver.send_copy_pool.set_send_id(slot, id, 5);
        el.driver.send_queues[conn_index as usize].in_flight = true;
        el.driver
            .push_copy_retry(conn_index, generation, slot, OpTag::Send);

        el.driver.ring.force_push_failures(3);
        for retry in 1..=3 {
            el.drain_resubmit_retries();
            assert_eq!(el.driver.copy_retries().len(), 1, "retry {retry}");
            el.drain_settled_sends();
            assert!(
                el.executor.take_send_result(id).is_none(),
                "retry {retry}: nothing resolves while the ring refuses"
            );
        }
        el.drain_resubmit_retries();
        assert!(el.driver.copy_retries().is_empty());
        el.driver
            .ring
            .submit_and_wait(1)
            .expect("submit_and_wait failed");
        el.drain_completions();
        el.drain_settled_sends();
        assert_eq!(
            el.executor
                .take_send_result(id)
                .expect("the resubmit settled the operation")
                .expect("the resubmit landed"),
            5
        );
        assert!(!el.driver.send_copy_pool.in_use(slot));
        let conn = el.driver.connections.get(conn_index).expect("open");
        assert!(!conn.close_requested());
        let mut buf = [0u8; 16];
        assert_eq!(try_recv(&peer, &mut buf), Some(5));
        assert_eq!(&buf[..5], b"stuck");
    }

    /// Queue two awaited copy sends, `aa` and `bbb`, behind an in-flight
    /// send, then let the in-flight one finish, so both go out as one
    /// coalesced `sendmsg` (#628). Returns their ids and the slab entry.
    fn two_pipelined_sends(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
        generation: u32,
    ) -> (SendId, SendId, u16) {
        let first = submitted_id(el, conn_index, generation);
        let second = submitted_id(el, conn_index, generation);
        el.driver.send_queues[conn_index as usize].in_flight = true;
        for (id, data) in [(first, &b"aa"[..]), (second, b"bbb")] {
            let built = built_copy_send(el, conn_index, data);
            el.driver
                .send_copy_pool
                .set_send_id(built.pool_slot, id, data.len() as u32);
            el.driver.send_queues[conn_index as usize]
                .queue
                .push_back(built);
        }
        assert!(el.driver.submit_next_queued(conn_index));
        assert!(
            el.driver.send_queues[conn_index as usize].queue.is_empty(),
            "both sends left in one operation"
        );
        let pushed = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        assert_eq!(pushed.tag(), Some(OpTag::SendMsgCoalesced));
        (first, second, pushed.payload() as u16)
    }

    /// Two pipelined sends coalesced into one `sendmsg` each settle with their
    /// own length, not the run's total.
    #[test]
    fn pipelined_sends_coalesce_and_each_settles_with_its_own_length() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (first, second, slab_idx) = two_pipelined_sends(&mut el, conn_index, generation);
        let ud = UserData::encode(OpTag::SendMsgCoalesced, conn_index, slab_idx as u32);
        el.test_dispatch_cqe(ud.raw(), 5, 0);
        assert_eq!(el.executor.take_send_result(first).unwrap().unwrap(), 2);
        assert_eq!(el.executor.take_send_result(second).unwrap().unwrap(), 3);
        assert!(!el.driver.send_slab.in_use(slab_idx));
    }

    /// Under `Budget` a coalesced run that settles two awaited sends
    /// ends one wait: when the run came back short and waited for room, the
    /// connection is not idle once both have settled. Calling
    /// `end_logical_send` once per settled send, the second call would clear
    /// what the first recorded, and this would fail.
    #[test]
    fn a_coalesced_run_that_waited_leaves_its_connection_not_idle() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(8, 64)
                .send_admission_order(crate::SendAdmissionOrder::Budget { slots: 32 })
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (first, second, slab_idx) = two_pipelined_sends(&mut el, conn_index, generation);
        let ud = UserData::encode(OpTag::SendMsgCoalesced, conn_index, slab_idx as u32);
        // One byte of five: the run waits for room.
        el.test_dispatch_cqe(ud.raw(), 1, 0);
        assert!(el.driver.send_queues[conn_index as usize].room_waited);
        // Room: the rest is resubmitted and goes out whole.
        let poll = pollout_ud(&el, conn_index);
        el.test_dispatch_cqe(poll, libc::POLLOUT as i32, 0);
        el.test_dispatch_cqe(ud.raw(), 4, 0);
        assert_eq!(el.executor.take_send_result(first).unwrap().unwrap(), 2);
        assert_eq!(el.executor.take_send_result(second).unwrap().unwrap(), 3);
        assert!(!el.driver.send_idle(conn_index), "the run waited for room");
    }

    /// A partial write that covers the first send settles it at once; an
    /// error on the rest fails only the second.
    #[test]
    fn a_partial_write_settles_the_sends_it_covers() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (first, second, slab_idx) = two_pipelined_sends(&mut el, conn_index, generation);
        let ud = UserData::encode(OpTag::SendMsgCoalesced, conn_index, slab_idx as u32);
        el.test_dispatch_cqe(ud.raw(), 2, 0);
        assert_eq!(el.executor.take_send_result(first).unwrap().unwrap(), 2);
        assert!(
            el.executor.take_send_result(second).is_none(),
            "still in flight"
        );
        el.test_dispatch_cqe(ud.raw(), -libc::EPIPE, 0);
        let err = el.executor.take_send_result(second).unwrap().unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EPIPE));
    }

    /// Three awaited sends coalesced: a real error before any byte fails all
    /// three.
    #[test]
    fn error_fails_every_send_in_the_run() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let ids: Vec<SendId> = (0..3)
            .map(|_| submitted_id(&mut el, conn_index, generation))
            .collect();
        el.driver.send_queues[conn_index as usize].in_flight = true;
        for (id, data) in ids.iter().zip([&b"aa"[..], b"bbb", b"cccc"]) {
            let built = built_copy_send(&mut el, conn_index, data);
            el.driver
                .send_copy_pool
                .set_send_id(built.pool_slot, *id, data.len() as u32);
            el.driver.send_queues[conn_index as usize]
                .queue
                .push_back(built);
        }
        assert!(el.driver.submit_next_queued(conn_index));
        let pushed = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        assert_eq!(pushed.tag(), Some(OpTag::SendMsgCoalesced));
        el.test_dispatch_cqe(pushed.raw(), -libc::EPIPE, 0);
        for id in ids {
            let err = el
                .executor
                .take_send_result(id)
                .expect("settled")
                .unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::EPIPE));
        }
    }

    /// Successive partial writes, each covering one more send, then the
    /// rest: each send settles once with its own length.
    #[test]
    fn successive_partials_settle_in_order() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let ids: Vec<SendId> = (0..3)
            .map(|_| submitted_id(&mut el, conn_index, generation))
            .collect();
        el.driver.send_queues[conn_index as usize].in_flight = true;
        for (id, data) in ids.iter().zip([&b"aa"[..], b"bbb", b"cccc"]) {
            let built = built_copy_send(&mut el, conn_index, data);
            el.driver
                .send_copy_pool
                .set_send_id(built.pool_slot, *id, data.len() as u32);
            el.driver.send_queues[conn_index as usize]
                .queue
                .push_back(built);
        }
        assert!(el.driver.submit_next_queued(conn_index));
        let ud = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        // 1 byte: nothing covered.
        el.test_dispatch_cqe(ud.raw(), 1, 0);
        assert!(el.executor.take_send_result(ids[0]).is_none());
        // 3 more (total 4): first covered, second not (ends at 5).
        el.test_dispatch_cqe(ud.raw(), 3, 0);
        assert_eq!(el.executor.take_send_result(ids[0]).unwrap().unwrap(), 2);
        assert!(el.executor.take_send_result(ids[1]).is_none());
        // 1 more (total 5): second covered exactly.
        el.test_dispatch_cqe(ud.raw(), 1, 0);
        assert_eq!(el.executor.take_send_result(ids[1]).unwrap().unwrap(), 3);
        assert!(el.executor.take_send_result(ids[2]).is_none());
        el.test_dispatch_cqe(ud.raw(), 4, 0);
        assert_eq!(el.executor.take_send_result(ids[2]).unwrap().unwrap(), 4);
        assert!(!el.driver.send_slab.in_use(ud.payload() as u16));
    }

    /// A coalesced push failure puts every lifted id back; the retry then
    /// settles each send with its own length.
    #[test]
    fn push_failure_restores_every_id() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let ids: Vec<SendId> = (0..2)
            .map(|_| submitted_id(&mut el, conn_index, generation))
            .collect();
        el.driver.send_queues[conn_index as usize].in_flight = true;
        for (id, data) in ids.iter().zip([&b"aa"[..], b"bbb"]) {
            let built = built_copy_send(&mut el, conn_index, data);
            el.driver
                .send_copy_pool
                .set_send_id(built.pool_slot, *id, data.len() as u32);
            el.driver.send_queues[conn_index as usize]
                .queue
                .push_back(built);
        }
        el.driver.ring.force_push_failures(1);
        assert!(!el.driver.submit_next_queued(conn_index));
        el.drain_send_retries();
        assert!(el.driver.send_queues[conn_index as usize].queue.is_empty());
        let ud = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        assert_eq!(ud.tag(), Some(OpTag::SendMsgCoalesced));
        el.test_dispatch_cqe(ud.raw(), 5, 0);
        assert_eq!(el.executor.take_send_result(ids[0]).unwrap().unwrap(), 2);
        assert_eq!(el.executor.take_send_result(ids[1]).unwrap().unwrap(), 3);
    }

    /// A slab-full fall-through puts every lifted id back on its slot, so the
    /// single-submit path settles each send.
    #[test]
    fn slab_full_restores_every_id() {
        let mut el = bounded_test_loop();
        el.driver.send_slab = crate::buffer::send_slab::InFlightSendSlab::new(0);
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let ids: Vec<SendId> = (0..2)
            .map(|_| submitted_id(&mut el, conn_index, generation))
            .collect();
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let mut slots = Vec::new();
        for (id, data) in ids.iter().zip([&b"aa"[..], b"bbb"]) {
            let built = built_copy_send(&mut el, conn_index, data);
            slots.push(built.pool_slot);
            el.driver
                .send_copy_pool
                .set_send_id(built.pool_slot, *id, data.len() as u32);
            el.driver.send_queues[conn_index as usize]
                .queue
                .push_back(built);
        }
        assert!(el.driver.submit_next_queued(conn_index));
        // The head left alone; the second still owns its id on its slot.
        assert_eq!(
            el.driver.send_copy_pool.take_send_id(slots[1]),
            Some((ids[1], 3))
        );
        el.driver.send_copy_pool.set_send_id(slots[1], ids[1], 3);
        let ud = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        el.test_dispatch_cqe(ud.raw(), 2, 0);
        assert_eq!(el.executor.take_send_result(ids[0]).unwrap().unwrap(), 2);
    }

    /// A TLS-internal ciphertext chunk that fails closes the connection
    /// (`handle_send`); coalesced with a following chunk, it still does.
    #[test]
    fn coalesced_tls_chunk_error_closes_connection() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.send_queues[conn_index as usize].in_flight = true;
        for (tag, data) in [
            (OpTag::TlsSend, &b"record-1"[..]),
            (OpTag::Send, b"record-2"),
        ] {
            let (slot, ptr, len) = el
                .driver
                .send_copy_pool
                .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
                .unwrap();
            let ud = UserData::encode(tag, conn_index, UserData::send_payload(slot, generation));
            let entry =
                crate::backend::uring::sqe::Sqe::stream_send(conn_index, ptr, len, ud.raw());
            el.driver.send_queues[conn_index as usize]
                .queue
                .push_back(crate::handler::BuiltSend {
                    entry,
                    pool_slot: slot,
                    slab_idx: u16::MAX,
                });
        }
        assert!(el.driver.submit_next_queued(conn_index));
        let ud = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        assert_eq!(
            ud.tag(),
            Some(OpTag::SendMsgCoalesced),
            "TLS chunks coalesced"
        );
        el.test_dispatch_cqe(ud.raw(), -104, 0);
        finish_abort_drain_empty(&mut el, conn_index);
        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_none() || conn.unwrap().close_requested(),
            "connection not closed after a TLS ciphertext send error"
        );
    }

    /// Queue two `Send`-tagged chunks behind an in-flight send and coalesce
    /// them; returns the coalesced operation's user_data.
    fn two_send_tagged_chunks(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) -> UserData {
        let generation = el.driver.connections.generation(conn_index);
        el.driver.send_queues[conn_index as usize].in_flight = true;
        for data in [&b"record-1"[..], b"record-2"] {
            let (slot, ptr, len) = el
                .driver
                .send_copy_pool
                .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
                .unwrap();
            let ud = UserData::encode(
                OpTag::Send,
                conn_index,
                UserData::send_payload(slot, generation),
            );
            let entry =
                crate::backend::uring::sqe::Sqe::stream_send(conn_index, ptr, len, ud.raw());
            el.driver.send_queues[conn_index as usize]
                .queue
                .push_back(crate::handler::BuiltSend {
                    entry,
                    pool_slot: slot,
                    slab_idx: u16::MAX,
                });
        }
        assert!(el.driver.submit_next_queued(conn_index));
        let ud = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        assert_eq!(ud.tag(), Some(OpTag::SendMsgCoalesced));
        ud
    }

    /// Two single-record TLS sends: every chunk is tagged `Send`, and an
    /// error closes the connection.
    #[test]
    fn tls_connection_run_of_final_chunks_closes_on_error() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        install_handshaked_tls(&mut el, conn_index);
        let ud = two_send_tagged_chunks(&mut el, conn_index);
        el.test_dispatch_cqe(ud.raw(), -104, 0);
        let conn = el.driver.connections.get(conn_index);
        assert!(conn.is_none() || conn.unwrap().close_requested());
    }

    /// The same run on a plaintext connection closes too, and tells the
    /// reader why.
    #[test]
    fn plaintext_run_error_closes_and_tells_the_reader() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let ud = two_send_tagged_chunks(&mut el, conn_index);
        el.test_dispatch_cqe(ud.raw(), -104, 0);
        assert_send_error_aborted(&mut el, conn_index, generation, libc::ECONNRESET);
    }

    /// With the close already submitted, a partial write settles the sends it
    /// covers and cancels every other send in the run.
    #[test]
    fn a_partial_write_after_the_close_cancels_the_rest() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let ids: Vec<SendId> = (0..3)
            .map(|_| submitted_id(&mut el, conn_index, generation))
            .collect();
        el.driver.send_queues[conn_index as usize].in_flight = true;
        for (id, data) in ids.iter().zip([&b"aa"[..], b"bbb", b"cccc"]) {
            let built = built_copy_send(&mut el, conn_index, data);
            el.driver
                .send_copy_pool
                .set_send_id(built.pool_slot, *id, data.len() as u32);
            el.driver.send_queues[conn_index as usize]
                .queue
                .push_back(built);
        }
        assert!(el.driver.submit_next_queued(conn_index));
        let ud = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        el.driver.send_queues[conn_index as usize].close_submitted = true;
        el.test_dispatch_cqe(ud.raw(), 2, 0);
        assert_eq!(el.executor.take_send_result(ids[0]).unwrap().unwrap(), 2);
        for &id in &ids[1..] {
            let err = el
                .executor
                .take_send_result(id)
                .expect("settled")
                .unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::ECANCELED));
        }
    }

    /// With the close already submitted, `EAGAIN` cancels every send in the
    /// run.
    #[test]
    fn eagain_after_the_close_cancels_every_send() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (first, second, slab_idx) = two_pipelined_sends(&mut el, conn_index, generation);
        el.driver.send_queues[conn_index as usize].close_submitted = true;
        let ud = UserData::encode(OpTag::SendMsgCoalesced, conn_index, slab_idx as u32);
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        for id in [first, second] {
            let err = el
                .executor
                .take_send_result(id)
                .expect("settled")
                .unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::ECANCELED));
        }
    }

    /// A coalesced resubmit the ring keeps refusing settles none of its
    /// sends; once it is pushed, its completion settles each with its own
    /// length (#830).
    #[test]
    fn the_coalesced_retry_settles_every_send_once_pushed() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (first, second, slab_idx) = two_pipelined_sends(&mut el, conn_index, generation);
        el.driver
            .push_coalesced_retry(conn_index, generation, slab_idx);
        el.driver.ring.force_push_failures(3);
        el.driver.ring.last_pushed = None;
        for retry in 1..=3 {
            el.drain_resubmit_retries();
            assert_eq!(
                el.driver.coalesced_retries(),
                vec![(conn_index, generation, slab_idx)],
                "retry {retry}: the entry stays"
            );
            for id in [first, second] {
                assert!(el.executor.take_send_result(id).is_none(), "retry {retry}");
            }
        }
        el.drain_resubmit_retries();
        assert!(el.driver.coalesced_retries().is_empty());
        let pushed = UserData(el.driver.ring.last_pushed.as_ref().unwrap().user_data);
        assert_eq!(pushed.tag(), Some(OpTag::SendMsgCoalesced));
        assert_eq!(pushed.payload() as u16, slab_idx);
        el.test_dispatch_cqe(pushed.raw(), 5, 0);
        assert_eq!(el.executor.take_send_result(first).unwrap().unwrap(), 2);
        assert_eq!(el.executor.take_send_result(second).unwrap().unwrap(), 3);
    }

    /// `drain_resubmit_retries` keeps the slab entry, its pool slots and the
    /// id it carries for as long as the ring refuses the resubmit; the
    /// completion of the pushed resubmit settles the id with its logical
    /// length and returns every slot (#830).
    #[test]
    fn coalesced_retry_settles_the_bounded_send_once_pushed() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        let id = submitted_id(&mut el, conn_index, generation);
        let (s0, p0, l0) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"aa")
            .unwrap();
        let (s1, p1, l1) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"bbb")
            .unwrap();
        let iovecs = [
            libc::iovec {
                iov_base: p0 as *mut libc::c_void,
                iov_len: l0 as usize,
            },
            libc::iovec {
                iov_base: p1 as *mut libc::c_void,
                iov_len: l1 as usize,
            },
        ];
        let (slab_idx, _msg) = el
            .driver
            .send_slab
            .allocate_coalesced(
                conn_index,
                generation,
                &iovecs,
                &[s0, s1],
                l0 + l1,
                Some((id, 99, l0 + l1)),
            )
            .expect("slab room");
        el.driver.send_queues[conn_index as usize].in_flight = true;
        el.driver
            .push_coalesced_retry(conn_index, generation, slab_idx);

        el.driver.ring.force_push_failures(3);
        for retry in 1..=3 {
            el.drain_resubmit_retries();
            assert_eq!(el.driver.coalesced_retries().len(), 1, "retry {retry}");
            assert!(el.driver.send_slab.in_use(slab_idx), "retry {retry}");
            assert_eq!(el.driver.send_copy_pool.free_count(), 6, "retry {retry}");
            el.drain_settled_sends();
            assert!(el.executor.take_send_result(id).is_none(), "retry {retry}");
        }
        el.drain_resubmit_retries();
        assert!(el.driver.coalesced_retries().is_empty());

        let ud = UserData::encode(OpTag::SendMsgCoalesced, conn_index, slab_idx as u32);
        el.test_dispatch_cqe(ud.raw(), (l0 + l1) as i32, 0);
        assert_eq!(
            el.executor
                .take_send_result(id)
                .expect("the completion settles the operation")
                .expect("the resubmit landed"),
            99,
            "the carried logical length"
        );
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            8,
            "the completion returns every slot the run held"
        );
        assert!(!el.driver.send_slab.in_use(slab_idx));
    }

    /// A parked bounded send stays queued, unresolved and holding its slot
    /// for as long as the ring refuses it, with nothing recorded on
    /// `settled_sends`; once pushed it settles with its length (#830). The
    /// retry cap used to abort it with `ConnectionAborted`.
    #[test]
    fn send_retry_keeps_the_parked_bounded_send_until_pushed() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let (_ours, peer) = attach_socketpair(&mut el, conn_index);

        // The initial push and three retries are refused.
        el.driver.ring.force_push_failures(4);
        let id = admit_bounded_send(&mut el, token, b"parked", 1);
        assert_eq!(
            el.driver.pending_send_retries,
            vec![(conn_index, generation)],
            "SQ pressure parks the entry instead of failing the send"
        );

        for retry in 1..=3 {
            el.drain_send_retries();
            assert!(
                el.driver.settled_sends.is_empty(),
                "retry {retry}: nothing is settled"
            );
            assert!(
                el.executor.take_send_result(id).is_none(),
                "retry {retry}: a re-parked entry must not resolve"
            );
            assert_eq!(el.driver.send_copy_pool.free_count(), 7, "retry {retry}");
        }

        el.drain_send_retries();
        assert!(el.driver.pending_send_retries.is_empty());
        el.driver
            .ring
            .submit_and_wait(1)
            .expect("submit_and_wait failed");
        el.drain_completions();
        el.drain_settled_sends();
        assert_eq!(
            el.executor
                .take_send_result(id)
                .expect("the pushed entry settles")
                .expect("the message reached the wire"),
            6
        );
        assert_eq!(el.driver.send_copy_pool.free_count(), 8);
        let mut buf = [0u8; 16];
        assert_eq!(try_recv(&peer, &mut buf), Some(6));
        assert_eq!(&buf[..6], b"parked");
    }

    /// Teardown through `drain_conn_send_queue`: a bounded send still queued
    /// when its connection's queue is destroyed is aborted, not forgotten.
    #[test]
    fn drain_conn_send_queue_aborts_a_queued_bounded_send() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);

        // A send is already in flight, so the whole message queues.
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let id = admit_bounded_send(&mut el, token, b"queued", 1);
        assert_eq!(
            el.driver.send_queues[conn_index as usize].queue.len(),
            1,
            "the message is queued, never submitted — the case under test"
        );

        el.driver.drain_conn_send_queue(conn_index);

        assert_eq!(
            el.driver.settled_sends.len(),
            1,
            "the destroyed entry is recorded for the loop to deliver"
        );
        el.drain_settled_sends();
        let err = el
            .executor
            .take_send_result(id)
            .expect("the destroyed entry must be told")
            .expect_err("the message never reached the wire");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(
            err.to_string()
                .contains("connection closed before the send reached the wire"),
            "unexpected message: {err}"
        );
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            8,
            "the queued entry's slot came back"
        );
    }

    /// Teardown through `force_finalize_close` — the close_notify-deadline
    /// path, which abandons the queue rather than waiting for it to drain.
    /// Its own `release_queued_sends` call site has to fail the ids too.
    #[test]
    fn force_finalize_close_aborts_a_queued_bounded_send() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);

        el.driver.send_queues[conn_index as usize].in_flight = true;
        let id = admit_bounded_send(&mut el, token, b"abandoned", 1);
        assert_eq!(el.driver.send_queues[conn_index as usize].queue.len(), 1);

        el.driver.force_finalize_close(conn_index);

        assert_eq!(el.driver.settled_sends.len(), 1);
        el.drain_settled_sends();
        let err = el
            .executor
            .take_send_result(id)
            .expect("the abandoned entry must be told")
            .expect_err("the message never reached the wire");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            8,
            "the abandoned entry's slot came back"
        );
    }

    /// `abort` through its entry point, with the driver state installed as
    /// the event loop installs it around a task poll.
    fn abort(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) {
        let generation = el.driver.connections.generation(conn_index);
        with_driver_state(el, || ConnCtx::new(conn_index, generation).abort());
    }

    fn assert_aborted(result: Option<io::Result<u32>>) {
        let err = result
            .expect("the send has a result")
            .expect_err("the send failed");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(err.to_string(), "connection aborted");
    }

    /// On a TCP connection `abort` commits the `Close` at once, behind the
    /// disconnect, fails the queued send and returns its pool slot. The
    /// chained disconnect's completion and a second `abort` change nothing.
    #[test]
    fn abort_commits_the_close_behind_a_disconnect() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let id = admit_bounded_send(&mut el, token, b"queued", 1);
        assert_eq!(el.driver.send_copy_pool.free_count(), 7);

        abort(&mut el, conn_index);

        let state = &el.driver.send_queues[conn_index as usize];
        assert!(state.aborted && state.close_submitted && !state.close_pending);
        assert_eq!(state.disconnect, Disconnect::None, "the chain was pushed");
        assert_eq!(el.driver.ring.pushed_closes, vec![(conn_index, true)]);
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .expect("the slot is held until the Close CQE")
                .close_requested()
        );
        el.drain_settled_sends();
        assert_aborted(el.executor.take_send_result(id));
        assert_eq!(el.driver.send_copy_pool.free_count(), 8);

        let disconnect = UserData::encode(OpTag::Disconnect, conn_index, generation);
        el.test_dispatch_cqe(disconnect.raw(), 0, 0);
        assert!(el.driver.pending_finalize_closes.is_empty());
        abort(&mut el, conn_index);
        assert_eq!(el.driver.ring.pushed_closes.len(), 1, "one Close");
    }

    /// While a `Shutdown` from `shutdown_write` is in the kernel, `abort`
    /// pushes the disconnect alone, and the `Close` is committed only once
    /// both completions have landed, in either order. A send made meanwhile
    /// is refused with `ConnectionAborted`, though the Close is not yet
    /// committed.
    #[test]
    fn abort_during_a_write_shutdown_closes_after_the_disconnect() {
        for disconnect_first in [false, true] {
            let mut el = make_test_loop();
            let conn_index = accept_connection(&mut el);
            let generation = el.driver.connections.generation(conn_index);
            el.driver.send_queues[conn_index as usize].shutdown_inflight = true;

            abort(&mut el, conn_index);

            let state = &el.driver.send_queues[conn_index as usize];
            assert!(state.close_pending && !state.close_submitted);
            assert_eq!(state.disconnect, Disconnect::Alone);
            assert_eq!(el.driver.ring.pushed_lone_disconnects, vec![conn_index]);
            {
                let mut ctx = el.driver.make_ctx();
                let token = crate::handler::ConnId::new(conn_index, generation);
                let err = ctx.send(token, b"late").expect_err("refused");
                assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
            }

            let shutdown = UserData::encode(OpTag::Shutdown, conn_index, generation).raw();
            let disconnect = UserData::encode(OpTag::Disconnect, conn_index, generation).raw();
            let (first, second) = if disconnect_first {
                (disconnect, shutdown)
            } else {
                (shutdown, disconnect)
            };
            el.test_dispatch_cqe(first, 0, 0);
            el.finalize_pending_closes();
            assert!(
                el.driver.ring.pushed_closes.is_empty(),
                "the Close waits for both (disconnect first: {disconnect_first})"
            );
            el.test_dispatch_cqe(second, 0, 0);
            el.finalize_pending_closes();
            assert_eq!(el.driver.ring.pushed_closes, vec![(conn_index, false)]);
            assert!(el.driver.send_queues[conn_index as usize].close_submitted);
        }
    }

    /// A chain the ring refuses is committed all the same, and the retry
    /// pushes the whole chain, disconnect included.
    #[test]
    fn a_refused_abort_chain_is_retried_as_a_chain() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver.ring.force_chain_push_failures(1);

        abort(&mut el, conn_index);

        let state = &el.driver.send_queues[conn_index as usize];
        assert!(state.close_submitted);
        assert_eq!(state.disconnect, Disconnect::WithClose);
        assert!(el.driver.ring.pushed_closes.is_empty());
        assert_eq!(el.driver.pending_close_retries, vec![(conn_index, 0)]);

        el.driver.tick_count = 4;
        el.drain_close_retries();
        assert!(el.driver.pending_close_retries.is_empty());
        assert_eq!(el.driver.ring.pushed_closes, vec![(conn_index, true)]);
        assert_eq!(
            el.driver.send_queues[conn_index as usize].disconnect,
            Disconnect::None
        );
    }

    /// A lone disconnect the ring refuses is retried, and holds the `Close`
    /// meanwhile.
    #[test]
    fn a_refused_lone_disconnect_is_retried() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.send_queues[conn_index as usize].shutdown_inflight = true;
        el.driver.ring.force_push_failures(1);

        abort(&mut el, conn_index);

        assert!(el.driver.ring.pushed_lone_disconnects.is_empty());
        assert_eq!(
            el.driver.pending_disconnect_retries,
            vec![(conn_index, generation)]
        );
        let shutdown = UserData::encode(OpTag::Shutdown, conn_index, generation);
        el.test_dispatch_cqe(shutdown.raw(), 0, 0);
        el.finalize_pending_closes();
        assert!(el.driver.ring.pushed_closes.is_empty(), "the hold stays");

        el.driver.tick_count = 4;
        el.drain_disconnect_retries();
        assert!(el.driver.pending_disconnect_retries.is_empty());
        assert_eq!(el.driver.ring.pushed_lone_disconnects, vec![conn_index]);
    }

    /// Once the `Close` is committed, `abort` does nothing.
    #[test]
    fn abort_after_a_committed_close_does_nothing() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver.close_connection(conn_index);
        el.finalize_pending_closes();
        assert_eq!(el.driver.ring.pushed_closes, vec![(conn_index, false)]);

        abort(&mut el, conn_index);

        assert!(!el.driver.send_queues[conn_index as usize].aborted);
        assert_eq!(el.driver.ring.pushed_closes.len(), 1);
        let generation = el.driver.connections.generation(conn_index);
        assert!(
            el.executor
                .take_recv_error(conn_index, generation)
                .is_none(),
            "the reader was not failed"
        );
    }

    /// `abort` after a `close()` that waits for a stuck send: the close's
    /// drain is abandoned and the `Close` goes behind the disconnect.
    #[test]
    fn abort_after_close_ends_the_drain() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let id = admit_bounded_send(&mut el, token, b"stuck", 1);
        el.driver.close_connection(conn_index);
        el.finalize_pending_closes();
        assert!(el.driver.ring.pushed_closes.is_empty(), "the drain waits");

        abort(&mut el, conn_index);

        assert_eq!(el.driver.ring.pushed_closes, vec![(conn_index, true)]);
        el.drain_settled_sends();
        assert_aborted(el.executor.take_send_result(id));
        assert_eq!(el.driver.send_copy_pool.free_count(), 8);
    }

    /// The reader and a send waiting for capacity fail with
    /// `ConnectionAborted`, and so does a send made after the abort.
    #[test]
    fn abort_fails_the_reader_and_a_waiting_send() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let task_id = parked_standalone(&mut el.executor);
        // More than the pool holds, so it waits.
        let waiting = el
            .executor
            .enqueue_send_capacity(conn_index, generation, 9, task_id);

        abort(&mut el, conn_index);

        assert_aborted(el.executor.take_send_result(waiting));
        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader was failed");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(matches!(
            el.driver.connections.get(conn_index).map(|c| c.read),
            Some(ReadHalf::Error)
        ));
        let mut ctx = el.driver.make_ctx();
        let token = crate::handler::ConnId::new(conn_index, generation);
        let err = ctx.send(token, b"late").expect_err("refused");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    }

    /// A send in the kernel at the abort completes later, here with a full
    /// count, and still reports `ConnectionAborted`; its completion returns
    /// its pool slot.
    #[test]
    fn a_send_in_flight_at_the_abort_reports_connection_aborted() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let id = admit_bounded_send(&mut el, token, b"in flight", 1);
        let send = el.driver.ring.last_pushed.expect("the send was pushed");
        assert!(
            matches!(send.op, crate::backend::uring::sqe::Op::Send { .. }),
            "{:?}",
            send.op
        );

        abort(&mut el, conn_index);
        assert_eq!(el.driver.send_copy_pool.free_count(), 7, "in the kernel");

        el.test_dispatch_cqe(send.user_data, 9, 0);
        el.drain_settled_sends();
        assert_aborted(el.executor.take_send_result(id));
        assert_eq!(el.driver.send_copy_pool.free_count(), 8);
    }

    /// The slot's next occupant does not inherit the abort: its sends are
    /// accepted and its close takes no disconnect.
    #[test]
    fn a_reused_slot_does_not_inherit_the_abort() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver.send_queues[conn_index as usize].shutdown_inflight = true;
        abort(&mut el, conn_index);
        assert_eq!(
            el.driver.send_queues[conn_index as usize].disconnect,
            Disconnect::Alone
        );

        el.driver.reset_send_state(conn_index);

        let state = &el.driver.send_queues[conn_index as usize];
        assert!(!state.aborted);
        assert_eq!(state.disconnect, Disconnect::None);
        assert!(state.closing_refusal().is_none());
    }

    /// A Unix-domain connection is closed with its normal lead and no
    /// disconnect.
    #[test]
    fn abort_on_a_unix_connection_closes_without_a_disconnect() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver
            .connections
            .get_mut(conn_index)
            .expect("held")
            .peer_addr = Some(crate::connection::PeerAddr::Unix(std::path::PathBuf::new()));

        abort(&mut el, conn_index);

        assert_eq!(el.driver.ring.pushed_closes, vec![(conn_index, false)]);
        assert!(el.driver.send_queues[conn_index as usize].aborted);
    }

    /// A forced close that `try_finalize_close` cannot commit, because a
    /// `Shutdown` is still in the kernel, disarms its deadline: the force
    /// runs once, and the Shutdown CQE commits the Close.
    #[test]
    fn a_forced_close_blocked_on_a_shutdown_runs_once() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        {
            let state = &mut el.driver.send_queues[conn_index as usize];
            state.close_pending = true;
            state.shutdown_inflight = true;
            state.close_notify_deadline = Some(std::time::Instant::now());
        }
        el.driver.close_notify_armed.push(conn_index);

        el.check_close_notify_deadlines();
        let state = &el.driver.send_queues[conn_index as usize];
        assert!(
            state.close_pending && !state.close_submitted,
            "the Shutdown holds the Close"
        );
        assert!(
            state.close_notify_deadline.is_none(),
            "the deadline stayed armed after the force"
        );
        assert!(
            !el.driver.close_notify_armed.contains(&conn_index),
            "the connection stayed on the armed set after the force"
        );

        // The next tick runs no second force.
        el.driver.capacity_released = false;
        el.check_close_notify_deadlines();
        assert!(
            !el.driver.capacity_released,
            "a second force reported released capacity"
        );

        // The Shutdown CQE registers the connection for the end-of-iteration
        // drain, which commits the Close.
        let ud = UserData::encode(OpTag::Shutdown, conn_index, generation);
        el.test_dispatch_cqe(ud.raw(), 0, 0);
        assert!(el.driver.pending_finalize_closes.contains(&conn_index));
        for c in std::mem::take(&mut el.driver.pending_finalize_closes) {
            el.driver.try_finalize_close(c);
        }
        assert!(
            el.driver.send_queues[conn_index as usize].close_submitted,
            "the Close was never committed"
        );
    }

    /// Reactivating a slot whose queue is empty returns no slot to the pool,
    /// and reports none.
    #[test]
    fn resetting_an_empty_send_queue_releases_no_capacity() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver.capacity_released = false;

        el.driver.reset_send_state(conn_index);

        assert!(
            !el.driver.capacity_released,
            "an empty queue reported released capacity"
        );
    }

    /// A forced close that abandons a queued send no caller waits on
    /// (one with no send id) still reports the slot it returned to the pool, or a
    /// bounded send parked on the pool waits for an unrelated release.
    #[test]
    fn a_forced_close_abandoning_an_unawaited_send_releases_capacity() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let (slot, ptr, len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"unawaited")
            .unwrap();
        let ud = UserData::encode(OpTag::Send, conn_index, slot as u32);
        let entry = crate::backend::uring::sqe::Sqe::stream_send(conn_index, ptr, len, ud.raw());
        {
            let state = &mut el.driver.send_queues[conn_index as usize];
            state.queue.push_back(crate::handler::BuiltSend {
                entry,
                pool_slot: slot,
                slab_idx: u16::MAX,
            });
            state.in_flight = true;
            state.close_pending = true;
        }
        el.driver.capacity_released = false;

        el.driver.force_finalize_close(conn_index);

        assert!(
            el.driver.settled_sends.is_empty(),
            "nothing awaited the send"
        );
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "the slot stayed in use"
        );
        assert!(
            el.driver.capacity_released,
            "the returned slot was not reported"
        );
    }

    /// A send CQE that outlived its connection slot settles nothing: the
    /// operation belonged to the dead occupant, whose teardown already
    /// recorded a provisional abort that a driver result would override
    /// (#381) on behalf of a connection that is gone. It still releases the
    /// orphaned slot — it is the kernel's last reference — and it must not
    /// touch anything the new occupant owns.
    #[test]
    fn stale_generation_send_completion_settles_nothing() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let old_gen = el.driver.connections.generation(conn_index);

        let id = submitted_id(&mut el, conn_index, old_gen);
        let (slot, _p, _l) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"orphaned")
            .unwrap();
        el.driver.send_copy_pool.set_send_id(slot, id, 8);
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, old_gen),
        );

        // Close + reuse: same index, new generation.
        el.driver.connections.release(conn_index);
        let reused = el.driver.connections.allocate().unwrap();
        assert_eq!(reused, conn_index, "test premise: index reused");
        assert_ne!(el.driver.connections.generation(conn_index), old_gen);
        // The new occupant has a send of its own outstanding.
        let (slot2, _p2, _l2) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"new occupant")
            .unwrap();

        el.test_dispatch_cqe(ud.raw(), 8, 0);

        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "the stale CQE is the last reference to the orphaned slot"
        );
        assert!(
            el.driver.send_copy_pool.in_use(slot2),
            "the new occupant's slot must be untouched"
        );
        assert!(
            el.executor.take_send_result(id).is_none(),
            "a dead occupant's completion must not settle its operation"
        );

        // Not vacuous: the entry is still present and still settleable, so
        // the stale CQE left it alone rather than removing it.
        el.executor.complete_send(id, Ok(42));
        assert_eq!(
            el.executor
                .take_send_result(id)
                .expect("the entry survived the stale CQE")
                .expect("settled by the control"),
            42,
            "the id was still live — 'settled nothing' is a real observation"
        );
    }

    /// Departure 4 of the series design, on io_uring's `poll_ready_tasks`
    /// route into `Executor::remove_connection`.
    ///
    /// A standalone task owns a bounded send on connection X. X's own task
    /// then returns `Poll::Ready`, so the poll closes and removes X while
    /// the send is still in the kernel, recording a provisional abort. The
    /// close is deferred behind the in-flight send, whose CQE lands
    /// afterwards and delivers every byte — so the owner must be told
    /// `Ok(len)`, not `ConnectionAborted`. Mirrors mio's
    /// `bounded_send_owned_by_another_task_survives_its_connection_task_returning`.
    #[test]
    fn bounded_send_owned_by_another_task_survives_its_connection_task_returning() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnId::new(conn_index, generation);
        let (_ours, peer) = attach_socketpair(&mut el, conn_index);

        let id = admit_bounded_send(&mut el, token, b"delivered", 1);

        // The connection's own task runs and returns Ready.
        // `NoopHandler::on_accept` is `async {}`, so one poll completes it
        // and `poll_ready_tasks` takes the close + remove branch.
        el.spawn_accept_task(conn_index);
        el.poll_ready_tasks();
        assert!(
            el.driver.send_queues[conn_index as usize].close_pending,
            "the returning task requested the close"
        );
        assert!(
            el.driver.send_queues[conn_index as usize].in_flight,
            "teardown ran with the send still in the kernel — the case under test"
        );

        // The send's CQE lands in the next drain and must win; that
        // iteration's drain then commits the close.
        complete_one_cqe(&mut el);
        el.finalize_pending_closes();

        let result = el
            .executor
            .take_send_result(id)
            .expect("the operation resolved");
        assert_eq!(
            result.expect("every byte reached the socket, so this is not an abort"),
            9,
            "a real driver result must overwrite the teardown's synthetic abort"
        );
        assert!(
            el.driver.send_queues[conn_index as usize].close_submitted,
            "the deferred close finalized once the send drained"
        );
        let mut buf = [0u8; 16];
        assert_eq!(drain_peer(&peer, &mut buf), 9);
        assert_eq!(&buf[..9], b"delivered");
    }

    // ── Bounded sends through the real kernel pipeline ─────────────
    //
    // The section above proves the *rules* (which site settles what) by
    // calling handlers with fabricated CQEs. These prove the *plumbing* the
    // rules ride on, which `test_dispatch_cqe` cannot touch because it hands
    // the handler a `user_data` that never left the process:
    //
    //   * the 64-bit `UserData` word survives a round trip through
    //     `io_uring`'s SQE and CQE — including `send_payload`'s truncated
    //     generation in the payload's high half;
    //   * `drain_completions` decodes that word and `dispatch_cqe` routes it
    //     to the handler the `OpTag` names, rather than to a neighbour;
    //   * the CQE's `res` field carries the result the kernel wrote, signed,
    //     unclamped;
    //   * a *batch* of completions drained together does not cross-talk —
    //     each settles its own id, with its own length, in submission order.
    //
    // `IORING_NOP_INJECT_RESULT` (Linux 6.10, modelled below it) is the
    // mechanism, as it is for the `nop_inject_*` tests above;
    // `inject_and_dispatch`,
    // `inject_batch_and_dispatch` and `inject_linked_and_dispatch` are
    // the three shapes.

    /// A generation whose low bits are a real pattern rather than 0 or 1.
    ///
    /// `UserData::send_payload` packs the generation into the payload's high
    /// half; at generation 0 that half is all zeros, which a round trip that
    /// lost the high bits would reproduce by accident. 0x2A3 cannot be
    /// produced by accident.
    const PATTERNED_GENERATION: u32 = 0x2A3;

    /// Recycle `conn_index` until its generation is `target`, leaving the
    /// slot accepted again.
    ///
    /// Release is what bumps a generation, and only the connection table is
    /// touched — no `Close` SQE, no send-queue state — so this is purely a
    /// way to give the identity bits something to say.
    fn recycle_to_generation(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32, target: u32) {
        while el.driver.connections.generation(conn_index) < target {
            el.driver.connections.release(conn_index);
            assert_eq!(
                el.driver.connections.allocate(),
                Some(conn_index),
                "the released index is the only free-list head, so it must come back"
            );
        }
        assert_eq!(
            el.driver.connections.generation(conn_index),
            target,
            "generation overshot its target"
        );
        let cs = el
            .driver
            .connections
            .get_mut(conn_index)
            .expect("just allocated");
        cs.lifecycle = Lifecycle::Open;
        cs.recv_direct = true;
        cs.established = true;
    }

    /// Copy `data` into a fresh pool slot and attach a
    /// freshly admitted bounded send reporting `logical_len` — the by-hand
    /// equivalent of the last chunk `DriverCtx::send_bounded` builds, as the
    /// handler tests above assemble it. Returns the id and the slot.
    fn bounded_slot(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
        generation: u32,
        data: &[u8],
        logical_len: u32,
    ) -> (SendId, u16) {
        let id = submitted_id(el, conn_index, generation);
        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, data)
            .expect("free pool slot");
        el.driver.send_copy_pool.set_send_id(slot, id, logical_len);
        (id, slot)
    }

    /// A successful `Send` completion settles `Ok(logical_len)` and returns
    /// the slot when the completion comes back through the kernel.
    ///
    /// What the round trip adds over
    /// `bounded_send_single_slot_settles_ok_with_the_logical_length`: there
    /// the `user_data` is built by `send_bounded` and consumed by the same
    /// process a moment later, so a payload whose high half were dropped on
    /// the way out would still match on the way back in. Here the connection
    /// sits at a patterned generation, so the payload's high 16 bits carry
    /// 0x02A3 out through the SQE and must come back intact — a lost or
    /// shifted high half fails `handle_send`'s identity guard and settles
    /// nothing, which the `expect` below catches.
    #[test]
    fn nop_inject_bounded_send_ok_survives_the_kernel_round_trip() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        recycle_to_generation(&mut el, conn_index, PATTERNED_GENERATION);
        let generation = el.driver.connections.generation(conn_index);

        let (id, slot) = bounded_slot(&mut el, conn_index, generation, b"hello", 5);
        let payload = UserData::send_payload(slot, generation);
        assert_eq!(
            UserData::send_payload_gen(payload),
            0x02A3,
            "test premise: the payload's high half really does carry a pattern"
        );
        let ud = UserData::encode(OpTag::Send, conn_index, payload);

        el.inject_and_dispatch(ud.raw(), 5);

        let result = el
            .executor
            .take_send_result(id)
            .expect("the CQE must have reached handle_send with its identity intact");
        assert_eq!(
            result.expect("the send succeeded"),
            5,
            "a bounded send reports the length its caller passed"
        );
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "the completion returned the slot"
        );
    }

    /// A terminal `Send` error settles `Err` with the errno the *kernel*
    /// wrote into the CQE.
    ///
    /// Complements `send_error_settles_err_and_releases_the_slot`, which
    /// passes `-ECONNRESET` to the handler as a Rust argument. Here it
    /// crosses the boundary as the CQE's `res` field, so this also pins that
    /// `drain_completions` reads `res` as a signed int — a handler reached
    /// with `res` widened unsigned would see a large positive result and take
    /// the *success* path, settling `Ok` instead.
    #[test]
    fn nop_inject_bounded_send_error_carries_the_real_errno() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        recycle_to_generation(&mut el, conn_index, PATTERNED_GENERATION);
        let generation = el.driver.connections.generation(conn_index);

        let (id, slot) = bounded_slot(&mut el, conn_index, generation, b"doomed", 6);
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );

        el.inject_and_dispatch(ud.raw(), -libc::ECONNRESET);

        let err = el
            .executor
            .take_send_result(id)
            .expect("the error CQE settles the operation")
            .expect_err("a negative res is a failure, not a byte count");
        assert_eq!(
            err.raw_os_error(),
            Some(libc::ECONNRESET),
            "the bounded send gets the errno the kernel reported"
        );
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "the error path returns the slot"
        );
    }

    /// A `Send` CQE with `res == 0` settles `Err(WriteZero)`.
    ///
    /// Complements `zero_length_send_completion_settles_write_zero`. Zero is
    /// the one result a NOP produces on its own, so this also confirms the
    /// injection really did carry the value rather than the handler seeing a
    /// default: the `WriteZero` it settles is `send_error`'s special
    /// case and nothing else in the pipeline produces that kind.
    #[test]
    fn nop_inject_bounded_send_zero_result_settles_write_zero() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        let (id, slot) = bounded_slot(&mut el, conn_index, generation, b"nothing went", 12);
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );

        el.inject_and_dispatch(ud.raw(), 0);

        let err = el
            .executor
            .take_send_result(id)
            .expect("a zero-result CQE settles the operation")
            .expect_err("a bounded send never reports a truncated count");
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "the zero-result path returns the slot"
        );
    }

    /// A partial completion resubmits the remainder, and the *resubmission*
    /// is what finishes the send: the id is settled once, with the whole
    /// logical length.
    ///
    /// This is the one test in which no `user_data` is written by the test at
    /// all after the first CQE. `handle_send` re-encodes the remainder's SQE
    /// itself (`Ring::submit_send_copied`, which rebuilds
    /// `send_payload(slot, generation)` from the live connection), the kernel
    /// really sends those bytes to the peer, and its CQE has to route back to
    /// the same slot with the id still on it. The direct-dispatch test
    /// `bounded_send_partial_write_settles_once_with_the_whole_length` pins
    /// the same rule with two fabricated CQEs and cannot observe any of that.
    #[test]
    fn nop_inject_bounded_send_partial_then_real_completion_settles_once() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        recycle_to_generation(&mut el, conn_index, PATTERNED_GENERATION);
        let generation = el.driver.connections.generation(conn_index);
        let (_ours, peer) = attach_socketpair(&mut el, conn_index);

        let data = [b'p'; 20];
        let (id, slot) = bounded_slot(&mut el, conn_index, generation, &data, 20);
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );

        // 8 of 20 bytes. The handler keeps the slot (and its id), polls, and
        // resubmits bytes 8..20 as a real SQE against the socketpair.
        el.inject_and_dispatch(ud.raw(), 8);
        assert!(
            el.driver.send_copy_pool.in_use(slot),
            "a partial write keeps its slot"
        );
        assert!(
            el.executor.take_send_result(id).is_none(),
            "a partial write must not settle the operation"
        );

        // The poll, and the resubmission's own completion, from the kernel.
        complete_one_cqe(&mut el);
        complete_one_cqe(&mut el);

        let result = el
            .executor
            .take_send_result(id)
            .expect("the resubmission's CQE must route back to the same slot");
        assert_eq!(
            result.expect("the send succeeded"),
            20,
            "the whole message, not the 12 bytes the resubmission carried"
        );
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "the finishing CQE returns the slot"
        );

        // Only the resubmitted remainder was ever really written: the first
        // 8 bytes existed solely as an injected result.
        let mut buf = [0u8; 32];
        assert_eq!(drain_peer(&peer, &mut buf), 12);
        assert_eq!(&buf[..12], &data[8..]);
    }

    /// A `Send` CQE for a *previous* occupant of a reused connection slot
    /// settles nothing, releases the orphaned slot, and leaves the new
    /// occupant alone — and a completion for the new occupant, injected
    /// straight afterwards, does settle.
    ///
    /// This pair is the strongest argument for this whole section. The only
    /// thing separating the two CQEs is 16 bits of truncated generation in
    /// the payload's high half, so the pair proves those bits made the round
    /// trip *and* that the guard reads them: lose them and the first CQE
    /// would settle (the assert below catches it); mangle them and the second
    /// would not (its `expect` catches that). The direct-dispatch test
    /// `stale_generation_send_completion_settles_nothing` pins the same rule
    /// with fabricated CQEs, where the encoding is never exercised at all.
    #[test]
    fn nop_inject_stale_generation_send_completion_settles_nothing() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        recycle_to_generation(&mut el, conn_index, PATTERNED_GENERATION);
        let old_gen = el.driver.connections.generation(conn_index);

        let (stale_id, stale_slot) = bounded_slot(&mut el, conn_index, old_gen, b"orphaned", 8);
        let stale_ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(stale_slot, old_gen),
        );

        // Close + reuse: same index, next generation.
        el.driver.connections.release(conn_index);
        let reused = el.driver.connections.allocate().expect("free slot");
        assert_eq!(reused, conn_index, "test premise: index reused");
        let new_gen = el.driver.connections.generation(conn_index);
        assert_eq!(new_gen, old_gen + 1);

        // The new occupant admits a bounded send of its own.
        let (fresh_id, fresh_slot) =
            bounded_slot(&mut el, conn_index, new_gen, b"new occupant", 12);
        let fresh_ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(fresh_slot, new_gen),
        );

        el.inject_and_dispatch(stale_ud.raw(), 8);

        assert!(
            el.executor.take_send_result(stale_id).is_none(),
            "a dead occupant's completion must not settle its operation"
        );
        assert!(
            !el.driver.send_copy_pool.in_use(stale_slot),
            "the stale CQE is the kernel's last reference to the orphaned slot"
        );
        assert!(
            el.driver.send_copy_pool.in_use(fresh_slot),
            "the new occupant's slot must be untouched"
        );

        // The control: one generation later, through the same pipeline, the
        // completion is accepted. Without this the assertion above would pass
        // just as well if the round trip had destroyed the payload outright.
        el.inject_and_dispatch(fresh_ud.raw(), 12);
        let result = el
            .executor
            .take_send_result(fresh_id)
            .expect("the live occupant's completion must settle");
        assert_eq!(
            result.expect("the send succeeded"),
            12,
            "'settles nothing' above is a statement about identity, not about \
             the pipeline being broken"
        );
        assert!(
            !el.driver.send_copy_pool.in_use(fresh_slot),
            "the live completion returned its slot too"
        );
    }

    /// A coalesced run's completion settles the id its slab entry carries,
    /// with the carried logical length.
    ///
    /// `coalesced_run_settles_the_id_lifted_onto_the_slab_entry` builds the
    /// run with `submit_next_queued` and lets a real `sendmsg` complete, so
    /// it pins the *lift* — but its `user_data` is the one the driver wrote
    /// a moment earlier. This pins the slab-backed family's word through the
    /// kernel instead: `OpTag::SendMsgCoalesced` is a tag byte in bits 63..56
    /// whose payload is a bare slab index and whose identity lives in the
    /// entry rather than the payload, and `drain_completions` — which
    /// `test_dispatch_cqe` skips entirely — is what has to decode it.
    #[test]
    fn nop_inject_coalesced_send_settles_the_carried_length() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        let id = submitted_id(&mut el, conn_index, generation);
        let (s0, p0, l0) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"aa")
            .unwrap();
        let (s1, p1, l1) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"bbb")
            .unwrap();
        let iovecs = [
            libc::iovec {
                iov_base: p0 as *mut libc::c_void,
                iov_len: l0 as usize,
            },
            libc::iovec {
                iov_base: p1 as *mut libc::c_void,
                iov_len: l1 as usize,
            },
        ];
        let (slab_idx, _msg) = el
            .driver
            .send_slab
            .allocate_coalesced(
                conn_index,
                generation,
                &iovecs,
                &[s0, s1],
                l0 + l1,
                // Neither chunk's length and not the run's 5 wire bytes: the
                // carried number is the only one a handler cannot recompute.
                Some((id, 99, l0 + l1)),
            )
            .expect("slab room");

        let ud = UserData::encode(OpTag::SendMsgCoalesced, conn_index, slab_idx as u32);
        el.inject_and_dispatch(ud.raw(), (l0 + l1) as i32);

        let result = el
            .executor
            .take_send_result(id)
            .expect("the coalesced CQE settles the operation");
        assert_eq!(
            result.expect("the send succeeded"),
            99,
            "the carried logical length, not the 5 bytes of the run"
        );
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            8,
            "both backing slots came back"
        );
        assert!(
            !el.driver.send_slab.in_use(slab_idx),
            "the slab entry came back"
        );
    }

    /// A coalesced run that fails settles `Err` with the errno, and returns
    /// every slot the run held plus the slab entry.
    ///
    /// No existing test covers `handle_send_msg_coalesced`'s terminal error
    /// branch with an id at all — the closest,
    /// `coalesced_retry_settles_the_bounded_send_once_pushed`, drives the
    /// retry drain and settles a success. It is
    /// also a path the tripwire cannot cover: the id rides the *slab* entry,
    /// which `InFlightSendSlab::release` clears silently, unlike
    /// `SendCopyPool::release`. Drop the take here and nothing panics — the
    /// caller just never hears back. An explicit assertion is the only guard
    /// this branch has.
    #[test]
    fn nop_inject_coalesced_send_error_settles_the_real_errno() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        let id = submitted_id(&mut el, conn_index, generation);
        let (s0, p0, l0) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"aa")
            .unwrap();
        let (s1, p1, l1) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"bbb")
            .unwrap();
        let iovecs = [
            libc::iovec {
                iov_base: p0 as *mut libc::c_void,
                iov_len: l0 as usize,
            },
            libc::iovec {
                iov_base: p1 as *mut libc::c_void,
                iov_len: l1 as usize,
            },
        ];
        let (slab_idx, _msg) = el
            .driver
            .send_slab
            .allocate_coalesced(
                conn_index,
                generation,
                &iovecs,
                &[s0, s1],
                l0 + l1,
                Some((id, 99, l0 + l1)),
            )
            .expect("slab room");

        let ud = UserData::encode(OpTag::SendMsgCoalesced, conn_index, slab_idx as u32);
        el.inject_and_dispatch(ud.raw(), -libc::EPIPE);

        let err = el
            .executor
            .take_send_result(id)
            .expect("the error CQE settles the operation")
            .expect_err("the run failed");
        assert_eq!(
            err.raw_os_error(),
            Some(libc::EPIPE),
            "the bounded send gets the errno the kernel reported"
        );
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            8,
            "the error path returns every slot the run held"
        );
        assert!(
            !el.driver.send_slab.in_use(slab_idx),
            "the slab entry came back"
        );
    }

    /// `handle_send`'s `close_submitted` gate settles a `TlsSend` slot's send
    /// rather than returning silently.
    ///
    /// `tls_send_close_submitted_settles_instead_of_returning_silently` pins
    /// the rule by calling the handler directly; this pins that a real CQE
    /// tagged `OpTag::TlsSend`, carrying `send_payload`'s truncated
    /// generation, comes back out of `drain_completions` and reaches the same
    /// gate. It matters more on this path than any other in the section: both
    /// of the gate's exits are bare `return`s with no wake and no log, so a
    /// word that decoded wrong here would produce no symptom at all — the
    /// caller would simply hang. The settled id is the only observable.
    #[test]
    fn nop_inject_tls_send_close_submitted_settles_instead_of_hanging() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        recycle_to_generation(&mut el, conn_index, PATTERNED_GENERATION);
        let generation = el.driver.connections.generation(conn_index);

        let ciphertext = [b'c'; 20];
        let (id, slot) = bounded_slot(&mut el, conn_index, generation, &ciphertext, 20);
        el.driver.send_queues[conn_index as usize].close_submitted = true;

        let ud = UserData::encode(
            OpTag::TlsSend,
            conn_index,
            UserData::send_payload(slot, generation),
        );
        el.inject_and_dispatch(ud.raw(), 8);

        let err = el
            .executor
            .take_send_result(id)
            .expect("the silent return must still settle the operation")
            .expect_err("the remainder was never sent");
        assert_eq!(err.raw_os_error(), Some(libc::ECANCELED));
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "the gate returns the slot"
        );
    }

    /// A failed `POLLOUT` poll settles the bounded send waiting behind it, and
    /// a poll naming an earlier occupant of the connection does nothing.
    #[test]
    fn nop_inject_send_pollout_error_settles_the_bounded_send() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        recycle_to_generation(&mut el, conn_index, PATTERNED_GENERATION);
        let generation = el.driver.connections.generation(conn_index);

        let (id, slot) = bounded_slot(&mut el, conn_index, generation, b"blocked", 7);
        let payload = UserData::send_payload(slot, generation);
        let send = UserData::encode(OpTag::Send, conn_index, payload);
        let state = &mut el.driver.send_queues[conn_index as usize];
        state.in_flight = true;
        state.waiting_send = Some(send.raw());
        state.send_poll = SendPoll::OneShot;

        let stale = UserData::encode(OpTag::SendPollOut, conn_index, generation - 1);
        el.inject_and_dispatch(stale.raw(), -libc::EBADF);
        assert!(el.driver.send_copy_pool.in_use(slot));

        let ud = UserData::encode(OpTag::SendPollOut, conn_index, generation);
        el.inject_and_dispatch(ud.raw(), -libc::EBADF);

        let err = el
            .executor
            .take_send_result(id)
            .expect("a failed POLLOUT must settle the operation")
            .expect_err("the send never resumed");
        assert_eq!(
            err.raw_os_error(),
            Some(libc::EBADF),
            "the bounded send gets the poll's errno"
        );
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "the failed poll returns the slot"
        );
    }

    /// Two bounded sends on two connections, both completions drained in one
    /// `drain_completions`: each settles with its own id and its own length,
    /// and neither sees the other's.
    ///
    /// Batch isolation is invisible to `test_dispatch_cqe`, which can only
    /// deliver one fabricated CQE per call and so can never produce the case
    /// where one handler's side effects run between two decodes. The two
    /// sends deliberately differ in every field that could be confused: two
    /// connection indices, two pool slots, two generations (so a swapped
    /// payload would also trip an identity guard), two wire results, and two
    /// logical lengths — none of which equals its own wire result, so a
    /// handler reporting `acked` rather than the carried length fails too.
    #[test]
    fn nop_inject_batch_two_connections_settle_their_own_bounded_sends() {
        let mut el = bounded_test_loop();

        let conn_a = accept_connection(&mut el);
        recycle_to_generation(&mut el, conn_a, PATTERNED_GENERATION);
        let gen_a = el.driver.connections.generation(conn_a);

        let conn_b = accept_connection(&mut el);
        let gen_b = el.driver.connections.generation(conn_b);
        assert_ne!(conn_a, conn_b, "two distinct connection slots");
        assert_ne!(gen_a, gen_b, "and two distinct generations");

        // Ciphertext-shaped: 30 wire bytes for 12 logical, 10 for 4.
        let (id_a, slot_a) = bounded_slot(&mut el, conn_a, gen_a, &[b'a'; 30], 12);
        let (id_b, slot_b) = bounded_slot(&mut el, conn_b, gen_b, &[b'b'; 10], 4);
        assert_ne!(slot_a, slot_b, "and two distinct pool slots");

        let ud_a = UserData::encode(OpTag::Send, conn_a, UserData::send_payload(slot_a, gen_a));
        let ud_b = UserData::encode(OpTag::Send, conn_b, UserData::send_payload(slot_b, gen_b));
        el.inject_batch_and_dispatch(&[(ud_a.raw(), 30), (ud_b.raw(), 10)]);

        let result_a = el
            .executor
            .take_send_result(id_a)
            .expect("the first completion settled its own operation");
        assert_eq!(
            result_a.expect("the send succeeded"),
            12,
            "connection A's carried length"
        );
        let result_b = el
            .executor
            .take_send_result(id_b)
            .expect("the second completion settled its own operation");
        assert_eq!(
            result_b.expect("the send succeeded"),
            4,
            "connection B's carried length — not A's, and not B's wire bytes"
        );
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            8,
            "both slots came back"
        );
    }

    /// `IOSQE_IO_LINK` orders a bounded send's completion *before* its
    /// connection's `Close`: the send settles `Ok`, and the teardown that
    /// follows in the same drain leaves that result standing.
    ///
    /// The link is the point. Nothing in the suite can otherwise pin the
    /// relative order of two CQEs — `drain_completions` takes them in
    /// whatever order the kernel posted them — and this ordering is the one
    /// that decides whether the caller of a fully delivered message is told
    /// `Ok(len)` or `ConnectionAborted`. `Executor::remove_connection` runs
    /// inside `handle_close` here, so it sees the entry already `Done` and,
    /// per #381's rule, must not touch it.
    #[test]
    fn nop_inject_bounded_send_linked_before_close_settles_before_teardown() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        recycle_to_generation(&mut el, conn_index, PATTERNED_GENERATION);
        let generation = el.driver.connections.generation(conn_index);

        let (id, slot) = bounded_slot(&mut el, conn_index, generation, b"delivered", 9);
        // The Close SQE is already in the kernel — the state in which a send
        // CQE and a Close CQE can be in flight together.
        el.driver.send_queues[conn_index as usize].close_submitted = true;

        let send_ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );
        let close_ud = UserData::encode(OpTag::Close, conn_index, generation);
        el.inject_linked_and_dispatch(&[(send_ud.raw(), 9), (close_ud.raw(), 0)]);

        assert!(
            el.driver.connections.get(conn_index).is_none(),
            "the Close really did run in this drain"
        );
        let result = el
            .executor
            .take_send_result(id)
            .expect("the send settled before teardown could abort it");
        assert_eq!(
            result.expect("every byte reached the socket, so this is not an abort"),
            9,
            "a completion ordered before the Close reports its own result"
        );
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "the completion returned the slot"
        );
    }

    /// The same two CQEs linked the other way round: the `Close` lands first,
    /// so teardown's `ConnectionAborted` is what the caller gets, and the
    /// send CQE that follows — now a dead occupant's — must not overwrite it.
    ///
    /// The mirror of the test above, and the one that shows the ordering is
    /// really being controlled rather than assumed: the setup is identical
    /// apart from the order of the linked pair, and the outcome inverts.
    /// `Executor::remove_connection` records the provisional abort, the
    /// connection's generation moves on, and `handle_send`'s identity guard
    /// then takes the id off the slot and drops it rather than settling —
    /// #381's rule that a driver result overrides an abort deliberately does
    /// *not* apply to a result that describes a connection that is gone.
    #[test]
    fn nop_inject_close_linked_before_bounded_send_keeps_teardowns_abort() {
        let mut el = bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        recycle_to_generation(&mut el, conn_index, PATTERNED_GENERATION);
        let generation = el.driver.connections.generation(conn_index);

        let (id, slot) = bounded_slot(&mut el, conn_index, generation, b"too late", 8);
        el.driver.send_queues[conn_index as usize].close_submitted = true;

        let send_ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );
        let close_ud = UserData::encode(OpTag::Close, conn_index, generation);
        el.inject_linked_and_dispatch(&[(close_ud.raw(), 0), (send_ud.raw(), 8)]);

        assert!(
            el.driver.connections.get(conn_index).is_none(),
            "the Close ran first and released the slot"
        );
        let err = el
            .executor
            .take_send_result(id)
            .expect("teardown resolved the operation")
            .expect_err("the send CQE arrived after its connection was gone");
        assert_eq!(
            err.kind(),
            io::ErrorKind::ConnectionAborted,
            "the teardown abort stands; the late completion must not override it"
        );
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "the late CQE is still the kernel's last reference to the slot"
        );
    }

    // ── `SendHalf::writable` and `SendCompletion::waited_for_room` ──────
    //
    // The gate a server awaits before each piece of a large reply, so that a
    // piece takes send-pool slots only once its socket has room, and the flag
    // that says whether a send waited for room. The gate runs in a task of
    // its own; a completion that ends its wait wakes the task through
    // `wake_task`, and `poll_ready_tasks` then polls it.

    const GATE_F_MORE: u32 = 2; // IORING_CQE_F_MORE

    /// What a `writable` task resolved with, as an error kind.
    type GateSeen = std::rc::Rc<std::cell::Cell<Option<Result<(), io::ErrorKind>>>>;

    /// A fresh connection and its context.
    fn bounded_conn(el: &mut AsyncEventLoop<NoopHandler>) -> ConnCtx {
        let conn_index = accept_connection(el);
        ConnCtx::new(conn_index, el.driver.connections.generation(conn_index))
    }

    /// Run `task` as a standalone task until it parks or finishes, and
    /// return its index.
    fn run_task(
        el: &mut AsyncEventLoop<NoopHandler>,
        task: impl std::future::Future<Output = ()> + 'static,
    ) -> u32 {
        let idx = el.executor.standalone_slab.spawn(Box::pin(task)).unwrap();
        el.executor.ready_queue.push_back(idx | STANDALONE_BIT);
        el.poll_ready_tasks();
        idx
    }

    /// Run `ctx.writable()` in a task of its own until it parks or resolves.
    fn gate_task(el: &mut AsyncEventLoop<NoopHandler>, ctx: ConnCtx) -> GateSeen {
        let seen: GateSeen = std::rc::Rc::new(std::cell::Cell::new(None));
        let record = seen.clone();
        run_task(el, async move {
            let result = ctx.writable().await;
            record.set(Some(result.map_err(|e| e.kind())));
        });
        seen
    }

    /// Dispatch one CQE, then poll the tasks it woke.
    fn dispatch_and_poll(el: &mut AsyncEventLoop<NoopHandler>, ud: u64, result: i32, flags: u32) {
        el.test_dispatch_cqe(ud, result, flags);
        el.poll_ready_tasks();
    }

    /// The `SendPollProbe` CQE of `conn_index`.
    fn probe_ud(el: &AsyncEventLoop<NoopHandler>, conn_index: u32) -> u64 {
        let generation = el.driver.connections.generation(conn_index);
        UserData::encode(OpTag::SendPollProbe, conn_index, generation).raw()
    }

    /// The last SQE is a one-shot or multishot `POLLOUT` poll with user_data
    /// `ud`.
    fn assert_last_poll(el: &AsyncEventLoop<NoopHandler>, ud: u64, multi: bool) {
        let sqe = el
            .driver
            .ring
            .last_pushed
            .as_ref()
            .expect("an SQE was pushed");
        assert_eq!(sqe.user_data, ud, "the poll's tag");
        match sqe.op {
            crate::backend::uring::sqe::Op::PollAdd {
                mask, multi: armed, ..
            } => {
                assert_eq!(mask, libc::POLLOUT as u32);
                assert_eq!(armed, multi);
            }
            op => panic!("expected a POLLOUT poll, got {op:?}"),
        }
    }

    /// A connection whose `SendPollOut` is multishot and whose send no longer
    /// waits: a send came back short, the peer had half-closed, and the
    /// multishot poll's `POLLOUT` let the rest of the send finish.
    fn multishot_connection(el: &mut AsyncEventLoop<NoopHandler>) -> u32 {
        let (conn_index, slot, ud) = stage_send(el, &[7u8; 100]);
        let poll = pollout_ud(el, conn_index);
        el.test_dispatch_cqe(ud.raw(), 40, 0);
        el.test_dispatch_cqe(poll, libc::POLLRDHUP as i32, 0);
        el.test_dispatch_cqe(poll, (libc::POLLRDHUP | libc::POLLOUT) as i32, GATE_F_MORE);
        el.test_dispatch_cqe(ud.raw(), 60, 0);
        let state = &el.driver.send_queues[conn_index as usize];
        assert_eq!(state.send_poll, SendPoll::Multi);
        assert!(state.waiting_send.is_none() && !state.in_flight);
        assert!(!el.driver.send_copy_pool.in_use(slot));
        conn_index
    }

    /// With no poll armed, the gate arms the connection's `SendPollOut` one
    /// shot, and resolves on its `POLLOUT`.
    #[test]
    fn a_writable_gate_arms_a_one_shot_poll_and_resolves_on_pollout() {
        let mut el = make_test_loop();
        let ctx = bounded_conn(&mut el);
        let conn_index = ctx.conn_index;
        let seen = gate_task(&mut el, ctx);
        assert_eq!(seen.get(), None);
        assert_last_poll(&el, pollout_ud(&el, conn_index), false);
        assert_eq!(
            el.driver.send_queues[conn_index as usize].send_poll,
            SendPoll::OneShot
        );

        let poll = pollout_ud(&el, conn_index);
        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, 0);
        assert_eq!(seen.get(), Some(Ok(())));
        let state = &el.driver.send_queues[conn_index as usize];
        assert_eq!(state.send_poll, SendPoll::None);
        assert!(state.writable_task.is_none());
        assert!(!state.pollout_seen, "no send was in flight");
    }

    /// After the peer half-closes, the one-shot poll completes with
    /// `POLLRDHUP` and no `POLLOUT`; the gate then waits on a multishot poll,
    /// whose report of the FIN alone does not end the wait.
    #[test]
    fn a_writable_gate_after_a_half_close_waits_on_the_multishot_poll() {
        let rdhup = libc::POLLRDHUP as i32;
        let mut el = make_test_loop();
        let ctx = bounded_conn(&mut el);
        let conn_index = ctx.conn_index;
        let poll = pollout_ud(&el, conn_index);
        let seen = gate_task(&mut el, ctx);

        dispatch_and_poll(&mut el, poll, rdhup, 0);
        assert_eq!(seen.get(), None);
        assert_last_poll(&el, poll, true);
        dispatch_and_poll(&mut el, poll, rdhup, GATE_F_MORE);
        assert_eq!(seen.get(), None);
        dispatch_and_poll(&mut el, poll, rdhup | libc::POLLOUT as i32, GATE_F_MORE);
        assert_eq!(seen.get(), Some(Ok(())));
        assert_eq!(
            el.driver.send_queues[conn_index as usize].send_poll,
            SendPoll::Multi,
            "a multishot poll stays armed until the connection closes"
        );
    }

    /// On a connection whose poll is multishot, which reports only changes,
    /// the gate arms a one-shot probe with its own tag, and resolves on the
    /// probe's `POLLOUT`.
    #[test]
    fn a_writable_gate_on_a_multishot_connection_probes_the_socket() {
        let mut el = make_test_loop();
        let conn_index = multishot_connection(&mut el);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let seen = gate_task(&mut el, ctx);
        assert_eq!(seen.get(), None);
        assert_last_poll(&el, probe_ud(&el, conn_index), false);
        assert_eq!(
            el.driver.send_queues[conn_index as usize].send_probe,
            SendProbe::Armed
        );

        let ready = (libc::POLLRDHUP | libc::POLLOUT) as i32;
        let probe = probe_ud(&el, conn_index);
        dispatch_and_poll(&mut el, probe, ready, 0);
        assert_eq!(seen.get(), Some(Ok(())));
        let state = &el.driver.send_queues[conn_index as usize];
        assert_eq!(state.send_probe, SendProbe::None);
        assert_eq!(state.send_poll, SendPoll::Multi);
    }

    /// The multishot poll reported a `POLLOUT` before the gate started, and
    /// whole sends have since filled the socket. The probe reports no
    /// `POLLOUT`, so the gate waits, and the multishot poll's next `POLLOUT`
    /// ends the wait. A gate that resolved on the earlier `POLLOUT` would let a
    /// piece into the full socket.
    #[test]
    fn a_writable_gate_on_a_multishot_connection_waits_when_the_probe_finds_no_room() {
        let rdhup = libc::POLLRDHUP as i32;
        let mut el = make_test_loop();
        let conn_index = multishot_connection(&mut el);
        let poll = pollout_ud(&el, conn_index);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let seen = gate_task(&mut el, ctx);

        let probe = probe_ud(&el, conn_index);
        dispatch_and_poll(&mut el, probe, rdhup, 0);
        assert_eq!(seen.get(), None, "the probe found the socket full");
        el.driver.ring.last_pushed = None;
        dispatch_and_poll(&mut el, poll, rdhup, GATE_F_MORE);
        assert_eq!(seen.get(), None);
        assert!(
            el.driver.ring.last_pushed.is_none(),
            "nothing more is armed"
        );
        dispatch_and_poll(&mut el, poll, rdhup | libc::POLLOUT as i32, GATE_F_MORE);
        assert_eq!(seen.get(), Some(Ok(())));
    }

    /// A multishot poll that ends while a gate waits, after the probe found
    /// no room, is armed again, as for a waiting send: one shot, which after
    /// the half-close reports `POLLRDHUP` at once and is followed by a new
    /// multishot poll, whose `POLLOUT` ends the wait.
    #[test]
    fn a_multishot_poll_that_ends_under_a_writable_gate_is_armed_again() {
        let rdhup = libc::POLLRDHUP as i32;
        let mut el = make_test_loop();
        let conn_index = multishot_connection(&mut el);
        let poll = pollout_ud(&el, conn_index);
        let probe = probe_ud(&el, conn_index);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let seen = gate_task(&mut el, ctx);
        dispatch_and_poll(&mut el, probe, rdhup, 0);
        // No IORING_CQE_F_MORE: the multishot poll has ended.
        dispatch_and_poll(&mut el, poll, rdhup, 0);
        assert_last_poll(&el, poll, false);
        dispatch_and_poll(&mut el, poll, rdhup, 0);
        assert_last_poll(&el, poll, true);
        assert_eq!(seen.get(), None);
        dispatch_and_poll(&mut el, poll, rdhup | libc::POLLOUT as i32, GATE_F_MORE);
        assert_eq!(seen.get(), Some(Ok(())));
    }

    /// The sequence on a full socket whose peer has not half-closed: a send
    /// comes back short and waits on a one-shot poll; the `POLLOUT` resubmits
    /// it and it gets `EAGAIN`, which arms the multishot poll. A gate waits
    /// for the send, arming nothing. The multishot poll's `POLLOUT` resubmits
    /// the send and wakes the gate, which waits for the send to finish and
    /// then arms a probe: on a peer that has not half-closed the kernel
    /// completes it only once the socket is writable, and here it does not.
    /// The multishot poll's next `POLLOUT` ends the gate's wait, and the
    /// `Close` cancels the probe still in the kernel.
    #[test]
    fn a_writable_gate_after_eagain_on_a_pollout_wakes_on_the_multishot_pollout() {
        let mut el = make_test_loop();
        let (conn_index, _slot, ud) = stage_send(&mut el, &[7u8; 100]);
        let poll = pollout_ud(&el, conn_index);
        let probe = probe_ud(&el, conn_index);
        el.test_dispatch_cqe(ud.raw(), 40, 0);
        assert_waits_on_poll(&el, conn_index, false);
        el.test_dispatch_cqe(poll, libc::POLLOUT as i32, 0);
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        assert_waits_on_poll(&el, conn_index, true);

        el.driver.ring.last_pushed = None;
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let seen = gate_task(&mut el, ctx);
        assert_eq!(seen.get(), None);
        assert!(
            el.driver.ring.last_pushed.is_none(),
            "nothing is armed while the send waits"
        );

        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, GATE_F_MORE);
        assert!(
            el.driver.send_queues[conn_index as usize]
                .waiting_send
                .is_none()
        );
        assert!(
            matches!(
                last_pushed_op(&el),
                crate::backend::uring::sqe::Op::Send { len: 60, .. }
            ),
            "no poll while the send is in the kernel"
        );
        dispatch_and_poll(&mut el, ud.raw(), 60, 0);
        assert_last_poll(&el, probe, false);
        assert_eq!(seen.get(), None);
        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, GATE_F_MORE);
        assert_eq!(seen.get(), Some(Ok(())));

        el.driver.close_connection(conn_index);
        el.driver.force_finalize_close(conn_index);
        assert!(el.driver.ring.pushed_cancels.contains(&probe));
    }

    /// `POLLERR` fails the gate with `ConnectionReset`, and `POLLHUP` alone
    /// with `BrokenPipe`, when the connection recorded no error of its own;
    /// a `POLLOUT` in the same report does not count.
    #[test]
    fn a_writable_gate_fails_on_an_error_or_a_hangup() {
        let mut el = make_test_loop();
        for (mask, kind) in [
            (
                libc::POLLERR | libc::POLLHUP | libc::POLLOUT,
                io::ErrorKind::ConnectionReset,
            ),
            (libc::POLLHUP | libc::POLLOUT, io::ErrorKind::BrokenPipe),
        ] {
            let ctx = bounded_conn(&mut el);
            let poll = pollout_ud(&el, ctx.conn_index);
            let seen = gate_task(&mut el, ctx);
            dispatch_and_poll(&mut el, poll, mask as i32, 0);
            assert_eq!(seen.get(), Some(Err(kind)), "mask {mask:#x}");
        }
    }

    /// A gate on a connection whose send waits for room waits for the send:
    /// it arms nothing, the send's `POLLOUT` resubmits it and wakes the gate,
    /// which arms nothing while the send is in the kernel and then waits on
    /// the socket, and the next `POLLOUT` ends its wait.
    #[test]
    fn a_writable_gate_waits_for_a_send_waiting_for_room() {
        let mut el = make_test_loop();
        let (conn_index, _slot, ud) = stage_send(&mut el, &[7u8; 100]);
        el.test_dispatch_cqe(ud.raw(), 40, 0);
        assert_waits_on_poll(&el, conn_index, false);
        el.driver.ring.last_pushed = None;
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let seen = gate_task(&mut el, ctx);
        assert!(
            el.driver.ring.last_pushed.is_none(),
            "nothing is armed while the send waits"
        );

        let poll = pollout_ud(&el, conn_index);
        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, 0);
        let state = &el.driver.send_queues[conn_index as usize];
        assert!(
            state.waiting_send.is_none() && state.in_flight,
            "the send was resubmitted"
        );
        assert_eq!(seen.get(), None, "the send's POLLOUT is not the gate's");
        assert!(
            matches!(
                last_pushed_op(&el),
                crate::backend::uring::sqe::Op::Send { len: 60, .. }
            ),
            "no poll while the send is in the kernel"
        );
        dispatch_and_poll(&mut el, ud.raw(), 60, 0);
        assert_last_poll(&el, poll, false);
        assert_eq!(seen.get(), None);
        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, 0);
        assert_eq!(seen.get(), Some(Ok(())));
    }

    /// A peer reset seen by the send a gate waits for after a `Recheck`: the
    /// send's error ends the connection, and the close request wakes the
    /// gate, which fails with the reset at once, before any `Close` CQE
    /// (which, for a gate in the connection's own task, removes that task).
    #[test]
    fn a_peer_reset_after_a_recheck_fails_a_blocked_writable_gate() {
        let mut el = make_test_loop();
        let (conn_index, _slot, ud) = stage_send(&mut el, &[7u8; 100]);
        el.test_dispatch_cqe(ud.raw(), 40, 0);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let seen = gate_task(&mut el, ctx);
        let poll = pollout_ud(&el, conn_index);
        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, 0);
        assert_eq!(seen.get(), None, "blocked on the resubmitted send");
        dispatch_and_poll(&mut el, ud.raw(), -libc::ECONNRESET, 0);
        assert_eq!(seen.get(), Some(Err(io::ErrorKind::ConnectionReset)));
    }

    /// Run `ctx.writable()` as the connection's own task, which the Close
    /// CQE drops, until it parks or resolves.
    fn conn_gate_task(el: &mut AsyncEventLoop<NoopHandler>, ctx: ConnCtx) -> GateSeen {
        let seen: GateSeen = std::rc::Rc::new(std::cell::Cell::new(None));
        let record = seen.clone();
        el.executor.owner_task[ctx.conn_index as usize] = Some(ctx.conn_index);
        el.executor.task_slab.spawn(
            ctx.conn_index,
            Box::pin(async move {
                let result = ctx.writable().await;
                record.set(Some(result.map_err(|e| e.kind())));
            }),
        );
        el.executor.ready_queue.push_back(ctx.conn_index);
        el.poll_ready_tasks();
        seen
    }

    /// A reset on a resubmitted send, with no poll armed, closes the
    /// connection. The loop polls tasks after its second drain only if the
    /// ready queue is not empty, then commits the Close, and the Close's CQE
    /// drops the connection's task. The gate in that task fails before then.
    #[test]
    fn a_reset_reaped_by_a_drain_fails_the_connection_s_writable_gate() {
        let mut el = make_test_loop();
        let (conn_index, _slot, ud) = stage_send(&mut el, &[7u8; 100]);
        el.test_dispatch_cqe(ud.raw(), 40, 0);
        let generation = el.driver.connections.generation(conn_index);
        let ctx = ConnCtx::new(conn_index, generation);
        let seen = conn_gate_task(&mut el, ctx);
        let poll = pollout_ud(&el, conn_index);
        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, 0);
        assert_eq!(seen.get(), None, "blocked on the resubmitted send");
        // The second drain: the reset, then nothing else is reaped.
        el.test_dispatch_cqe(ud.raw(), -libc::ECONNRESET, 0);
        el.drain_completions();
        if !el.executor.ready_queue.is_empty() {
            el.poll_ready_tasks();
        }
        el.finalize_pending_closes();
        el.test_dispatch_cqe(
            UserData::encode(OpTag::Close, conn_index, generation).raw(),
            0,
            0,
        );
        assert!(
            matches!(seen.get(), Some(Err(_))),
            "the gate failed before its task was dropped: {:?}",
            seen.get()
        );
    }

    /// A reset's report on the poll of a send waiting for room holds
    /// `POLLOUT` as well as `POLLERR` and `POLLHUP`: the send is resubmitted,
    /// and the gate that waits for it fails at once, not after the resubmit.
    #[test]
    fn a_reset_s_pollout_and_hangup_fail_a_writable_gate_waiting_for_a_send() {
        let mut el = make_test_loop();
        let (conn_index, _slot, ud) = stage_send(&mut el, &[7u8; 100]);
        el.test_dispatch_cqe(ud.raw(), 40, 0);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let seen = gate_task(&mut el, ctx);
        let poll = pollout_ud(&el, conn_index);
        let reset = (libc::POLLOUT | libc::POLLERR | libc::POLLHUP) as i32;
        dispatch_and_poll(&mut el, poll, reset, 0);
        assert!(
            matches!(
                last_pushed_op(&el),
                crate::backend::uring::sqe::Op::Send { len: 60, .. }
            ),
            "the send was resubmitted"
        );
        assert_eq!(seen.get(), Some(Err(io::ErrorKind::ConnectionReset)));
    }

    /// An error on the poll of a send waiting for room fails a gate that
    /// waits for that send.
    #[test]
    fn a_hangup_fails_a_writable_gate_waiting_for_a_send() {
        let mut el = make_test_loop();
        let (conn_index, _slot, ud) = stage_send(&mut el, &[7u8; 100]);
        el.test_dispatch_cqe(ud.raw(), 40, 0);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let seen = gate_task(&mut el, ctx);
        let poll = pollout_ud(&el, conn_index);
        dispatch_and_poll(&mut el, poll, (libc::POLLERR | libc::POLLHUP) as i32, 0);
        assert_eq!(seen.get(), Some(Err(io::ErrorKind::ConnectionReset)));
    }

    /// `abort` fails a waiting gate as it fails a parked reader: the gate's
    /// task is woken and resolves `ConnectionAborted` before the cancel of the
    /// poll lands. The `Close` cancels the poll the gate armed.
    #[test]
    fn an_abort_fails_a_waiting_writable_gate() {
        let mut el = make_test_loop();
        let ctx = bounded_conn(&mut el);
        let poll = pollout_ud(&el, ctx.conn_index);
        let seen = gate_task(&mut el, ctx);
        run_task(&mut el, async move { ctx.abort() });
        el.poll_ready_tasks();
        assert_eq!(seen.get(), Some(Err(io::ErrorKind::ConnectionAborted)));
        assert!(
            el.driver.ring.pushed_cancels.contains(&poll),
            "the abort's Close cancels the gate's poll"
        );
        dispatch_and_poll(&mut el, poll, -libc::ECANCELED, 0);
    }

    /// The `Close` of a connection whose gate armed a probe cancels the probe
    /// as well as the multishot poll; the probe's cancelled CQE fails the gate.
    #[test]
    fn a_close_cancels_the_writable_probe() {
        let mut el = make_test_loop();
        let conn_index = multishot_connection(&mut el);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let seen = gate_task(&mut el, ctx);
        let probe = probe_ud(&el, conn_index);
        el.driver.close_connection(conn_index);
        el.driver.force_finalize_close(conn_index);
        let cancels = &el.driver.ring.pushed_cancels;
        assert!(
            cancels.contains(&pollout_ud(&el, conn_index)),
            "{cancels:?}"
        );
        assert!(cancels.contains(&probe), "{cancels:?}");
        assert_eq!(
            el.driver.send_queues[conn_index as usize].send_probe,
            SendProbe::None
        );
        dispatch_and_poll(&mut el, probe, -libc::ECANCELED, 0);
        assert_eq!(seen.get(), Some(Err(io::ErrorKind::NotConnected)));
    }

    /// A gate for a connection that is gone fails at once and arms nothing.
    #[test]
    fn a_stale_writable_gate_fails_not_connected() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.ring.last_pushed = None;
        let seen = gate_task(
            &mut el,
            ConnCtx::new(conn_index, generation.wrapping_add(1)),
        );
        assert_eq!(seen.get(), Some(Err(io::ErrorKind::NotConnected)));
        assert!(el.driver.ring.last_pushed.is_none());
        assert_eq!(
            el.driver.send_queues[conn_index as usize].send_poll,
            SendPoll::None
        );
    }

    /// What a bounded send resolved with, its error as a kind.
    type BoundedSeen = std::rc::Rc<std::cell::Cell<Option<Result<u32, io::ErrorKind>>>>;

    /// Run `ctx.send_backpressured(data)` in a standalone task, as a writer
    /// spawned with the connection's `SendHalf` would, until it parks or
    /// resolves.
    fn bounded_send_task(
        el: &mut AsyncEventLoop<NoopHandler>,
        ctx: ConnCtx,
        data: &'static [u8],
    ) -> BoundedSeen {
        let seen: BoundedSeen = std::rc::Rc::new(std::cell::Cell::new(None));
        let record = seen.clone();
        run_task(el, async move {
            let result = ctx.send_backpressured(data).await;
            record.set(Some(result.map_err(|e| e.kind())));
        });
        seen
    }

    /// Run a connection task for `conn_index` that returns at once, then
    /// poll the tasks its return woke.
    fn return_connection_task(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) {
        el.executor
            .task_slab
            .spawn(conn_index, Box::pin(std::future::ready(())));
        el.executor.ready_queue.push_back(conn_index);
        el.poll_ready_tasks();
        el.poll_ready_tasks();
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .is_some_and(|c| c.close_requested()),
            "the task's return closes the connection"
        );
    }

    /// When the connection's task returns while a spawned writer's bounded
    /// TLS send waits for send-pool capacity, the send fails with
    /// `NotConnected`: once admitted it would be refused, its record
    /// following the queued close_notify.
    #[test]
    fn a_bounded_tls_send_waiting_when_the_connection_task_returns_fails() {
        let mut el = tls_bounded_test_loop();
        let ctx = bounded_conn(&mut el);
        let _peer = install_handshaked_tls_with_peer(&mut el, ctx.conn_index);
        let free = el.driver.send_copy_pool.free_count();
        let held = el
            .driver
            .send_copy_pool
            .reserve_slots(crate::buffer::send_copy::SlotOwner::NONE, free)
            .expect("the free slots");
        let seen = bounded_send_task(&mut el, ctx, b"waiting");
        assert_eq!(seen.get(), None, "the pool is full");

        return_connection_task(&mut el, ctx.conn_index);

        assert!(
            el.driver
                .tls_table
                .as_ref()
                .is_some_and(|t| t.close_notify_sent(ctx.conn_index)),
            "the return queued a close_notify"
        );
        assert_eq!(seen.get(), Some(Err(io::ErrorKind::NotConnected)));
        el.driver.send_copy_pool.release_reservation(held);
    }

    /// On a plaintext connection the task's return leaves such a send
    /// waiting: no alert is queued ahead of it.
    #[test]
    fn a_bounded_plaintext_send_still_waits_when_the_connection_task_returns() {
        let mut el = bounded_test_loop();
        let ctx = bounded_conn(&mut el);
        let free = el.driver.send_copy_pool.free_count();
        let held = el
            .driver
            .send_copy_pool
            .reserve_slots(crate::buffer::send_copy::SlotOwner::NONE, free)
            .expect("the free slots");
        let seen = bounded_send_task(&mut el, ctx, b"waiting");
        assert_eq!(seen.get(), None, "the pool is full");

        return_connection_task(&mut el, ctx.conn_index);

        assert_eq!(seen.get(), None, "the return failed a plaintext send");
        el.driver.send_copy_pool.release_reservation(held);
    }

    /// The read-half states a failed send can find on an established
    /// connection holding bytes its task has not read: open (the socket is
    /// read first), ended by a hangup peek's or receive's error, or ended by
    /// the peer's FIN. In each the write half shuts and the connection stays
    /// open.
    const READ_STATES: [ReadHalf; 3] = [
        ReadHalf::Open,
        ReadHalf::Error,
        ReadHalf::Eof { truncated: false },
    ];

    /// A failed send that shuts the write half fails a bounded send waiting
    /// for send-pool capacity on the connection with `BrokenPipe`, as
    /// `SendHalf::shutdown_write` does. Left waiting, it would wait until
    /// slots came back, and then be refused.
    #[test]
    fn a_bounded_send_waiting_when_a_send_fails_fails() {
        for read in READ_STATES {
            let mut el = bounded_test_loop();
            let ctx = bounded_conn(&mut el);
            let conn_index = ctx.conn_index;
            let generation = el.driver.connections.generation(conn_index);
            assert!(el.driver.accumulators.append(conn_index, b"unread"));
            el.driver.connections.get_mut(conn_index).unwrap().read = read;
            let (slot, _ptr, _len) = el
                .driver
                .send_copy_pool
                .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"reply")
                .unwrap();
            let free = el.driver.send_copy_pool.free_count();
            let held = el
                .driver
                .send_copy_pool
                .reserve_slots(crate::buffer::send_copy::SlotOwner::NONE, free)
                .expect("the free slots");
            let seen = bounded_send_task(&mut el, ctx, b"waiting");
            assert_eq!(seen.get(), None, "{read:?}: the pool is full");

            let ud = UserData::encode(
                OpTag::Send,
                conn_index,
                UserData::send_payload(slot, generation),
            );
            el.test_dispatch_cqe(ud.raw(), -libc::ECONNRESET, 0);
            el.poll_ready_tasks();

            assert!(
                !el.driver
                    .connections
                    .get(conn_index)
                    .unwrap()
                    .close_requested(),
                "{read:?}: precondition: the connection stays open"
            );
            assert_eq!(
                seen.get(),
                Some(Err(io::ErrorKind::BrokenPipe)),
                "{read:?}: the waiting send fails"
            );
            el.driver.send_copy_pool.release_reservation(held);
        }
    }

    /// What a forward resolved with: the count, or the error's errno.
    type ForwardSeen = std::rc::Rc<std::cell::Cell<Option<Result<usize, Option<i32>>>>>;

    /// A forward into a sink parked on its quiet source is woken when a
    /// failed send shuts the sink's write half without closing it (the sink
    /// holds bytes its task has not read), and fails with `EPIPE`. Without
    /// the wake it stays parked until the source receives something.
    #[test]
    fn a_forward_parked_on_its_source_fails_when_its_sink_s_send_fails() {
        for read in READ_STATES {
            let mut el = make_test_loop();
            let source = accept_connection(&mut el);
            let sink = accept_connection(&mut el);
            let sink_generation = el.driver.connections.generation(sink);
            let source_ctx = ConnCtx::new(source, el.driver.connections.generation(source));
            let seen: ForwardSeen = std::rc::Rc::new(std::cell::Cell::new(None));
            let record = seen.clone();
            run_task(&mut el, async move {
                let result = source_ctx.forward_to(sink, sink_generation, 1 << 20).await;
                record.set(Some(result.map_err(|e| e.error().raw_os_error())));
            });
            assert_eq!(
                seen.get(),
                None,
                "{read:?}: the forward parks on its source"
            );
            assert_eq!(
                el.driver.forward_feeder[sink as usize],
                Some((source, el.driver.connections.generation(source)))
            );

            assert!(el.driver.accumulators.append(sink, b"unread"));
            el.driver.connections.get_mut(sink).unwrap().read = read;
            fail_a_plaintext_send(&mut el, sink, libc::ECONNRESET);
            el.poll_ready_tasks();

            assert!(
                !el.driver.connections.get(sink).unwrap().close_requested(),
                "{read:?}: precondition: the sink stays open"
            );
            assert_eq!(
                seen.get(),
                Some(Err(Some(libc::EPIPE))),
                "{read:?}: the forward fails"
            );
            assert_eq!(el.driver.forward_feeder[sink as usize], None);
            assert!(
                !el.driver.connections.get(source).unwrap().direct_forwarding,
                "{read:?}: another forward may start"
            );
        }
    }

    /// A send error after the peer's end, on a connection holding bytes no
    /// task has read and with a forward running from it: a TLS connection
    /// stays open, its write half shut, and the forward delivers the rest
    /// (RINGLINE-60); a plaintext one closes.
    #[test]
    fn a_send_error_after_the_peer_fin_keeps_a_forwarding_tls_connection_open() {
        for tls in [true, false] {
            let mut el = make_test_loop();
            let conn_index = accept_connection(&mut el);
            if tls {
                install_handshaked_tls(&mut el, conn_index);
            }
            assert!(el.driver.accumulators.append(conn_index, b"unread"));
            let cs = el.driver.connections.get_mut(conn_index).unwrap();
            cs.note_eof(false);
            cs.direct_forwarding = true;

            el.abort_connection(conn_index, io::Error::from_raw_os_error(libc::ECONNRESET));

            let cs = el.driver.connections.get(conn_index).unwrap();
            assert_eq!(cs.close_requested(), !tls, "tls: {tls}");
            if tls {
                assert!(cs.failed_after_eof);
                assert_eq!(cs.write, crate::connection::WriteHalf::Shutdown);
            }
        }
    }

    /// A receive that fails with no read parked (one a read armed and then
    /// stopped waiting for, under a `timeout`) on a plaintext connection
    /// holding bytes no task has read leaves the connection open: the
    /// reader gets the bytes, then the error. With nothing unread, or with
    /// a forward running from it, the connection closes.
    #[test]
    fn a_failed_receive_behind_unread_bytes_keeps_the_connection_open() {
        for (unread, forwarding, stays_open) in [
            (true, false, true),
            (false, false, false),
            (true, true, false),
        ] {
            let mut el = make_test_loop();
            let conn_index = accept_connection(&mut el);
            let generation = el.driver.connections.generation(conn_index);
            if unread {
                assert!(el.driver.accumulators.append(conn_index, b"pong"));
            }
            el.driver
                .connections
                .get_mut(conn_index)
                .unwrap()
                .direct_forwarding = forwarding;
            assert!(!el.driver.arm_direct_recv_or_close(conn_index, None));
            let recv_ud = UserData(el.driver.ring.last_pushed.unwrap().user_data);
            assert_eq!(recv_ud.tag(), Some(OpTag::RecvDirect));

            el.test_dispatch_cqe(recv_ud.raw(), -libc::ECONNRESET, 0);

            let cs = el.driver.connections.get(conn_index).unwrap();
            let case = format!("unread {unread}, forwarding {forwarding}");
            assert_eq!(cs.read, ReadHalf::Error, "{case}");
            assert_eq!(!cs.close_requested(), stays_open, "{case}");
            let err = el
                .executor
                .take_recv_error(conn_index, generation)
                .expect("the reader is handed the receive's error");
            assert_eq!(err.raw_os_error(), Some(libc::ECONNRESET), "{case}");
            if unread {
                assert_eq!(el.driver.accumulators.data(conn_index), b"pong", "{case}");
            }
        }
    }

    /// The error a hangup peek kept behind unread bytes (`hangup_error`)
    /// came before the send's: the reader gets it.
    #[test]
    fn a_send_error_reports_the_error_a_hangup_peek_kept() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        assert!(el.driver.accumulators.append(conn_index, b"unread"));
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .hangup_error = libc::ECONNRESET;

        fail_a_plaintext_send(&mut el, conn_index, libc::EPIPE);
        while el.driver.abort_drain_pending(conn_index) {
            let (ud, _buf) = abort_drain_receive(&el, conn_index);
            el.driver.ring.last_pushed = None;
            el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        }

        let err = el
            .executor
            .take_recv_error(conn_index, generation)
            .expect("the reader is handed an error");
        assert_eq!(
            err.raw_os_error(),
            Some(libc::ECONNRESET),
            "the hangup peek's error, not the send's"
        );
        let cs = el.driver.connections.get(conn_index).unwrap();
        assert!(!cs.close_requested(), "the bytes are unread");
        assert_eq!(cs.write, crate::connection::WriteHalf::Shutdown);
    }

    /// The SendCompletion a task sends `data` with, kept for later reads.
    type Sent = std::rc::Rc<std::cell::RefCell<Option<crate::SendCompletion>>>;

    /// Send `data` on `ctx` from a task; returns the completion and the
    /// send's user_data.
    fn send_from_task(
        el: &mut AsyncEventLoop<NoopHandler>,
        ctx: ConnCtx,
        data: &'static [u8],
    ) -> (Sent, u64) {
        let sent: Sent = std::rc::Rc::new(std::cell::RefCell::new(None));
        let keep = sent.clone();
        el.driver.ring.last_pushed = None;
        run_task(el, async move {
            *keep.borrow_mut() = Some(ctx.send(data).expect("send"));
        });
        let ud = el
            .driver
            .ring
            .last_pushed
            .as_ref()
            .map(|sqe| sqe.user_data)
            .unwrap_or(0);
        (sent, ud)
    }

    /// `waited_for_room` of `sent`, read inside a task as a caller reads it.
    fn read_waited(el: &mut AsyncEventLoop<NoopHandler>, sent: &Sent) -> bool {
        let out = std::rc::Rc::new(std::cell::Cell::new(false));
        let (out2, sent) = (out.clone(), sent.clone());
        run_task(el, async move {
            out2.set(sent.borrow().as_ref().expect("sent").waited_for_room());
        });
        out.get()
    }

    /// Await `sent` in a task, so the completion takes its result.
    fn settle_in_task(el: &mut AsyncEventLoop<NoopHandler>, sent: &Sent) -> io::Result<u32> {
        let out = std::rc::Rc::new(std::cell::RefCell::new(None));
        let (out2, sent) = (out.clone(), sent.clone());
        run_task(el, async move {
            let mut taken = sent.borrow_mut().take().expect("sent");
            let result = (&mut taken).await;
            *sent.borrow_mut() = Some(taken);
            *out2.borrow_mut() = Some(result);
        });
        out.borrow_mut().take().expect("the send has settled")
    }

    /// A send that comes back short has waited for room, from that
    /// completion on, before and after it settles.
    #[test]
    fn a_short_send_has_waited_for_room() {
        static DATA: [u8; 100] = [7; 100];
        let mut el = make_test_loop();
        let ctx = bounded_conn(&mut el);
        let (sent, ud) = send_from_task(&mut el, ctx, &DATA);
        assert_eq!(UserData(ud).tag(), Some(OpTag::Send));
        assert!(!read_waited(&mut el, &sent));
        el.test_dispatch_cqe(ud, 40, 0);
        assert!(read_waited(&mut el, &sent), "before it settles");
        let poll = pollout_ud(&el, ctx.conn_index);
        el.test_dispatch_cqe(poll, libc::POLLOUT as i32, 0);
        el.test_dispatch_cqe(ud, 60, 0);
        assert_eq!(settle_in_task(&mut el, &sent).unwrap(), 100);
        assert!(read_waited(&mut el, &sent), "after it settles");
    }

    /// A send refused with `EAGAIN` before any byte went in has waited for
    /// room.
    #[test]
    fn a_send_refused_with_eagain_has_waited_for_room() {
        static DATA: [u8; 100] = [7; 100];
        let mut el = make_test_loop();
        let ctx = bounded_conn(&mut el);
        let (sent, ud) = send_from_task(&mut el, ctx, &DATA);
        el.test_dispatch_cqe(ud, -libc::EAGAIN, 0);
        assert!(read_waited(&mut el, &sent));
    }

    /// A send that goes into the socket whole has not waited for room.
    #[test]
    fn a_whole_send_has_not_waited_for_room() {
        static DATA: [u8; 100] = [7; 100];
        let mut el = make_test_loop();
        let ctx = bounded_conn(&mut el);
        let (sent, ud) = send_from_task(&mut el, ctx, &DATA);
        el.test_dispatch_cqe(ud, 100, 0);
        assert_eq!(settle_in_task(&mut el, &sent).unwrap(), 100);
        assert!(!read_waited(&mut el, &sent));
    }

    /// A wait for room marks every awaited send in flight on the connection:
    /// the one that came back short and the one queued behind it. A send on
    /// another connection is not marked.
    #[test]
    fn a_wait_for_room_marks_the_sends_queued_behind_it() {
        static DATA: [u8; 100] = [7; 100];
        let mut el = make_test_loop();
        let ctx = bounded_conn(&mut el);
        let other = bounded_conn(&mut el);
        let (first, ud) = send_from_task(&mut el, ctx, &DATA);
        let (second, _) = send_from_task(&mut el, ctx, &DATA);
        let (elsewhere, _) = send_from_task(&mut el, other, &DATA);
        el.test_dispatch_cqe(ud, 40, 0);
        assert!(read_waited(&mut el, &first));
        assert!(read_waited(&mut el, &second));
        assert!(!read_waited(&mut el, &elsewhere));
    }

    /// Bytes queued behind a send in the kernel block the gate: it arms
    /// nothing while they are queued, and the completion that empties the
    /// queue wakes it, after which it waits on the socket.
    #[test]
    fn a_writable_gate_waits_for_the_queued_sends() {
        static DATA: [u8; 100] = [7; 100];
        let mut el = make_test_loop();
        let ctx = bounded_conn(&mut el);
        let ci = ctx.conn_index as usize;
        let (_first, ud) = send_from_task(&mut el, ctx, &DATA);
        let (_second, _) = send_from_task(&mut el, ctx, &DATA);
        assert!(
            !el.driver.send_queues[ci].queue.is_empty(),
            "the second is queued"
        );
        el.driver.ring.last_pushed = None;
        let seen = gate_task(&mut el, ctx);
        assert_eq!(seen.get(), None);
        assert!(
            el.driver.ring.last_pushed.is_none(),
            "nothing is armed while sends are queued"
        );

        dispatch_and_poll(&mut el, ud, 100, 0);
        assert!(el.driver.send_queues[ci].queue.is_empty());
        let poll = pollout_ud(&el, ctx.conn_index);
        assert_last_poll(&el, poll, false);
        assert_eq!(seen.get(), None);
        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, 0);
        assert_eq!(seen.get(), Some(Ok(())));
    }

    /// A send made while the gate waits on a probe comes back short and waits
    /// on the multishot poll. The probe's `POLLOUT` resubmits it, and the
    /// gate, since the send may take the room, waits for it to finish, then
    /// arms a new probe, whose `POLLOUT` ends its wait.
    #[test]
    fn a_probe_pollout_resubmits_a_send_waiting_for_room() {
        let mut el = make_test_loop();
        let conn_index = multishot_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let ctx = ConnCtx::new(conn_index, generation);
        let seen = gate_task(&mut el, ctx);
        let probe = probe_ud(&el, conn_index);
        assert_last_poll(&el, probe, false);

        let (slot, _ptr, _len) = el
            .driver
            .send_copy_pool
            .copy_in(crate::buffer::send_copy::SlotOwner::NONE, &[7u8; 100])
            .unwrap();
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );
        el.test_dispatch_cqe(ud.raw(), 40, 0);
        assert!(
            el.driver.send_queues[conn_index as usize]
                .waiting_send
                .is_some()
        );

        let ready = (libc::POLLRDHUP | libc::POLLOUT) as i32;
        el.test_dispatch_cqe(probe, ready, 0);
        assert!(matches!(
            last_pushed_op(&el),
            crate::backend::uring::sqe::Op::Send { len: 60, .. }
        ));
        el.poll_ready_tasks();
        assert_eq!(seen.get(), None, "the resubmitted send may take the room");
        assert!(
            matches!(
                last_pushed_op(&el),
                crate::backend::uring::sqe::Op::Send { len: 60, .. }
            ),
            "no probe while the send is in the kernel"
        );
        dispatch_and_poll(&mut el, ud.raw(), 60, 0);
        assert_last_poll(&el, probe, false);
        dispatch_and_poll(&mut el, probe, ready, 0);
        assert_eq!(seen.get(), Some(Ok(())));
    }

    /// On a stalled peer: a send waits on a one-shot poll and the gate waits
    /// for it. The backstop resubmits the send, which wakes the gate with a
    /// `Recheck`, and the gate waits for the send to leave the kernel. The
    /// send gets `EAGAIN` and waits on its poll again. Returns the
    /// connection, the send and the gate.
    fn gate_joined_a_waiting_send(
        el: &mut AsyncEventLoop<NoopHandler>,
    ) -> (u32, UserData, GateSeen) {
        let (conn_index, _slot, ud) = stage_send(el, &[7u8; 100]);
        el.test_dispatch_cqe(ud.raw(), 40, 0);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let seen = gate_task(el, ctx);

        el.handle_send_backstop();
        el.poll_ready_tasks();
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        let state = &el.driver.send_queues[conn_index as usize];
        assert!(state.waiting_send.is_some(), "the send waits again");
        assert_eq!(state.send_poll, SendPoll::OneShot, "on its own poll");
        assert_eq!(seen.get(), None);
        (conn_index, ud, seen)
    }

    /// The poll's `POLLOUT` resubmits the send the gate waits for; the gate
    /// does not resolve, and arms nothing while the send is in the kernel. Once
    /// the send has finished it arms a poll of its own, and resolves on its
    /// `POLLOUT`.
    #[test]
    fn a_writable_gate_does_not_resolve_on_the_pollout_that_resubmits_a_send() {
        let mut el = make_test_loop();
        let (conn_index, ud, seen) = gate_joined_a_waiting_send(&mut el);
        let poll = pollout_ud(&el, conn_index);
        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, 0);
        assert_eq!(seen.get(), None, "the resubmitted send may take the room");
        assert!(
            matches!(
                last_pushed_op(&el),
                crate::backend::uring::sqe::Op::Send { len: 60, .. }
            ),
            "no poll while the send is in the kernel"
        );
        dispatch_and_poll(&mut el, ud.raw(), 60, 0);
        assert_last_poll(&el, poll, false);
        assert_eq!(seen.get(), None);
        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, 0);
        assert_eq!(seen.get(), Some(Ok(())));
    }

    /// A socket that reports `POLLOUT` and refuses the send (`EAGAIN`, as
    /// under TCP memory pressure): the send resubmitted on the poll's
    /// `POLLOUT` gets `EAGAIN` again, and waits on a multishot poll, which
    /// reports only changes. Had the gate armed a one-shot poll meanwhile,
    /// the send would wait on that, whose `POLLOUT` resubmits it at once,
    /// and the two would loop. Once the multishot poll lets the send finish,
    /// the gate probes the socket.
    #[test]
    fn a_send_refused_after_a_gate_s_recheck_waits_on_a_multishot_poll() {
        let mut el = make_test_loop();
        let (conn_index, ud, seen) = gate_joined_a_waiting_send(&mut el);
        let poll = pollout_ud(&el, conn_index);
        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, 0);
        dispatch_and_poll(&mut el, ud.raw(), -libc::EAGAIN, 0);
        assert_eq!(
            el.driver.send_queues[conn_index as usize].send_poll,
            SendPoll::Multi,
            "the send waits on a multishot poll, not on one the gate armed"
        );
        assert_waits_on_poll(&el, conn_index, true);
        assert_eq!(seen.get(), None);

        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, GATE_F_MORE);
        assert_eq!(seen.get(), None, "the resubmitted send may take the room");
        dispatch_and_poll(&mut el, ud.raw(), 60, 0);
        let probe = probe_ud(&el, conn_index);
        assert_last_poll(&el, probe, false);
        dispatch_and_poll(&mut el, probe, libc::POLLOUT as i32, 0);
        assert_eq!(seen.get(), Some(Ok(())));
    }

    /// The loop a re-arm on `Recheck` made, on a socket that reports
    /// `POLLOUT` and refuses the send (`EAGAIN`, as under TCP memory
    /// pressure): the gate arms its one-shot poll while a send is in the
    /// kernel, the send gets `EAGAIN` and waits on that poll, and the poll's
    /// `POLLOUT` resubmits it. The gate neither resolves nor arms while the
    /// send is in the kernel, so the send's next `EAGAIN` arms the multishot
    /// poll, which reports only changes.
    #[test]
    fn a_send_refused_on_a_writable_gate_s_poll_moves_to_the_multishot_poll() {
        let mut el = make_test_loop();
        let (conn_index, _slot, ud) = stage_send(&mut el, &[7u8; 100]);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let seen = gate_task(&mut el, ctx);
        let poll = pollout_ud(&el, conn_index);
        assert_last_poll(&el, poll, false);
        el.test_dispatch_cqe(ud.raw(), -libc::EAGAIN, 0);
        assert_eq!(
            el.driver.send_queues[conn_index as usize].send_poll,
            SendPoll::OneShot,
            "the send waits on the gate's poll"
        );

        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, 0);
        assert_eq!(seen.get(), None, "the resubmitted send may take the room");
        assert!(
            matches!(
                last_pushed_op(&el),
                crate::backend::uring::sqe::Op::Send { len: 100, .. }
            ),
            "no poll while the send is in the kernel"
        );
        dispatch_and_poll(&mut el, ud.raw(), -libc::EAGAIN, 0);
        assert_waits_on_poll(&el, conn_index, true);
        assert_eq!(seen.get(), None);
    }

    /// The backstop's resubmit of a send the gate waits for finds the SQ full
    /// and waits on a retry list, with no `POLLOUT` and so no `Recheck`. The
    /// retry's push wakes the gate with a `Recheck`, so it waits for the
    /// send to finish: the poll's `POLLOUT` meanwhile does not end its wait,
    /// though the send may take the room.
    #[test]
    fn a_writable_gate_waits_for_a_backstop_resubmit_pushed_by_a_retry() {
        let mut el = make_test_loop();
        let (conn_index, _slot, ud) = stage_send(&mut el, &[7u8; 100]);
        el.test_dispatch_cqe(ud.raw(), 40, 0);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let seen = gate_task(&mut el, ctx);
        let poll = pollout_ud(&el, conn_index);

        el.driver.ring.force_push_failures(1);
        el.handle_send_backstop();
        el.poll_ready_tasks();
        assert!(el.driver.send_queues[conn_index as usize].resubmit_queued);
        el.drain_resubmit_retries();
        el.poll_ready_tasks();
        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, 0);
        assert_eq!(seen.get(), None, "the resubmitted send may take the room");

        dispatch_and_poll(&mut el, ud.raw(), 60, 0);
        assert_last_poll(&el, poll, false);
        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, 0);
        assert_eq!(seen.get(), Some(Ok(())));
    }

    /// A zero-copy send that gets `-ENOMEM` is re-sent with plain sends; with
    /// the SQ full that re-send waits on a retry list, and the gate counts it
    /// as queued: a `POLLOUT` meanwhile does not end its wait. The push wakes
    /// the gate, which arms its poll again once the re-send has finished.
    #[test]
    fn a_writable_gate_waits_for_a_zero_copy_re_send_on_a_retry_list() {
        const F_MORE: u32 = 2; // IORING_CQE_F_MORE
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let data = Box::new([7u8; 100]);
        let iovecs = [libc::iovec {
            iov_base: data.as_ptr() as *mut _,
            iov_len: 100,
        }];
        let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
        let (slab_idx, _) = el
            .driver
            .send_slab
            .allocate(conn_index, generation, &iovecs, u16::MAX, guards, 0, 100)
            .unwrap();
        assert_eq!(slab_idx, 0, "assert_plain_drain expects entry 0");
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let seen = gate_task(&mut el, ConnCtx::new(conn_index, generation));
        let poll = pollout_ud(&el, conn_index);
        assert_last_poll(&el, poll, false);

        let zc = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
        el.driver.ring.force_push_failures(1);
        dispatch_and_poll(&mut el, zc.raw(), -libc::ENOMEM, F_MORE);
        assert!(el.driver.send_queues[conn_index as usize].resubmit_queued);
        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, 0);
        assert_eq!(seen.get(), None, "the re-send is not in the kernel yet");

        el.driver.ring.last_pushed = None;
        el.drain_resubmit_retries();
        assert_plain_drain(&el, conn_index);
        assert!(!el.driver.send_queues[conn_index as usize].resubmit_queued);
        el.poll_ready_tasks();
        assert_plain_drain(&el, conn_index);
        let drain = UserData::encode(OpTag::SendMsgZcDrain, conn_index, slab_idx as u32);
        dispatch_and_poll(&mut el, drain.raw(), 100, 0);
        assert_last_poll(&el, poll, false);
        assert_eq!(seen.get(), None);
        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, 0);
        assert_eq!(seen.get(), Some(Ok(())));
    }

    /// A resubmit the SQ refuses waits on a retry list. Until the retry
    /// pushes it the gate counts it as queued and arms nothing; the push
    /// wakes the gate, which arms its poll once the send has finished.
    #[test]
    fn a_writable_gate_waits_for_a_resubmit_on_a_retry_list() {
        let mut el = make_test_loop();
        let (conn_index, _slot, ud) = stage_send(&mut el, &[7u8; 100]);
        let poll = pollout_ud(&el, conn_index);
        el.test_dispatch_cqe(ud.raw(), 40, 0);
        let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let seen = gate_task(&mut el, ctx);

        el.driver.ring.force_push_failures(1);
        el.driver.ring.last_pushed = None;
        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, 0);
        assert!(el.driver.send_queues[conn_index as usize].resubmit_queued);
        assert!(
            el.driver.ring.last_pushed.is_none(),
            "nothing is armed while the resubmit waits"
        );
        assert_eq!(seen.get(), None);

        el.drain_resubmit_retries();
        assert!(!el.driver.send_queues[conn_index as usize].resubmit_queued);
        el.poll_ready_tasks();
        assert!(
            matches!(
                last_pushed_op(&el),
                crate::backend::uring::sqe::Op::Send { len: 60, .. }
            ),
            "no poll while the send is in the kernel"
        );
        dispatch_and_poll(&mut el, ud.raw(), 60, 0);
        assert_last_poll(&el, poll, false);
        assert_eq!(seen.get(), None);
    }

    /// A `SendPollOut` the SQ had no room for is armed by the retry drain
    /// while a gate waits on it, though no send waits for room.
    #[test]
    fn a_pending_poll_for_a_writable_gate_is_armed() {
        let mut el = make_test_loop();
        let ctx = bounded_conn(&mut el);
        let ci = ctx.conn_index;
        let generation = el.driver.connections.generation(ci);
        el.driver.send_queues[ci as usize].send_poll = SendPoll::Pending;
        el.driver
            .pending_send_pollout_retries
            .push((ci, generation, false));
        el.driver.ring.last_pushed = None;
        let seen = gate_task(&mut el, ctx);
        assert!(
            el.driver.ring.last_pushed.is_none(),
            "it joins the queued poll"
        );

        el.drain_send_pollout_retries();
        assert_last_poll(&el, pollout_ud(&el, ci), false);
        assert_eq!(
            el.driver.send_queues[ci as usize].send_poll,
            SendPoll::OneShot
        );
        let poll = pollout_ud(&el, ci);
        dispatch_and_poll(&mut el, poll, libc::POLLOUT as i32, 0);
        assert_eq!(seen.get(), Some(Ok(())));
    }

    /// What a `send_buffer_size` task resolved with.
    type SendBufSeen = std::rc::Rc<std::cell::Cell<Option<Result<usize, io::ErrorKind>>>>;

    fn sockopt_task(el: &mut AsyncEventLoop<NoopHandler>, ctx: ConnCtx) -> SendBufSeen {
        let seen: SendBufSeen = std::rc::Rc::new(std::cell::Cell::new(None));
        let record = seen.clone();
        run_task(el, async move {
            let result = ctx.send_buffer_size().await;
            record.set(Some(result.map_err(|e| e.kind())));
        });
        seen
    }

    /// The install's fd is read for `SO_SNDBUF` and closed, and the future
    /// resolves with the value.
    #[test]
    fn send_buffer_size_reads_the_installed_fd_and_closes_it() {
        use std::os::fd::AsRawFd;
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (ours, _peer) = attach_socketpair(&mut el, conn_index);
        let seen = sockopt_task(&mut el, ConnCtx::new(conn_index, generation));
        assert!(
            matches!(
                last_pushed_op(&el),
                crate::backend::uring::sqe::Op::FixedFdInstall { index } if index == conn_index
            ),
            "the install was pushed"
        );
        assert_eq!(seen.get(), None);
        let mut expected: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                ours.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&raw mut expected).cast(),
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        let installed = unsafe { libc::dup(ours.as_raw_fd()) };
        assert!(installed >= 0);
        let ud = UserData::encode(OpTag::SockOptInstall, conn_index, generation).raw();
        dispatch_and_poll(&mut el, ud, installed, 0);
        assert_eq!(seen.get(), Some(Ok(expected as usize)));
        // Closed: the number is free, or another test thread has since
        // reused it for something other than this socket.
        let ino = |fd: i32| {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            (unsafe { libc::fstat(fd, &mut st) } == 0).then_some(st.st_ino)
        };
        let now = ino(installed);
        assert!(
            now.is_none() || now != ino(ours.as_raw_fd()),
            "the installed fd was closed"
        );
    }

    /// A `set_max_pacing_rate` install sets `SO_MAX_PACING_RATE` on the
    /// installed fd and resolves the future with `Ok`. A second install the
    /// future left in flight when it took the first result (as a dropped
    /// future's would) finds nothing requested and changes nothing.
    #[test]
    fn set_max_pacing_rate_sets_the_option_on_the_installed_fd() {
        use std::os::fd::AsRawFd;
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let rate = |fd: i32| {
            let mut value: u64 = 0;
            let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_MAX_PACING_RATE,
                    (&raw mut value).cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0);
            value
        };
        let seen: std::rc::Rc<std::cell::Cell<Option<Result<(), io::ErrorKind>>>> =
            std::rc::Rc::new(std::cell::Cell::new(None));
        let record = seen.clone();
        let ctx = ConnCtx::new(conn_index, generation);
        run_task(&mut el, async move {
            let result = ctx.set_max_pacing_rate(3_000_000).await;
            record.set(Some(result.map_err(|e| e.kind())));
        });
        assert!(
            matches!(
                last_pushed_op(&el),
                crate::backend::uring::sqe::Op::FixedFdInstall { index } if index == conn_index
            ),
            "the install was pushed"
        );
        assert_eq!(seen.get(), None);
        let ud = UserData::encode(OpTag::SockOptInstall, conn_index, generation).raw();
        let installed = unsafe { libc::dup(server.as_raw_fd()) };
        assert!(installed >= 0);
        dispatch_and_poll(&mut el, ud, installed, 0);
        assert_eq!(seen.get(), Some(Ok(())));
        assert_eq!(rate(server.as_raw_fd()), 3_000_000);
        assert_eq!(el.driver.send_queues[conn_index as usize].sockopt_req, None);

        // Put the option back by hand; a late install must not set it again.
        let unlimited = u64::MAX;
        let rc = unsafe {
            libc::setsockopt(
                server.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MAX_PACING_RATE,
                (&raw const unlimited).cast(),
                std::mem::size_of::<u64>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0);
        let late = unsafe { libc::dup(server.as_raw_fd()) };
        assert!(late >= 0);
        dispatch_and_poll(&mut el, ud, late, 0);
        assert_eq!(rate(server.as_raw_fd()), u64::MAX);
        assert_eq!(
            el.driver.send_queues[conn_index as usize].sockopt_result,
            None
        );
    }

    /// An install the SQ had no room for is submitted by the retry drain
    /// while its future waits, and a failed install fails the future.
    #[test]
    fn a_send_buffer_install_the_sq_refused_is_submitted_by_the_retry_drain() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver
            .pending_sockopt_installs
            .push((conn_index, generation));
        el.driver.ring.last_pushed = None;
        el.drain_send_pollout_retries();
        assert!(
            el.driver.ring.last_pushed.is_none(),
            "no future waits: nothing submitted"
        );

        // The SQ has no room for the future's install: it waits on the retry
        // list instead of failing.
        el.driver.ring.last_pushed = None;
        el.driver.ring.force_push_failures(1);
        let seen = sockopt_task(&mut el, ConnCtx::new(conn_index, generation));
        assert_eq!(seen.get(), None, "a full SQ does not fail the future");
        assert!(el.driver.ring.last_pushed.is_none());
        assert_eq!(
            el.driver.pending_sockopt_installs,
            [(conn_index, generation)]
        );
        el.drain_send_pollout_retries();
        assert!(
            matches!(
                last_pushed_op(&el),
                crate::backend::uring::sqe::Op::FixedFdInstall { index } if index == conn_index
            ),
            "the retry drain submitted the install"
        );
        let ud = UserData::encode(OpTag::SockOptInstall, conn_index, generation).raw();
        dispatch_and_poll(&mut el, ud, -libc::EINVAL, 0);
        assert_eq!(seen.get(), Some(Err(io::ErrorKind::InvalidInput)));
    }

    /// A probe the SQ had no room for is armed by the retry drain only while
    /// a gate waits.
    #[test]
    fn a_pending_probe_is_armed_only_while_a_gate_waits() {
        let mut el = make_test_loop();
        let conn_index = multishot_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let ci = conn_index as usize;

        el.driver.send_queues[ci].send_probe = SendProbe::Pending;
        el.driver
            .pending_send_probe_retries
            .push((conn_index, generation));
        el.driver.ring.last_pushed = None;
        el.drain_send_pollout_retries();
        assert!(
            el.driver.ring.last_pushed.is_none(),
            "no gate: nothing armed"
        );
        assert_eq!(el.driver.send_queues[ci].send_probe, SendProbe::None);

        let ctx = ConnCtx::new(conn_index, generation);
        let seen = gate_task(&mut el, ctx);
        // As if the SQ had had no room for the gate's probe.
        el.driver.send_queues[ci].send_probe = SendProbe::Pending;
        el.driver
            .pending_send_probe_retries
            .push((conn_index, generation));
        el.driver.ring.last_pushed = None;
        el.drain_send_pollout_retries();
        let probe = probe_ud(&el, conn_index);
        assert_last_poll(&el, probe, false);
        assert_eq!(el.driver.send_queues[ci].send_probe, SendProbe::Armed);
        assert_eq!(seen.get(), None);
    }

    /// The `Close` CQE wakes a gate waiting in another task, the only wake
    /// here: the cancel of its poll is not delivered, and the wake the close
    /// request queued (`writable_close_wakes`) is dropped, so that this one is
    /// tested alone. The gate finds its connection released.
    #[test]
    fn the_close_cqe_wakes_a_writable_gate() {
        let mut el = make_test_loop();
        let ctx = bounded_conn(&mut el);
        let ci = ctx.conn_index;
        let generation = el.driver.connections.generation(ci);
        let seen = gate_task(&mut el, ctx);
        el.driver.close_connection(ci);
        assert_eq!(el.driver.writable_close_wakes, [(ci, generation)]);
        el.driver.writable_close_wakes.clear();
        el.driver.force_finalize_close(ci);
        assert_eq!(seen.get(), None);
        let close = UserData::encode(OpTag::Close, ci, generation);
        dispatch_and_poll(&mut el, close.raw(), 0, 0);
        assert_eq!(seen.get(), Some(Err(io::ErrorKind::NotConnected)));
    }

    /// The probe's error or hangup fails the gate: `POLLERR` with
    /// `ConnectionReset`, `POLLHUP` alone with `BrokenPipe`, a `POLLOUT` in
    /// the same report notwithstanding.
    #[test]
    fn a_probe_error_or_hangup_fails_the_writable_gate() {
        let mut el = make_test_loop();
        for (mask, kind) in [
            (
                libc::POLLERR | libc::POLLHUP | libc::POLLRDHUP,
                io::ErrorKind::ConnectionReset,
            ),
            (
                libc::POLLHUP | libc::POLLRDHUP | libc::POLLOUT,
                io::ErrorKind::BrokenPipe,
            ),
        ] {
            let conn_index = multishot_connection(&mut el);
            let ctx = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
            let seen = gate_task(&mut el, ctx);
            let probe = probe_ud(&el, conn_index);
            assert_last_poll(&el, probe, false);
            dispatch_and_poll(&mut el, probe, mask as i32, 0);
            assert_eq!(seen.get(), Some(Err(kind)), "mask {mask:#x}");
        }
    }

    // ── Property-based tests (proptest) ────────────────────────────
    //
    // Generate random sequences of CQE events and verify resource
    // invariants hold: no pool leaks, no slab leaks, no panics.

    mod proptest_cqe {
        use super::*;
        use proptest::prelude::*;

        /// Random CQE action on a connection with an allocated pool slot.
        #[derive(Debug, Clone)]
        enum SendAction {
            /// Send completes successfully (all bytes).
            Ok,
            /// Send fails with an error.
            Error,
            /// Send completes with 0 bytes.
            Zero,
        }

        /// Random CQE action for ZC sends.
        #[derive(Debug, Clone)]
        enum ZcAction {
            /// ZC send succeeds, notification follows.
            OkThenNotif,
            /// ZC send fails with error.
            Error,
            /// ZC send result == 0.
            Zero,
            /// ZC send fails with IORING_CQE_F_MORE, and its notification
            /// follows -- what the kernel does for a failed ZC send (#487).
            ErrorThenNotif,
        }

        /// Random recv CQE result.
        #[derive(Debug, Clone)]
        enum RecvAction {
            /// EOF (result == 0).
            Eof,
            /// Error (unknown errno).
            Error,
            /// Data.
            Data,
            /// ECANCELED.
            Ecanceled,
        }

        /// Arm a direct receive on `ci` and return its completion's user_data.
        fn armed_recv_ud(el: &mut AsyncEventLoop<NoopHandler>, ci: u32) -> UserData {
            assert!(
                !el.driver.arm_direct_recv_or_close(ci, None),
                "receive refused"
            );
            let slot = el
                .driver
                .connections
                .get(ci)
                .expect("open")
                .recv_direct_slot;
            UserData::encode(OpTag::RecvDirect, ci, slot)
        }

        fn send_action_strategy() -> impl Strategy<Value = SendAction> {
            prop_oneof![
                Just(SendAction::Ok),
                Just(SendAction::Error),
                Just(SendAction::Zero),
            ]
        }

        fn zc_action_strategy() -> impl Strategy<Value = ZcAction> {
            prop_oneof![
                Just(ZcAction::OkThenNotif),
                Just(ZcAction::Error),
                Just(ZcAction::Zero),
                Just(ZcAction::ErrorThenNotif),
            ]
        }

        fn recv_action_strategy() -> impl Strategy<Value = RecvAction> {
            prop_oneof![
                Just(RecvAction::Eof),
                Just(RecvAction::Error),
                Just(RecvAction::Data),
                Just(RecvAction::Ecanceled),
            ]
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(200))]

            #[test]
            fn send_sequence_no_pool_leak(actions in proptest::collection::vec(send_action_strategy(), 1..8)) {
                let mut el = make_test_loop();
                let conn_index = accept_connection(&mut el);
                el.driver.send_queues[conn_index as usize].in_flight = true;

                let initial_free = el.driver.send_copy_pool.free_count();

                for action in &actions {
                    let data = b"test";
                    let (slot, _, _) = match el.driver.send_copy_pool.copy_in(crate::buffer::send_copy::SlotOwner::NONE, data) {
                        Some(s) => s,
                        None => break, // pool exhausted — stop sequence
                    };

                    let ud = UserData::encode(OpTag::Send, conn_index, slot as u32);
                    let result = match action {
                        SendAction::Ok => data.len() as i32,
                        SendAction::Error => -104, // ECONNRESET
                        SendAction::Zero => 0,
                    };
                    el.test_dispatch_cqe(ud.raw(), result, 0);
                }

                // All pool slots should be released (no leaks).
                prop_assert_eq!(
                    el.driver.send_copy_pool.free_count(),
                    initial_free,
                    "pool slot leak detected"
                );
            }

            #[test]
            fn zc_sequence_no_slab_leak(actions in proptest::collection::vec(zc_action_strategy(), 1..6)) {
                let mut el = make_test_loop();
                let conn_index = accept_connection(&mut el);

                let initial_slab_free = el.driver.send_slab.free_count();
                let _initial_pool_free = el.driver.send_copy_pool.free_count();

                for action in &actions {
                    let iovecs = [libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 100 }];
                    let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
                    let (slab_idx, _) = match el.driver.send_slab.allocate(
                conn_index,
                el.driver.connections.generation(conn_index),
                &iovecs,
                u16::MAX,
                guards,
                0,
                100,
            ) {
                        Some(s) => s,
                        None => break,
                    };

                    let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);

                    match action {
                        ZcAction::OkThenNotif => {
                            // Operation CQE with success; the kernel sets
                            // IORING_CQE_F_MORE (2) because a notification follows.
                            el.test_dispatch_cqe(ud.raw(), 100, 2);
                            // Notification CQE.
                            el.test_dispatch_cqe(ud.raw(), 0, 8); // IORING_CQE_F_NOTIF
                        }
                        ZcAction::Error => {
                            el.test_dispatch_cqe(ud.raw(), -104, 0);
                            // Error path: mark_awaiting + should_release.
                            // May need explicit release if should_release is true.
                            if el.driver.send_slab.in_use(slab_idx) && el.driver.send_slab.should_release(slab_idx) {
                                let _ = el.driver.send_slab.release(slab_idx);
                            }
                        }
                        ZcAction::ErrorThenNotif => {
                            el.test_dispatch_cqe(ud.raw(), -104, 2); // F_MORE
                            prop_assert!(
                                el.driver.send_slab.in_use(slab_idx),
                                "released before the notification F_MORE promised"
                            );
                            el.test_dispatch_cqe(ud.raw(), 0, 8); // IORING_CQE_F_NOTIF
                        }
                        ZcAction::Zero => {
                            el.test_dispatch_cqe(ud.raw(), 0, 0);
                            if el.driver.send_slab.in_use(slab_idx) && el.driver.send_slab.should_release(slab_idx) {
                                let _ = el.driver.send_slab.release(slab_idx);
                            }
                        }
                    }
                }

                // All slab entries should be released.
                prop_assert_eq!(
                    el.driver.send_slab.free_count(),
                    initial_slab_free,
                    "slab entry leak detected"
                );
            }

            #[test]
            fn recv_sequence_no_panic(actions in proptest::collection::vec(recv_action_strategy(), 1..10)) {
                let mut el = make_test_loop();
                let conn_index = accept_connection(&mut el);

                for action in &actions {
                    // Stop once the connection is closed or its read half is
                    // finished: nothing arms a receive after the end.
                    if el
                        .driver
                        .connections
                        .get(conn_index)
                        .is_none_or(|c| c.close_requested() || c.recv_finished())
                    {
                        break;
                    }

                    let result = match action {
                        RecvAction::Eof => 0,
                        RecvAction::Error => -99,
                        RecvAction::Data => {
                            deliver_direct(&mut el, conn_index, b"data");
                            continue;
                        }
                        RecvAction::Ecanceled => -125,
                    };
                    let ud = armed_recv_ud(&mut el, conn_index);
                    el.test_dispatch_cqe(ud.raw(), result, 0);
                }

                // No assertion needed — the property is "no panic".
                // If we get here, the sequence was handled cleanly.
            }

            /// Mixed operation sequence across multiple connections.
            /// This is the most aggressive test — it interleaves different
            /// operation types on different connections, including connection
            /// lifecycle (accept, use, close, slot reuse).
            #[test]
            fn mixed_operations_no_leak_no_panic(
                actions in proptest::collection::vec(0..10u8, 5..30)
            ) {
                let mut el = make_test_loop();
                let initial_pool_free = el.driver.send_copy_pool.free_count();
                let initial_slab_free = el.driver.send_slab.free_count();

                // Track live connections and their allocated resources.
                let mut live_conns: Vec<u32> = Vec::new();
                let mut pool_slots_in_flight: Vec<u16> = Vec::new();

                for action in actions {
                    match action {
                        // Accept a new connection (if capacity available).
                        0 if live_conns.len() < 8 => {
                            let ci = accept_connection(&mut el);
                            el.driver.send_queues[ci as usize].in_flight = false;
                            live_conns.push(ci);
                        }

                        // Send success on a random live connection.
                        1 if !live_conns.is_empty() => {
                            let ci = live_conns[0];
                            if let Some((slot, _, _)) = el.driver.send_copy_pool.copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"data") {
                                let ud = UserData::encode(
                                    OpTag::Send,
                                    ci,
                                    UserData::send_payload(
                                        slot,
                                        el.driver.connections.generation(ci),
                                    ),
                                );
                                el.test_dispatch_cqe(ud.raw(), 4, 0);
                            }
                        }

                        // Send error on the oldest live connection: the error
                        // closes it, and the Close CQE follows.
                        2 if !live_conns.is_empty() => {
                            let ci = live_conns.remove(0);
                            if let Some((slot, _, _)) = el.driver.send_copy_pool.copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"data") {
                                let ud = UserData::encode(
                                    OpTag::Send,
                                    ci,
                                    UserData::send_payload(
                                        slot,
                                        el.driver.connections.generation(ci),
                                    ),
                                );
                                el.test_dispatch_cqe(ud.raw(), -104, 0);
                                let close_ud = UserData::encode(OpTag::Close, ci, el.driver.connections.generation(ci));
                                el.test_dispatch_cqe(close_ud.raw(), 0, 0);
                                prop_assert!(el.driver.connections.get(ci).is_none(), "the Close CQE released the slot");
                            } else {
                                live_conns.insert(0, ci); // put it back
                            }
                        }

                        // ZC send success + notification on a live connection.
                        3 if !live_conns.is_empty() => {
                            let ci = live_conns[0];
                            let iovecs = [libc::iovec {
                                iov_base: std::ptr::null_mut(),
                                iov_len: 50,
                            }];
                            let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
                            if let Some((slab_idx, _)) = el.driver.send_slab.allocate(ci, el.driver.connections.generation(ci), &iovecs, u16::MAX, guards, 0, 50) {
                                let ud = UserData::encode(
                                    OpTag::SendMsgZc, ci, slab_idx as u32,
                                );
                                // Operation CQE (success).
                                el.test_dispatch_cqe(ud.raw(), 50, 0);
                                // Notification CQE.
                                el.test_dispatch_cqe(ud.raw(), 0, 8);
                            }
                        }

                        // ZC send error on the oldest live connection: the
                        // error closes it, and the Close CQE follows.
                        4 if !live_conns.is_empty() => {
                            let ci = live_conns.remove(0);
                            let iovecs = [libc::iovec {
                                iov_base: std::ptr::null_mut(),
                                iov_len: 50,
                            }];
                            let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
                            if let Some((slab_idx, _)) = el.driver.send_slab.allocate(ci, el.driver.connections.generation(ci), &iovecs, u16::MAX, guards, 0, 50) {
                                let ud = UserData::encode(
                                    OpTag::SendMsgZc, ci, slab_idx as u32,
                                );
                                el.test_dispatch_cqe(ud.raw(), -104, 0);
                                // No notification is pending (flags 0), so
                                // the error path released the entry.
                                prop_assert!(
                                    !el.driver.send_slab.in_use(slab_idx),
                                    "the error path releases the entry"
                                );
                                let close_ud = UserData::encode(OpTag::Close, ci, el.driver.connections.generation(ci));
                                el.test_dispatch_cqe(close_ud.raw(), 0, 0);
                                prop_assert!(el.driver.connections.get(ci).is_none(), "the Close CQE released the slot");
                            } else {
                                live_conns.insert(0, ci); // put it back
                            }
                        }

                        // Recv EOF finishes the read half; the task's return
                        // closes the connection.
                        5 if !live_conns.is_empty() => {
                            let ci = live_conns.remove(0);
                            let ud = armed_recv_ud(&mut el, ci);
                            el.test_dispatch_cqe(ud.raw(), 0, 0);
                            el.driver.close_connection(ci);
                            // Simulate Close CQE.
                            let close_ud = UserData::encode(OpTag::Close, ci, el.driver.connections.generation(ci));
                            el.test_dispatch_cqe(close_ud.raw(), 0, 0);
                            prop_assert!(el.driver.connections.get(ci).is_none(), "the Close CQE released the slot");
                        }

                        // Recv data.
                        6 if !live_conns.is_empty() => {
                            let ci = live_conns[0];
                            deliver_direct(&mut el, ci, b"data");
                        }

                        // Send + Recv EOF in same batch (the cross-CQE bug pattern).
                        7 if !live_conns.is_empty() => {
                            let ci = live_conns.remove(0);
                            if let Some((slot, _, _)) = el.driver.send_copy_pool.copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"data") {
                                pool_slots_in_flight.push(slot);
                                let send_ud = UserData::encode(
                                    OpTag::Send,
                                    ci,
                                    UserData::send_payload(
                                        slot,
                                        el.driver.connections.generation(ci),
                                    ),
                                );
                                let recv_ud = armed_recv_ud(&mut el, ci);
                                // EOF first, then stale send — the bug pattern.
                                el.test_dispatch_cqe(recv_ud.raw(), 0, 0);
                                el.test_dispatch_cqe(send_ud.raw(), 4, 0);
                                // The task's return closes; then the Close CQE.
                                el.driver.close_connection(ci);
                                let close_ud = UserData::encode(OpTag::Close, ci, el.driver.connections.generation(ci));
                                el.test_dispatch_cqe(close_ud.raw(), 0, 0);
                                prop_assert!(el.driver.connections.get(ci).is_none(), "the Close CQE released the slot");
                            } else {
                                live_conns.insert(0, ci); // put it back
                            }
                        }

                        // Close a live connection directly.
                        8 if !live_conns.is_empty() => {
                            let ci = live_conns.remove(0);
                            el.driver.close_connection(ci);
                            let close_ud = UserData::encode(OpTag::Close, ci, el.driver.connections.generation(ci));
                            el.test_dispatch_cqe(close_ud.raw(), 0, 0);
                            prop_assert!(el.driver.connections.get(ci).is_none(), "the Close CQE released the slot");
                        }

                        // No-op (or action on empty conn list).
                        _ => {}
                    }
                }

                // Clean up remaining live connections.
                for ci in &live_conns {
                    el.driver.close_connection(*ci);
                    let close_ud = UserData::encode(OpTag::Close, *ci, el.driver.connections.generation(*ci));
                    el.test_dispatch_cqe(close_ud.raw(), 0, 0);
                    prop_assert!(el.driver.connections.get(*ci).is_none(), "the Close CQE released the slot");
                }

                // Invariants: no resource leaks.
                prop_assert_eq!(
                    el.driver.send_copy_pool.free_count(),
                    initial_pool_free,
                    "pool slot leak after mixed operations"
                );
                prop_assert_eq!(
                    el.driver.send_slab.free_count(),
                    initial_slab_free,
                    "slab entry leak after mixed operations"
                );
            }
        }
    }

    /// A `SockOptInstall` completion the loop never handled carries a second
    /// reference to a connection's socket, and `close_ring` closes it, so the
    /// peer reads EOF.
    #[test]
    fn close_ring_closes_the_fd_of_an_unhandled_send_buffer_install() {
        use std::io::Read;
        use std::os::fd::IntoRawFd;
        use std::time::Duration;

        let mut el = make_test_loop();
        let (installed, mut peer) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let ud = UserData::encode(OpTag::SockOptInstall, 0, 0).raw();
        el.driver.cqe_batch.clear();
        el.driver.cqe_batch.push((ud, installed.into_raw_fd(), 0));
        el.driver.cqe_cursor = 0;

        // Safety: the loop is leaked below, as the worker leaks it.
        unsafe { el.close_ring() };
        std::mem::forget(el);

        peer.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        let got = peer.read(&mut [0u8; 1]);
        assert!(
            matches!(got, Ok(0)),
            "the install's fd was not closed: {got:?}"
        );
    }

    /// The shutdown drain closes the fd of a `SockOptInstall` completion, so
    /// the peer reads EOF.
    #[test]
    fn shutdown_closes_the_fd_of_a_send_buffer_install() {
        use std::io::Read;
        use std::os::fd::IntoRawFd;
        use std::time::Duration;

        let mut el = make_test_loop();
        let (installed, mut peer) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let ud = UserData::encode(OpTag::SockOptInstall, 0, 0).raw();
        el.driver
            .handle_shutdown_cqe(ud, installed.into_raw_fd(), 0);

        peer.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        let got = peer.read(&mut [0u8; 1]);
        assert!(
            matches!(got, Ok(0)),
            "the install's fd was not closed: {got:?}"
        );
    }

    /// An accept completion the loop never handled carries an ordinary fd the
    /// kernel installed, and `close_ring` closes it so the peer sees the
    /// close (#780): one reaped into the batch past its cursor, and one
    /// posted to the ring and not reaped. A completion before the cursor was
    /// dispatched, and its fd is left to its owner.
    #[test]
    fn close_ring_closes_the_fds_of_unhandled_accepts() {
        use std::io::Read;
        use std::os::fd::IntoRawFd;
        use std::time::Duration;

        let mut el = make_test_loop();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("listener address");
        let connect = || std::net::TcpStream::connect(addr).expect("connect");
        let accept = || listener.accept().expect("accept").0.into_raw_fd();
        let ud = UserData::encode(OpTag::AcceptMulti, 0, 0).raw();

        let mut handled_peer = connect();
        let handled = accept();
        let mut batched_peer = connect();
        let batched = accept();
        el.driver.cqe_batch.clear();
        el.driver.cqe_batch.push((ud, handled, 0));
        el.driver.cqe_batch.push((ud, batched, 0));
        el.driver.cqe_cursor = 1;
        let mut posted_peer = connect();
        let posted = accept();
        // A NOP with this result completes in the wait, on Linux 6.10 and
        // later; before that `inject` hands it to `reap` directly and the
        // wait returns at once.
        el.driver
            .ring
            .submit_nop_inject(ud, posted)
            .expect("inject");
        el.driver.ring.submit_and_wait(1).expect("submit_and_wait");

        // Safety: the loop is leaked below, as the worker leaks it.
        unsafe { el.close_ring() };
        std::mem::forget(el);

        let mut byte = [0u8; 1];
        for (name, peer) in [("batched", &mut batched_peer), ("posted", &mut posted_peer)] {
            peer.set_read_timeout(Some(Duration::from_secs(5)))
                .expect("read timeout");
            let read = peer.read(&mut byte);
            assert!(
                matches!(read, Ok(0)),
                "the {name} accept's fd was not closed: {read:?}"
            );
        }
        handled_peer
            .set_read_timeout(Some(Duration::from_millis(200)))
            .expect("read timeout");
        assert!(
            handled_peer.read(&mut byte).is_err(),
            "the handled accept's fd was closed"
        );
        // Safety: `handled` is this test's open fd.
        unsafe {
            libc::close(handled);
        }
    }

    /// An accept completion posted to the ring after the run loop's last
    /// reap, on a worker with nothing left to drain: `run_shutdown`'s quiet
    /// check passes before its first wait, and the final reap closes the
    /// accepted fd, so the peer reads EOF.
    #[test]
    fn shutdown_closes_the_fd_of_an_accept_posted_after_the_last_reap() {
        use std::io::Read;
        use std::os::fd::IntoRawFd;
        use std::time::Duration;

        let mut el = make_test_loop();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let mut peer =
            std::net::TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
        let accepted = listener.accept().expect("accept").0.into_raw_fd();
        let ud = UserData::encode(OpTag::AcceptMulti, 0, 0).raw();
        // As in `close_ring_closes_the_fds_of_unhandled_accepts`: posted to
        // the ring on Linux 6.10 and later, queued for `reap` before that.
        el.driver
            .ring
            .submit_nop_inject(ud, accepted)
            .expect("inject");
        el.driver.ring.submit_and_wait(1).expect("submit_and_wait");
        el.driver.cqe_batch.clear();
        el.driver.cqe_cursor = 0;

        el.driver.run_shutdown();

        peer.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        let got = peer.read(&mut [0u8; 1]);
        assert!(
            matches!(got, Ok(0)),
            "the accept's fd was not closed: {got:?}"
        );
    }

    /// `run_shutdown` cancels a merged accept that is still armed (as on a
    /// worker exiting while others keep running, whose socket stays
    /// listening) and waits for its last completion. A connection that
    /// arrives after it returns stays in the listener's backlog: no accept
    /// takes it into a completion that nothing reaps.
    #[test]
    fn shutdown_cancels_an_armed_merged_accept() {
        use crate::backend::uring::driver::AcceptArm;
        use std::time::Duration;

        let (mut el, listeners) = merged_accept_loop(&[2]);
        el.arm_merged_accepts();
        assert_eq!(el.driver.merged_accept_arms, vec![AcceptArm::Armed]);
        el.driver.ring.flush().expect("flush");

        el.driver.run_shutdown();
        assert_eq!(
            el.driver.merged_accept_arms,
            vec![AcceptArm::Stopped],
            "the accept's last completion was reaped"
        );

        let _client = std::net::TcpStream::connect(listeners[0].local_addr().expect("address"))
            .expect("connect");
        // Give an accept still armed the connection, and post its completion.
        let _ = el
            .driver
            .ring
            .submit_and_wait_timeout(1, Duration::from_millis(200));
        let mut batch = Vec::new();
        el.driver.ring.reap(&mut batch);
        let mut accepted = 0;
        for (ud, result, _) in batch {
            if UserData(ud).tag() == Some(OpTag::AcceptMulti) && result >= 0 {
                accepted += 1;
                // Safety: the completion installed this fd.
                unsafe {
                    libc::close(result);
                }
            }
        }
        assert_eq!(accepted, 0, "an accept was armed after run_shutdown");
        listeners[0].set_nonblocking(true).expect("nonblocking");
        assert!(
            listeners[0].accept().is_ok(),
            "the connection is in the listener's backlog"
        );
    }

    // ── Non-waiting sends behind a waiting bounded send ──────────────

    /// Put a bounded send on `conn_index`'s ticket queue that waits, owned
    /// by a parked standalone task.
    fn wait_a_ticket(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) -> SendId {
        let task_id = parked_standalone(&mut el.executor);
        let generation = el.driver.connections.generation(conn_index);
        el.executor
            .enqueue_send_capacity(conn_index, generation, 1, task_id)
    }

    /// A guard of `len` bytes in no registered region.
    struct PlainGuard(Vec<u8>);

    impl crate::SendGuard for PlainGuard {
        fn as_bytes(&self) -> &[u8] {
            &self.0
        }
        fn region(&self) -> crate::RegionId {
            crate::RegionId::UNREGISTERED
        }
    }

    fn is_ticket_refusal(r: &io::Result<impl Sized>) -> bool {
        matches!(r, Err(e) if e.kind() == io::ErrorKind::Other
            && e.to_string() == crate::handler::TICKET_WAITING_REFUSAL)
    }

    /// A plain send on a connection with a bounded send waiting is refused
    /// with `Other` and takes no slot; once the waiting send leaves, the
    /// plain send is accepted.
    #[test]
    fn a_plain_send_behind_a_waiting_bounded_send_is_refused() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let conn = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        let ticket = wait_a_ticket(&mut el, conn_index);
        let free = el.driver.send_copy_pool.free_count();
        let refused = with_driver_state(&mut el, || conn.send(b"x"));
        assert!(is_ticket_refusal(&refused), "{refused:?}");
        assert_eq!(el.driver.send_copy_pool.free_count(), free);
        assert_eq!(el.executor.send_completions.live(), 1, "no id left behind");
        el.executor.cancel_send(ticket);
        let sent = with_driver_state(&mut el, || conn.send(b"x"));
        assert!(sent.is_ok(), "{:?}", sent.err());
    }

    /// A bounded send waiting on one connection refuses no send on another.
    #[test]
    fn a_waiting_ticket_refuses_no_send_on_another_connection() {
        let mut el = make_test_loop();
        let waiting_on = accept_connection(&mut el);
        let other = accept_connection(&mut el);
        let conn = ConnCtx::new(other, el.driver.connections.generation(other));
        wait_a_ticket(&mut el, waiting_on);
        let sent = with_driver_state(&mut el, || conn.send(b"x"));
        assert!(sent.is_ok(), "{:?}", sent.err());
    }

    /// A batch of guards only, at or above `send_zc_threshold`, takes a send
    /// slab entry and no slot, so a waiting bounded send does not refuse it.
    #[test]
    fn a_guarded_batch_that_takes_no_slot_is_not_refused_behind_a_ticket() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let conn = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        wait_a_ticket(&mut el, conn_index);
        let len = el.driver.send_zc_threshold as usize;
        let sent = with_driver_state(&mut el, || {
            let guard = crate::GuardBox::new(PlainGuard(vec![7; len]));
            conn.send_parts()
                .submit_batch(vec![crate::handler::SendPart::Guard(guard)])
        });
        assert!(sent.is_ok(), "{:?}", sent.err());
    }

    /// A batch of guards below `send_zc_threshold` would be gathered into a
    /// slot, so behind a waiting bounded send it is refused, and does not go
    /// out zero-copy instead.
    #[test]
    fn a_small_guarded_batch_behind_a_ticket_is_refused() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let conn = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        wait_a_ticket(&mut el, conn_index);
        let slab_free = el.driver.send_slab.free_count();
        let refused = with_driver_state(&mut el, || {
            let guard = crate::GuardBox::new(PlainGuard(vec![7; 100]));
            conn.send_parts()
                .submit_batch(vec![crate::handler::SendPart::Guard(guard)])
        });
        assert!(is_ticket_refusal(&refused), "{:?}", refused.err());
        assert_eq!(el.driver.send_slab.free_count(), slab_free);
    }

    /// A `build` with a copy part behind a waiting bounded send is refused.
    #[test]
    fn a_built_copy_send_behind_a_ticket_is_refused() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let conn = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        wait_a_ticket(&mut el, conn_index);
        let refused = with_driver_state(&mut el, || {
            conn.send_parts().build(|b| b.copy(b"x").submit())
        });
        assert!(is_ticket_refusal(&refused), "{:?}", refused.err());
    }

    /// `forward_recv_buf` of the whole accumulator behind a waiting bounded
    /// send is refused, and the accumulator keeps its bytes.
    #[test]
    fn forward_recv_buf_behind_a_ticket_is_refused_with_the_bytes_kept() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let conn = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        wait_a_ticket(&mut el, conn_index);
        assert!(el.driver.accumulators.append(conn_index, b"message"));
        let data = el.driver.accumulators.data(conn_index);
        // SAFETY: the accumulator is not touched before the call below
        // returns, except by the refused forward, which puts it back.
        let view = unsafe { std::slice::from_raw_parts(data.as_ptr(), data.len()) };
        let refused = with_driver_state(&mut el, || {
            crate::runtime::io::as_reader_callback(conn_index, || {
                conn.forward_recv_buf(view).map(drop)
            })
        });
        assert!(is_ticket_refusal(&refused), "{refused:?}");
        assert_eq!(el.driver.accumulators.data(conn_index), b"message");
        assert_eq!(el.driver.forward_zc_consumed[conn_index as usize], 0);
    }

    // ── Sealed TLS output ────────────────────────────────────────────

    /// Ciphertext standing in for receive-path output: what the tests check
    /// is where the bytes go, not what they decrypt to.
    const HELD: &[u8] = b"receive-path records";

    /// Output the pool had no slots for refuses a plain send on its
    /// connection before the admission queue has its ticket, and once it
    /// has, the connection has a send waiting.
    #[test]
    fn held_tls_output_refuses_a_plain_send() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let _peer = install_handshaked_tls_with_peer(&mut el, conn_index);
        let conn = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        assert!(el.driver.hold_sealed(conn_index, HELD, false, true));
        let refused = with_driver_state(&mut el, || conn.send(b"x"));
        assert!(is_ticket_refusal(&refused), "{:?}", refused.err());
        el.driver.sync_sealed(&mut el.executor);
        assert!(el.executor.send_waiting_on(conn_index));
    }

    /// Held output waits while the pool has no slot and is queued on the
    /// connection when one comes back, and its ticket leaves.
    #[test]
    fn held_tls_output_is_sent_when_a_slot_comes_back() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let idx = conn_index as usize;
        let _peer = install_handshaked_tls_with_peer(&mut el, conn_index);
        let mut held = exhaust_send_pool(&mut el);
        assert!(el.driver.hold_sealed(conn_index, HELD, false, true));
        el.wake_capacity_if_released();
        assert!(el.driver.sealed_waiting(conn_index), "no slot is free");
        assert!(el.executor.send_waiting_on(conn_index));
        assert_eq!(
            el.executor
                .send_admission_counters(&el.driver.send_copy_pool)
                .tls_output_waited,
            1
        );

        el.driver.send_copy_pool.release(held.pop().unwrap());
        el.driver.capacity_released = true;
        el.wake_capacity_if_released();
        assert!(!el.driver.sealed_waiting(conn_index));
        assert!(
            el.driver.send_queues[idx].in_flight,
            "the output was queued"
        );
        assert!(!el.executor.send_waiting_on(conn_index), "the ticket left");
        assert_eq!(el.driver.sealed_bytes, 0, "the served bytes left the total");
    }

    /// A bounded send on the connection waits behind held output, which is
    /// served first when a slot comes back.
    #[test]
    fn a_bounded_send_waits_behind_held_tls_output() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let _peer = install_handshaked_tls_with_peer(&mut el, conn_index);
        let mut held = exhaust_send_pool(&mut el);
        let bounded = wait_a_ticket(&mut el, conn_index);
        assert!(el.driver.hold_sealed(conn_index, HELD, false, true));
        el.wake_capacity_if_released();
        assert!(
            !el.executor.send_capacity_turn(bounded, usize::MAX),
            "the held output goes first"
        );

        el.driver.send_copy_pool.release(held.pop().unwrap());
        el.driver.capacity_released = true;
        el.wake_capacity_if_released();
        assert!(
            !el.driver.sealed_waiting(conn_index),
            "the output took the slot"
        );
        assert!(
            el.executor.send_capacity_turn(bounded, 1),
            "the send is the head"
        );
    }

    /// A close while output waits appends the close_notify behind it, even
    /// when a slot is free for the alert, and the close drain sends both, in
    /// that order, once slots are free.
    #[test]
    fn a_close_notify_waits_behind_held_tls_output() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let idx = conn_index as usize;
        let _peer = install_handshaked_tls_with_peer(&mut el, conn_index);
        let mut held = exhaust_send_pool(&mut el);
        assert!(el.driver.hold_sealed(conn_index, HELD, false, true));
        el.driver.send_copy_pool.release(held.pop().unwrap());
        el.driver.close_connection_graceful(conn_index);
        let sealed = el.driver.send_queues[idx].sealed.as_ref().unwrap();
        assert!(sealed.close_notify && sealed.receive);
        assert!(sealed.bytes.len() > HELD.len(), "the alert was appended");
        assert!(sealed.bytes.starts_with(HELD), "behind the held output");
        assert!(!el.driver.send_queues[idx].in_flight);

        for slot in held {
            el.driver.send_copy_pool.release(slot);
        }
        el.finalize_pending_closes();
        assert!(!el.driver.sealed_waiting(conn_index));
        assert!(
            el.driver.send_queues[idx].in_flight,
            "output and alert queued"
        );
        assert!(
            !el.driver.send_queues[idx].close_submitted,
            "the Close waits"
        );
    }

    /// Output still waiting when the close drain finds no slot is dropped
    /// with the close_notify: the Close goes ahead behind a bare FIN, the
    /// alert is not recorded as sent, and the ticket leaves.
    #[test]
    fn held_tls_output_without_a_slot_at_the_close_drain_ends_with_a_bare_fin() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let idx = conn_index as usize;
        let _peer = install_handshaked_tls_with_peer(&mut el, conn_index);
        let _held = exhaust_send_pool(&mut el);
        assert!(el.driver.hold_sealed(conn_index, HELD, false, true));
        el.driver.sync_sealed(&mut el.executor);
        el.driver.close_connection_graceful(conn_index);
        el.finalize_pending_closes();
        assert!(el.driver.send_queues[idx].close_submitted);
        assert!(!el.driver.sealed_waiting(conn_index));
        assert_eq!(el.driver.bare_fin_closes, 1);
        assert!(
            !el.driver
                .tls_table
                .as_ref()
                .unwrap()
                .close_notify_sent(conn_index)
        );
        el.wake_capacity_if_released();
        assert!(!el.executor.send_waiting_on(conn_index), "the ticket left");
    }

    /// Under `Budget`, held output served behind a waiting head is a passing
    /// send: the pool marks its slot in B and the pass is counted.
    #[test]
    fn held_tls_output_that_passes_the_head_counts_in_the_budget() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_admission_order(crate::SendAdmissionOrder::Budget { slots: 8 })
                .build()
                .expect("valid config"),
        );
        let head_conn = accept_connection(&mut el);
        let conn_index = accept_connection(&mut el);
        let _peer = install_handshaked_tls_with_peer(&mut el, conn_index);
        let mut held = exhaust_send_pool(&mut el);
        let task_id = parked_standalone(&mut el.executor);
        let generation = el.driver.connections.generation(head_conn);
        let _head = el
            .executor
            .enqueue_send_capacity(head_conn, generation, 4, task_id);
        assert!(el.driver.hold_sealed(conn_index, HELD, false, true));
        el.driver.send_copy_pool.release(held.pop().unwrap());
        el.driver.capacity_released = true;
        el.wake_capacity_if_released();
        assert!(
            !el.driver.sealed_waiting(conn_index),
            "the output passed the head"
        );
        assert_eq!(el.driver.send_copy_pool.passing_held(), 1);
        let counters = el
            .executor
            .send_admission_counters(&el.driver.send_copy_pool);
        assert_eq!(
            (counters.passing_admissions, counters.passing_slots),
            (1, 1)
        );
    }

    /// A write shutdown while output waits is deferred behind it: the FIN is
    /// submitted once the served output has been sent.
    #[test]
    fn a_write_shutdown_waits_behind_held_tls_output() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let idx = conn_index as usize;
        let token =
            crate::handler::ConnId::new(conn_index, el.driver.connections.generation(conn_index));
        let (_ours, _sock) = attach_socketpair(&mut el, conn_index);
        let _peer = install_handshaked_tls_with_peer(&mut el, conn_index);
        let mut held = exhaust_send_pool(&mut el);
        assert!(el.driver.hold_sealed(conn_index, HELD, false, true));
        el.driver.make_ctx().shutdown_write(token);
        assert!(matches!(
            el.driver.connections.get(conn_index).unwrap().write,
            crate::connection::WriteHalf::ShutdownPending
        ));
        assert!(
            !el.driver.send_queues[idx].shutdown_inflight,
            "the FIN waits"
        );

        el.driver.send_copy_pool.release(held.pop().unwrap());
        el.driver.capacity_released = true;
        el.wake_capacity_if_released();
        assert!(
            el.driver.send_queues[idx].in_flight,
            "the output was queued"
        );
        assert!(!el.driver.send_queues[idx].shutdown_inflight);
        for _ in 0..8 {
            if !el.driver.send_queues[idx].in_flight {
                break;
            }
            complete_one_cqe(&mut el);
        }
        assert!(
            el.driver.send_queues[idx].shutdown_inflight,
            "the FIN went out after the output"
        );
    }

    /// A deferred write shutdown is not submitted when the connection's
    /// queue drains while sealed output still waits.
    #[test]
    fn a_drained_queue_does_not_submit_the_shutdown_while_output_waits() {
        let mut el = tls_bounded_test_loop();
        let conn_index = accept_connection(&mut el);
        let idx = conn_index as usize;
        let token =
            crate::handler::ConnId::new(conn_index, el.driver.connections.generation(conn_index));
        let (_ours, _sock) = attach_socketpair(&mut el, conn_index);
        let _peer = install_handshaked_tls_with_peer(&mut el, conn_index);
        el.driver
            .make_ctx()
            .send(token, b"in flight")
            .expect("send");
        assert!(el.driver.send_queues[idx].in_flight);
        let _held = exhaust_send_pool(&mut el);
        assert!(el.driver.hold_sealed(conn_index, HELD, false, true));
        el.driver.make_ctx().shutdown_write(token);
        for _ in 0..8 {
            if !el.driver.send_queues[idx].in_flight {
                break;
            }
            complete_one_cqe(&mut el);
        }
        assert!(!el.driver.send_queues[idx].in_flight, "the send completed");
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .is_some_and(|c| !c.close_requested()
                    && matches!(c.write, crate::connection::WriteHalf::ShutdownPending)),
            "the send succeeded and the connection stayed open"
        );
        assert!(
            !el.driver.send_queues[idx].shutdown_inflight,
            "the FIN waits for the sealed output"
        );
    }

    /// Output that would need more slots than the pool has is not held: it
    /// could never be placed.
    #[test]
    fn tls_output_larger_than_the_pool_is_not_held() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let pool = &el.driver.send_copy_pool;
        let len = pool.slot_count() * pool.slot_size() as usize + 1;
        assert!(
            !el.driver
                .hold_sealed(conn_index, &vec![0; len], false, true)
        );
        assert!(!el.driver.sealed_waiting(conn_index));
    }

    /// A connection holds at most `SEALED_CONN_MAX` of sealed output; past
    /// it, output is not held. A close_notify appended behind it still is.
    #[test]
    fn a_connection_holds_at_most_its_bound_of_sealed_output() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let max = crate::handler::SEALED_CONN_MAX;
        assert!(el.driver.send_copy_pool.slot_size() as usize <= max);
        assert!(
            el.driver
                .hold_sealed(conn_index, &vec![0; max], false, true)
        );
        assert!(!el.driver.hold_sealed(conn_index, b"x", false, true));
        assert_eq!(
            el.driver.sealed_bytes, max,
            "the refused byte was not added"
        );
        assert!(el.driver.hold_sealed(conn_index, b"alert", true, false));
        assert_eq!(el.driver.sealed_bytes, max + 5);

        // Another connection at its bound: close output up to the exemption
        // is held, and one byte more is not.
        let exempt = crate::handler::SEALED_CLOSE_EXEMPT;
        let other = accept_connection(&mut el);
        assert!(el.driver.hold_sealed(other, &vec![0; max], false, true));
        assert!(
            !el.driver
                .hold_sealed(other, &vec![0; exempt + 1], true, false),
            "close output over the exemption is bounded"
        );
        assert!(
            el.driver.hold_sealed(other, &vec![0; exempt], true, false),
            "close output at the exemption is held"
        );
        let flight = accept_connection(&mut el);
        assert!(el.driver.hold_sealed(flight, &vec![0; max], false, true));
        assert!(
            !el.driver
                .hold_sealed(flight, &vec![0; exempt], false, false),
            "close output without the alert is not exempt"
        );
        assert_eq!(el.driver.sealed_bytes, 3 * max + 5 + exempt);
    }

    /// The worker's connections together hold at most the pool's total bytes
    /// of sealed output, and output that leaves (dropped or reset) makes room
    /// again.
    #[test]
    fn the_worker_holds_at_most_the_pool_s_bytes_of_sealed_output() {
        let mut el = make_test_loop();
        let pool = &el.driver.send_copy_pool;
        let pool_bytes = pool.slot_count() * pool.slot_size() as usize;
        let max = crate::handler::SEALED_CONN_MAX;
        assert_eq!(pool_bytes % max, 0, "the pool fills with whole connections");
        let conns: Vec<u32> = (0..pool_bytes / max)
            .map(|_| accept_connection(&mut el))
            .collect();
        for &c in &conns {
            assert!(el.driver.hold_sealed(c, &vec![0; max], false, true));
        }
        assert_eq!(el.driver.sealed_bytes, pool_bytes);
        let last = accept_connection(&mut el);
        assert!(
            !el.driver.hold_sealed(last, b"x", false, true),
            "over the worker's bound"
        );
        let exempt = crate::handler::SEALED_CLOSE_EXEMPT;
        let flight = accept_connection(&mut el);
        assert!(
            !el.driver
                .hold_sealed(flight, &vec![0; exempt + 1], true, false),
            "close output over the exemption is bounded"
        );
        let closing = accept_connection(&mut el);
        assert!(
            el.driver
                .hold_sealed(closing, &vec![0; exempt], true, false),
            "close output at the exemption is held"
        );

        el.driver.drop_sealed(conns[0]);
        assert!(el.driver.hold_sealed(last, b"x", false, true));
        el.driver.reset_send_state(conns[1]);
        assert_eq!(el.driver.sealed_bytes, pool_bytes - 2 * max + exempt + 1);
    }

    /// With slots larger than `SEALED_CONN_MAX`, a connection holds one
    /// slot's worth.
    #[test]
    fn a_slot_larger_than_the_bound_raises_it_to_one_slot() {
        let slot = 2 * crate::handler::SEALED_CONN_MAX;
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(4, slot as u32)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        assert!(
            el.driver
                .hold_sealed(conn_index, &vec![0; slot], false, true)
        );
        assert!(!el.driver.hold_sealed(conn_index, b"x", false, true));
    }
}

#[cfg(test)]
mod placement_tests {
    use super::{HANDOFF_MARGIN, choose_placement};

    #[test]
    fn keeps_the_connection_when_this_worker_is_the_quietest() {
        assert_eq!(choose_placement(&[0, 5, 5, 5], &[true; 4], 0, 0), None);
    }

    #[test]
    fn keeps_it_when_the_gap_is_under_the_margin() {
        // One ahead of the quietest is not worth a channel send and a wake —
        // but only while the quietest is actually serving something. Against an
        // *idle* worker the margin drops to 1, which
        // `one_ahead_of_an_idle_worker_does_hand_off` covers, so this case has
        // to use a non-empty minimum to exercise the margin it is named for.
        assert_eq!(choose_placement(&[3, 2, 3, 3], &[true; 4], 0, 3), None);
    }

    #[test]
    fn hands_off_once_the_margin_is_reached() {
        assert_eq!(
            choose_placement(&[HANDOFF_MARGIN, 0, 5, 5], &[true; 4], 0, HANDOFF_MARGIN),
            Some(1)
        );
    }

    #[test]
    fn hands_off_to_the_quietest_not_merely_a_quieter_one() {
        assert_eq!(choose_placement(&[9, 4, 1, 4], &[true; 4], 0, 9), Some(2));
    }

    #[test]
    fn never_hands_off_to_itself_even_when_it_is_the_minimum() {
        // The minimum is this worker, so there is nowhere better to go.
        assert_eq!(choose_placement(&[0, 3, 3, 3], &[true; 4], 0, 0), None);
    }

    #[test]
    fn a_single_worker_has_nowhere_to_hand_off_to() {
        assert_eq!(choose_placement(&[99], &[true], 0, 99), None);
    }

    #[test]
    fn never_hands_off_to_a_worker_steered_out_of_the_rotation() {
        // Worker 1 is the least loaded precisely *because* it was steered out.
        // Handing it work would undo the steering.
        assert_eq!(
            choose_placement(&[9, 0, 4, 9], &[true, false, true, true], 0, 9),
            Some(2),
            "should fall through to the quietest worker still accepting"
        );
    }

    #[test]
    fn keeps_the_connection_when_every_other_worker_is_out() {
        assert_eq!(
            choose_placement(&[9, 0, 0, 0], &[true, false, false, false], 0, 9),
            None
        );
    }

    /// Replay a whole burst through the policy and report who ends up serving.
    ///
    /// `arrivals` is the worker the kernel handed each connection to, in order.
    /// Mirrors the runtime: `mine` is the count *before* the arrival is
    /// installed, and a handoff claims the target's slot immediately (as
    /// `hand_off_accepted` does) so the next decision sees it.
    fn replay(arrivals: &[usize], workers: usize) -> Vec<usize> {
        let mut served = vec![0usize; workers];
        let mut loads = vec![0u32; workers];
        let accepting = vec![true; workers];
        for &who in arrivals {
            let mine = served[who] as u32;
            let dst = choose_placement(&loads, &accepting, who, mine).unwrap_or(who);
            served[dst] += 1;
            loads[dst] += 1;
        }
        served
    }

    #[test]
    fn a_pooled_client_leaves_no_worker_idle() {
        // The arrival shape the kernel's hash actually produced on the rack:
        // eight connections over eight workers, landing 2,2,1,1,1,1,0,0
        // (#456). With a flat margin of 2 the policy never fired — a worker
        // sheds on its third connection and nobody got a third — and two
        // workers stayed idle in 3 of 3 reps.
        let served = replay(&[0, 0, 1, 1, 2, 3, 4, 5], 8);
        let idle = served.iter().filter(|&&c| c == 0).count();
        assert_eq!(
            idle, 0,
            "a pooled client must not leave a worker idle; served {served:?}"
        );
    }

    #[test]
    fn the_worst_case_hash_still_spreads() {
        // Everything lands on one worker. It cannot reach even, but it must
        // not leave anyone at zero.
        let served = replay(&[0; 8], 8);
        assert_eq!(
            served.iter().filter(|&&c| c == 0).count(),
            0,
            "served {served:?}"
        );
    }

    #[test]
    fn a_busy_fleet_is_not_churned_by_the_relaxed_margin() {
        // Nobody idle, so the margin of 2 still governs: a worker one ahead of
        // the quietest keeps its connection rather than ping-ponging it.
        assert_eq!(choose_placement(&[4, 3, 5, 4], &[true; 4], 0, 4), None);
    }

    #[test]
    fn one_ahead_of_an_idle_worker_does_hand_off() {
        // The case the flat margin of 2 refused, and the whole point of the
        // change: this worker holds one, someone holds none.
        assert_eq!(choose_placement(&[1, 0, 1, 1], &[true; 4], 0, 1), Some(1));
    }

    #[test]
    fn an_empty_table_is_not_a_panic() {
        assert_eq!(choose_placement(&[], &[], 0, 0), None);
    }
}
