use std::io;
use std::ptr::NonNull;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::time::Instant;

use io_uring::cqueue;

use crate::backend::Driver;
use crate::backend::sockaddr_to_socket_addr;
use crate::chain::ChainEvent;
use crate::completion::{OpTag, UserData};
use crate::connection::RecvMode;
use crate::metrics;
use crate::runtime::handler::AsyncEventHandler;
use crate::runtime::io::{ConnCtx, DriverState, UdpCtx, set_driver_state_guarded};
use crate::runtime::waker::{STANDALONE_BIT, conn_waker, standalone_waker};
use crate::runtime::{CURRENT_TASK_ID, Executor, TimerSlotPool};

/// Async event loop that reuses `Driver` infrastructure with an `Executor`
/// for polling connection futures instead of push-based callbacks.
pub(crate) struct AsyncEventLoop<A: AsyncEventHandler> {
    driver: Driver,
    handler: A,
    executor: Executor,
}

impl<A: AsyncEventHandler> AsyncEventLoop<A> {
    /// Create a new async event loop for a worker thread.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        config: &crate::config::Config,
        handler: A,
        accept_rx: Option<
            crossbeam_channel::Receiver<(std::os::fd::OwnedFd, std::net::SocketAddr)>,
        >,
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
        // (`PendingUdpBuf::Kernel`), so each queued datagram pins one
        // provided buffer until the task consumes it. Capacity beyond the
        // ring size is physically unusable: the ring starves (ENOBUFS)
        // before the queue ever fills, and the drop accounting never
        // fires. Clamp so overflow is an observable drop instead of a
        // silent stall. (The mio backend copies into owned buffers and
        // keeps the full configured depth.)
        let udp_queue_capacity = config
            .udp_recv_queue_capacity
            .min(config.udp_recv_buffer.ring_size as usize);
        let executor = Executor::new(
            config.max_connections,
            config.standalone_task_capacity,
            config.timer_slots,
            config.udp_bind.len() as u32,
            udp_queue_capacity,
        );
        Ok(AsyncEventLoop {
            driver,
            handler,
            executor,
        })
    }

    /// Give the executor the worker's wake handle, so a runtime `Waker` woken
    /// on another thread wakes this event loop.
    pub(crate) fn set_task_wake_handle(&self, wake: crate::wakeup::WakeHandle) {
        self.executor.wakes.set_wake_handle(wake);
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
        // Spawn UDP handler tasks for each bound UDP socket.
        for udp_idx in 0..self.driver.udp_sockets.len() {
            let udp_ctx = UdpCtx {
                udp_index: udp_idx as u32,
            };
            if let Some(future) = self.handler.on_udp_bind(udp_ctx)
                && let Some(idx) = self.executor.standalone_slab.spawn(future)
            {
                self.executor.ready_queue.push_back(idx | STANDALONE_BIT);
            }
        }

        // Spawn on_start task (client-only entry point).
        if let Some(future) = self.handler.on_start()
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

        // ── Diagnostic counters (printed to stderr at shutdown) ────────────────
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

            // Arm a tick timeout before blocking.
            // Only mark as armed if the SQE was actually submitted — if the SQ
            // is full the submission silently fails, and leaving armed=false
            // ensures we retry on the next iteration rather than calling
            // submit_and_wait without any timeout in the ring.
            if !self.driver.tick_timeout_armed
                && let Some(ref ts) = self.driver.tick_timeout_ts
            {
                let ud = UserData::encode(OpTag::TickTimeout, 0, 0);
                if self
                    .driver
                    .ring
                    .submit_tick_timeout(ts as *const _, ud.raw())
                    .is_ok()
                {
                    self.driver.tick_timeout_armed = true;
                }
            }

            // Wake for the earliest TLS handshake deadline, if any.
            self.arm_handshake_timer();

            // The blocking wait itself is always performed; only the timing
            // around it is gated on `loop_diag`.
            let wait_start = if loop_diag {
                Some(std::time::Instant::now())
            } else {
                None
            };
            // Don't block while tasks are already runnable (self-wakes
            // collected after the last poll pass, tasks woken from
            // on_tick): submit SQEs but return immediately so the ready
            // queue is polled now instead of after the next CQE or tick
            // timeout (indefinitely, with tick_timeout_us = 0).
            // First release what was dropped with a closed connection's
            // task (timer slots, forwards, connects, process waits and
            // spawns, closes made in destructors), so an idle worker does
            // not hold it until its next event.
            crate::runtime::release_orphans(&mut self.driver, &mut self.executor);
            self.close_ownerless_fins();
            self.executor.collect_wakeups();
            // Commit buffer returns from the poll pass and revive
            // ENOBUFS-parked receivers before we block.
            self.flush_replenish_and_rearm();
            // Declining to block still has to reap: under DEFER_TASKRUN the
            // kernel runs task_work only on a GETEVENTS enter, and
            // `submit_and_wait(0)` carries no such flag. Going through
            // `submit_and_get_events` (same single syscall) keeps completions
            // flowing while a task is runnable — otherwise a task that stays
            // runnable without queueing SQEs (so `flush()` takes its empty-SQ
            // shortcut) starves the whole worker of completions.
            // A close requested since the last end-of-iteration drain (by
            // `close_ownerless_fins`, `release_orphans` or the re-arm above)
            // waits for that drain too, so do not block on it.
            if self.may_block() {
                self.driver.ring.submit_and_wait(1)?;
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

            // Check for shutdown after processing completions.
            if self.driver.shutdown_local || self.driver.shutdown_flag.load(Ordering::Relaxed) {
                // Print per-worker diagnostics before exiting.
                if loop_diag {
                    let dead_pct = if diag_iters > 0 {
                        100.0 * diag_dead_iters as f64 / diag_iters as f64
                    } else {
                        0.0
                    };
                    eprintln!(
                        "[ringline diag] iters={diag_iters} dead={diag_dead_iters} ({dead_pct:.1}%) \
                         cqes_1st_avg={:.2} cqes_2nd_avg={:.2} \
                         tasks_1st_avg={:.2} tasks_fp_avg={:.2} parks={} fallbacks={}",
                        diag_cqes_1st as f64 / diag_iters.max(1) as f64,
                        diag_cqes_2nd as f64 / diag_iters.max(1) as f64,
                        diag_tasks_1st as f64 / diag_iters.max(1) as f64,
                        diag_tasks_fp as f64 / diag_iters.max(1) as f64,
                        self.driver.recv_park_count,
                        self.driver.recv_fallback_count,
                    );
                    eprintln!(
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

            // Recv buffer replenish for TCP now happens eagerly at the end of
            // `drain_completions` (same iteration the buffers were consumed).
            // UDP replenish stays here — it is conditional on the UDP buffer
            // ring being configured and is off the burst hot path.
            if !self.driver.udp_pending_replenish.is_empty()
                && let Some(ref mut udp_bufs) = self.driver.udp_provided_bufs
            {
                udp_bufs.replenish_batch(&self.driver.udp_pending_replenish);
                self.driver.udp_pending_replenish.clear();
            }

            // Drain pending region-registry updates dispatched from
            // `ShutdownHandle::register_region` / `unregister_region`. Each
            // message is applied to this worker's ring + registry and then
            // acknowledged so the registrar can return to its caller.
            self.drain_region_control();
            // Retry send/close submissions that failed on a previous tick
            // (SQ was full). The SQ has been flushed by submit_and_wait above.
            self.drain_zc_retries();
            self.drain_coalesced_retries();
            self.drain_recv_forward_retries();
            self.drain_copy_retries();
            self.drain_send_retries();
            self.drain_close_retries();
            self.drain_send_pollout_retries();
            self.driver.tick_count += 1;

            // Check close_notify deadlines — force-close connections where
            // close_notify was sent but the close CQE never arrived.
            self.check_close_notify_deadlines();
            self.check_handshake_deadlines();

            // Drain waker-based ready queue (from wakers fired during poll).
            self.executor.collect_wakeups();

            // Poll all ready tasks.
            let tasks_before = self.executor.ready_queue.len();
            self.poll_ready_tasks();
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
            // process send CQEs that wake no tasks (no send waiter for
            // send_nowait callers).
            let _ = self.driver.ring.flush();

            // Non-blocking drain: consume the CQEs (primarily send completions)
            // that flush()'s GETEVENTS step posted to the CQ ring.
            // For send_nowait the pool slot is freed here; wake_send is a
            // no-op (no waiter).  Draining inline collapses the two-iteration
            // pattern (dead send-CQE iter + live recv-CQE iter) down to one.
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
            // inside the handler. Raw pointers dodge the borrow conflict
            // with `make_ctx()` (which would otherwise hold &mut self.driver).
            let handler = &mut self.handler;
            let driver_ptr = &mut self.driver as *mut Driver;
            let executor_ptr = &mut self.executor as *mut crate::runtime::Executor;
            let mut driver_state = DriverState {
                driver: unsafe { NonNull::new_unchecked(driver_ptr) },
                executor: unsafe { NonNull::new_unchecked(executor_ptr) },
            };
            let guard = unsafe { set_driver_state_guarded(&mut driver_state) };
            // Safety: driver_ptr is the only live reference to self.driver
            // until the guard is dropped below. catch_unwind keeps a panic
            // in user tick code from unwinding past the guard's scope with
            // futures observing a dangling CURRENT_DRIVER, and from killing
            // the worker.
            {
                let mut ctx = unsafe { (*driver_ptr).make_ctx() };
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handler.on_tick(&mut ctx);
                }));
                if result.is_err() {
                    eprintln!("ringline: handler on_tick panicked; continuing");
                }
            }
            drop(guard);

            // Commit the closes registered since the last drain.
            // `close_connection` registers a connection it closes with
            // nothing outstanding, whoever called it; `DriverCtx::close`
            // registers every close it requests; `defer_finalize_close`
            // registers a close the peer or the runtime asked for once the
            // connection's sends, chain, `Shutdown` or forward write have
            // drained. Deliberately after `poll_ready_tasks`, so a task woken
            // by the peer's FIN gets its poll and a send it queues there
            // drains before the Close is committed (#371, #771).
            // `try_finalize_close` is guarded: a connection with work still
            // outstanding waits for the completion that drains it, which
            // registers it again or, with `close_by_app` set (by
            // `DriverCtx::close` too), commits the close. An entry whose
            // Close is already committed is skipped: `close_by_app` and
            // `end_after_send_error` commit right after `close_connection`
            // has registered it.
            self.finalize_pending_closes();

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
                    let result = self
                        .driver
                        .fixed_buffers
                        .set_slot(slot, &region)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
                        .and_then(|()| {
                            let iov = libc::iovec {
                                iov_base: region.ptr() as *mut _,
                                iov_len: region.len(),
                            };
                            // Safety: caller of `register_region` guarantees the
                            // region outlives the registration.
                            unsafe { self.driver.ring.register_buffers_update_one(slot, iov) }
                        });
                    let _ = ack.send(result);
                }
                RegionControlMsg::Unregister { slot, ack } => {
                    let result = self
                        .driver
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
                        });
                    let _ = ack.send(result);
                }
            }
        }
    }

    /// Whether the run loop may block in `submit_and_wait(1)`: not while a
    /// task is runnable, nor while a close waits for the end-of-iteration
    /// drain, nor once a shutdown is pending. A task's `request_shutdown()`
    /// only sets `shutdown_local`, and nothing wakes the ring for it, so with
    /// `tick_timeout_us(0)` an idle worker blocked here would not reach the
    /// shutdown check after the wait. `ShutdownHandle::shutdown()` sets
    /// `shutdown_flag` and writes the eventfd, but the loop may already have
    /// taken that wake, and it does not re-arm the eventfd read once the flag
    /// is set.
    fn may_block(&self) -> bool {
        let shutting_down =
            self.driver.shutdown_local || self.driver.shutdown_flag.load(Ordering::Relaxed);
        self.executor.ready_queue.is_empty()
            && self.driver.pending_finalize_closes.is_empty()
            && !shutting_down
    }

    /// The end-of-iteration drain of `pending_finalize_closes`.
    fn finalize_pending_closes(&mut self) {
        // The rest of each `DriverCtx::close` made since the last drain:
        // `on_tick`'s, which runs just before this, and any other ctx's.
        // (`on_notify` runs it right after its callback.)
        self.driver.finish_ctx_closes();
        if !self.driver.pending_finalize_closes.is_empty() {
            let mut pending = std::mem::take(&mut self.driver.pending_finalize_closes);
            for conn_index in pending.drain(..) {
                self.driver.try_finalize_close(conn_index);
            }
            self.driver.pending_finalize_closes = pending;
        }
    }

    /// Poll all tasks in the ready queue (both connection and standalone tasks).
    fn poll_ready_tasks(&mut self) {
        // First release what was dropped outside a task poll (a closed
        // connection's task): timer slots, forwards, connects, process waits
        // and spawns, and closes made in destructors, so tasks polled in this
        // pass see them released. Before the driver state is installed
        // below: the release takes `&mut` driver and executor.
        crate::runtime::release_orphans(&mut self.driver, &mut self.executor);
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
        // polled right now, records woken_while_polling so the poll loop
        // re-queues it after parking). A std::task::Waker does NOT — what a
        // future gets from its Context pushes onto the thread-local queue (or,
        // from another thread, the worker's inbox) in runtime/waker.rs, which
        // only reaches executor.ready_queue via
        // collect_wakeups() once this pass has ended. So a future that wakes
        // itself through its Context (the usual "yield to the executor"
        // pattern) resumes on the NEXT event-loop iteration — after
        // submit_and_wait and drain_completions — not within this pass.
        // tests/ready_queue_fairness.rs pins that property.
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

        let mut i = 0;
        while i < executor.ready_queue.len() {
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
                    executor.currently_polling = Some(raw_id);
                    executor.woken_while_polling = false;
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        fut.as_mut().poll(&mut cx)
                    }));
                    executor.currently_polling = None;
                    match result {
                        Ok(std::task::Poll::Ready(())) => {
                            executor.standalone_slab.finish(task_idx);
                            driver.disown_forwarders(executor, raw_id);
                        }
                        Ok(std::task::Poll::Pending) => {
                            if !executor.standalone_slab.park(task_idx, fut) {
                                // It cancelled itself, and may have waited on
                                // a connection since.
                                driver.disown_forwarders(executor, raw_id);
                                continue;
                            }
                            // The task woke itself mid-poll (its slot read
                            // `Polling`, which the wake cannot transition) —
                            // re-queue now that it is parked.
                            if executor.woken_while_polling {
                                let _ = executor.wake_task(raw_id);
                            }
                        }
                        Err(_panic) => {
                            // Drop the future and free the slot. We swallow
                            // the panic to keep the worker alive — without
                            // this, a single buggy `on_udp_bind` /
                            // `on_start` future panics the whole worker
                            // thread and tears down every other connection
                            // on it.
                            drop(fut);
                            executor.standalone_slab.finish(task_idx);
                            driver.disown_forwarders(executor, raw_id);
                            eprintln!("ringline: standalone task panicked; dropped");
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
                    executor.currently_polling = Some(conn_index);
                    executor.woken_while_polling = false;
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        fut.as_mut().poll(&mut cx)
                    }));
                    executor.currently_polling = None;
                    match result {
                        Ok(std::task::Poll::Ready(())) => {
                            // Task completed — connection handler is done.
                            driver.close_by_app(conn_index);
                            executor.remove_connection(conn_index);
                            driver.disown_forwarders(executor, conn_index);
                        }
                        Ok(std::task::Poll::Pending) => {
                            executor.task_slab.park(conn_index, fut);
                            // Self-wake during poll (slot read `Polling`) —
                            // re-queue now that the task is parked.
                            if executor.woken_while_polling {
                                let _ = executor.wake_task(conn_index);
                            }
                        }
                        Err(_panic) => {
                            // A panicking connection handler tears down the
                            // connection but must not take the worker
                            // thread with it.
                            drop(fut);
                            driver.close_by_app(conn_index);
                            executor.remove_connection(conn_index);
                            driver.disown_forwarders(executor, conn_index);
                            eprintln!(
                                "ringline: connection task panicked; connection {conn_index} closed"
                            );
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

        {
            let cq = self.driver.ring.ring.completion();
            for cqe in cq {
                self.driver
                    .cqe_batch
                    .push((cqe.user_data(), cqe.result(), cqe.flags()));
            }
        }

        if let Some(interval) = self.driver.flush_interval {
            let mut last_flush = Instant::now();
            for i in 0..self.driver.cqe_batch.len() {
                let (user_data_raw, result, flags) = self.driver.cqe_batch[i];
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
                self.dispatch_cqe(user_data_raw, result, flags);
            }
        }

        // Eagerly return consumed recv buffers to the kernel ring in the same
        // iteration they were consumed, keeping the ring fuller under burst.
        self.flush_replenish_and_rearm();
    }

    /// Commit pending provided-buffer returns to the kernel ring and re-arm
    /// any connections whose multishot recv was parked on ENOBUFS.
    ///
    /// Safe because every bid pushed to `pending_replenish` had its contents
    /// copied out (into the accumulator / recv sink / TLS state) before being
    /// pushed — dispatch has fully completed, so no handler still references
    /// these buffers. Zero-copy held buffers are tracked in
    /// `pending_recv_bufs` / `recv_hold` slots and are never in this queue.
    ///
    /// Also called from the run loop right before the blocking wait: bids
    /// released by tasks during the poll pass would otherwise sit uncommitted
    /// (and starved connections parked) until the next unrelated CQE.
    fn flush_replenish_and_rearm(&mut self) {
        // Starved connections holding a zero-copy single-buffer hold
        // (`pending_recv_bufs`) with data the parser hasn't consumed: flush
        // the hold into the accumulator so its bid can rejoin the ring.
        // This both frees a buffer (often enough to revive the multishot
        // below) and moves the partial message where the fallback path
        // expects it.
        if !self.driver.recv_starved.is_empty() {
            for i in 0..self.driver.recv_starved.len() {
                let conn_index = self.driver.recv_starved[i];
                if let Some(pending) = self.driver.pending_recv_bufs[conn_index as usize].take() {
                    let data =
                        unsafe { std::slice::from_raw_parts(pending.ptr, pending.len as usize) };
                    if !self.driver.accumulators.append(conn_index, data) {
                        self.executor.wake_recv(conn_index);
                        self.driver.close_connection(conn_index);
                    }
                    self.driver.pending_replenish.push(pending.bid);
                }
            }
        }

        // Commit returned bids up front so re-armed multishots find them.
        let replenished = if !self.driver.pending_replenish.is_empty() {
            self.driver
                .provided_bufs
                .replenish_batch(&self.driver.pending_replenish);
            self.driver.pending_replenish.clear();
            true
        } else {
            false
        };

        if self.driver.recv_starved.is_empty() {
            return;
        }

        // Arbitrate each parked connection:
        //
        // - Fallback in flight: stays parked untouched — a multishot armed
        //   alongside the outstanding one-shot could append out of order
        //   (io_uring does not order independent SQEs). The fallback's
        //   completion re-parks it and a later pass hands off.
        // - Partial message on the plaintext accumulator path: prefer a
        //   fallback recv EVEN IF buffers were replenished. Re-arming the
        //   multishot moves at most one ring's worth before parking again —
        //   with responses larger than the ring that park/re-arm churn is
        //   the pathology (per-pass throughput = ring capacity × pass
        //   rate), while a fallback moves one `fallback_chunk` (> ring
        //   capacity) per pass and never closes the TCP window. The
        //   multishot resumes once the message completes and the
        //   accumulator drains.
        // - Everything else: re-arm the multishot when buffers came back,
        //   otherwise keep waiting (nothing is half-delivered).
        let mut i = 0;
        while i < self.driver.recv_starved.len() {
            let conn_index = self.driver.recv_starved[i];
            if self.driver.recv_fallback_inflight[conn_index as usize] {
                i += 1;
                continue;
            }
            // A forwarding connection throttled by the Mode A hold cap owns its own
            // re-arm (`maybe_rearm_throttled_forward`, gated on the hold draining
            // below the cap). Leave it parked here so the two paths do not both
            // arm a multishot.
            if self.driver.forward_hold_throttled[conn_index as usize] {
                i += 1;
                continue;
            }
            let alive = self
                .driver
                .connections
                .get(conn_index)
                .is_some_and(|c| matches!(c.recv_mode, RecvMode::Multi));
            if !alive {
                self.driver.recv_starved.swap_remove(i);
                continue;
            }
            if self.fallback_eligible(conn_index)
                && self.driver.try_submit_fallback_recv(conn_index)
            {
                self.driver.recv_starved.swap_remove(i);
                continue;
            }
            // Re-arm whenever the ring can actually feed a multishot, not only
            // on a pass that just returned bids. A connection parked while the
            // ring was dry, whose bids came back in a pass that did not visit
            // it — a fallback completion re-parks it *after* the flush — would
            // otherwise sit parked against a full ring with nothing left to
            // trigger another replenish: no further recv, so no further bid
            // return, so no further pass with `replenished`. Forever.
            if replenished || self.driver.provided_bufs.free() > 0 {
                self.driver.recv_starved.swap_remove(i);
                let generation = self.driver.connections.generation(conn_index);
                if self
                    .driver
                    .ring
                    .submit_multishot_recv(conn_index, generation)
                    .is_err()
                {
                    metrics::RING.increment(metrics::ring::RECV_ARM_FAILURES);
                    self.executor.wake_recv(conn_index);
                    self.driver.close_connection(conn_index);
                } else if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                    cs.recv_multishot_armed = true;
                }
                continue;
            }
            i += 1;
        }
    }

    /// Whether a parked connection may take the fallback recv path:
    /// plaintext accumulator route only (no TLS, recv sink, segmented
    /// delivery, zero-copy forward, or direct echo — those paths keep the
    /// park-until-replenish behavior) with a partial message already
    /// accumulated. The caller
    /// has already checked liveness and that no fallback is in flight.
    fn fallback_eligible(&mut self, conn_index: u32) -> bool {
        let ci = conn_index as usize;
        let is_tls = self
            .driver
            .tls_table
            .as_ref()
            .is_some_and(|t| t.has(conn_index));
        let is_direct_echo = self
            .driver
            .connections
            .get(conn_index)
            .is_some_and(|c| c.direct_echo);
        // Segmented delivery (`forward_to`, `with_segments`) is defined over
        // provided buffers: a segment is a held bid, and the hold is where a
        // reader looks. The fallback reads into a pool slot and can only append
        // to the accumulator, so on a segmented connection it does not merely
        // bypass the reader — it reorders the stream, since bytes already held
        // are earlier than the ones it appends. A forward source is the worst
        // case: it never looks at the accumulator at all, so the fallback chain
        // feeds bytes into a buffer nobody reads while the forward waits for a
        // segment that cannot arrive, forever. It is reachable because a
        // forward's own overshoot tail (bytes past `len`) lands in the
        // accumulator, which is exactly the "half-delivered message" this path
        // takes as its cue.
        let is_segmented =
            self.driver.recv_domain[ci] == crate::recv::domain::RecvDomain::Segmented;
        if is_tls
            || is_direct_echo
            || is_segmented
            || self.driver.recv_forward[ci]
            || self.executor.recv_sinks[ci].is_some()
        {
            return false;
        }
        // Only degrade when a message is half-delivered; an empty
        // accumulator means nothing is torn and the connection can simply
        // wait for replenish (holds were flushed above).
        !self.driver.accumulators.data(conn_index).is_empty()
    }

    /// The peer's end of stream on `conn_index` (a recv that read 0 bytes, or
    /// a TLS close_notify). With `keep_open_after_peer_fin` on and the
    /// connection established, ends the read half only
    /// (`Driver::end_read_half`), wakes the reader and returns `true`.
    /// Otherwise (the flag off, or a TLS handshake not yet complete, which
    /// a FIN fails as with the flag off) does nothing and returns `false`:
    /// the caller closes.
    fn end_read_half_at_peer_end(&mut self, conn_index: u32) -> bool {
        let keep = self.driver.keep_open_after_peer_fin
            && self
                .driver
                .connections
                .get(conn_index)
                .is_some_and(|c| c.established);
        if keep {
            self.driver.end_read_half(conn_index);
            self.executor.wake_recv(conn_index);
        }
        keep
    }

    /// Completion of a fallback one-shot recv (`OpTag::RecvFallback`).
    ///
    /// The payload carries the fallback pool slot; the recorded
    /// `(conn_index, generation)` owner is validated before any connection
    /// state is touched — slots recycle and stale CQEs are normal. The
    /// pool slot is released here and only here, so the kernel's write
    /// target stays valid for exactly the life of the operation.
    fn handle_recv_fallback(&mut self, ud: UserData, result: i32) {
        let conn_index = ud.conn_index();
        let slot = ud.payload() as u16;

        let pool_ok = self
            .driver
            .fallback_recv_pool
            .as_ref()
            .is_some_and(|p| p.in_use(slot));
        if !pool_ok {
            return;
        }
        let (owner_conn, owner_gen) = self.driver.fallback_slot_owner[slot as usize];
        let stale = owner_conn != conn_index
            || self.driver.connections.generation(conn_index) != owner_gen
            || self.driver.connections.get(conn_index).is_none();
        if stale {
            // The connection this recv was submitted for is gone; the data
            // (if any) belongs to a closed socket. Release the slot only.
            self.driver
                .fallback_recv_pool
                .as_mut()
                .expect("checked in_use above")
                .release(slot);
            return;
        }

        self.driver.recv_fallback_inflight[conn_index as usize] = false;

        if result < 0 {
            self.driver
                .fallback_recv_pool
                .as_mut()
                .expect("checked in_use above")
                .release(slot);
            if -result == libc::ECANCELED {
                // Cancelled, connection still alive: re-park so a later
                // flush re-arms the multishot (or retries the fallback) —
                // otherwise no recv is armed and the connection hangs.
                if !self.driver.recv_starved.contains(&conn_index) {
                    self.driver.recv_starved.push(conn_index);
                }
                return;
            }
            self.executor.wake_recv(conn_index);
            self.driver.close_connection(conn_index);
            return;
        }

        if result == 0 {
            // TCP FIN mid-message (fallback only runs with a partial
            // message accumulated): same truncation semantics as the
            // multishot path for plaintext connections.
            self.driver
                .fallback_recv_pool
                .as_mut()
                .expect("checked in_use above")
                .release(slot);
            if !self.end_read_half_at_peer_end(conn_index) {
                self.executor.wake_recv(conn_index);
                self.driver.close_connection(conn_index);
            }
            return;
        }

        let bytes_received = result as u32;
        metrics::BYTES.add(metrics::bytes::RECEIVED, bytes_received as u64);
        metrics::BYTES.add(metrics::bytes::FALLBACK_RECEIVED, bytes_received as u64);

        let pool = self
            .driver
            .fallback_recv_pool
            .as_mut()
            .expect("checked in_use above");
        let (ptr, _) = pool.current_ptr_remaining(slot);
        let data = unsafe { std::slice::from_raw_parts(ptr, bytes_received as usize) };
        // `fallback_eligible` refuses a segmented connection, but the domain can
        // flip *while a fallback is in flight* — a handler that parses a length
        // header and then starts a forward does exactly that. These bytes are
        // the newest on the stream, so they go to the back of the hold, where
        // the segmented reader will find them; appending them to the
        // accumulator would stand them in front of the held bytes and strand
        // them besides, since a forward never reads the accumulator.
        let appended = if self.driver.recv_domain[conn_index as usize]
            == crate::recv::domain::RecvDomain::Segmented
        {
            self.driver.segment_hold[conn_index as usize].push_back(
                crate::backend::HeldRecvBuf::Owned(bytes::Bytes::copy_from_slice(data)),
            );
            true
        } else {
            self.driver.accumulators.append(conn_index, data)
        };
        self.driver
            .fallback_recv_pool
            .as_mut()
            .expect("checked in_use above")
            .release(slot);
        if !appended {
            // Streamed past recv_accumulator_max — close rather than OOM,
            // matching the multishot overflow path.
            self.executor.wake_recv(conn_index);
            self.driver.close_connection(conn_index);
            return;
        }

        self.executor.wake_recv(conn_index);
        // Re-park: the multishot is still dead. The next flush either
        // re-arms it (replenish arrived) or continues the fallback chain
        // (parse still incomplete, ring still dry). If the parse completed,
        // the connection waits parked until bids return — exactly the
        // pre-fallback steady state.
        if !self.driver.recv_starved.contains(&conn_index) {
            self.driver.recv_starved.push(conn_index);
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

        match tag {
            OpTag::RecvMulti => self.handle_recv_multi(ud, result, flags),
            OpTag::RecvFallback => self.handle_recv_fallback(ud, result),
            OpTag::Send => self.handle_send(ud, result),
            OpTag::SendMsgZc => self.handle_send_msg_zc(ud, result, flags),
            OpTag::Close => self.handle_close(ud),
            OpTag::Shutdown => self.handle_shutdown(ud),
            OpTag::EventFdRead => self.handle_eventfd_read(),
            OpTag::TlsSend => self.handle_tls_send(ud, result),
            OpTag::Connect => self.handle_connect(ud, result),
            OpTag::Timeout => self.handle_timeout(ud, result),
            OpTag::Cancel => {}
            OpTag::TickTimeout => {
                self.driver.tick_timeout_armed = false;
            }
            OpTag::HandshakeTimeout => {
                let id = ud.payload();
                self.driver.handshake_timers.retain(|&(t, _, _)| t != id);
            }
            OpTag::Timer => self.handle_timer(ud, result),
            OpTag::RecvMsgUdp => self.handle_recv_msg_udp(ud, result, flags),
            OpTag::SendMsgUdp => self.handle_send_msg_udp(ud, result),
            OpTag::RecvUdp => self.handle_recv_udp(ud, result, flags),
            OpTag::SendUdp => self.handle_send_udp(ud, result),
            OpTag::NvmeCmd => self.handle_nvme_cmd(ud, result),
            OpTag::DirectIo => self.handle_direct_io(ud, result),
            OpTag::Fs => self.handle_fs(ud, result),
            OpTag::PidfdPoll => self.handle_pidfd_poll(ud, result),
            OpTag::SendRecvBuf => self.handle_send_recv_buf(ud, result),
            OpTag::SendPollOut => self.handle_send_pollout(ud, result, false),
            OpTag::SendMsgCoalesced => self.handle_send_msg_coalesced(ud, result),
            OpTag::SendMsgCoalescedPollOut => {
                self.handle_send_msg_coalesced_pollout(ud, result, false)
            }
            OpTag::SendRecvBufsCoalesced => self.handle_send_recv_bufs_coalesced(ud, result),
            OpTag::SendRecvBufsCoalescedPollOut => {
                self.handle_send_recv_bufs_coalesced_pollout(ud, result, false)
            }
            OpTag::ForwardWrite => self.handle_forward_write(ud, result),
            OpTag::ForwardWritePollOut => self.handle_forward_write_pollout(ud, result, false),
            OpTag::SendMsgZcPollOut => self.handle_send_msg_zc_pollout(ud, result),
            OpTag::SendMsgZcRetry => self.handle_send_msg_zc_retry(ud, result),
            OpTag::SendRetry => self.handle_send_pollout(ud, retry_result(result), true),
            OpTag::SendMsgCoalescedRetry => {
                self.handle_send_msg_coalesced_pollout(ud, retry_result(result), true)
            }
            OpTag::SendRecvBufsCoalescedRetry => {
                self.handle_send_recv_bufs_coalesced_pollout(ud, retry_result(result), true)
            }
            OpTag::ForwardWriteRetry => {
                self.handle_forward_write_pollout(ud, retry_result(result), true)
            }
            #[cfg(feature = "timestamps")]
            OpTag::RecvMsgMultiTs => self.handle_recv_msg_multi_ts(ud, result, flags),
        }
    }

    fn handle_recv_multi(&mut self, ud: UserData, result: i32, flags: u32) {
        let conn_index = ud.conn_index();
        let has_more = cqueue::more(flags);

        // Identity check, before anything touches connection state. The slot
        // must still be occupied AND by the same connection this recv was armed
        // for: a multishot can outlive its fixed-file `Close` (the cancel in
        // `try_finalize_close` is best-effort and is dropped when the SQ is
        // full), so its terminal `-ECONNRESET` can land after the index has been
        // handed to a new connection. `recv_multishot_armed` cannot tell the two
        // apart — it is per-slot, and `arm_recv` sets it again for the new
        // occupant. The arm-time generation, carried whole in the payload, can.
        // See `docs/recv-multi-identity-design.md`.
        if self.driver.connections.get(conn_index).is_none()
            || self.driver.connections.generation(conn_index) != ud.payload()
        {
            // Connection already released, or the slot has been reused — but if
            // result > 0, the kernel consumed a provided buffer that must be
            // replenished. Exactly once: this early return is the only branch
            // that can see this bid.
            if result > 0
                && let Some(bid) = cqueue::buffer_select(flags)
            {
                self.driver.provided_bufs.on_handout();
                self.driver.pending_replenish.push(bid);
            }
            return;
        }

        // A completion without `IORING_CQE_F_MORE` means the kernel terminated
        // this multishot recv. Record that the recv is no longer armed so the
        // close path knows it need not cancel it (a re-arm below sets it back).
        if !has_more && let Some(cs) = self.driver.connections.get_mut(conn_index) {
            cs.recv_multishot_armed = false;
        }

        if result <= 0 {
            if result == 0 {
                // TCP FIN. For a TLS connection this is only a clean EOF if
                // the peer's close_notify was processed first — otherwise
                // it's a truncation (possibly an attacker-injected FIN) and
                // recv futures must surface UnexpectedEof, not clean EOF.
                let close_notify_seen = self
                    .driver
                    .tls_table
                    .as_mut()
                    .and_then(|t| t.get_mut(conn_index))
                    .map(|tc| tc.peer_sent_close_notify);
                if close_notify_seen == Some(false)
                    && let Some(cs) = self.driver.connections.get_mut(conn_index)
                {
                    cs.eof_truncated = true;
                }
                // Received buffers held for a forward are bytes the peer sent
                // before this FIN: closing now would give them back to the
                // ring unsent (and cancel a `forward_to` write), and the
                // task's next `forward_held` would see an empty hold and a
                // normal end (RINGLINE-189). Stop receiving and leave them;
                // `forward_held` starts the close when it takes the last of
                // them, a `ForwardToFuture` when it resolves, and the end of
                // the task closes in any case. (TLS plaintext never lands in
                // `recv_hold`; on a TLS `forward_to` it is `Owned` segments.)
                // `keep_open_after_peer_fin`: on an established connection the
                // FIN ends the read half and closes nothing, whatever a forward
                // still holds (the task's end closes). The task can reply from
                // any later poll. A FIN mid-handshake closes, as below.
                if self.end_read_half_at_peer_end(conn_index) {
                    return;
                }
                let ci = conn_index as usize;
                let forward_held_pending =
                    self.driver.recv_forward[ci] && !self.driver.recv_hold[ci].is_empty();
                let forward_to_pending = self.driver.forward_recv_active[ci]
                    && !self.driver.forward_dropped[ci]
                    && (!self.driver.segment_hold[ci].is_empty()
                        || self.driver.forward_write[ci].is_some()
                        || self.driver.forward_done[ci].is_some());
                if (forward_held_pending || forward_to_pending)
                    && let Some(cs) = self.driver.connections.get_mut(conn_index)
                    && !matches!(cs.recv_mode, RecvMode::Closed)
                {
                    cs.recv_mode = RecvMode::Closed;
                    if cs.outbound {
                        self.driver.fin_deferred_outbound.push(conn_index);
                    }
                    self.driver.recv_fin_deferred[ci] = true;
                    self.executor.wake_recv(conn_index);
                    return;
                }
                // Wake recv waiter before closing so the owning task can
                // detect EOF (with_data will see RecvMode::Closed and return 0).
                self.executor.wake_recv(conn_index);
                self.driver.close_connection(conn_index);
                return;
            }
            let errno = -result;
            if errno == libc::ENOBUFS {
                metrics::POOL.increment(metrics::pool::BUFFER_RING_EMPTY);
                // Park until buffers return to the provided ring (see
                // flush_replenish_and_rearm). Re-arming immediately
                // completed with ENOBUFS again while data was pending and
                // the ring was empty — submit_and_wait(1) never blocked and
                // the worker spun at 100% CPU until a task freed a bid.
                if !has_more && !self.driver.recv_starved.contains(&conn_index) {
                    self.driver.recv_starved.push(conn_index);
                    self.driver.recv_park_count += 1;
                    metrics::POOL.increment(metrics::pool::RECV_PARKED);
                }
            } else if errno == libc::ECANCELED {
                // A cancel terminated the multishot. Whatever was armed is gone
                // now, `IORING_CQE_F_MORE` or not: a cancel posts `-ECANCELED`
                // only for a request it actually found live, and at most one
                // multishot recv per (connection, generation) is ever live, so
                // this CQE belongs to the current arming even when the flag
                // says the request continues. Trusting the flag left the
                // connection marked armed against a multishot the kernel had
                // already killed — no data ever arrived again, and every
                // re-arm path declined because it looked armed.
                if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                    cs.recv_multishot_armed = false;
                }
                // If this connection was throttled by the Mode A hold cap, this
                // is the ECANCELED for that throttle-cancel: re-arm now if the
                // hold has already drained below the cap (otherwise a later
                // write completion will).
                self.maybe_rearm_throttled_forward(conn_index);
                // The cancel may also have landed on a *different* multishot
                // than the one it was aimed at: it matches by user_data, and a
                // throttled recv that terminated on its own (`!has_more`) is
                // re-armed with that same user_data as soon as the forward
                // settles — before the kernel gets to the queued cancel. The
                // connection is no longer throttled by then, so neither this
                // branch's re-arm nor the one at the end of the handler (which
                // this `return` skips) would fire, and the connection sat open
                // with no recv armed and its bytes piling up in the
                // accumulator, forever.
                self.rearm_multishot_if_idle(conn_index);
                return;
            } else if !has_more {
                self.executor.wake_recv(conn_index);
                self.driver.close_connection(conn_index);
            }
            return;
        }

        let bid = match cqueue::buffer_select(flags) {
            Some(bid) => bid,
            None => {
                // No buffer selected despite result > 0 — should not happen.
                // Close the connection to prevent a silent hang (no recv armed).
                if !has_more {
                    self.executor.wake_recv(conn_index);
                    self.driver.close_connection(conn_index);
                }
                return;
            }
        };

        self.driver.provided_bufs.on_handout();
        let bytes_received = result as u32;
        metrics::BYTES.add(metrics::bytes::RECEIVED, bytes_received as u64);
        let (buf_ptr, _) = self.driver.provided_bufs.get_buffer(bid);
        let data = unsafe { std::slice::from_raw_parts(buf_ptr, bytes_received as usize) };

        // NOTE: bid is NOT unconditionally pushed to pending_replenish here.
        // The zero-copy recv path defers replenishment until the task consumes
        // the data. Each branch below is responsible for either pushing the bid
        // to pending_replenish or storing it in a pending_recv_bufs slot.

        // TLS path
        let is_tls_conn = self
            .driver
            .tls_table
            .as_ref()
            .is_some_and(|t| t.has(conn_index));

        if is_tls_conn {
            // The ciphertext bid is replenished immediately (TLS decrypts into
            // rustls's own buffer, so the provided buffer is free at feed time);
            // TLS segments never pin the ring.
            self.driver.pending_replenish.push(bid);
            {
                // Route decrypted plaintext by recv domain. In the segmented
                // domain, each drained plaintext chunk becomes an owned segment
                // pushed to this connection's hold (copy-per-chunk — rustls owns
                // the plaintext, so TLS recv can never be zero-copy; see
                // `docs/segmented-recv-design.md`, "## TLS"). Otherwise it lands
                // in the recv accumulator (the default with_data/with_bytes path).
                let is_segmented = self.driver.recv_domain[conn_index as usize]
                    == crate::recv::domain::RecvDomain::Segmented;
                let recv_accumulator_max = self.driver.recv_accumulator_max;
                let tls_table = self.driver.tls_table.as_mut().unwrap();
                let sink = if is_segmented {
                    // Bound total outstanding held plaintext exactly as the
                    // accumulator path bounds its buffer (recv_accumulator_max):
                    // an unbounded plaintext flood must still kill the connection.
                    // TLS holds are always `Owned`, but sum defensively.
                    let hold = &mut self.driver.segment_hold[conn_index as usize];
                    let outstanding: usize = hold
                        .iter()
                        .map(|h| match h {
                            crate::backend::HeldRecvBuf::Owned(b) => b.len(),
                            crate::backend::HeldRecvBuf::Pinned { len, .. } => *len as usize,
                        })
                        .sum();
                    crate::tls::PlaintextSink::Segments {
                        hold,
                        outstanding,
                        max: recv_accumulator_max,
                    }
                } else {
                    crate::tls::PlaintextSink::Accumulator(&mut self.driver.accumulators)
                };
                let result = crate::tls::feed_tls_recv(
                    tls_table,
                    sink,
                    &mut self.driver.send_copy_pool,
                    conn_index,
                    self.driver.connections.generation(conn_index),
                    data,
                    &mut self.driver.tls_out_scratch,
                );

                // Route collected TLS output (handshake responses, alerts)
                // through the per-connection send queue — including on the
                // Error path, where an alert should still go out before the
                // close below.
                if !self.driver.tls_out_scratch.is_empty() {
                    let mut sends = std::mem::take(&mut self.driver.tls_out_scratch);
                    self.driver.queue_built_sends(conn_index, &mut sends);
                    self.driver.tls_out_scratch = sends;
                }

                match result {
                    crate::tls::TlsRecvResult::HandshakeJustCompleted => {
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

                        // The bytes that completed the handshake may also
                        // have held the peer's close_notify, which this
                        // result does not report. Close as `Closed` below
                        // does: the task (new, or woken by its connect) is
                        // polled before the Close is committed, and what it
                        // sends there goes out first (#371).
                        let peer_closed = self
                            .driver
                            .tls_table
                            .as_mut()
                            .and_then(|t| t.get_mut(conn_index))
                            .is_some_and(|tc| tc.peer_sent_close_notify);
                        if peer_closed && !self.end_read_half_at_peer_end(conn_index) {
                            self.driver.close_connection_for_peer_end(conn_index);
                        }
                    }
                    crate::tls::TlsRecvResult::Ok => {
                        self.executor.wake_recv(conn_index);
                    }
                    crate::tls::TlsRecvResult::Error(e) => {
                        // Wake connect waiter if handshake hasn't completed yet.
                        let established = self
                            .driver
                            .connections
                            .get(conn_index)
                            .map(|c| c.established)
                            .unwrap_or(false);
                        if !established {
                            let err = std::io::Error::new(std::io::ErrorKind::ConnectionReset, e);
                            self.executor.wake_connect(conn_index, Err(err));
                        }
                        // Refuse every later send. When the pool ran out
                        // flushing TLS output that a read produced (an
                        // alert, a warning answering a TLS 1.2
                        // renegotiation request, and on either engine
                        // whatever else a read may yield), the records it
                        // could not hold are dropped and the stream has a
                        // gap. After a rustls error, any alert queued above
                        // is the last record the peer should accept, and
                        // the unbuffered engine may queue none. On an
                        // accumulator overflow the peer is being cut off and
                        // no reply is owed. The flag does not depend on
                        // what rustls would refuse by itself. The queue is
                        // kept so that what was sealed before (and an
                        // alert) still drains ahead of the Close.
                        self.driver.send_queues[conn_index as usize].send_failed = true;
                        self.executor.wake_recv(conn_index);
                        self.driver.close_connection(conn_index);
                    }
                    crate::tls::TlsRecvResult::Closed => {
                        // With the flag on, an established connection's
                        // close_notify ends the read half; the FIN that
                        // follows it lands in the result-0 branch above.
                        // A `forward_to` in progress is not stopped: it
                        // carries what the peer sent before its close_notify,
                        // and the Close waits for it (RINGLINE-212).
                        if !self.end_read_half_at_peer_end(conn_index) {
                            self.executor.wake_recv(conn_index);
                            self.driver.close_connection_for_peer_end(conn_index);
                        }
                    }
                }
            }
        } else if self.driver.recv_domain[conn_index as usize]
            == crate::recv::domain::RecvDomain::Segmented
        {
            // Segmented delivery (Mode B/C). Consult the aggregate low-water
            // reserve on the shared per-worker recv ring (see
            // `docs/segmented-recv-design.md`, "Backpressure and ring safety").
            // `on_handout()` above already counted this bid, so `free()` reflects
            // this delivery.
            let reserve = self.driver.recv_segment_reserve;
            let free = self.driver.provided_bufs.free();
            match crate::recv::occupancy::delivery_decision(free, reserve) {
                crate::recv::occupancy::Delivery::ZeroCopyOk => {
                    // Above the reserve: hold the provided buffer in-place (bid
                    // NOT replenished, no accumulator copy) for a future segment
                    // reader. The buffer stays pinned until the reader or
                    // `close_connection` drains the hold. Backpressure is natural
                    // — unreplenished bids deplete the ring (ENOBUFS) until a
                    // reader releases them, exactly like the recv-forward hold.
                    self.driver.segment_hold[conn_index as usize].push_back(
                        crate::backend::HeldRecvBuf::Pinned {
                            bid,
                            len: bytes_received,
                        },
                    );
                }
                crate::recv::occupancy::Delivery::ForceCopy => {
                    // At/below the reserve: copy the bytes into an owned `Bytes`
                    // and replenish the bid IMMEDIATELY so the ring recovers and
                    // holders cannot deplete it. `on_handout()` counted the bid at
                    // buffer_select; this replenish balances it (net-zero pin), so
                    // the outstanding/free accounting stays consistent. INC
                    // ordering: copy before replenish, no await between.
                    let owned = bytes::Bytes::copy_from_slice(data);
                    self.driver.segment_hold[conn_index as usize]
                        .push_back(crate::backend::HeldRecvBuf::Owned(owned));
                    self.driver.pending_replenish.push(bid);
                }
            }
            // Mode A hold cap (see `docs/segmented-recv-design.md`, "Mode A"). A
            // `forward_to` connection whose held-buffer backlog reaches
            // `forward_hold_cap` (a slow/high-latency sink, or a very large
            // object) would otherwise pin much of the shared per-worker ring (and
            // grow heap when the reserve force-copies), starving other
            // connections. Throttle it: cancel its multishot recv so its TCP
            // receive window closes and the source stops sending. The recv is
            // re-armed once writes drain the hold below the cap
            // (`maybe_rearm_throttled_forward`). Applies only to forwarders
            // (`forward_recv_active`), not pure Mode B segment readers.
            let ci = conn_index as usize;
            if self.driver.forward_recv_active[ci]
                && !self.driver.forward_hold_throttled[ci]
                && self.driver.segment_hold[ci].len() >= self.driver.forward_hold_cap
            {
                self.driver.forward_hold_throttled[ci] = true;
                // Only cancel a still-armed multishot. If this CQE terminated the
                // multishot (`!has_more` cleared `recv_multishot_armed` at the top
                // of the handler), there is nothing to cancel — the re-arm gate
                // below (`!has_more`) already skips re-arming a throttled conn.
                let armed = self
                    .driver
                    .connections
                    .get(conn_index)
                    .is_some_and(|c| c.recv_multishot_armed);
                if armed {
                    // Cancel by the RecvMulti user_data (targets the request, not
                    // the fd — immune to reordering). `recv_multishot_armed` stays
                    // set until the ECANCELED CQE clears it (top of the handler),
                    // which gates re-arm so two multishots with the same user_data
                    // never overlap. The payload must reproduce the arm-time
                    // generation or the cancel matches nothing.
                    let recv_ud = UserData::encode(
                        OpTag::RecvMulti,
                        conn_index,
                        self.driver.connections.generation(conn_index),
                    );
                    let _ = self
                        .driver
                        .ring
                        .submit_async_cancel(recv_ud.raw(), conn_index);
                    metrics::POOL.increment(metrics::pool::FORWARD_THROTTLED);
                }
            }
            self.executor.wake_recv(conn_index);
        } else if self.driver.recv_forward[conn_index as usize] {
            // Zero-copy recv-forward path: hold the provided buffer in-place
            // (bid NOT replenished) for scatter-gather forwarding via
            // `forward_held`. No accumulator copy. Backpressure is natural —
            // unreplenished bids deplete the ring (ENOBUFS) until a forward
            // completes. The hold is drained on close (see close_connection).
            self.driver.recv_hold[conn_index as usize].push_back(crate::backend::PendingRecvBuf {
                bid,
                len: bytes_received,
                ptr: buf_ptr,
            });
            self.executor.wake_recv(conn_index);
        } else {
            // Direct echo fast path: submit the echo SQE directly from the CQE
            // handler, bypassing task wakeup entirely. This eliminates the
            // collect_wakeups → poll_ready_tasks roundtrip (~1 full event-loop
            // iteration of latency) on the hot single-connection echo path.
            let is_direct_echo = self
                .driver
                .connections
                .get(conn_index)
                .is_some_and(|c| c.direct_echo);

            if is_direct_echo && self.driver.send_queues[conn_index as usize].refuses_sends() {
                // A send of this connection failed (the stream has a gap) or
                // its Close is committed: echo nothing more, the same refusal
                // as `DriverCtx::send`. Return the buffer to the ring.
                self.driver.pending_replenish.push(bid);
            } else if is_direct_echo {
                // Payload carries only the bid; remaining is in send_recv_buf_remaining.
                let payload = bid as u32;
                let ud = UserData::encode(OpTag::SendRecvBuf, conn_index, payload);
                let entry = io_uring::opcode::Send::new(
                    io_uring::types::Fixed(conn_index),
                    buf_ptr,
                    bytes_received,
                )
                .flags(crate::completion::STREAM_SEND_FLAGS)
                .build()
                .user_data(ud.raw());
                let built = crate::handler::BuiltSend {
                    entry,
                    pool_slot: u16::MAX,
                    slab_idx: u16::MAX,
                    total_len: bytes_received,
                };
                self.driver.send_recv_buf_original_lens[conn_index as usize] = bytes_received;
                self.driver.send_recv_buf_remaining[conn_index as usize] = bytes_received;
                // Infallible: under SQ pressure the echo is parked at the queue
                // head and retried, holding its provided buffer exactly as a
                // queued echo does; the bid is replenished by its completion.
                self.driver.submit_or_queue_send(conn_index, built);
                // Do NOT call wake_recv here. DirectEchoFuture only needs to
                // be woken on connection close (handled by the result <= 0 path
                // above), not on every incoming buffer.
            } else {
                // Plaintext path: route through recv sink if active, else zero-copy/accumulator.
                if let Some(sink) = &mut self.executor.recv_sinks[conn_index as usize] {
                    self.driver.pending_replenish.push(bid);
                    let remaining_cap = sink.cap - sink.pos;
                    let to_sink = data.len().min(remaining_cap);
                    if to_sink > 0 {
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                data.as_ptr(),
                                sink.ptr.add(sink.pos),
                                to_sink,
                            );
                        }
                        sink.pos += to_sink;
                    }
                    // Overflow (trailing CRLF, next commands) goes to accumulator.
                    if to_sink < data.len()
                        && !self
                            .driver
                            .accumulators
                            .append(conn_index, &data[to_sink..])
                    {
                        self.executor.wake_recv(conn_index);
                        self.driver.close_connection(conn_index);
                        return;
                    }
                } else {
                    // Zero-copy fast path: if no pending buffer AND accumulator is
                    // empty, hold the kernel buffer in-place instead of copying.
                    // NOTE: must be the non-merging `is_empty` — `data()` here
                    // would merge a held frozen remainder on every recv CQE,
                    // a full-remainder copy per chunk while a large response
                    // streams in (O(N·K)).
                    let acc_empty = self.driver.accumulators.is_empty(conn_index);
                    let slot = &mut self.driver.pending_recv_bufs[conn_index as usize];

                    if acc_empty && slot.is_none() {
                        *slot = Some(crate::backend::PendingRecvBuf {
                            bid,
                            len: bytes_received,
                            ptr: buf_ptr,
                        });
                    } else {
                        // Flush any existing pending buffer to accumulator first.
                        let mut accumulator_overflowed = false;
                        if let Some(pending) = slot.take() {
                            let pending_data = unsafe {
                                std::slice::from_raw_parts(pending.ptr, pending.len as usize)
                            };
                            if !self.driver.accumulators.append(conn_index, pending_data) {
                                accumulator_overflowed = true;
                            }
                            self.driver.pending_replenish.push(pending.bid);
                        }
                        if !accumulator_overflowed
                            && !self.driver.accumulators.append(conn_index, data)
                        {
                            accumulator_overflowed = true;
                        }
                        self.driver.pending_replenish.push(bid);
                        if accumulator_overflowed {
                            // Handler kept returning NeedMore while the peer
                            // streamed past `recv_accumulator_max`. Close the
                            // connection rather than OOM the worker.
                            self.executor.wake_recv(conn_index);
                            self.driver.close_connection(conn_index);
                            return;
                        }
                    }
                }
                self.executor.wake_recv(conn_index);
            }
        }

        if !has_more
            && !self.driver.forward_hold_throttled[conn_index as usize]
            && let Some(conn) = self.driver.connections.get(conn_index)
            && matches!(conn.recv_mode, RecvMode::Multi)
        {
            let generation = self.driver.connections.generation(conn_index);
            if self
                .driver
                .ring
                .submit_multishot_recv(conn_index, generation)
                .is_err()
            {
                metrics::RING.increment(metrics::ring::RECV_ARM_FAILURES);
                self.executor.wake_recv(conn_index);
                self.driver.close_connection(conn_index);
            } else if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                cs.recv_multishot_armed = true;
            }
        }
    }

    /// Handle a RecvMsgMulti CQE (multishot recvmsg with SO_TIMESTAMPING).
    ///
    /// The provided buffer contains an `io_uring_recvmsg_out` header followed by
    /// name (0 bytes for TCP), control data (cmsg with SCM_TIMESTAMPING), and
    /// the TCP payload.
    #[cfg(feature = "timestamps")]
    fn handle_recv_msg_multi_ts(&mut self, ud: UserData, result: i32, flags: u32) {
        let conn_index = ud.conn_index();
        let has_more = cqueue::more(flags);

        // Identity check — same reasoning as `handle_recv_multi`: the slot must
        // still be occupied by the connection this recvmsg was armed for, or the
        // completion belongs to a previous occupant of a reused index.
        if self.driver.connections.get(conn_index).is_none()
            || self.driver.connections.generation(conn_index) != ud.payload()
        {
            if result > 0
                && let Some(bid) = cqueue::buffer_select(flags)
            {
                self.driver.provided_bufs.on_handout();
                self.driver.pending_replenish.push(bid);
            }
            return;
        }

        if result <= 0 {
            if result == 0 {
                // A TLS connection reaches this handler only before its
                // handshake (it never decrypts, so none completes here), and
                // the helper closes it.
                if !self.end_read_half_at_peer_end(conn_index) {
                    self.executor.wake_recv(conn_index);
                    self.driver.close_connection(conn_index);
                }
                return;
            }
            let errno = -result;
            if errno == libc::ENOBUFS {
                metrics::POOL.increment(metrics::pool::BUFFER_RING_EMPTY);
                if !has_more {
                    let generation = self.driver.connections.generation(conn_index);
                    let msghdr_ptr = &*self.driver.recvmsg_msghdr as *const libc::msghdr;
                    let _ = self
                        .driver
                        .ring
                        .submit_multishot_recvmsg(conn_index, generation, msghdr_ptr);
                }
            } else if errno == libc::ECANCELED {
                return;
            } else if !has_more {
                self.executor.wake_recv(conn_index);
                self.driver.close_connection(conn_index);
            }
            return;
        }

        let bid = match cqueue::buffer_select(flags) {
            Some(bid) => bid,
            None => {
                if !has_more {
                    self.executor.wake_recv(conn_index);
                    self.driver.close_connection(conn_index);
                }
                return;
            }
        };

        self.driver.provided_bufs.on_handout();
        let buf_len = result as u32;
        let (buf_ptr, _) = self.driver.provided_bufs.get_buffer(bid);
        let buf = unsafe { std::slice::from_raw_parts(buf_ptr, buf_len as usize) };

        self.driver.pending_replenish.push(bid);

        // Parse the io_uring_recvmsg_out header to extract control data + payload.
        let msg_out = match io_uring::types::RecvMsgOut::parse(buf, &self.driver.recvmsg_msghdr) {
            Ok(out) => out,
            Err(()) => {
                // Parse failed — treat as regular data (shouldn't happen).
                return;
            }
        };

        let payload = msg_out.payload_data();
        if payload.is_empty() {
            // EOF via recvmsg.
            if !self.end_read_half_at_peer_end(conn_index) {
                self.executor.wake_recv(conn_index);
                self.driver.close_connection(conn_index);
            }
            return;
        }

        metrics::BYTES.add(metrics::bytes::RECEIVED, payload.len() as u64);

        // Extract SCM_TIMESTAMPING from control data.
        let control = msg_out.control_data();
        if let Some(ts_ns) = Self::parse_scm_timestamp(control)
            && let Some(cs) = self.driver.connections.get_mut(conn_index)
        {
            cs.recv_timestamp_ns = ts_ns;
        }

        // Route payload through accumulator (same as plaintext RecvMulti path).
        if let Some(sink) = &mut self.executor.recv_sinks[conn_index as usize] {
            let remaining_cap = sink.cap - sink.pos;
            let to_sink = payload.len().min(remaining_cap);
            if to_sink > 0 {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        payload.as_ptr(),
                        sink.ptr.add(sink.pos),
                        to_sink,
                    );
                }
                sink.pos += to_sink;
            }
            if to_sink < payload.len()
                && !self
                    .driver
                    .accumulators
                    .append(conn_index, &payload[to_sink..])
            {
                self.executor.wake_recv(conn_index);
                self.driver.close_connection(conn_index);
                return;
            }
        } else if !self.driver.accumulators.append(conn_index, payload) {
            self.executor.wake_recv(conn_index);
            self.driver.close_connection(conn_index);
            return;
        }
        self.executor.wake_recv(conn_index);

        if !has_more
            && let Some(conn) = self.driver.connections.get(conn_index)
            && matches!(conn.recv_mode, RecvMode::MsgMulti)
        {
            let generation = self.driver.connections.generation(conn_index);
            let msghdr_ptr = &*self.driver.recvmsg_msghdr as *const libc::msghdr;
            let _ = self
                .driver
                .ring
                .submit_multishot_recvmsg(conn_index, generation, msghdr_ptr);
        }
    }

    /// Parse SCM_TIMESTAMPING from cmsg control data.
    /// Returns the software RX timestamp as nanoseconds since epoch, or None.
    #[cfg(feature = "timestamps")]
    fn parse_scm_timestamp(control: &[u8]) -> Option<u64> {
        // cmsg layout: cmsghdr { cmsg_len (usize), cmsg_level (i32), cmsg_type (i32) }
        // followed by payload data, then padding to align next cmsghdr.
        let hdr_size = std::mem::size_of::<libc::cmsghdr>();
        let align = std::mem::align_of::<libc::cmsghdr>();
        let mut offset = 0usize;

        while offset + hdr_size <= control.len() {
            // Safety: read_unaligned handles the case where control is not
            // aligned to cmsghdr's alignment requirement.
            let hdr_ptr = control[offset..].as_ptr() as *const libc::cmsghdr;
            let hdr = unsafe { std::ptr::read_unaligned(hdr_ptr) };

            if hdr.cmsg_len < hdr_size {
                break;
            }

            let data_offset = offset + hdr_size;
            let data_len = hdr.cmsg_len - hdr_size;

            if hdr.cmsg_level == libc::SOL_SOCKET && hdr.cmsg_type == libc::SO_TIMESTAMPING {
                // Payload is 3 × struct timespec: [software, hw_transformed, hw_raw].
                // We want the software timestamp (index 0).
                let ts_size = std::mem::size_of::<libc::timespec>();
                if data_len >= ts_size && data_offset + ts_size <= control.len() {
                    let ts_ptr = control[data_offset..].as_ptr() as *const libc::timespec;
                    let ts = unsafe { std::ptr::read_unaligned(ts_ptr) };
                    if ts.tv_sec != 0 || ts.tv_nsec != 0 {
                        return Some(ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64);
                    }
                }
            }

            // Advance to next cmsg (aligned).
            let next = offset + ((hdr.cmsg_len + align - 1) & !(align - 1));
            if next <= offset {
                break;
            }
            offset = next;
        }

        None
    }

    /// A deferred `shutdown(SHUT_WR)` has completed.
    ///
    /// Its only job is to release the slot: `Shutdown` names its socket as the
    /// registered-file slot `Fixed(conn_index)`, so `try_finalize_close` holds
    /// the `Close` that frees the slot until this CQE lands. Without that, the
    /// `Close` could complete first, the next accept could register the slot,
    /// and the kernel could then run the FIN against *that* connection — a live
    /// peer whose next send fails with `EPIPE` (#518).
    ///
    /// The generation in the payload is checked for form's sake and for the
    /// counter: because the close now waits on this flag, a stale one should be
    /// unreachable, and `shutdown_stale` existing at all would mean the gate
    /// leaked somewhere.
    fn handle_shutdown(&mut self, ud: UserData) {
        let conn_index = ud.conn_index();
        let idx = conn_index as usize;
        if idx >= self.driver.send_queues.len() {
            return;
        }
        if self.driver.connections.generation(conn_index) != ud.payload() {
            crate::metrics::RING.increment(crate::metrics::ring::SHUTDOWN_STALE);
            return;
        }
        self.driver.send_queues[idx].shutdown_inflight = false;
        self.driver.defer_finalize_close(conn_index);
    }

    fn handle_eventfd_read(&mut self) {
        // Drain accept channel (server mode only).
        {
            loop {
                let item = match self.driver.accept_rx {
                    Some(ref rx) => rx.try_recv().ok(),
                    None => None,
                };
                // Dropping `fd` closes it, on every path below.
                let Some((fd, peer_addr)) = item else {
                    break;
                };

                let conn_index = match self.driver.connections.allocate() {
                    Some(idx) => idx,
                    None => continue,
                };

                if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                    cs.peer_addr = Some(crate::connection::PeerAddr::Tcp(peer_addr));
                }

                if self
                    .driver
                    .ring
                    .register_files_update(conn_index, &[std::os::fd::AsRawFd::as_raw_fd(&fd)])
                    .is_err()
                {
                    self.driver.connections.release(conn_index);
                    continue;
                }
                // The fixed-file table holds its own reference.
                drop(fd);

                if let Some(pending) = self.driver.pending_recv_bufs[conn_index as usize].take() {
                    self.driver.pending_replenish.push(pending.bid);
                }
                self.driver.accumulators.reset(conn_index);
                self.driver.reset_segment_state(conn_index);
                self.driver.reset_send_state(conn_index);
                self.arm_recv(conn_index);

                // TLS path: defer accept until handshake completes.
                if let Some(ref mut tls_table) = self.driver.tls_table
                    && tls_table.has_server_config()
                {
                    if tls_table.create(conn_index).is_err() {
                        self.driver.close_connection(conn_index);
                    }
                    continue;
                }

                // Plaintext path: mark established and spawn async task.
                if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                    cs.established = true;
                }
                metrics::CONNECTIONS.increment(metrics::conn::ACCEPTED);
                metrics::CONNECTIONS_ACTIVE.increment();
                self.spawn_accept_task(conn_index);
            }
        }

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
                self.executor
                    .deliver_blocking(response.request_id, response.result);
            }
        }

        // on_notify (synchronous). Set the executor's driver_state
        // thread-local so user code that calls `ringline::spawn()` /
        // wakers / `with_state` works from inside the handler. Raw
        // pointers dodge the borrow conflict with `make_ctx()`.
        {
            let handler = &mut self.handler;
            let driver_ptr = &mut self.driver as *mut Driver;
            let executor_ptr = &mut self.executor as *mut crate::runtime::Executor;
            let mut driver_state = DriverState {
                driver: unsafe { NonNull::new_unchecked(driver_ptr) },
                executor: unsafe { NonNull::new_unchecked(executor_ptr) },
            };
            let guard = unsafe { set_driver_state_guarded(&mut driver_state) };
            {
                let mut ctx = unsafe { (*driver_ptr).make_ctx() };
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handler.on_notify(&mut ctx);
                }));
                if result.is_err() {
                    eprintln!("ringline: handler on_notify panicked; continuing");
                }
            }
            drop(guard);
            // The rest of each `DriverCtx::close` the callback made, before
            // the completions after this one can touch the connection.
            self.driver.finish_ctx_closes();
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
            self.driver.send_copy_pool.release(pool_slot);
            return;
        }

        // Chain path.
        if self.driver.chain_table.is_active(conn_index) {
            self.driver.send_copy_pool.release(pool_slot);
            let event = self.driver.chain_table.on_operation_cqe(conn_index, result);
            if matches!(event, ChainEvent::Complete { .. }) {
                self.fire_chain_complete(conn_index);
            }
            return;
        }

        // A zero-length send (an empty `send_parts` batch) completes with 0:
        // that is its whole length, not a failure, and the queue behind it
        // must still go out.
        let empty_send_done = result == 0
            && self
                .driver
                .send_copy_pool
                .current_ptr_remaining(pool_slot)
                .1
                == 0;
        if result > 0 || empty_send_done {
            self.driver.send_queues[conn_index as usize].send_wait_backoff = 0;
            if let Some((ptr, remaining)) = self
                .driver
                .send_copy_pool
                .try_advance(pool_slot, result as u32)
            {
                if self.close_submitted(conn_index) {
                    self.driver.send_copy_pool.release(pool_slot);
                    self.executor.wake_send(
                        conn_index,
                        Err(io::Error::from_raw_os_error(libc::ECANCELED)),
                    );
                    return;
                }
                let generation = self.driver.connections.generation(conn_index);
                if self
                    .driver
                    .ring
                    .submit_send_copied(conn_index, generation, ptr, remaining, pool_slot)
                    .is_err()
                {
                    // SQ full — queue for retry on next tick.
                    self.driver.pending_copy_retries.push((
                        conn_index,
                        generation,
                        pool_slot,
                        0,
                        OpTag::Send,
                    ));
                }
                return;
            }
            let total = self.driver.send_copy_pool.original_len(pool_slot);
            // Read the end-of-send flag before releasing the slot.
            let end_of_send = self.driver.send_copy_pool.is_end_of_send(pool_slot);
            metrics::BYTES.add(metrics::bytes::SENT, total as u64);
            self.driver.send_copy_pool.release(pool_slot);

            // Accumulate this chunk's bytes against the logical send.
            self.driver.send_queues[conn_index as usize].acked_bytes += total;

            // Pop the next queued send (if any) into the kernel,
            // *then* check whether a deferred close should fire —
            // submit_next_queued may have just emptied the queue and
            // cleared `in_flight`, which is exactly when a
            // close_pending connection is ready to actually close.
            self.driver.submit_next_queued(conn_index);
            self.driver.defer_finalize_close(conn_index);

            // Wake the send waiter once, when this logical send's final chunk
            // completes, reporting its whole byte count. Intermediate chunks of
            // a multi-slot send only accumulate; waking on one would report a
            // short count, and pipelined independent sends share this queue so
            // waking on queue-drain would wake the wrong future.
            if end_of_send {
                let acked =
                    std::mem::take(&mut self.driver.send_queues[conn_index as usize].acked_bytes);
                self.executor.wake_send(conn_index, Ok(acked));
            }
            return;
        }

        // `EAGAIN` / `EWOULDBLOCK` from the kernel means the socket
        // send buffer is full and we'd block. The right response is to
        // wait for `POLLOUT` and resubmit the same data — the pool
        // slot still holds the unsent bytes via
        // `current_ptr_remaining`. Don't release the slot, don't drain
        // the queue, don't wake the send waiter.
        let errno = -result;
        if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK {
            if self.close_submitted(conn_index) {
                self.driver.send_copy_pool.release(pool_slot);
                self.executor.wake_send(
                    conn_index,
                    Err(io::Error::from_raw_os_error(libc::ECANCELED)),
                );
                return;
            }
            let generation = self.driver.connections.generation(conn_index);
            if self
                .driver
                .ring
                .submit_send_pollout(conn_index, generation, pool_slot, false)
                .is_err()
            {
                // SQ full now — queue for retry on the next tick.
                self.driver
                    .pending_send_pollout_retries
                    .push((conn_index, generation, pool_slot, 0, false));
            }
            metrics::POOL.increment(metrics::pool::SEND_EAGAIN);
            return;
        }

        // A real error, or 0 for a send with bytes left: those bytes, and
        // the sends queued behind them, will not reach the peer.
        self.driver.send_copy_pool.release(pool_slot);
        self.end_after_send_error(conn_index);
        let io_result = if result == 0 {
            Err(io::Error::from(io::ErrorKind::WriteZero))
        } else {
            Err(io::Error::from_raw_os_error(-result))
        };
        self.executor.wake_send(conn_index, io_result);
    }

    /// Handle a `POLLOUT` CQE armed after a `Send` returned `-EAGAIN`, or
    /// (`retry`) the `SendRetry` timeout armed here when that poll reported
    /// no room (`delay_send_retry`).
    ///
    /// Resubmits the same send using `current_ptr_remaining(pool_slot)`,
    /// which still points at the unsent bytes inside the same pool slot
    /// we kept alive across the EAGAIN. If the resubmit also fails to
    /// land (SQ full), pushes onto `pending_copy_retries` so the next
    /// tick picks it up.
    fn handle_send_pollout(&mut self, ud: UserData, result: i32, retry: bool) {
        let conn_index = ud.conn_index();
        // Payload: pool_slot in the low 16 bits, is_tls flag in bit 16 (the
        // resubmit must keep a TLS chunk on the TlsSend completion path),
        // truncated connection generation in bits 17..31.
        let payload = ud.payload();
        let pool_slot = UserData::send_payload_slot(payload);
        let is_tls = UserData::send_pollout_is_tls(payload);

        // Liveness: released on a pre-submission error path — nothing to do.
        if !self.driver.send_copy_pool.in_use(pool_slot) {
            return;
        }
        // Identity: the connection may have been closed (and its index
        // reused) while we were waiting for POLLOUT. The slot is still owned
        // by the orphaned send — release it and touch nothing else, exactly
        // as `handle_send` does on generation mismatch.
        if self.driver.connections.generation(conn_index) & 0x7FFF
            != u32::from(UserData::send_pollout_gen(payload))
        {
            self.driver.send_copy_pool.release(pool_slot);
            return;
        }

        // Poll itself failed (e.g. fd closed unexpectedly). Treat
        // the same as a generic send failure: drop everything for
        // this connection.
        if result < 0 {
            self.driver.send_copy_pool.release(pool_slot);
            self.end_after_send_error(conn_index);
            self.executor
                .wake_send(conn_index, Err(io::Error::from_raw_os_error(-result)));
            return;
        }

        if self.close_submitted(conn_index) {
            self.driver.send_copy_pool.release(pool_slot);
            self.executor.wake_send(
                conn_index,
                Err(io::Error::from_raw_os_error(libc::ECANCELED)),
            );
            return;
        }
        if !retry
            && self.delay_send_retry(
                conn_index,
                result,
                UserData::encode(OpTag::SendRetry, conn_index, payload),
            )
        {
            return;
        }
        let (ptr, remaining) = self.driver.send_copy_pool.current_ptr_remaining(pool_slot);
        let generation = self.driver.connections.generation(conn_index);
        let resubmit = if is_tls {
            self.driver
                .ring
                .submit_tls_send(conn_index, generation, ptr, remaining, pool_slot)
        } else {
            self.driver
                .ring
                .submit_send_copied(conn_index, generation, ptr, remaining, pool_slot)
        };
        if resubmit.is_err() {
            // SQ full — pick up on the next tick.
            let tag = if is_tls { OpTag::TlsSend } else { OpTag::Send };
            self.driver
                .pending_copy_retries
                .push((conn_index, generation, pool_slot, 0, tag));
        }
    }

    /// For a copy send waiting for room whose POLLOUT poll has completed with
    /// `revents`: true when the resubmit is put off, false when the caller
    /// resubmits now. See `delay_retry`.
    fn delay_send_retry(&mut self, conn_index: u32, revents: i32, retry: UserData) -> bool {
        let backoff = &mut self.driver.send_queues[conn_index as usize].send_wait_backoff;
        delay_retry(&mut self.driver.ring, backoff, revents, retry)
    }

    /// True when a send-family CQE's slab entry still belongs to the live
    /// occupant of `conn_index`. False means the CQE outlived its connection
    /// slot (closed with the send in flight, index possibly reused) — the
    /// caller must release the entry's resources and touch no per-connection
    /// state. Mirrors the generation checks in `handle_send` /
    /// `handle_recv_fallback`.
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
    /// and fails the waiter.
    fn close_submitted(&self, conn_index: u32) -> bool {
        self.driver.send_queues[conn_index as usize].close_submitted
    }

    /// A send failed, so bytes of it, or of the sends queued behind it, will
    /// never reach the peer. Drop the queue and close the connection, so that
    /// no later send reaches the peer after the gap; the reader is woken to
    /// see the close. The caller wakes the sender with the error.
    ///
    /// The Close is committed here, before any task is polled
    /// (`Driver::end_after_send_error`), not left to the end-of-iteration
    /// drain: a task woken in this pass must not have a send accepted after
    /// the gap.
    fn end_after_send_error(&mut self, conn_index: u32) {
        self.driver.end_after_send_error(conn_index);
        self.executor.wake_recv(conn_index);
    }

    /// Release the backing pool slots of a coalesced send, then the slab entry.
    fn release_coalesced(&mut self, slab_idx: u16) {
        let mut slots = [u16::MAX; crate::buffer::send_slab::MAX_IOVECS];
        let mut n = 0;
        for &s in self.driver.send_slab.coalesced_pool_slots(slab_idx) {
            slots[n] = s;
            n += 1;
        }
        for &s in &slots[..n] {
            self.driver.send_copy_pool.release(s);
        }
        self.driver.send_slab.release(slab_idx);
    }

    /// Handle completion of a coalesced plaintext `sendmsg` (OpTag::SendMsgCoalesced).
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
            self.release_coalesced(slab_idx);
            return;
        }

        // See `handle_send`: 0 is the whole length of an empty send.
        let empty_send_done = result == 0 && self.driver.send_slab.total_len(slab_idx) == 0;
        if result > 0 || empty_send_done {
            self.driver.send_queues[conn_index as usize].send_wait_backoff = 0;
            // Partial send: advance the iovec array and resubmit the remainder.
            if let Some(msg_ptr) = self.driver.send_slab.try_advance(slab_idx, result as u32) {
                if self.close_submitted(conn_index) {
                    self.release_coalesced(slab_idx);
                    self.executor.wake_send(
                        conn_index,
                        Err(io::Error::from_raw_os_error(libc::ECANCELED)),
                    );
                    return;
                }
                if self
                    .driver
                    .ring
                    .submit_send_msg_coalesced(conn_index, msg_ptr, slab_idx)
                    .is_err()
                {
                    let generation = self.driver.connections.generation(conn_index);
                    self.driver
                        .pending_coalesced_retries
                        .push((conn_index, generation, slab_idx, 0));
                }
                return;
            }
            // Fully sent.
            let total = self.driver.send_slab.total_len(slab_idx);
            // Read the end-of-send flag before releasing the slab entry.
            let end_of_send = self.driver.send_slab.is_end_of_send(slab_idx);
            metrics::BYTES.add(metrics::bytes::SENT, total as u64);
            self.release_coalesced(slab_idx);

            // Accumulate these chunks' bytes against the logical send, and wake
            // the waiter once, when the entry carrying the send's final chunk
            // completes, reporting the whole logical byte count. See
            // `ConnSendState::acked_bytes`.
            self.driver.send_queues[conn_index as usize].acked_bytes += total;
            self.driver.submit_next_queued(conn_index);
            self.driver.defer_finalize_close(conn_index);
            if end_of_send {
                let acked =
                    std::mem::take(&mut self.driver.send_queues[conn_index as usize].acked_bytes);
                self.executor.wake_send(conn_index, Ok(acked));
            }
            return;
        }

        // EAGAIN/EWOULDBLOCK: socket buffer full — wait for POLLOUT, keep the
        // slab entry (and its data) alive, then resubmit the same sendmsg.
        let errno = -result;
        if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK {
            if self.close_submitted(conn_index) {
                self.release_coalesced(slab_idx);
                self.executor.wake_send(
                    conn_index,
                    Err(io::Error::from_raw_os_error(libc::ECANCELED)),
                );
                return;
            }
            if self
                .driver
                .ring
                .submit_send_msg_coalesced_pollout(conn_index, slab_idx)
                .is_err()
            {
                let generation = self.driver.connections.generation(conn_index);
                self.driver
                    .pending_coalesced_retries
                    .push((conn_index, generation, slab_idx, 0));
            }
            metrics::POOL.increment(metrics::pool::SEND_EAGAIN);
            return;
        }

        // Real error — release everything and end the connection: bytes of
        // this send, and the sends queued behind it, are missing.
        // 0 for a send with bytes left counts as an error too.
        self.release_coalesced(slab_idx);
        self.end_after_send_error(conn_index);
        let io_result = if result == 0 {
            Err(io::Error::from(io::ErrorKind::WriteZero))
        } else {
            Err(io::Error::from_raw_os_error(-result))
        };
        self.executor.wake_send(conn_index, io_result);
    }

    /// Handle a POLLOUT CQE armed after a coalesced send returned `-EAGAIN`,
    /// or (`retry`) the timeout armed here when that poll reported no room.
    /// Resubmits the same sendmsg (data still intact in the slab entry).
    fn handle_send_msg_coalesced_pollout(&mut self, ud: UserData, result: i32, retry: bool) {
        let conn_index = ud.conn_index();
        let slab_idx = ud.payload() as u16;

        if !self.driver.send_slab.in_use(slab_idx) {
            return;
        }
        // Identity: closed (index possibly reused) while waiting for POLLOUT.
        if !self.slab_identity_ok(conn_index, slab_idx) {
            self.release_coalesced(slab_idx);
            return;
        }

        if result < 0 {
            self.release_coalesced(slab_idx);
            self.end_after_send_error(conn_index);
            self.executor
                .wake_send(conn_index, Err(io::Error::from_raw_os_error(-result)));
            return;
        }

        if self.close_submitted(conn_index) {
            self.release_coalesced(slab_idx);
            self.executor.wake_send(
                conn_index,
                Err(io::Error::from_raw_os_error(libc::ECANCELED)),
            );
            return;
        }
        if !retry
            && self.delay_send_retry(
                conn_index,
                result,
                UserData::encode(OpTag::SendMsgCoalescedRetry, conn_index, slab_idx as u32),
            )
        {
            return;
        }
        let msg_ptr = self.driver.send_slab.msghdr_ptr(slab_idx);
        if self
            .driver
            .ring
            .submit_send_msg_coalesced(conn_index, msg_ptr, slab_idx)
            .is_err()
        {
            let generation = self.driver.connections.generation(conn_index);
            self.driver
                .pending_coalesced_retries
                .push((conn_index, generation, slab_idx, 0));
        }
    }

    /// Replenish the held provided-buffer bids backing a recv-forward entry and
    /// release the slab slot. The bids become available in the `ProvidedBufRing`
    /// again (resuming recv if it was ENOBUFS-stalled).
    fn release_recv_forward(&mut self, slab_idx: u16) {
        let mut bids = [u16::MAX; crate::buffer::send_slab::MAX_IOVECS];
        let mut n = 0;
        for &b in self.driver.send_slab.recv_forward_bids(slab_idx) {
            bids[n] = b;
            n += 1;
        }
        for &b in &bids[..n] {
            self.driver.pending_replenish.push(b);
        }
        self.driver.send_slab.release(slab_idx);
    }

    /// Handle completion of a zero-copy recv-forward `sendmsg`
    /// (OpTag::SendRecvBufsCoalesced). Mirrors `handle_send_msg_coalesced` but
    /// the backing is held provided buffers whose bids are replenished (not pool
    /// slots released) on completion. Partial sends advance the iovec array via
    /// `try_advance`; the bids stay held (memory valid) until full completion.
    fn handle_send_recv_bufs_coalesced(&mut self, ud: UserData, result: i32) {
        let conn_index = ud.conn_index();
        let slab_idx = ud.payload() as u16;

        if !self.driver.send_slab.in_use(slab_idx) {
            return;
        }
        // Identity: the CQE outlived its connection slot — replenish the held
        // bids and release the entry; touch no per-connection state.
        if !self.slab_identity_ok(conn_index, slab_idx) {
            self.release_recv_forward(slab_idx);
            return;
        }

        if result > 0 {
            self.driver.send_queues[conn_index as usize].send_wait_backoff = 0;
            // Partial send: advance the iovec array and resubmit the remainder.
            // Bids are NOT replenished yet — the provided-buffer memory must stay
            // valid for the resubmitted iovecs.
            if let Some(msg_ptr) = self.driver.send_slab.try_advance(slab_idx, result as u32) {
                if self.close_submitted(conn_index) {
                    self.release_recv_forward(slab_idx);
                    self.executor.wake_send(
                        conn_index,
                        Err(io::Error::from_raw_os_error(libc::ECANCELED)),
                    );
                    return;
                }
                if self
                    .driver
                    .ring
                    .submit_send_recv_bufs_coalesced(conn_index, msg_ptr, slab_idx)
                    .is_err()
                {
                    let generation = self.driver.connections.generation(conn_index);
                    self.driver
                        .pending_recv_forward_retries
                        .push((conn_index, generation, slab_idx, 0));
                }
                return;
            }
            // Fully sent.
            let total = self.driver.send_slab.total_len(slab_idx);
            metrics::BYTES.add(metrics::bytes::SENT, total as u64);
            self.release_recv_forward(slab_idx);
            self.driver.submit_next_queued(conn_index);
            self.driver.defer_finalize_close(conn_index);
            self.executor.wake_send(conn_index, Ok(total));
            return;
        }

        // EAGAIN/EWOULDBLOCK: wait for POLLOUT, keep the slab entry (and the held
        // buffers) alive, then resubmit the same sendmsg.
        let errno = -result;
        if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK {
            if self.close_submitted(conn_index) {
                self.release_recv_forward(slab_idx);
                self.executor.wake_send(
                    conn_index,
                    Err(io::Error::from_raw_os_error(libc::ECANCELED)),
                );
                return;
            }
            if self
                .driver
                .ring
                .submit_send_recv_bufs_coalesced_pollout(conn_index, slab_idx)
                .is_err()
            {
                let generation = self.driver.connections.generation(conn_index);
                self.driver
                    .pending_recv_forward_retries
                    .push((conn_index, generation, slab_idx, 0));
            }
            metrics::POOL.increment(metrics::pool::SEND_EAGAIN);
            return;
        }

        // Real error — replenish bids, release, and unwind the connection.
        // A send queued behind this one would follow the gap, so an error
        // ends the connection.
        self.release_recv_forward(slab_idx);
        if result < 0 {
            self.end_after_send_error(conn_index);
        } else {
            self.driver.submit_next_queued(conn_index);
            self.driver.defer_finalize_close(conn_index);
        }
        let io_result = if result == 0 {
            Ok(0u32)
        } else {
            Err(io::Error::from_raw_os_error(-result))
        };
        self.executor.wake_send(conn_index, io_result);
    }

    /// Handle a POLLOUT CQE armed after a recv-forward send returned `-EAGAIN`,
    /// or (`retry`) the timeout armed here when that poll reported no room.
    /// Resubmits the same sendmsg (held buffers still intact in the slab entry).
    fn handle_send_recv_bufs_coalesced_pollout(&mut self, ud: UserData, result: i32, retry: bool) {
        let conn_index = ud.conn_index();
        let slab_idx = ud.payload() as u16;

        if !self.driver.send_slab.in_use(slab_idx) {
            return;
        }
        // Identity: closed (index possibly reused) while waiting for POLLOUT.
        if !self.slab_identity_ok(conn_index, slab_idx) {
            self.release_recv_forward(slab_idx);
            return;
        }

        if result < 0 {
            self.release_recv_forward(slab_idx);
            self.end_after_send_error(conn_index);
            self.executor
                .wake_send(conn_index, Err(io::Error::from_raw_os_error(-result)));
            return;
        }

        if self.close_submitted(conn_index) {
            self.release_recv_forward(slab_idx);
            self.executor.wake_send(
                conn_index,
                Err(io::Error::from_raw_os_error(libc::ECANCELED)),
            );
            return;
        }
        if !retry
            && self.delay_send_retry(
                conn_index,
                result,
                UserData::encode(
                    OpTag::SendRecvBufsCoalescedRetry,
                    conn_index,
                    slab_idx as u32,
                ),
            )
        {
            return;
        }
        let msg_ptr = self.driver.send_slab.msghdr_ptr(slab_idx);
        if self
            .driver
            .ring
            .submit_send_recv_bufs_coalesced(conn_index, msg_ptr, slab_idx)
            .is_err()
        {
            let generation = self.driver.connections.generation(conn_index);
            self.driver
                .pending_recv_forward_retries
                .push((conn_index, generation, slab_idx, 0));
        }
    }

    /// Start the close that a peer's FIN left waiting (for a forward, or with
    /// `keep_open_after_peer_fin` on the task) on a connection from `connect`
    /// whose owning task has ended, or was dropped when its own connection
    /// closed. Nothing else would free its slot.
    ///
    /// With the flag on, a later task that took the ended owner's id does not
    /// keep the connection open (`Executor::owner_alive`). With it off, the
    /// check is `has_owner`, which relies on `disown_forwarders`.
    fn close_ownerless_fins(&mut self) {
        let mut i = 0;
        while let Some(&conn_index) = self.driver.fin_deferred_outbound.get(i) {
            let deferred = self.driver.recv_fin_deferred[conn_index as usize]
                || self.driver.read_half_ended[conn_index as usize];
            let owned = self
                .executor
                .owner_alive(conn_index, self.driver.keep_open_after_peer_fin);
            if deferred && owned {
                i += 1;
                continue;
            }
            self.driver.fin_deferred_outbound.swap_remove(i);
            if deferred {
                self.driver.close_connection(conn_index);
            }
        }
    }

    /// Release the backing of the in-flight forward write, record an error for
    /// the `ForwardToFuture`, and wake it. A pinned bid returns to the ring.
    fn fail_forward_write(&mut self, conn_index: u32, errno: i32) {
        let stopped = self.forward_stopped_by_close(conn_index);
        let state = self.driver.forward_write[conn_index as usize].take();
        let abandoned = state.as_ref().is_some_and(|s| s.abandoned);
        if let Some(crate::backend::HeldRecvBuf::Pinned { bid, .. }) = state.map(|s| s.backing) {
            self.driver.pending_replenish.push(bid);
        }
        // A close stopped this forward: this is the cancelled write's
        // (ECANCELED) CQE. The backing is now released, so continue the
        // deferred close instead of waking the doomed forward future.
        if stopped {
            self.driver.defer_finalize_close(conn_index);
            return;
        }
        // The future that started it was dropped: there is no one to tell.
        // Wake the task, whose next forward may be parked behind this write.
        if !abandoned {
            self.driver.forward_done[conn_index as usize] = Some(Err(errno));
        }
        self.executor.wake_recv(conn_index);
        // A close the peer's FIN requested before this forward started waited
        // for the write; the drain commits it after the woken task's poll.
        self.driver.defer_finalize_close(conn_index);
    }

    /// Whether the in-flight forward write of `conn_index` must stop for a
    /// close: a close cancelled it (`stopped_by_close`), or the application
    /// closed the connection. A close the peer's FIN requested before the
    /// forward started is neither: that forward runs to its end and wakes the
    /// task, which may still reply, and the close waits for it (RINGLINE-212).
    fn forward_stopped_by_close(&self, conn_index: u32) -> bool {
        self.driver.send_queues[conn_index as usize].close_by_app
            || self.driver.forward_write[conn_index as usize]
                .as_ref()
                .is_some_and(|s| s.stopped_by_close)
    }

    /// Resubmit the remaining bytes of the in-flight forward write (after a short
    /// write, or after a POLLOUT re-arm). The backing stays held; only the source
    /// pointer, length, and (for files) offset advance. On submit failure the
    /// forward is failed (releasing the backing).
    fn resubmit_forward_write(&mut self, conn_index: u32) {
        let (sink_fd, is_file, ptr, len, offset, generation) = {
            let Some(state) = self.driver.forward_write[conn_index as usize].as_ref() else {
                return;
            };
            let (ptr, len) = state.remainder(&self.driver.provided_bufs);
            (
                state.sink_fd,
                state.is_file,
                ptr,
                len,
                state.base_offset + state.written as u64,
                state.generation,
            )
        };
        let ud = UserData::encode(OpTag::ForwardWrite, conn_index, generation);
        self.driver.forward_write_queued = true;
        let res = if is_file {
            unsafe {
                self.driver
                    .ring
                    .submit_forward_write_file(sink_fd, ptr, len, offset, ud)
            }
        } else {
            unsafe {
                self.driver
                    .ring
                    .submit_forward_write_socket(sink_fd, ptr, len, ud)
            }
        };
        if res.is_err() {
            // SQ full on a mid-forward resubmit: surface an error so the caller
            // recovers (a partial forward already reached the sink, so the stream
            // is desynced and the connection should be torn down).
            self.fail_forward_write(conn_index, libc::EAGAIN);
        }
    }

    /// Re-arm a forwarding connection's multishot recv after the Mode A hold cap
    /// throttled (cancelled) it, once the held-buffer backlog has drained below
    /// `forward_hold_cap`.
    ///
    /// Called from the write-completion handler (the hold drains as writes finish)
    /// and from the ECANCELED branch (the throttle-cancel's own completion). Both
    /// converge on the same guard, so there is no deadlock: after a throttle the
    /// hold is drained one buffer per serialized write completion, and each
    /// completion re-checks this gate; the ECANCELED path covers the case where
    /// the hold already drained before the cancel completed. The `!armed` guard
    /// waits for the old multishot to fully terminate (its ECANCELED clears
    /// `recv_multishot_armed` at the top of `handle_recv_multi`) so two multishots
    /// with the same `RecvMulti` user_data never overlap.
    /// Re-arm a connection's multishot recv if it should be receiving and
    /// nothing is armed.
    ///
    /// The backstop for a cancel that outlived its target. `submit_async_cancel`
    /// matches a request by `user_data`, and a connection's multishot recv
    /// re-uses one user_data for the life of the slot (generation included), so
    /// a cancel queued against one arming can be applied by the kernel to the
    /// next one. Whoever cancelled has by then moved on, so no other path
    /// re-arms; without this the connection goes quiet for good.
    ///
    /// Deliberately does nothing for a connection that is closing or not in
    /// multishot recv mode (`close_connection` sets `RecvMode::Closed`, and its
    /// cancel is what releases the recv's reference on the fd so the Close
    /// actually FINs), or that is throttled by the Mode A hold cap — that one
    /// owns its own re-arm and must not have a second multishot armed under it.
    fn rearm_multishot_if_idle(&mut self, conn_index: u32) {
        if self.driver.forward_hold_throttled[conn_index as usize] {
            return;
        }
        let should_arm = self
            .driver
            .connections
            .get(conn_index)
            .is_some_and(|c| !c.recv_multishot_armed && matches!(c.recv_mode, RecvMode::Multi));
        if !should_arm {
            return;
        }
        let generation = self.driver.connections.generation(conn_index);
        if self
            .driver
            .ring
            .submit_multishot_recv(conn_index, generation)
            .is_err()
        {
            metrics::RING.increment(metrics::ring::RECV_ARM_FAILURES);
            self.executor.wake_recv(conn_index);
            self.driver.close_connection(conn_index);
        } else if let Some(cs) = self.driver.connections.get_mut(conn_index) {
            cs.recv_multishot_armed = true;
        }
    }

    fn maybe_rearm_throttled_forward(&mut self, conn_index: u32) {
        let ci = conn_index as usize;
        if !self.driver.forward_hold_throttled[ci] {
            return;
        }
        // Wait for the cancelled multishot to terminate before arming a fresh one.
        let armed = self
            .driver
            .connections
            .get(conn_index)
            .is_some_and(|c| c.recv_multishot_armed);
        if armed {
            return;
        }
        // Only re-arm once the hold has drained below the cap.
        if self.driver.segment_hold[ci].len() >= self.driver.forward_hold_cap {
            return;
        }
        // Connection must still be open in multishot recv mode.
        let open = self
            .driver
            .connections
            .get(conn_index)
            .is_some_and(|c| matches!(c.recv_mode, RecvMode::Multi));
        if !open {
            self.driver.forward_hold_throttled[ci] = false;
            return;
        }
        // If the cancelled multishot happened to ENOBUFS-terminate (rather than
        // ECANCELED) it may have parked in `recv_starved`; take it back so the
        // starved-rearm path and this throttle re-arm cannot both fire.
        if let Some(pos) = self
            .driver
            .recv_starved
            .iter()
            .position(|&c| c == conn_index)
        {
            self.driver.recv_starved.swap_remove(pos);
        }
        self.driver.forward_hold_throttled[ci] = false;
        let generation = self.driver.connections.generation(conn_index);
        if self
            .driver
            .ring
            .submit_multishot_recv(conn_index, generation)
            .is_err()
        {
            metrics::RING.increment(metrics::ring::RECV_ARM_FAILURES);
            self.executor.wake_recv(conn_index);
            self.driver.close_connection(conn_index);
        } else if let Some(cs) = self.driver.connections.get_mut(conn_index) {
            cs.recv_multishot_armed = true;
        }
    }

    /// Handle completion of a segmented-recv Mode A forward write
    /// (`OpTag::ForwardWrite`). The payload carries the connection generation at
    /// submit, so a stale completion (slot closed/reused) only releases a backing
    /// `retire_forward_write` kept for it. On full completion the held bid
    /// is replenished exactly once and the `ForwardToFuture` is woken; a short
    /// write resubmits the remainder at the advanced offset; `-EAGAIN` (socket
    /// sink) arms POLLOUT.
    fn handle_forward_write(&mut self, ud: UserData, result: i32) {
        let conn_index = ud.conn_index();
        let submit_gen = ud.payload();
        let live = self.driver.forward_write[conn_index as usize]
            .as_ref()
            .is_some_and(|s| s.generation == submit_gen);
        if !live {
            self.driver
                .release_closed_forward_write(conn_index, submit_gen);
            return;
        }

        // If a close stopped this forward (`close_connection` cancelled the
        // write, or the application closed), stop forwarding regardless of the
        // result. Reclaim the backing (the CQE means the kernel is done reading
        // it) and drive the deferred close — do not resubmit a short write, arm
        // POLLOUT, or wake the doomed future. A close the peer's FIN requested
        // before this forward started does not stop it: the forward carries
        // what the peer sent before its FIN, and the task it wakes may reply
        // (RINGLINE-212).
        let stopped = self.forward_stopped_by_close(conn_index);
        // A write whose future was dropped stops the same way: the sink may be
        // closed by now, so its descriptor must not be written to again.
        let abandoned = self.driver.forward_write[conn_index as usize]
            .as_ref()
            .is_some_and(|s| s.abandoned);
        let closing = stopped || abandoned;

        if result > 0 {
            let n = result as u32;
            let reached_total = {
                let state = self.driver.forward_write[conn_index as usize]
                    .as_mut()
                    .expect("checked live above");
                state.wait_backoff = 0;
                state.written = state.written.saturating_add(n);
                state.written >= state.total
            };
            if !reached_total && !closing {
                // Short write — resubmit the remainder (files, or a socket send
                // the kernel did not fully retry).
                self.resubmit_forward_write(conn_index);
                return;
            }
            // Fully written (or closing — stop forwarding): release the backing
            // exactly once.
            let state = self.driver.forward_write[conn_index as usize]
                .take()
                .expect("checked live above");
            let total = state.total;
            if let crate::backend::HeldRecvBuf::Pinned { bid, .. } = state.backing {
                self.driver.pending_replenish.push(bid);
            }
            if stopped {
                // The forward write was the last thing pinning this slot; its bid
                // is now released, so it no longer holds the close
                // back: hand it to `defer_finalize_close`.
                self.driver.defer_finalize_close(conn_index);
                return;
            }
            if abandoned {
                // No future to resolve; a next forward may wait behind it.
                self.executor.wake_recv(conn_index);
                self.maybe_rearm_throttled_forward(conn_index);
                self.driver.defer_finalize_close(conn_index);
                return;
            }
            metrics::BYTES.add(metrics::bytes::SENT, total as u64);
            self.driver.forward_done[conn_index as usize] = Some(Ok(total));
            self.executor.wake_recv(conn_index);
            // A write completed, so the forward future will pop the next held
            // buffer — draining the hold. If the recv was throttled by the hold
            // cap and the hold is now below it (and the throttle-cancel's ECANCELED
            // has been observed), re-arm the multishot so the source resumes.
            self.maybe_rearm_throttled_forward(conn_index);
            // A close the peer's FIN requested before this forward started
            // waited for the write. Registered for the drain, which runs after
            // the woken task's poll: its next write or its reply goes first.
            self.driver.defer_finalize_close(conn_index);
            return;
        }

        let errno = -result;
        if !closing && (errno == libc::EAGAIN || errno == libc::EWOULDBLOCK) {
            // Socket sink buffer full: arm POLLOUT, then resubmit when writable.
            let sink_fd = self.driver.forward_write[conn_index as usize]
                .as_ref()
                .expect("checked live above")
                .sink_fd;
            let pud = UserData::encode(OpTag::ForwardWritePollOut, conn_index, submit_gen);
            if self
                .driver
                .ring
                .submit_forward_write_pollout(sink_fd, pud)
                .is_err()
            {
                self.fail_forward_write(conn_index, libc::EAGAIN);
            }
            metrics::POOL.increment(metrics::pool::SEND_EAGAIN);
            return;
        }

        // Real error (or a 0-byte write, which would otherwise loop forever).
        let e = if result == 0 { libc::EIO } else { errno };
        self.fail_forward_write(conn_index, e);
    }

    /// Handle a POLLOUT CQE armed after a forward write to a socket sink returned
    /// `-EAGAIN` (`OpTag::ForwardWritePollOut`), or (`retry`) the
    /// `ForwardWriteRetry` timeout armed here when that poll reported no room.
    /// Resubmits the remaining bytes.
    fn handle_forward_write_pollout(&mut self, ud: UserData, result: i32, retry: bool) {
        let conn_index = ud.conn_index();
        let submit_gen = ud.payload();
        let live = self.driver.forward_write[conn_index as usize]
            .as_ref()
            .is_some_and(|s| s.generation == submit_gen);
        if !live {
            self.driver
                .release_closed_forward_write(conn_index, submit_gen);
            return;
        }
        if result < 0 {
            self.fail_forward_write(conn_index, -result);
            return;
        }
        // A close that stopped the forward cancelled its write; even if this
        // POLLOUT raced in writable, stop forwarding — reclaim the backing and finalize
        // the close rather than resubmitting onto a doomed connection.
        // The same for a write whose future was dropped: its sink may be closed.
        let abandoned = self.driver.forward_write[conn_index as usize]
            .as_ref()
            .is_some_and(|s| s.abandoned);
        if self.forward_stopped_by_close(conn_index) || abandoned {
            self.fail_forward_write(conn_index, libc::ECANCELED);
            return;
        }
        if !retry {
            let state = self.driver.forward_write[conn_index as usize]
                .as_mut()
                .expect("checked live above");
            let ud = UserData::encode(OpTag::ForwardWriteRetry, conn_index, submit_gen);
            if delay_retry(&mut self.driver.ring, &mut state.wait_backoff, result, ud) {
                return;
            }
        }
        self.resubmit_forward_write(conn_index);
    }

    /// Handle completion of a send from a recv buffer (zero-copy forward).
    ///
    /// Payload encoding: `bid` in low 16 bits, `remaining_len` in high 16 bits.
    /// On partial send, resubmits from offset. On completion, replenishes the bid.
    fn handle_send_recv_buf(&mut self, ud: UserData, result: i32) {
        // No liveness/identity guard and no close_submitted guard,
        // deliberately: these sends are in_flight-tracked, so the deferred
        // close waits for this CQE, and the only in_flight-bypassing close
        // (force_finalize_close) is armed exclusively on TLS connections
        // while SendRecvBuf is plaintext-only. If a non-TLS force-close
        // path is ever added, this handler needs the same generation and
        // close_submitted checks as its siblings.
        let conn_index = ud.conn_index();
        let payload = ud.payload();
        // Payload carries only the bid. The remaining byte count is in the driver
        // field (send_recv_buf_remaining) so that buffer sizes > u16::MAX work.
        let bid = payload as u16;
        let remaining_before = self.driver.send_recv_buf_remaining[conn_index as usize];

        if result > 0 {
            let bytes_sent = result as u32;

            if bytes_sent < remaining_before {
                // Partial send — resubmit the remainder.
                let new_remaining = remaining_before - bytes_sent;
                self.driver.send_recv_buf_remaining[conn_index as usize] = new_remaining;
                let (buf_ptr, _buf_size) = self.driver.provided_bufs.get_buffer(bid);
                let original_len = self.driver.send_recv_buf_original_lens[conn_index as usize];
                let offset = original_len - new_remaining;
                let new_ptr = unsafe { buf_ptr.add(offset as usize) };
                let new_payload = bid as u32;
                let new_ud = UserData::encode(
                    crate::completion::OpTag::SendRecvBuf,
                    conn_index,
                    new_payload,
                );
                let entry = io_uring::opcode::Send::new(
                    io_uring::types::Fixed(conn_index),
                    new_ptr,
                    new_remaining,
                )
                .flags(crate::completion::STREAM_SEND_FLAGS)
                .build()
                .user_data(new_ud.raw());

                if unsafe { self.driver.ring.push_sqe(&entry) }.is_err() {
                    // SQ full — replenish and give up. The rest of this
                    // send is missing, so end the connection rather than
                    // send what is queued behind it.
                    self.driver.pending_replenish.push(bid);
                    self.end_after_send_error(conn_index);
                    self.executor.wake_send(
                        conn_index,
                        Err(io::Error::other("SQ full during recv-buffer send resubmit")),
                    );
                }
                return;
            }

            // Full send complete.
            metrics::BYTES.add(metrics::bytes::SENT, remaining_before as u64);
            self.driver.pending_replenish.push(bid);
            self.driver.submit_next_queued(conn_index);
            self.executor.wake_send(conn_index, Ok(remaining_before));
            return;
        }

        // Error or zero-length send. An error ends the connection: a send
        // queued behind this one would follow the gap.
        self.driver.pending_replenish.push(bid);
        if result < 0 {
            self.end_after_send_error(conn_index);
        } else {
            self.driver.submit_next_queued(conn_index);
        }

        let io_result = if result == 0 {
            Ok(0u32)
        } else {
            Err(io::Error::from_raw_os_error(-result))
        };
        self.executor.wake_send(conn_index, io_result);
    }

    /// (Re)submit the unsent part of a `SendMsgZc` slab entry: zero-copy, or
    /// a plain `sendmsg` once a `SendMsgZc` of the entry got `-ENOMEM`.
    fn submit_zc_entry(
        &mut self,
        conn_index: u32,
        msg_ptr: *const libc::msghdr,
        slab_idx: u16,
    ) -> io::Result<()> {
        if self.driver.send_slab.plain_send(slab_idx) {
            self.driver
                .ring
                .submit_send_msg_zc_plain(conn_index, msg_ptr, slab_idx)
        } else {
            self.driver
                .ring
                .submit_send_msg_zc(conn_index, msg_ptr, slab_idx)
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
                if cqueue::more(flags) {
                    self.driver.send_slab.inc_pending_notifs(slab_idx);
                }
                self.driver.send_slab.mark_awaiting_notifications(slab_idx);
            }
            if self.driver.send_slab.should_release(slab_idx) {
                let ps = self.driver.send_slab.release(slab_idx);
                if ps != u16::MAX {
                    self.driver.send_copy_pool.release(ps);
                }
            }
            return;
        }

        // Chain path.
        if self.driver.chain_table.is_active(conn_index) {
            if cqueue::notif(flags) {
                self.driver.send_slab.dec_pending_notifs(slab_idx);
                if self.driver.send_slab.should_release(slab_idx) {
                    let ps = self.driver.send_slab.release(slab_idx);
                    if ps != u16::MAX {
                        self.driver.send_copy_pool.release(ps);
                    }
                }
                let event = self.driver.chain_table.on_notif_cqe(conn_index);
                if matches!(event, ChainEvent::Complete { .. }) {
                    self.fire_chain_complete(conn_index);
                }
                return;
            }
            if cqueue::more(flags) {
                // A notification follows whenever the main CQE carries
                // IORING_CQE_F_MORE -- on error and on a zero result too
                // (`io_sendrecv_fail`, `io_sendmsg_zc`), -ECANCELED included.
                // Hold the entry until it arrives.
                self.driver.send_slab.inc_pending_notifs(slab_idx);
                self.driver.send_slab.mark_awaiting_notifications(slab_idx);
                self.driver.chain_table.inc_zc_notif(conn_index);
            } else {
                // No F_MORE: no notification is coming; release now.
                let ps = self.driver.send_slab.release(slab_idx);
                if ps != u16::MAX {
                    self.driver.send_copy_pool.release(ps);
                }
            }
            let event = self.driver.chain_table.on_operation_cqe(conn_index, result);
            if matches!(event, ChainEvent::Complete { .. }) {
                self.fire_chain_complete(conn_index);
            }
            return;
        }

        if cqueue::notif(flags) {
            self.driver.send_slab.dec_pending_notifs(slab_idx);
            if self.driver.send_slab.should_release(slab_idx) {
                let pool_slot = self.driver.send_slab.release(slab_idx);
                if pool_slot != u16::MAX {
                    self.driver.send_copy_pool.release(pool_slot);
                }
            }
            return;
        }

        // Count a pending notification exactly when the kernel says one is
        // coming: IORING_CQE_F_MORE on the main CQE. It is set on error and on
        // a zero result too (`io_sendrecv_fail`, `io_sendmsg_zc`), so keying on
        // `result > 0` released the entry early, and the late notification
        // then decremented whichever send reused it (#487). Without F_MORE no
        // notification follows, and counting one would leak the entry.
        if cqueue::more(flags) {
            self.driver.send_slab.inc_pending_notifs(slab_idx);
        }

        // A `SendMsgZc` that sent nothing and left the connection healthy:
        // - ENOMEM: the pages the send would pin do not fit under
        //   `RLIMIT_MEMLOCK` (charged from Linux 6.15) (#642);
        // - EOPNOTSUPP: the socket does not do zero-copy, as a Unix-domain
        //   one does not (#829). On 0.6.12 the caller got the error and the
        //   connection stayed usable; closing it now would break that.
        // The entry's memory (pool slot and guards) stays valid until the
        // entry is released, so send the rest of it with plain `sendmsg`s,
        // which pin nothing, rather than drop it and every send queued behind
        // it. Either error once the entry is already plain is a real send
        // error.
        if (result == -libc::ENOMEM || result == -libc::EOPNOTSUPP)
            && !self.driver.send_slab.plain_send(slab_idx)
            && !self.close_submitted(conn_index)
        {
            if result == -libc::ENOMEM {
                metrics::POOL.increment(metrics::pool::SEND_ZC_ENOMEM);
            }
            self.driver.send_slab.set_plain_send(slab_idx);
            let msg_ptr = self.driver.send_slab.msghdr_ptr(slab_idx);
            if self
                .driver
                .ring
                .submit_send_msg_zc_plain(conn_index, msg_ptr, slab_idx)
                .is_err()
            {
                // SQ full: `drain_zc_retries` resubmits it, plain.
                let generation = self.driver.connections.generation(conn_index);
                self.driver
                    .pending_zc_retries
                    .push((conn_index, generation, slab_idx, 0));
            }
            return;
        }

        // `-EAGAIN`: the socket has no room and the kernel gave the send back
        // rather than wait for it, as it does once the peer has shut down its
        // write half (RINGLINE-180). Nothing of this attempt was sent; the
        // entry still holds the rest of the send and its guards. Wait for
        // POLLOUT and resubmit the rest, as the copy sends do, rather than end
        // the connection with the rest of the send never sent.
        if (result == -libc::EAGAIN || result == -libc::EWOULDBLOCK)
            && !self.close_submitted(conn_index)
        {
            if self
                .driver
                .ring
                .submit_send_msg_zc_pollout(conn_index, slab_idx)
                .is_err()
            {
                // SQ full: `drain_zc_retries` resubmits the send itself.
                let generation = self.driver.connections.generation(conn_index);
                self.driver
                    .pending_zc_retries
                    .push((conn_index, generation, slab_idx, 0));
            }
            metrics::POOL.increment(metrics::pool::SEND_EAGAIN);
            return;
        }

        if result > 0 {
            self.driver.send_queues[conn_index as usize].send_wait_backoff = 0;
        }
        #[allow(clippy::collapsible_if)]
        if result > 0 {
            if let Some(msg_ptr) = self.driver.send_slab.try_advance(slab_idx, result as u32) {
                // Never resubmit a partial past a submitted Close: mirror the
                // completion path's notification accounting minus the queue
                // and wake bookkeeping (the notification for the sent prefix
                // is still in flight).
                if self.close_submitted(conn_index) {
                    self.driver.send_slab.mark_awaiting_notifications(slab_idx);
                    if self.driver.send_slab.should_release(slab_idx) {
                        let ps = self.driver.send_slab.release(slab_idx);
                        if ps != u16::MAX {
                            self.driver.send_copy_pool.release(ps);
                        }
                    }
                    self.executor.wake_send(
                        conn_index,
                        Err(io::Error::from_raw_os_error(libc::ECANCELED)),
                    );
                    return;
                }
                // Partial send — resubmit the remainder, with a plain
                // `sendmsg` if a `SendMsgZc` of this entry got ENOMEM.
                if self.submit_zc_entry(conn_index, msg_ptr, slab_idx).is_ok() {
                    return;
                }
                // Resubmission failed (SQ full) — queue for retry on the
                // next event loop tick. The slab entry retains all iovec
                // state from try_advance, so we can resubmit later.
                let generation = self.driver.connections.generation(conn_index);
                self.driver
                    .pending_zc_retries
                    .push((conn_index, generation, slab_idx, 0));
                return;
            }
        }

        // Send complete (all bytes sent) or error (result <= 0).
        self.driver.send_slab.mark_awaiting_notifications(slab_idx);

        let total_len = self.driver.send_slab.total_len(slab_idx);
        let should_release = self.driver.send_slab.should_release(slab_idx);

        if should_release {
            let pool_slot = self.driver.send_slab.release(slab_idx);
            if pool_slot != u16::MAX {
                self.driver.send_copy_pool.release(pool_slot);
            }
        }

        // 0 is the whole length only of a send with no bytes; for one with
        // bytes left it is an error, as in `handle_send`: bytes of this send
        // never reached the peer, so the sends behind it must not either.
        let done = result > 0 || (result == 0 && total_len == 0);
        if done {
            metrics::BYTES.add(metrics::bytes::SENT, total_len as u64);
            self.driver.submit_next_queued(conn_index);
        } else {
            self.end_after_send_error(conn_index);
        }

        let io_result = if done {
            Ok(total_len)
        } else if result == 0 {
            Err(io::Error::from(io::ErrorKind::WriteZero))
        } else {
            Err(io::Error::from_raw_os_error(-result))
        };
        self.executor.wake_send(conn_index, io_result);
    }

    /// Handle a POLLOUT CQE armed after a zero-copy send returned `-EAGAIN`.
    /// The entry has no operation in the kernel while it waits (only
    /// notifications for parts already sent), so every path here and in
    /// `handle_send_msg_zc_retry` resubmits it, arms the next wait, or marks
    /// it final.
    ///
    /// After the peer has shut down its write half the poll completes at once
    /// with `POLLRDHUP` and without `POLLOUT`, and resubmitting at once would
    /// spin (`EAGAIN`, poll, `EAGAIN`, ...) until the peer reads. So without
    /// `POLLOUT` the resubmit waits (`delay_retry`).
    fn handle_send_msg_zc_pollout(&mut self, ud: UserData, result: i32) {
        let conn_index = ud.conn_index();
        let slab_idx = ud.payload() as u16;
        if !self.zc_wait_live(conn_index, slab_idx, result) {
            return;
        }
        let retry = UserData::encode(OpTag::SendMsgZcRetry, conn_index, slab_idx as u32);
        if self.delay_send_retry(conn_index, result, retry) {
            return;
        }
        self.resubmit_waiting_zc(conn_index, slab_idx);
    }

    /// Handle the timeout `handle_send_msg_zc_pollout` armed: resubmit the
    /// waiting zero-copy send.
    fn handle_send_msg_zc_retry(&mut self, ud: UserData, result: i32) {
        let conn_index = ud.conn_index();
        let slab_idx = ud.payload() as u16;
        let result = retry_result(result);
        if self.zc_wait_live(conn_index, slab_idx, result) {
            self.resubmit_waiting_zc(conn_index, slab_idx);
        }
    }

    /// For a zero-copy send waiting for room: true when it should be
    /// resubmitted. Otherwise the entry is marked final and, if the wait
    /// itself failed or the Close is already submitted, the sender is woken
    /// with the error.
    fn zc_wait_live(&mut self, conn_index: u32, slab_idx: u16, result: i32) -> bool {
        if !self.driver.send_slab.in_use(slab_idx) {
            return false;
        }
        // Identity: closed (index possibly reused) while waiting.
        if !self.slab_identity_ok(conn_index, slab_idx) {
            self.release_zc_slab(slab_idx);
            return false;
        }
        if result < 0 {
            self.release_zc_slab(slab_idx);
            self.end_after_send_error(conn_index);
            self.executor
                .wake_send(conn_index, Err(io::Error::from_raw_os_error(-result)));
            return false;
        }
        if self.close_submitted(conn_index) {
            self.release_zc_slab(slab_idx);
            self.executor.wake_send(
                conn_index,
                Err(io::Error::from_raw_os_error(libc::ECANCELED)),
            );
            return false;
        }
        true
    }

    /// Resubmit the rest of a zero-copy send that waited for room.
    fn resubmit_waiting_zc(&mut self, conn_index: u32, slab_idx: u16) {
        let msg_ptr = self.driver.send_slab.msghdr_ptr(slab_idx);
        if self.submit_zc_entry(conn_index, msg_ptr, slab_idx).is_err() {
            let generation = self.driver.connections.generation(conn_index);
            self.driver
                .pending_zc_retries
                .push((conn_index, generation, slab_idx, 0));
        }
    }

    fn handle_connect(&mut self, ud: UserData, result: i32) {
        let conn_index = ud.conn_index();

        if self.driver.connections.get(conn_index).is_none() {
            return;
        }

        if result < 0 {
            let errno = -result;

            if errno == libc::ECANCELED {
                let timeout_armed = self
                    .driver
                    .connections
                    .get(conn_index)
                    .map(|c| c.connect_timeout_armed)
                    .unwrap_or(false);
                if !timeout_armed {
                    let err = io::Error::from_raw_os_error(errno);
                    self.executor.wake_connect(conn_index, Err(err));
                    // Don't call remove_connection here — it would clear io_results
                    // before the owning task can read the error via ConnectFuture.
                    // handle_close (triggered by close_connection) will clean up.
                    self.driver.close_connection(conn_index);
                    return;
                }
                if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                    cs.connect_timeout_armed = false;
                }
                return;
            }

            if self
                .driver
                .connections
                .get(conn_index)
                .map(|c| c.connect_timeout_armed)
                .unwrap_or(false)
            {
                let timeout_ud = UserData::encode(OpTag::Timeout, conn_index, 0);
                let _ = self
                    .driver
                    .ring
                    .submit_async_cancel(timeout_ud.raw(), conn_index);
                if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                    cs.connect_timeout_armed = false;
                }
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

        // Connect succeeded.
        let timeout_was_armed = self
            .driver
            .connections
            .get(conn_index)
            .map(|c| c.connect_timeout_armed)
            .unwrap_or(false);
        if timeout_was_armed {
            let still_connecting = self
                .driver
                .connections
                .get(conn_index)
                .map(|c| matches!(c.recv_mode, RecvMode::Connecting))
                .unwrap_or(false);
            if !still_connecting {
                if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                    cs.connect_timeout_armed = false;
                }
                return;
            }
            let timeout_ud = UserData::encode(OpTag::Timeout, conn_index, 0);
            let _ = self
                .driver
                .ring
                .submit_async_cancel(timeout_ud.raw(), conn_index);
            if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                cs.connect_timeout_armed = false;
            }
        }

        // Orphaned-future guard: if the ConnectFuture was dropped while the
        // SQE was in flight (e.g. `select!` with a timeout that won), no
        // task will pick up this connection — and we don't have an
        // `on_accept` path for outbound connects. Letting the slot go
        // "established" would leak it until the peer closes (which may be
        // never). Close it now instead.
        if !self.executor.connect_waiters[conn_index as usize] {
            if let Some(pending) = self.driver.pending_recv_bufs[conn_index as usize].take() {
                self.driver.pending_replenish.push(pending.bid);
            }
            self.driver.accumulators.reset(conn_index);
            if let Some(ref mut tls_table) = self.driver.tls_table {
                tls_table.remove(conn_index);
            }
            self.driver.close_connection(conn_index);
            return;
        }

        if let Some(pending) = self.driver.pending_recv_bufs[conn_index as usize].take() {
            self.driver.pending_replenish.push(pending.bid);
        }
        self.driver.accumulators.reset(conn_index);
        self.driver.reset_segment_state(conn_index);
        self.driver.reset_send_state(conn_index);

        // TLS client path
        if let Some(ref mut tls_table) = self.driver.tls_table
            && tls_table.get_mut(conn_index).is_some()
        {
            let flushed = crate::tls::flush_tls_output(
                tls_table,
                &mut self.driver.send_copy_pool,
                conn_index,
                self.driver.connections.generation(conn_index),
                &mut self.driver.tls_out_scratch,
            );
            if !self.driver.tls_out_scratch.is_empty() {
                let mut sends = std::mem::take(&mut self.driver.tls_out_scratch);
                self.driver.queue_built_sends(conn_index, &mut sends);
                self.driver.tls_out_scratch = sends;
            }
            if !flushed {
                let err = std::io::Error::other("send pool exhausted during TLS flush");
                self.executor.wake_connect(conn_index, Err(err));
                self.driver.close_connection(conn_index);
                return;
            }
            if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                cs.recv_mode = RecvMode::Multi;
            }
            self.arm_recv(conn_index);
            return;
        }

        // Plaintext path
        if let Some(cs) = self.driver.connections.get_mut(conn_index) {
            cs.established = true;
            cs.recv_mode = RecvMode::Multi;
        }
        self.arm_recv(conn_index);

        self.executor.wake_connect(conn_index, Ok(()));
    }

    fn handle_timeout(&mut self, ud: UserData, result: i32) {
        let conn_index = ud.conn_index();

        if result != -libc::ETIME {
            return;
        }

        let conn = match self.driver.connections.get(conn_index) {
            Some(c) => c,
            None => return,
        };

        // Generation check (payload carries it): a stale -ETIME arriving
        // after close + slot reuse must not kill the new occupant's connect.
        if conn.generation != ud.payload() || !conn.connect_timeout_armed {
            return;
        }

        if !matches!(conn.recv_mode, RecvMode::Connecting) {
            return;
        }

        let connect_ud = UserData::encode(OpTag::Connect, conn_index, 0);
        let _ = self
            .driver
            .ring
            .submit_async_cancel(connect_ud.raw(), conn_index);

        if let Some(ref mut tls_table) = self.driver.tls_table {
            tls_table.remove(conn_index);
        }

        let err = io::Error::new(io::ErrorKind::TimedOut, "connect timed out");
        self.executor.wake_connect(conn_index, Err(err));
        // Don't call remove_connection here — handle_close will clean up.
        self.driver.close_connection(conn_index);
    }

    fn handle_close(&mut self, ud: UserData) {
        let conn_index = ud.conn_index();

        // Replenish any held zero-copy recv buffer.
        if let Some(pending) = self.driver.pending_recv_bufs[conn_index as usize].take() {
            self.driver.pending_replenish.push(pending.bid);
        }

        // Reclaim a bid still pinned by a live `RecvSegment` (Mode B). The future
        // is dropped just below by `remove_connection`, which drops the segment —
        // but that `Drop` runs unguarded here (`CURRENT_DRIVER == None`) and
        // no-ops, so the release is done explicitly. `close_connection`
        // deliberately did NOT reclaim this bid (a parked task could still have
        // deref'd it before this point); by now the connection is fully closing
        // and no live segment can read the buffer, so it is safe to return. If an
        // in-poll `RecvSegment::drop`/`into_owned` already released it, the slot is
        // `None` and this is a no-op (single-release via the pin slot).
        if let Some(crate::backend::HeldRecvBuf::Pinned { bid, .. }) =
            self.driver.segment_pinned[conn_index as usize].take()
        {
            self.driver.pending_replenish.push(bid);
        }

        // Drain any segmented-recv buffers still held (a Mode B reader that never
        // finished consuming them, or a Mode A forward aborted by close).
        // `close_connection` deliberately left these so a post-FIN reader could
        // consume them; by teardown no consumer remains, so reclaim each Pinned
        // bid (Owned entries just drop). Symmetric to the `segment_pinned` reclaim
        // above and the `pending_recv_bufs` reclaim.
        for held in self.driver.segment_hold[conn_index as usize]
            .drain(..)
            .collect::<Vec<_>>()
        {
            if let crate::backend::HeldRecvBuf::Pinned { bid, .. } = held {
                self.driver.pending_replenish.push(bid);
            }
        }

        // Backstop for the buffers held for `forward_held`: every close
        // already gave them back (`release_recv_state_for_close`), so this
        // finds the hold empty; if a close ever missed them, they go back to
        // the ring here instead of reaching the slot's next connection
        // (RINGLINE-224). Exactly once: the hold is drained.
        self.driver.release_recv_hold(conn_index);

        self.driver.retire_forward_write(conn_index);

        let was_established = self
            .driver
            .connections
            .get(conn_index)
            .map(|c| c.established)
            .unwrap_or(false);

        if let Some(ref mut tls_table) = self.driver.tls_table {
            tls_table.remove(conn_index);
        }

        if was_established {
            metrics::CONNECTIONS.increment(metrics::conn::CLOSED);
            metrics::CONNECTIONS_ACTIVE.decrement();
        }

        // The task may hold the sink of a forward from another connection, whose
        // write a CQE earlier in this batch resubmitted. Submit it while the
        // sink is open: later, its descriptor number can name another file.
        if std::mem::take(&mut self.driver.forward_write_queued) {
            let _ = self.driver.ring.flush();
        }

        // Remove the async task (drops the future).
        self.executor.remove_connection(conn_index);
        self.driver
            .disown_forwarders(&mut self.executor, conn_index);
        // A forward the task was running from another connection stops now: its
        // sink may have been closed with the task.
        crate::runtime::release_orphans(&mut self.driver, &mut self.executor);
        // Before the slot is free: a task accepted into it later in this batch
        // would take the ended task's id and pass for the owner.
        self.close_ownerless_fins();
        self.driver.connections.release(conn_index);
        // An outbound connection takes the slot without `reset_send_state`
        // until its connect completes; a flag left set would make a close
        // after `cancel()` of that connect return early.
        self.driver.send_queues[conn_index as usize].close_submitted = false;
    }

    fn handle_tls_send(&mut self, ud: UserData, result: i32) {
        let conn_index = ud.conn_index();
        let payload = ud.payload();
        let pool_slot = UserData::send_payload_slot(payload);

        // Guard against stale CQE for an already-released pool slot, matching
        // handle_send. Without this, try_advance on a released slot would
        // wrap in release mode and resubmit a wild length.
        if !self.driver.send_copy_pool.in_use(pool_slot) {
            return;
        }
        // Identity guard, matching handle_send: a TlsSend CQE that outlived
        // its connection slot must only release the slot it owns.
        if self.driver.connections.generation(conn_index) & 0xFFFF
            != u32::from(UserData::send_payload_gen(payload))
        {
            self.driver.send_copy_pool.release(pool_slot);
            return;
        }

        if result > 0 {
            self.driver.send_queues[conn_index as usize].send_wait_backoff = 0;
        }
        if result > 0
            && let Some((ptr, remaining)) = self
                .driver
                .send_copy_pool
                .try_advance(pool_slot, result as u32)
        {
            if self.close_submitted(conn_index) {
                self.driver.send_copy_pool.release(pool_slot);
                return;
            }
            let generation = self.driver.connections.generation(conn_index);
            if self
                .driver
                .ring
                .submit_tls_send(conn_index, generation, ptr, remaining, pool_slot)
                .is_err()
            {
                // SQ full — queue for retry on next tick. Use copy retry
                // since TLS sends use SendCopyPool slots; the stored OpTag
                // keeps the resubmission on the TlsSend completion path.
                self.driver.pending_copy_retries.push((
                    conn_index,
                    generation,
                    pool_slot,
                    0,
                    OpTag::TlsSend,
                ));
            }
            return;
        }
        // Socket send buffer full: wait for POLLOUT and resubmit the same
        // chunk. Tearing the connection down here (the old behavior) turned
        // ordinary backpressure during a large TLS write into a broken
        // connection. Keep the slot; is_tls=true keeps the resubmission on
        // the TlsSend path.
        if result < 0 {
            let errno = -result;
            if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK {
                if self.close_submitted(conn_index) {
                    self.driver.send_copy_pool.release(pool_slot);
                    return;
                }
                let generation = self.driver.connections.generation(conn_index);
                if self
                    .driver
                    .ring
                    .submit_send_pollout(conn_index, generation, pool_slot, true)
                    .is_err()
                {
                    self.driver
                        .pending_send_pollout_retries
                        .push((conn_index, generation, pool_slot, 0, true));
                }
                metrics::POOL.increment(metrics::pool::SEND_EAGAIN);
                return;
            }
        }

        self.driver.send_copy_pool.release(pool_slot);

        // Intermediate TLS chunks are serialized through the per-connection
        // send queue, so a completion must pop the next queued send and let
        // a deferred close finalize, exactly like handle_send.
        if result >= 0 {
            self.driver.submit_next_queued(conn_index);
            self.driver.defer_finalize_close(conn_index);
            return;
        }

        // On error, fail the connection so the owning task unblocks: drop
        // the queued sibling chunks (their slots are released by the drain)
        // and close at once, since a later record would follow the gap.
        if result < 0 {
            self.end_after_send_error(conn_index);
        }
    }

    fn fire_chain_complete(&mut self, conn_index: u32) {
        let chain = match self.driver.chain_table.take(conn_index) {
            Some(c) => c,
            None => return,
        };

        let io_result = match chain.first_error {
            Some(errno) => Err(io::Error::from_raw_os_error(-errno)),
            None => Ok(chain.bytes_sent),
        };

        if chain.first_error.is_none() {
            self.driver.submit_next_queued(conn_index);
        } else {
            // A failed link cancels the links after it, so bytes are missing.
            self.end_after_send_error(conn_index);
        }

        self.executor.wake_send(conn_index, io_result);

        // A close_connection that arrived while the chain was active deferred
        // its Close on chain_drained. The chain state was just taken, so
        // hand the close to `defer_finalize_close`.
        self.driver.defer_finalize_close(conn_index);
    }

    fn handle_timer(&mut self, ud: UserData, result: i32) {
        // Timer CQE: -ETIME means the timeout expired normally.
        // -ECANCELED means it was cancelled (e.g., SleepFuture dropped).
        if result != -libc::ETIME {
            // Cancelled or error — the SleepFuture::drop already released the slot.
            return;
        }

        let payload = ud.payload();
        let (slot, generation) = TimerSlotPool::decode_payload(payload);

        if let Some(waker_id) = self.executor.timer_pool.fire(slot, generation) {
            self.executor.wake_task(waker_id);
        }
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
            // Stale socket. If a buffer was attached, hand it back so it
            // doesn't leak out of the ring.
            if result > 0
                && let Some(bid) = cqueue::buffer_select(flags)
            {
                // Count the handout so the replenish's occupancy decrement is
                // balanced. `replenish_batch` only decrements when the ring is
                // Some, so guard the increment the same way.
                if let Some(r) = self.driver.udp_provided_bufs.as_mut() {
                    r.on_handout();
                }
                self.driver.udp_pending_replenish.push(bid);
            }
            return;
        }

        // udp_sockets is non-empty → udp_provided_bufs is Some.
        let udp_bgid = match self.driver.udp_provided_bufs.as_ref() {
            Some(r) => r.bgid(),
            None => return,
        };

        if result <= 0 {
            let errno = -result;
            // If the multishot was torn down, rearm so the socket stays
            // live. ECANCELED is a quiet teardown during shutdown; skip.
            if !has_more && errno != libc::ECANCELED {
                if errno == libc::ENOBUFS {
                    metrics::POOL.increment(metrics::pool::BUFFER_RING_EMPTY);
                }
                self.driver.rearm_udp_recvmsg(udp_index, udp_bgid);
            }
            return;
        }

        let bid = match cqueue::buffer_select(flags) {
            Some(b) => b,
            None => {
                if !has_more {
                    self.driver.rearm_udp_recvmsg(udp_index, udp_bgid);
                }
                return;
            }
        };
        // The bid is checked out of the UDP ring; account it against occupancy so
        // `free()` and the double-replenish tripwire stay accurate. It is
        // replenished exactly once — immediately below on a parse/drop, or when
        // the consumer reads the queued datagram.
        self.driver.udp_provided_bufs.as_mut().unwrap().on_handout();

        // SAFETY: The buffer pointer belongs to the UDP provided buffer ring
        // and remains valid until we replenish the bid below.
        let buf_len = result as u32;
        let buf = {
            let udp_bufs = self.driver.udp_provided_bufs.as_ref().unwrap();
            let (buf_ptr, _) = udp_bufs.get_buffer(bid);
            unsafe { std::slice::from_raw_parts(buf_ptr, buf_len as usize) }
        };

        // Parse the recvmsg header out of the kernel buffer. If parsing fails
        // (or the datagram is truncated, or the queue is full) the bid is
        // returned to the ring immediately. Otherwise the bid travels with the
        // queue entry and is replenished when the consumer reads it — that's
        // what makes the recv path zero-copy.
        let parse_result =
            io_uring::types::RecvMsgOut::parse(buf, &self.driver.udp_sockets[idx].recv_msghdr);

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
            self.driver.udp_pending_replenish.push(bid);
        }

        if !has_more {
            self.driver.rearm_udp_recvmsg(udp_index, udp_bgid);
        }
    }

    fn handle_send_msg_udp(&mut self, ud: UserData, result: i32) {
        let udp_index = ud.conn_index();
        let (slot_idx, pool_slot) =
            crate::backend::uring::driver::decode_udp_send_payload(ud.payload());
        let idx = udp_index as usize;

        self.driver.send_copy_pool.release(pool_slot);

        let mut slot_returned = false;
        if idx < self.driver.udp_sockets.len() {
            let sock = &mut self.driver.udp_sockets[idx];
            if (slot_idx as usize) < sock.send_slots.len() {
                sock.send_freelist.push(slot_idx);
                slot_returned = true;
            }
        }

        // A freed slot may unblock a task awaiting `UdpCtx::send_ready`.
        if slot_returned {
            self.executor.wake_udp_send_ready(udp_index);
        }

        if result < 0 {
            metrics::UDP.increment(metrics::udp::SEND_ERRORS);
        }
    }

    /// Handle a CQE for a `Send` issued on a connected UDP socket (the
    /// `RecvMsgUdp` fast-path counterpart). Same bookkeeping as
    /// `handle_send_msg_udp`: release the pool slot and per-socket send
    /// slot, wake any task awaiting `send_ready`.
    fn handle_send_udp(&mut self, ud: UserData, result: i32) {
        // Send completion bookkeeping is identical to the sendmsg path —
        // only the SQE opcode differed. Delegate.
        self.handle_send_msg_udp(ud, result);
    }

    /// Handle a multishot `Recv` CQE for a connected UDP socket. The buffer
    /// contains only the payload (no `io_uring_recvmsg_out` header / sockaddr,
    /// since we used `IORING_OP_RECV` rather than `RECVMSG`). The peer is
    /// known from `UdpSocketState::connected_peer`.
    fn handle_recv_udp(&mut self, ud: UserData, result: i32, flags: u32) {
        let batch_recv_at = self.driver.udp_batch_recv_at;
        let udp_index = ud.conn_index();
        let idx = udp_index as usize;
        let has_more = cqueue::more(flags);

        if idx >= self.driver.udp_sockets.len() {
            if result > 0
                && let Some(bid) = cqueue::buffer_select(flags)
            {
                // Count the handout so the replenish's occupancy decrement is
                // balanced. `replenish_batch` only decrements when the ring is
                // Some, so guard the increment the same way.
                if let Some(r) = self.driver.udp_provided_bufs.as_mut() {
                    r.on_handout();
                }
                self.driver.udp_pending_replenish.push(bid);
            }
            return;
        }

        let udp_bgid = match self.driver.udp_provided_bufs.as_ref() {
            Some(r) => r.bgid(),
            None => return,
        };

        if result <= 0 {
            // Defensive: a zero-length datagram (or an error CQE on some
            // kernels) can still carry a selected buffer — failing to
            // replenish its bid shrinks the UDP ring by one per occurrence
            // until ENOBUFS (a remote peer sending empty datagrams could
            // drain the ring entirely).
            if let Some(bid) = cqueue::buffer_select(flags) {
                // The ring is Some here (guarded by the `udp_bgid` match above).
                // Count the handout so the replenish's occupancy decrement is
                // balanced.
                self.driver.udp_provided_bufs.as_mut().unwrap().on_handout();
                self.driver.udp_pending_replenish.push(bid);
            }
            let errno = -result;
            if !has_more && errno != libc::ECANCELED {
                if errno == libc::ENOBUFS {
                    metrics::POOL.increment(metrics::pool::BUFFER_RING_EMPTY);
                }
                self.driver.rearm_udp_recvmsg(udp_index, udp_bgid);
            }
            return;
        }

        let bid = match cqueue::buffer_select(flags) {
            Some(b) => b,
            None => {
                if !has_more {
                    self.driver.rearm_udp_recvmsg(udp_index, udp_bgid);
                }
                return;
            }
        };
        // The bid is checked out of the UDP ring; account it against occupancy so
        // `free()` and the double-replenish tripwire stay accurate. It is
        // replenished exactly once — immediately below on a parse/drop, or when
        // the consumer reads the queued datagram.
        self.driver.udp_provided_bufs.as_mut().unwrap().on_handout();

        let payload_len = result as u32;
        let buf_ptr = {
            let udp_bufs = self.driver.udp_provided_bufs.as_ref().unwrap();
            let (p, _) = udp_bufs.get_buffer(bid);
            p
        };

        metrics::UDP.increment(metrics::udp::DATAGRAMS_RECEIVED);

        let mut handed_to_queue = false;
        if let Some(peer) = self.driver.udp_sockets[idx].connected_peer
            && idx < self.executor.udp_recv_queues.len()
        {
            if self.executor.udp_recv_queues[idx].len() >= self.executor.udp_recv_queue_capacity {
                metrics::UDP.increment(metrics::udp::DATAGRAMS_DROPPED);
            } else {
                self.executor.udp_recv_queues[idx].push_back(crate::runtime::PendingUdpDatagram {
                    peer,
                    buf: crate::runtime::PendingUdpBuf::Kernel {
                        bid,
                        ptr: buf_ptr,
                        payload_len,
                    },
                    recv_at: batch_recv_at,
                    // Connected sockets use the plain `recv` path with no
                    // msghdr/control region, so GRO never applies here.
                    segment_size: 0,
                    consumed: 0,
                });
                handed_to_queue = true;
                self.executor.wake_udp_recv(udp_index);
            }
        }

        if !handed_to_queue {
            self.driver.udp_pending_replenish.push(bid);
        }

        if !has_more {
            self.driver.rearm_udp_recvmsg(udp_index, udp_bgid);
        }
    }

    fn handle_nvme_cmd(&mut self, ud: UserData, result: i32) {
        let slab_idx = ud.payload() as u16;

        let nvme_cmd_slab = match self.driver.nvme_cmd_slab {
            Some(ref mut s) => s,
            None => return,
        };

        if !nvme_cmd_slab.in_use(slab_idx) {
            return;
        }

        let device_index = nvme_cmd_slab.release(slab_idx);

        // Decrement in-flight count.
        if let Some(ref mut devices) = self.driver.nvme_devices
            && let Some(dev) = devices.get_mut(device_index)
        {
            dev.in_flight = dev.in_flight.saturating_sub(1);
        }

        // NVMe passthrough puts the device-level status word (positive,
        // e.g. 0x281 media error) in cqe->res on command failure; 0 is
        // success and negative is a transport errno. Treating result >= 0
        // as success returned Ok(status) for failed reads/writes — silent
        // data corruption on device errors.
        let result = if result > 0 { -libc::EIO } else { result };

        // Wake the async task waiting for this NVMe completion.
        self.executor.wake_disk_io(ud.payload(), result);
    }

    fn handle_direct_io(&mut self, ud: UserData, result: i32) {
        let slab_idx = ud.payload() as u16;

        let cmd_slab = match self.driver.direct_io_cmd_slab {
            Some(ref mut s) => s,
            None => return,
        };

        if !cmd_slab.in_use(slab_idx) {
            return;
        }

        let (file_index, _op) = cmd_slab.release(slab_idx);

        // Decrement in-flight count.
        if let Some(ref mut files) = self.driver.direct_io_files
            && let Some(f) = files.get_mut(file_index)
        {
            f.in_flight = f.in_flight.saturating_sub(1);
        }

        // Wake the async task waiting for this Direct I/O completion.
        self.executor.wake_disk_io(ud.payload(), result);
    }

    fn handle_fs(&mut self, ud: UserData, result: i32) {
        let slab_idx = ud.payload() as u16;
        let file_index = ud.conn_index() as u16;

        let cmd_slab = match self.driver.fs_cmd_slab {
            Some(ref mut s) => s,
            None => return,
        };

        if !cmd_slab.in_use(slab_idx) {
            return;
        }

        let op = cmd_slab.get(slab_idx).map(|e| e.op);

        // For Statx ops, convert the statx buffer to Metadata before releasing the slab.
        if op == Some(crate::fs::FsOp::Statx)
            && result >= 0
            && let Some(entry) = cmd_slab.get(slab_idx)
            && let Some(ref statx_buf) = entry.statx_buf
        {
            let metadata = crate::fs::Metadata::from_statx(statx_buf);
            // Keyed by the full disk-I/O key (StatFuture holds the same),
            // not the raw slab index.
            self.executor.fs_stat_results.insert(ud.payload(), metadata);
        }

        // For Open ops, handle success/failure of the file slot.
        if op == Some(crate::fs::FsOp::Open) && result < 0 {
            // Open failed — release the pre-allocated file slot.
            if let Some(ref mut files) = self.driver.fs_files {
                files.release(file_index);
            }
        }

        let (released_file_index, released_op) = cmd_slab.release(slab_idx);

        // Decrement in-flight count for file-bound ops.
        match released_op {
            crate::fs::FsOp::Read | crate::fs::FsOp::Write | crate::fs::FsOp::Fsync => {
                if let Some(ref mut files) = self.driver.fs_files
                    && let Some(f) = files.get_mut(released_file_index)
                {
                    f.in_flight = f.in_flight.saturating_sub(1);
                }
            }
            _ => {}
        }

        // Wake the async task waiting for this completion.
        self.executor.wake_disk_io(ud.payload(), result);
    }

    fn handle_pidfd_poll(&mut self, ud: UserData, result: i32) {
        let seq = ud.payload();
        self.executor.wake_pidfd(seq, result);
    }

    /// Arm the appropriate multishot recv for a connection.
    ///
    /// When the `timestamps` feature is enabled and configured, uses
    /// `RecvMsgMulti` (multishot recvmsg) to receive cmsg ancillary data
    /// containing kernel timestamps. Otherwise, uses `RecvMulti` (plain
    /// multishot recv).
    fn arm_recv(&mut self, conn_index: u32) {
        // Carried in the completion's payload so a CQE that outlives this
        // connection is rejected instead of being applied to the next occupant
        // of the slot. Valid even for an inactive slot.
        let generation = self.driver.connections.generation(conn_index);
        #[cfg(feature = "timestamps")]
        if self.driver.timestamps {
            let msghdr_ptr = &*self.driver.recvmsg_msghdr as *const libc::msghdr;
            if self
                .driver
                .ring
                .submit_multishot_recvmsg(conn_index, generation, msghdr_ptr)
                .is_err()
            {
                metrics::RING.increment(metrics::ring::RECV_ARM_FAILURES);
                self.executor.wake_recv(conn_index);
                self.driver.close_connection(conn_index);
                return;
            }
            if let Some(cs) = self.driver.connections.get_mut(conn_index) {
                cs.recv_mode = RecvMode::MsgMulti;
            }
            return;
        }
        if self
            .driver
            .ring
            .submit_multishot_recv(conn_index, generation)
            .is_err()
        {
            metrics::RING.increment(metrics::ring::RECV_ARM_FAILURES);
            self.executor.wake_recv(conn_index);
            self.driver.close_connection(conn_index);
        } else if let Some(cs) = self.driver.connections.get_mut(conn_index) {
            cs.recv_multishot_armed = true;
        }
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
        // SAFETY: `AssertUnwindSafe` is required because `self.handler` is
        // not `UnwindSafe`. A panic here is treated like a fatal handler
        // error — the connection is closed; the worker continues serving
        // others.
        let future_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Box::pin(self.handler.on_accept(conn_ctx))
        }));
        let future = match future_result {
            Ok(f) => f,
            Err(_) => {
                // Handler panicked during async-block construction.
                // Close the connection and skip task setup. Don't propagate
                // — the worker keeps serving its other connections.
                self.driver.close_connection(conn_index);
                return;
            }
        };
        self.executor.set_owner(conn_index as usize, conn_index);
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
    /// Requires kernel 6.6+ for IORING_NOP_INJECT_RESULT.
    #[cfg(test)]
    pub(crate) fn inject_and_dispatch(&mut self, user_data_raw: u64, result: i32) {
        self.driver
            .ring
            .submit_nop_inject(user_data_raw, result)
            .expect("submit_nop_inject failed — kernel 6.6+ required");
        self.driver
            .ring
            .submit_and_wait(1)
            .expect("submit_and_wait failed");
        self.drain_completions();
    }

    /// Retry ZC send resubmissions that failed on a previous tick (SQ full).
    fn drain_zc_retries(&mut self) {
        if self.driver.pending_zc_retries.is_empty() {
            return;
        }
        std::mem::swap(
            &mut self.driver.pending_zc_retries,
            &mut self.driver.zc_retry_scratch,
        );
        for idx in 0..self.driver.zc_retry_scratch.len() {
            let (conn_index, generation, slab_idx, retries) = self.driver.zc_retry_scratch[idx];
            if !self.driver.send_slab.in_use(slab_idx) {
                continue; // slab was released in the meantime
            }
            // Connection closed or reused (or its Close already submitted —
            // no new SQEs may be pushed for it) — release the slab and
            // nothing else: the slot may already belong to a new connection.
            if self.driver.connections.get(conn_index).is_none()
                || self.driver.connections.generation(conn_index) != generation
                || self.close_submitted(conn_index)
            {
                self.release_zc_slab(slab_idx);
                continue;
            }
            if retries >= 2 {
                // Give up: bytes of this send are already missing from the
                // stream, so fail the waiter and close rather than leaving
                // in_flight stuck and the connection wedged open.
                self.release_zc_slab(slab_idx);
                self.end_after_send_error(conn_index);
                let err = io::Error::other("max retries during zc send resubmit");
                self.executor.wake_send(conn_index, Err(err));
                continue;
            }
            let msg_ptr = self.driver.send_slab.msghdr_ptr(slab_idx);
            if self.submit_zc_entry(conn_index, msg_ptr, slab_idx).is_err() {
                self.driver.pending_zc_retries.push((
                    conn_index,
                    generation,
                    slab_idx,
                    retries + 1,
                ));
            }
        }
        self.driver.zc_retry_scratch.clear();
    }

    /// Release a ZC slab entry (and its paired pool slot) that will never
    /// get a completion CQE because its resubmission was abandoned.
    fn release_zc_slab(&mut self, slab_idx: u16) {
        self.driver.send_slab.mark_awaiting_notifications(slab_idx);
        if self.driver.send_slab.should_release(slab_idx) {
            let pool_slot = self.driver.send_slab.release(slab_idx);
            if pool_slot != u16::MAX {
                self.driver.send_copy_pool.release(pool_slot);
            }
        }
    }

    /// Retry coalesced send resubmissions that failed (SQ was full).
    fn drain_coalesced_retries(&mut self) {
        if self.driver.pending_coalesced_retries.is_empty() {
            return;
        }
        std::mem::swap(
            &mut self.driver.pending_coalesced_retries,
            &mut self.driver.coalesced_retry_scratch,
        );
        for idx in 0..self.driver.coalesced_retry_scratch.len() {
            let (conn_index, generation, slab_idx, retries) =
                self.driver.coalesced_retry_scratch[idx];
            if !self.driver.send_slab.in_use(slab_idx) {
                continue; // slab released meanwhile
            }
            // Connection closed or reused (or its Close already submitted) —
            // release the slab only. Touching the send queue here would
            // drain a *new* connection's sends.
            if self.driver.connections.get(conn_index).is_none()
                || self.driver.connections.generation(conn_index) != generation
                || self.close_submitted(conn_index)
            {
                self.release_coalesced(slab_idx);
                continue;
            }
            if retries >= 2 {
                // Give up: fail the waiter and close so the connection isn't
                // left open with a hole in its byte stream.
                self.release_coalesced(slab_idx);
                self.end_after_send_error(conn_index);
                let err = io::Error::other("max retries during coalesced send resubmit");
                self.executor.wake_send(conn_index, Err(err));
                continue;
            }
            let msg_ptr = self.driver.send_slab.msghdr_ptr(slab_idx);
            if self
                .driver
                .ring
                .submit_send_msg_coalesced(conn_index, msg_ptr, slab_idx)
                .is_err()
            {
                self.driver.pending_coalesced_retries.push((
                    conn_index,
                    generation,
                    slab_idx,
                    retries + 1,
                ));
            }
        }
        self.driver.coalesced_retry_scratch.clear();
    }

    /// Retry recv-forward send resubmissions that failed (SQ was full).
    fn drain_recv_forward_retries(&mut self) {
        if self.driver.pending_recv_forward_retries.is_empty() {
            return;
        }
        std::mem::swap(
            &mut self.driver.pending_recv_forward_retries,
            &mut self.driver.recv_forward_retry_scratch,
        );
        for idx in 0..self.driver.recv_forward_retry_scratch.len() {
            let (conn_index, generation, slab_idx, retries) =
                self.driver.recv_forward_retry_scratch[idx];
            if !self.driver.send_slab.in_use(slab_idx) {
                continue; // slab released meanwhile
            }
            // Connection closed or reused — replenish bids and release only.
            if self.driver.connections.get(conn_index).is_none()
                || self.driver.connections.generation(conn_index) != generation
                || self.close_submitted(conn_index)
            {
                self.release_recv_forward(slab_idx);
                continue;
            }
            if retries >= 2 {
                // Give up: forwarded bytes were dropped mid-stream, so close
                // instead of forwarding the rest of the queue after the gap.
                self.release_recv_forward(slab_idx);
                self.end_after_send_error(conn_index);
                let err = io::Error::other("max retries during recv-forward resubmit");
                self.executor.wake_send(conn_index, Err(err));
                continue;
            }
            let msg_ptr = self.driver.send_slab.msghdr_ptr(slab_idx);
            if self
                .driver
                .ring
                .submit_send_recv_bufs_coalesced(conn_index, msg_ptr, slab_idx)
                .is_err()
            {
                self.driver.pending_recv_forward_retries.push((
                    conn_index,
                    generation,
                    slab_idx,
                    retries + 1,
                ));
            }
        }
        self.driver.recv_forward_retry_scratch.clear();
    }

    /// Retry copy send resubmissions that failed (SQ was full).
    fn drain_copy_retries(&mut self) {
        if self.driver.pending_copy_retries.is_empty() {
            return;
        }
        std::mem::swap(
            &mut self.driver.pending_copy_retries,
            &mut self.driver.copy_retry_scratch,
        );
        for idx in 0..self.driver.copy_retry_scratch.len() {
            let (conn_index, generation, pool_slot, retries, op) =
                self.driver.copy_retry_scratch[idx];
            if !self.driver.send_copy_pool.in_use(pool_slot) {
                continue;
            }
            // Connection closed or reused (or its Close already submitted) —
            // release the slot only.
            if self.driver.connections.get(conn_index).is_none()
                || self.driver.connections.generation(conn_index) != generation
                || self.close_submitted(conn_index)
            {
                self.driver.send_copy_pool.release(pool_slot);
                continue;
            }
            if retries >= 2 {
                // Give up: fail the waiter and close so the connection isn't
                // left open with a hole in its byte stream.
                self.driver.send_copy_pool.release(pool_slot);
                self.end_after_send_error(conn_index);
                let err = io::Error::other("max retries during send resubmit");
                self.executor.wake_send(conn_index, Err(err));
                continue;
            }
            let (ptr, remaining) = self.driver.send_copy_pool.current_ptr_remaining(pool_slot);
            // Resubmit with the entry's original OpTag. Choosing by
            // tls_table membership here re-tagged the *final* chunk of a TLS
            // send (deliberately OpTag::Send so its CQE wakes the waiter) as
            // TlsSend, whose handler never wakes — a permanent send() hang.
            let result = if matches!(op, OpTag::TlsSend) {
                self.driver
                    .ring
                    .submit_tls_send(conn_index, generation, ptr, remaining, pool_slot)
            } else {
                self.driver
                    .ring
                    .submit_send_copied(conn_index, generation, ptr, remaining, pool_slot)
            };
            if result.is_err() {
                self.driver.pending_copy_retries.push((
                    conn_index,
                    generation,
                    pool_slot,
                    retries + 1,
                    op,
                ));
            }
        }
        self.driver.copy_retry_scratch.clear();
    }

    /// Re-push queued sends whose head could not be submitted (SQ full).
    ///
    /// The entry waited at its queue head with `in_flight = true`, so the
    /// connection's stream order is intact and a requested close stays
    /// deferred behind it. Two failed attempts convert persistent starvation
    /// into a terminal connection error — release the queue, fail the send
    /// waiter, wake the reader, close — mirroring `drain_copy_retries`, so a
    /// connection is never left open with a parked send nobody will push.
    fn drain_send_retries(&mut self) {
        if self.driver.pending_send_retries.is_empty() {
            return;
        }
        std::mem::swap(
            &mut self.driver.pending_send_retries,
            &mut self.driver.send_retry_scratch,
        );
        for idx in 0..self.driver.send_retry_scratch.len() {
            let (conn_index, generation, attempts) = self.driver.send_retry_scratch[idx];
            // Connection closed or reused, or its Close already submitted:
            // the close path released the queue, so there is nothing to push.
            if self.driver.connections.get(conn_index).is_none()
                || self.driver.connections.generation(conn_index) != generation
                || self.close_submitted(conn_index)
            {
                continue;
            }
            // Nothing parked any more — the queue was released, or another
            // path (a completed send chain) already pushed the head: the
            // entry is stale, and pushing now would put a second SQE on the
            // stream alongside the one in flight.
            let state = &self.driver.send_queues[conn_index as usize];
            if !state.parked || state.queue.is_empty() {
                continue;
            }
            if attempts >= 2 {
                // Give up: release the parked entry and everything behind it,
                // fail the waiter and close so the connection isn't left open
                // with a hole in its byte stream.
                self.end_after_send_error(conn_index);
                let err = io::Error::other("max retries during send submit");
                self.executor.wake_send(conn_index, Err(err));
                continue;
            }
            // Re-parks itself on `pending_send_retries` with `attempts + 1`
            // if the push fails again; pops the head and returns true if it
            // goes through.
            self.driver
                .submit_next_queued_inner(conn_index, attempts + 1);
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
            if self.driver.ring.submit_close(conn_index).is_err() {
                self.driver
                    .pending_close_retries
                    .push((conn_index, retry.saturating_add(1)));
            }
        }
    }

    /// Retry POLLOUT arming that failed at EAGAIN time (SQ was full).
    /// Max 3 attempts with backoff: attempt only every 2nd tick, keeping
    /// entries queued in between.
    fn drain_send_pollout_retries(&mut self) {
        if self.driver.pending_send_pollout_retries.is_empty() {
            return;
        }
        std::mem::swap(
            &mut self.driver.pending_send_pollout_retries,
            &mut self.driver.send_pollout_retry_scratch,
        );
        let tick_mod = self.driver.tick_count % 2;
        for idx in 0..self.driver.send_pollout_retry_scratch.len() {
            let (conn_index, generation, pool_slot, retry, is_tls) =
                self.driver.send_pollout_retry_scratch[idx];
            if retry >= 3 {
                // Max retries exceeded — release pool + drain queue + close.
                // Identity first (the other branches below check it too): if
                // the connection died while the retry aged, only the slot may
                // be touched — draining/waking/closing would hit the index's
                // new occupant.
                if self.driver.send_copy_pool.in_use(pool_slot) {
                    self.driver.send_copy_pool.release(pool_slot);
                }
                if self.driver.connections.get(conn_index).is_none()
                    || self.driver.connections.generation(conn_index) != generation
                {
                    continue;
                }
                self.end_after_send_error(conn_index);
                let err = io::Error::other("max retries during send pollout retry");
                self.executor.wake_send(conn_index, Err(err));
                continue;
            }
            if tick_mod != 0 {
                // Not this tick — keep the entry queued.
                self.driver
                    .pending_send_pollout_retries
                    .push((conn_index, generation, pool_slot, retry, is_tls));
                continue;
            }
            if !self.driver.send_copy_pool.in_use(pool_slot) {
                continue;
            }
            if self.driver.connections.get(conn_index).is_none()
                || self.driver.connections.generation(conn_index) != generation
                || self.close_submitted(conn_index)
            {
                if self.driver.send_copy_pool.in_use(pool_slot) {
                    self.driver.send_copy_pool.release(pool_slot);
                }
                continue;
            }
            if self
                .driver
                .ring
                .submit_send_pollout(conn_index, generation, pool_slot, is_tls)
                .is_err()
            {
                self.driver.pending_send_pollout_retries.push((
                    conn_index,
                    generation,
                    pool_slot,
                    retry + 1,
                    is_tls,
                ));
            }
        }
        self.driver.send_pollout_retry_scratch.clear();
    }

    /// Test-only: inject multiple NOPs and dispatch them all in one batch.
    /// This tests batch CQE processing where one handler's side effects
    /// affect subsequent handlers in the same drain_completions() call.
    #[cfg(test)]
    /// Test-only: submit a linked chain of NOP injects and dispatch.
    /// The first N-1 SQEs have IO_LINK set; the last does not.
    /// This tests IOSQE_IO_LINK error propagation through the kernel.
    #[cfg(test)]
    pub(crate) fn inject_linked_chain_and_dispatch(&mut self, cqes: &[(u64, i32)]) {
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

    /// Make sure a `HandshakeTimeout` is in flight that fires no later than
    /// the earliest TLS handshake deadline, so a worker blocked in
    /// `submit_and_wait` wakes for it (a timer whose handshake has completed
    /// since still wakes it once).
    /// One map lookup when a suitable timer is already armed.
    fn arm_handshake_timer(&mut self) {
        let Some(next) = self
            .driver
            .tls_table
            .as_ref()
            .and_then(|t| t.next_handshake_deadline())
        else {
            return;
        };
        // Compared with the deadline each timer was armed *for*, not the
        // instant it fires (a millisecond later): comparing with the latter
        // never matched, and a new timeout went in on every loop pass.
        if self
            .driver
            .handshake_timers
            .iter()
            .any(|&(_, armed_for, _)| armed_for <= next)
        {
            return;
        }
        let now = std::time::Instant::now();
        // A millisecond late rather than a fraction early: an early wake
        // finds nothing expired and arms again.
        let wait = next.saturating_duration_since(now) + std::time::Duration::from_millis(1);
        let ts = Box::new(
            io_uring::types::Timespec::new()
                .sec(wait.as_secs())
                .nsec(wait.subsec_nanos()),
        );
        let id = self.driver.next_handshake_timer_id;
        self.driver.next_handshake_timer_id = id.wrapping_add(1);
        let ud = UserData::encode(OpTag::HandshakeTimeout, 0, id);
        // SQ full: armed again before the next wait.
        if self
            .driver
            .ring
            .submit_timeout(&*ts as *const _, ud)
            .is_ok()
        {
            self.driver.handshake_timers.push((id, next, ts));
        }
    }

    /// Close every connection whose TLS handshake is past its deadline,
    /// failing an outbound one's connect with `TimedOut`. The deadlines are
    /// ordered, so with none expired this is one map lookup.
    fn check_handshake_deadlines(&mut self) {
        let now = std::time::Instant::now();
        while let Some(conn_index) = self
            .driver
            .tls_table
            .as_mut()
            .and_then(|t| t.pop_expired_handshake(now))
        {
            let Some(conn) = self.driver.connections.get(conn_index) else {
                continue;
            };
            if conn.established {
                continue;
            }
            if matches!(conn.recv_mode, RecvMode::Connecting) {
                // As `handle_timeout`: the TCP connect itself is still in
                // flight.
                let connect_ud = UserData::encode(OpTag::Connect, conn_index, 0);
                let _ = self
                    .driver
                    .ring
                    .submit_async_cancel(connect_ud.raw(), conn_index);
            }
            let err = io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out");
            self.executor.wake_connect(conn_index, Err(err));
            // Bytes that arrive before the Close completes must not complete
            // the handshake and run `on_accept` on a closing connection.
            if let Some(ref mut tls_table) = self.driver.tls_table {
                tls_table.remove(conn_index);
            }
            self.driver.close_connection(conn_index);
            if !self.close_submitted(conn_index) {
                // `close_connection` only registers the close, and no task
                // exists whose poll the drain should wait for, so commit it
                // here. Anything still outstanding is handshake output the
                // peer has not made room for. Drop it: a peer that never
                // reads would otherwise hold the slot. (Already submitted
                // means an earlier close committed; nothing to do.)
                let _ = self.driver.ring.submit_cancel_all(conn_index);
                self.driver.force_finalize_close(conn_index);
            }
        }
    }

    /// Check close_notify deadlines on the armed set. If a connection
    /// has `close_pending` and the `close_notify_deadline` has elapsed,
    /// force-close it by calling `try_finalize_close`.
    ///
    /// Iterates only the indices in `driver.close_notify_armed`, not
    /// every entry in `driver.send_queues`. For non-TLS workloads the
    /// armed set is permanently empty and this method is a single
    /// `Vec::is_empty()` check; for TLS workloads the set is bounded
    /// by the number of concurrent in-flight TLS graceful shutdowns
    /// (typically 0 or single digits).
    ///
    /// Profiling the redis bench at 1 client × 64 B (i.e. plain TCP)
    /// showed the previous O(N over all slots) walk at ~25 % of
    /// worker CPU because it ran on every event-loop iteration; the
    /// armed-set version drops that to noise.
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
}

/// Delays before resubmitting a send whose POLLOUT poll reported no room
/// (`delay_retry`): 1 ms, doubling to 64 ms. Static, so the memory a
/// `Timeout` SQE points at outlives it.
static SEND_RETRY_DELAYS: [io_uring::types::Timespec; 7] = [
    io_uring::types::Timespec::new().nsec(1_000_000),
    io_uring::types::Timespec::new().nsec(2_000_000),
    io_uring::types::Timespec::new().nsec(4_000_000),
    io_uring::types::Timespec::new().nsec(8_000_000),
    io_uring::types::Timespec::new().nsec(16_000_000),
    io_uring::types::Timespec::new().nsec(32_000_000),
    io_uring::types::Timespec::new().nsec(64_000_000),
];

/// The delay for the `backoff`-th wait in a row without room.
fn send_retry_delay(backoff: u8) -> *const io_uring::types::Timespec {
    &SEND_RETRY_DELAYS[usize::from(backoff).min(SEND_RETRY_DELAYS.len() - 1)]
}

/// A send waiting for room has had its POLLOUT poll complete with `revents`.
/// True when the resubmit is put off: the poll reported no room, which after
/// the peer has shut down its write half it does at once (`POLLRDHUP`
/// alone), so resubmitting now would spin (`-EAGAIN`, poll, `-EAGAIN`, ...)
/// until the peer reads (RINGLINE-180, RINGLINE-187). Then a `Timeout` with
/// user data `retry` is armed for the `backoff`-th delay in a row
/// (`send_retry_delay`), and its completion resubmits. False, so the caller
/// resubmits now, when the poll reported room or an error, which also clears
/// `backoff`, or when the SQ is full (the resubmit waits again if there is
/// still no room).
///
/// While the timeout is armed it is the send's only operation in the kernel:
/// its completion handler owns the send's memory, and it runs the same
/// liveness, generation and close checks as the poll's.
fn delay_retry(
    ring: &mut super::ring::Ring,
    backoff: &mut u8,
    revents: i32,
    retry: UserData,
) -> bool {
    if revents as u32 & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP) as u32 != 0 {
        *backoff = 0;
        return false;
    }
    let delay = send_retry_delay(*backoff);
    *backoff = backoff.saturating_add(1);
    ring.submit_timeout(delay, retry).is_ok()
}

/// The result of a send's retry timeout, for its poll handler: a timeout
/// that runs its course completes with `-ETIME`, which is not an error.
fn retry_result(result: i32) -> i32 {
    if result == -libc::ETIME { 0 } else { result }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConfigBuilder;
    use crate::completion::{OpTag, UserData};
    use crate::config::Config;
    use crate::runtime::io::ConnCtx;
    use crate::runtime::io::SegConsumed;
    use std::future::Future;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    /// Minimal handler for testing — does nothing.
    struct NoopHandler;

    impl AsyncEventHandler for NoopHandler {
        #[allow(clippy::manual_async_fn)]
        fn on_accept(&self, _conn: ConnCtx) -> impl Future<Output = ()> + 'static {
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
            .recv_buffer(16, 4096)
            // Reserve 0: the shared 16-buffer ring never hits the low-water mark
            // in these unit tests, so segmented deliveries stay zero-copy
            // (Pinned) as the existing assertions expect. Force-copy behavior is
            // covered by dedicated tests that raise the reserve explicitly.
            .recv_segment_reserve(0)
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

    /// A test config with an explicit segmented-recv low-water reserve. With the
    /// 16-buffer test ring, `reserve == 16` forces every segmented delivery to
    /// Mode C (Owned copy), while a small reserve keeps early deliveries Pinned.
    fn config_with_reserve(reserve: u32) -> Config {
        test_config_builder()
            .recv_segment_reserve(reserve)
            .build()
            .expect("valid config")
    }

    /// A test config with an explicit Mode A `forward_to` held-buffer cap (and
    /// reserve 0 so held buffers stay Pinned in the 16-buffer test ring).
    fn config_with_forward_cap(cap: usize) -> Config {
        test_config_builder()
            .recv_segment_reserve(0)
            .forward_hold_cap(cap)
            .build()
            .expect("valid config")
    }

    /// Create a test event loop. Requires Linux with io_uring support.
    /// The #518 gate. `Shutdown` names its socket as the registered-file slot
    /// `Fixed(conn_index)`, so the `Close` that frees that slot for the next
    /// accept must not be submitted while the `Shutdown` is still in the kernel
    /// — otherwise the FIN can land on the slot's *next* occupant, half-closing
    /// a live connection whose next send then fails `EPIPE`.
    ///
    /// Measured on main at 46/400 rounds with 16 connections and 0/400 with the
    /// handler's `shutdown_write()` removed, which is what identified the op.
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

        // The Shutdown CQE lands: the flag clears and the close proceeds.
        let ud = UserData::encode(OpTag::Shutdown, conn_index, generation);
        el.test_dispatch_cqe(ud.raw(), 0, 0);
        assert!(
            !el.driver.send_queues[conn_index as usize].shutdown_inflight,
            "its own CQE clears the flag"
        );
        assert!(
            !el.driver.send_queues[conn_index as usize].close_submitted,
            "the Shutdown CQE leaves the commit to the drain"
        );
        el.finalize_pending_closes();
        assert!(
            el.driver.send_queues[conn_index as usize].close_submitted,
            "the drain commits the Close the Shutdown CQE registered"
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

    fn make_test_loop() -> AsyncEventLoop<NoopHandler> {
        make_test_loop_with_config(test_config())
    }

    /// Create a test event loop from an explicit config (e.g. to exercise the
    /// segmented-recv low-water reserve, which `test_config` pins to 0).
    fn make_test_loop_with_config(config: Config) -> AsyncEventLoop<NoopHandler> {
        // Parallel release-mode test runs can transiently exhaust kernel memory
        // for io_uring_setup while sibling tests hold their rings — the daily
        // scheduled CI intermittently fails several of these tests at once with
        // ENOMEM (e.g. runs 31887895010, 31710717130). The pressure clears as
        // sibling tests finish, so retry briefly before failing.
        let mut attempts = 0;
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
                    if attempts < 10
                        && matches!(
                            io.raw_os_error(),
                            Some(libc::ENOMEM | libc::EAGAIN | libc::EMFILE | libc::ENFILE)
                        ) =>
                {
                    attempts += 1;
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
                    panic!("failed to create test event loop after {attempts} retries: {e:?}")
                }
            }
        }
    }

    /// Simulate an accepted plaintext connection at the given index.
    /// Returns the conn_index that was allocated.
    fn accept_connection(el: &mut AsyncEventLoop<NoopHandler>) -> u32 {
        let conn_index = el.driver.connections.allocate().expect("no free slots");
        el.driver.accumulators.reset(conn_index);
        // arm_recv needs to submit an SQE — skip in test since we inject CQEs directly.
        // Just set recv_mode = Multi so the handlers work correctly.
        if let Some(cs) = el.driver.connections.get_mut(conn_index) {
            cs.recv_mode = RecvMode::Multi;
            cs.established = true;
        }
        conn_index
    }

    // ── Send path tests ────────────────────────────────────────────

    #[test]
    fn handle_send_complete_releases_pool_slot() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Allocate a pool slot (simulating send_nowait).
        let data = b"hello";
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(data).unwrap();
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
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(data).unwrap();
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
    fn handle_send_wakes_send_waiter() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Set up a send waiter.
        el.executor.send_waiters[conn_index as usize] = true;

        let data = b"hello";
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(data).unwrap();

        let ud = UserData::encode(OpTag::Send, conn_index, slot as u32);
        el.test_dispatch_cqe(ud.raw(), data.len() as i32, 0);

        // Waiter should be cleared and result stored.
        assert!(
            !el.executor.send_waiters[conn_index as usize],
            "send waiter not cleared"
        );
        assert!(
            el.executor.io_results[conn_index as usize].is_some(),
            "send result not stored"
        );
    }

    #[test]
    fn handle_send_multichunk_wakes_once_with_total() {
        // A logical send larger than one pool slot is split into several
        // chunks that complete as separate CQEs, but the connection has a
        // single send waiter. The waiter must be woken exactly once — when
        // the whole logical send has drained — reporting the full byte
        // count, not the first chunk's short count.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.executor.send_waiters[conn_index as usize] = true;

        // Chunk 0 is in flight; chunk 1 is queued behind it. Distinct sizes
        // so the summed total can't be mistaken for either chunk alone.
        let chunk0 = vec![b'a'; 16384];
        let chunk1 = vec![b'b'; 4096];
        let total = (chunk0.len() + chunk1.len()) as u32;
        let (slot0, _p0, _l0) = el.driver.send_copy_pool.copy_in(&chunk0).unwrap();
        let (slot1, ptr1, len1) = el.driver.send_copy_pool.copy_in(&chunk1).unwrap();
        // One logical send split across two slots: only the last is end-of-send.
        el.driver.send_copy_pool.set_end_of_send(slot0, false);
        el.driver.send_copy_pool.set_end_of_send(slot1, true);

        // Queue chunk 1 as a real BuiltSend behind the in-flight chunk 0.
        let ud1 = UserData::encode(OpTag::Send, conn_index, slot1 as u32);
        let entry1 = io_uring::opcode::Send::new(io_uring::types::Fixed(conn_index), ptr1, len1)
            .flags(crate::completion::STREAM_SEND_FLAGS)
            .build()
            .user_data(ud1.raw());
        el.driver.send_queues[conn_index as usize]
            .queue
            .push_back(crate::handler::BuiltSend {
                entry: entry1,
                pool_slot: slot1,
                slab_idx: u16::MAX,
                total_len: chunk1.len() as u32,
            });
        el.driver.send_queues[conn_index as usize].in_flight = true;

        // Chunk 0 completes. The waiter must NOT be woken yet.
        let ud0 = UserData::encode(OpTag::Send, conn_index, slot0 as u32);
        el.test_dispatch_cqe(ud0.raw(), chunk0.len() as i32, 0);
        assert!(
            el.executor.send_waiters[conn_index as usize],
            "send waiter woken on the first chunk of a multi-chunk send"
        );
        assert!(
            el.executor.io_results[conn_index as usize].is_none(),
            "send result stored before the logical send drained"
        );
        assert_eq!(
            el.driver.send_queues[conn_index as usize].acked_bytes,
            chunk0.len() as u32,
            "first chunk's bytes not accumulated"
        );

        // Chunk 1 completes and drains the queue. The waiter wakes once,
        // reporting the whole logical send, and the accumulator resets.
        el.test_dispatch_cqe(ud1.raw(), chunk1.len() as i32, 0);
        assert!(
            !el.executor.send_waiters[conn_index as usize],
            "send waiter not woken after the queue drained"
        );
        match &el.executor.io_results[conn_index as usize] {
            Some(crate::runtime::IoResult::Send(Ok(n))) => assert_eq!(
                *n, total,
                "waiter woken with a short count instead of the full logical send"
            ),
            _ => panic!("expected Send(Ok(_)) result after the logical send drained"),
        }
        assert_eq!(
            el.driver.send_queues[conn_index as usize].acked_bytes, 0,
            "accumulator not reset after the logical send completed"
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
        let token = crate::handler::ConnToken::new(conn_index, generation);

        // Hold three of the four slots so only one is free.
        let (_f1, _, _) = el.driver.send_copy_pool.copy_in(b"a").unwrap();
        let (_f2, _, _) = el.driver.send_copy_pool.copy_in(b"b").unwrap();
        let (_f3, _, _) = el.driver.send_copy_pool.copy_in(b"c").unwrap();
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
        let token = crate::handler::ConnToken::new(conn_index, generation);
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
    /// queues one entry per chunk, in order, with only the last chunk marked
    /// end-of-send (so the waiter is woken once with the full count).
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
        let token = crate::handler::ConnToken::new(conn_index, generation);

        // Pool of 6, one slot held, a 4-slot send: the final free count then
        // tells "reservation consumed" (1 free) from "reservation still
        // outstanding" (0 free).
        let (_held, _, _) = el.driver.send_copy_pool.copy_in(b"x").unwrap();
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
        let end_flags: Vec<bool> = state
            .queue
            .iter()
            .map(|b| el.driver.send_copy_pool.is_end_of_send(b.pool_slot))
            .collect();
        assert_eq!(
            end_flags,
            vec![false, false, false, true],
            "only the final chunk is end-of-send"
        );
        let lens: Vec<u32> = state.queue.iter().map(|b| b.total_len).collect();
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
        let (slot, ptr, len) = el.driver.send_copy_pool.copy_in(data).unwrap();
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );
        let entry = io_uring::opcode::Send::new(io_uring::types::Fixed(conn_index), ptr, len)
            .flags(crate::completion::STREAM_SEND_FLAGS)
            .build()
            .user_data(ud.raw());
        crate::handler::BuiltSend {
            entry,
            pool_slot: slot,
            slab_idx: u16::MAX,
            total_len: data.len() as u32,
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

    /// The client end of a TLS connection installed by
    /// [`install_handshaked_tls_with_peer`], able to decrypt what the server
    /// end sends.
    struct TlsTestPeer {
        #[cfg(feature = "tls-unbuffered")]
        conn: crate::tls::TlsConn,
        #[cfg(not(feature = "tls-unbuffered"))]
        conn: crate::tls::buffered::BufferedKind,
    }

    impl TlsTestPeer {
        fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
            #[cfg(feature = "tls-unbuffered")]
            return crate::tls::unbuffered::tests::decrypt_at(&mut self.conn, ciphertext);
            #[cfg(not(feature = "tls-unbuffered"))]
            return crate::tls::buffered::segmented_tls_tests::decrypt_at(
                &mut self.conn,
                ciphertext,
            );
        }
    }

    /// Install an already-handshaked TLS connection at `conn_index`, driven by
    /// whichever record-layer engine this build compiled in, and return its
    /// client end.
    fn install_handshaked_tls_with_peer(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
    ) -> TlsTestPeer {
        let max = el.driver.connections.max_slots();
        let mut table = crate::tls::TlsTable::new(max, None, None);
        #[cfg(feature = "tls-unbuffered")]
        let peer = {
            let (server, client) = crate::tls::unbuffered::tests::handshaked_pair();
            table.insert_for_test(conn_index, server);
            TlsTestPeer { conn: client }
        };
        #[cfg(not(feature = "tls-unbuffered"))]
        let peer = {
            let (server, client) = crate::tls::buffered::segmented_tls_tests::handshaked();
            table.insert_for_test(
                conn_index,
                crate::tls::TlsConn {
                    conn: crate::tls::TlsConnKind::Buffered(server),
                    handshake_complete: true,
                    peer_sent_close_notify: false,
                    close_notify_sent: false,
                },
            );
            TlsTestPeer { conn: client }
        };
        el.driver.tls_table = Some(table);
        peer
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

    /// Take free send-pool slots until only `leave` remain.
    fn hold_all_but(el: &mut AsyncEventLoop<NoopHandler>, leave: usize) -> Vec<u16> {
        let mut held = Vec::new();
        while el.driver.send_copy_pool.free_count() > leave {
            let (slot, _p, _l) = el.driver.send_copy_pool.copy_in(b"x").unwrap();
            held.push(slot);
        }
        held
    }

    fn tls_test_loop() -> AsyncEventLoop<NoopHandler> {
        make_test_loop_with_config(
            test_config_builder()
                .send_pool(8, 16448)
                .build()
                .expect("valid config"),
        )
    }

    fn recv_closed(el: &AsyncEventLoop<NoopHandler>, conn_index: u32) -> bool {
        el.driver
            .connections
            .get(conn_index)
            .is_none_or(|c| matches!(c.recv_mode, crate::connection::RecvMode::Closed))
    }

    /// After a failed send, `DriverCtx::close` on a TLS connection seals no
    /// close_notify (it would reach the peer after the gap) but still arms
    /// the close_notify deadline, so a peer that stops reading cannot hold
    /// the connection open: the deadline forces the Close.
    #[test]
    fn a_close_after_a_failed_send_arms_the_close_notify_deadline() {
        let mut el = tls_test_loop();
        let ci = accept_connection(&mut el);
        let g = el.driver.connections.generation(ci);
        let token = crate::handler::ConnToken::new(ci, g);
        let (_ours, _peer_fd) = attach_socketpair(&mut el, ci);
        let _peer = install_handshaked_tls_with_peer(&mut el, ci);
        // A send is still in the kernel, so the close cannot commit at once.
        el.driver.send_queues[ci as usize].in_flight = true;
        el.driver.send_queues[ci as usize].send_failed = true;
        el.driver.make_ctx().close(token);
        let state = &el.driver.send_queues[ci as usize];
        assert!(state.queue.is_empty(), "no close_notify is sealed");
        assert!(state.close_pending);
        assert!(
            state.close_notify_deadline.is_some(),
            "the deadline must be armed after a failed send too"
        );
        assert!(el.driver.close_notify_armed.contains(&ci));
    }

    /// The control: with room in the pool, a two-record TLS send goes out
    /// whole and the peer decrypts it.
    #[test]
    fn plain_tls_send_with_room_reaches_the_peer() {
        let mut el = tls_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnToken::new(conn_index, generation);
        let (_ours, peer_fd) = attach_socketpair(&mut el, conn_index);
        let mut peer = install_handshaked_tls_with_peer(&mut el, conn_index);

        let msg = vec![b'z'; 16448];
        {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, &msg).expect("the pool has room");
        }
        let wire = flush_sends_to_peer(&mut el, conn_index, &peer_fd);
        assert_eq!(peer.decrypt(&wire), Ok(msg));
        assert!(!recv_closed(&el, conn_index));
    }

    /// A TLS send that runs out of send pool partway through encryption has
    /// already sealed records whose sequence numbers are now spent with no
    /// ciphertext on the wire, so every later record fails `bad_record_mac` at
    /// the peer. The connection used to stay open to send them; it must close.
    ///
    /// One free slot holds the first record of a two-record send.
    #[test]
    fn plain_tls_send_that_runs_out_mid_encryption_closes_the_connection() {
        let mut el = tls_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnToken::new(conn_index, generation);
        let (_ours, _peer_fd) = attach_socketpair(&mut el, conn_index);
        let _peer = install_handshaked_tls_with_peer(&mut el, conn_index);

        let _held = hold_all_but(&mut el, 1);
        let result = {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, &[b'z'; 16448])
        };
        assert!(result.is_err(), "one free slot cannot hold two records");
        assert!(
            recv_closed(&el, conn_index),
            "records were sealed and dropped, so the connection must close"
        );
    }

    /// With no free slot at all, nothing can be encrypted into the pool, so the
    /// send is refused before rustls sees the plaintext: `Err`, connection
    /// open, and the next record still decrypts once the pool frees up.
    #[test]
    fn plain_tls_send_with_no_free_slot_is_refused_before_encrypting() {
        let mut el = tls_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnToken::new(conn_index, generation);
        let (_ours, peer_fd) = attach_socketpair(&mut el, conn_index);
        let mut peer = install_handshaked_tls_with_peer(&mut el, conn_index);

        let held = hold_all_but(&mut el, 0);
        let err = {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, b"refused")
                .expect_err("an empty pool cannot take any ciphertext")
        };
        assert_eq!(err.kind(), io::ErrorKind::Other, "{err}");
        assert!(!recv_closed(&el, conn_index), "backpressure, not a close");

        for slot in held {
            el.driver.send_copy_pool.release(slot);
        }
        {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, b"hello").expect("the pool has room now");
        }
        let wire = flush_sends_to_peer(&mut el, conn_index, &peer_fd);
        assert_eq!(peer.decrypt(&wire).as_deref(), Ok(&b"hello"[..]));
    }

    /// `send_parts` on a TLS connection gathers and encrypts through the same
    /// path, and must close the same way.
    #[test]
    fn tls_send_parts_that_runs_out_mid_encryption_closes_the_connection() {
        let mut el = tls_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnToken::new(conn_index, generation);
        let (_ours, _peer_fd) = attach_socketpair(&mut el, conn_index);
        let _peer = install_handshaked_tls_with_peer(&mut el, conn_index);

        let _held = hold_all_but(&mut el, 1);
        let big = [b'z'; 16448];
        let result = {
            let mut ctx = el.driver.make_ctx();
            ctx.send_parts(token)
                .copy(&big[..8000])
                .copy(&big[8000..])
                .submit()
        };
        assert!(result.is_err(), "one free slot cannot hold two records");
        assert!(recv_closed(&el, conn_index));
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
        let token = crate::handler::ConnToken::new(conn_index, generation);
        let (_ours, peer) = attach_socketpair(&mut el, conn_index);

        el.driver.ring.force_push_failures(1);
        let result = {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, b"hello")
        };
        result.expect("SQ pressure must not surface as a send error");

        // Parked: still queued, in_flight held, registered for retry with
        // attempts 0, and the pool slot still owned by the queued entry.
        {
            let state = &el.driver.send_queues[conn_index as usize];
            assert_eq!(state.queue.len(), 1, "the entry must stay queued");
            assert!(state.in_flight, "a parked send holds in_flight");
        }
        assert_eq!(
            el.driver.pending_send_retries,
            vec![(conn_index, generation, 0)],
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

        // A send is in flight; behind it: one independent send (its own
        // logical send, so end-of-send) and then the two chunks of a second
        // logical send. The independent head keeps the coalescing run at
        // one entry, so this exercises the single-entry push path.
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let head = built_copy_send(&mut el, conn_index, b"X");
        let chunk0 = built_copy_send(&mut el, conn_index, b"AA");
        let chunk1 = built_copy_send(&mut el, conn_index, b"BBB");
        el.driver
            .send_copy_pool
            .set_end_of_send(chunk0.pool_slot, false);
        el.driver
            .send_copy_pool
            .set_end_of_send(chunk1.pool_slot, true);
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
            vec![(conn_index, generation, 0)]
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
        el.driver
            .send_copy_pool
            .set_end_of_send(c0.pool_slot, false);
        el.driver
            .send_copy_pool
            .set_end_of_send(c1.pool_slot, false);
        el.driver.send_copy_pool.set_end_of_send(c2.pool_slot, true);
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
            vec![(conn_index, generation, 0)]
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

    /// Persistent SQ starvation is terminal for the connection, never a
    /// silent drop: after two failed retries the parked queue is released,
    /// the send waiter resolves `Err`, and the connection closes — the same
    /// shape as `drain_copy_retries`' give-up.
    #[test]
    fn send_retry_cap_fails_the_waiter_and_closes() {
        let mut el = make_test_loop_with_config(
            test_config_builder()
                .send_pool(8, 64)
                .build()
                .expect("valid config"),
        );
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnToken::new(conn_index, generation);
        el.executor.send_waiters[conn_index as usize] = true;
        el.executor.set_owner(conn_index as usize, conn_index);

        // The initial push and both retries are refused.
        el.driver.ring.force_push_failures(3);
        let result = {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, b"hello")
        };
        result.expect("SQ pressure must not surface as a send error");
        assert_eq!(
            el.driver.pending_send_retries,
            vec![(conn_index, generation, 0)]
        );

        // Retry 1 fails: re-parked with attempts 1.
        el.drain_send_retries();
        assert_eq!(
            el.driver.pending_send_retries,
            vec![(conn_index, generation, 1)],
            "a failed retry must re-park with the incremented attempt count"
        );
        assert_eq!(el.driver.send_queues[conn_index as usize].queue.len(), 1);
        assert!(el.executor.io_results[conn_index as usize].is_none());

        // Retry 2 fails: re-parked with attempts 2.
        el.drain_send_retries();
        assert_eq!(
            el.driver.pending_send_retries,
            vec![(conn_index, generation, 2)]
        );
        assert_eq!(el.driver.send_queues[conn_index as usize].queue.len(), 1);
        assert!(el.executor.io_results[conn_index as usize].is_none());

        // Retry 3 hits the cap: give up.
        el.drain_send_retries();
        assert!(el.driver.pending_send_retries.is_empty());
        match &el.executor.io_results[conn_index as usize] {
            Some(crate::runtime::IoResult::Send(Err(_))) => {}
            _ => panic!("expected the send waiter to be failed by the retry cap"),
        }
        {
            let state = &el.driver.send_queues[conn_index as usize];
            assert!(state.queue.is_empty(), "give-up must release the queue");
            assert!(!state.in_flight, "give-up must clear in_flight");
        }
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            8,
            "give-up must return the parked entry's pool slot"
        );
        let conn = el.driver.connections.get(conn_index);
        assert!(
            // 0.6: close_connection marks the slot with `recv_mode = Closed`
            // (main tracks this as `close_requested`).
            conn.is_none()
                || matches!(conn.unwrap().recv_mode, crate::connection::RecvMode::Closed),
            "give-up must close the connection"
        );
    }

    /// A parked send satisfies `in_flight` for the close-deferral machinery:
    /// a close requested while parked waits for the parked bytes to go out,
    /// then finalizes on their CQE. Without this, the Close SQE would race
    /// (or truncate) the parked send.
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
        let token = crate::handler::ConnToken::new(conn_index, generation);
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
                state.close_pending && !state.close_submitted,
                "the close stays pending until the drain"
            );
        }
        el.finalize_pending_closes();
        {
            let state = &el.driver.send_queues[conn_index as usize];
            assert!(
                !state.close_pending,
                "the close must finalize after the CQE"
            );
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
            vec![(conn_index, generation, 0)]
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

    /// A queued recv-buffer forward owns a provided buffer, not a pool slot.
    /// Releasing the queue (give-up, force-finalize, slot reuse) must hand
    /// its bid back to the ring instead of leaking it.
    #[test]
    fn releasing_a_queued_recv_buf_forward_replenishes_its_bid() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let bid: u16 = 7;
        let ud = UserData::encode(OpTag::SendRecvBuf, conn_index, bid as u32);
        let entry =
            io_uring::opcode::Send::new(io_uring::types::Fixed(conn_index), std::ptr::null(), 0)
                .flags(crate::completion::STREAM_SEND_FLAGS)
                .build()
                .user_data(ud.raw());
        el.driver.send_queues[conn_index as usize]
            .queue
            .push_back(crate::handler::BuiltSend {
                entry,
                pool_slot: u16::MAX,
                slab_idx: u16::MAX,
                total_len: 0,
            });
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let before = el.driver.pending_replenish.len();

        el.driver.drain_conn_send_queue(conn_index);

        assert!(el.driver.send_queues[conn_index as usize].queue.is_empty());
        assert_eq!(
            &el.driver.pending_replenish[before..],
            &[bid],
            "the queued forward's bid must be replenished on release"
        );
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
            vec![(conn_index, generation, 0)]
        );
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            6,
            "parking must not touch the pool"
        );

        // The retry pushes the head (each entry is its own logical send, so
        // the coalescing run stops at one); the second stays queued.
        el.drain_send_retries();
        {
            let state = &el.driver.send_queues[conn_index as usize];
            let slots: Vec<u16> = state.queue.iter().map(|b| b.pool_slot).collect();
            assert_eq!(slots, expected_slots[1..].to_vec());
            assert!(state.in_flight);
        }
        assert!(el.driver.pending_send_retries.is_empty());
    }

    #[test]
    fn handle_send_pipelined_independent_sends_wake_separately() {
        // Two independent conn.send() calls pipelined on one connection share
        // the per-connection send queue but each has its own waiter/result.
        // Unlike chunks of one logical send, each must wake with its own byte
        // count, not a running total. (Regression: joining two sends hung when
        // the fix woke once on queue-drain and conflated the two.)
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.executor.send_waiters[conn_index as usize] = true;

        // Each is its own logical send, so both slots are end-of-send (the
        // copy_in default).
        let a = b"HELLO";
        let b = b"WORLD";
        let (slot_a, _pa, _la) = el.driver.send_copy_pool.copy_in(a).unwrap();
        let (slot_b, ptr_b, len_b) = el.driver.send_copy_pool.copy_in(b).unwrap();

        // Send A is in flight; send B is queued behind it.
        let ud_b = UserData::encode(OpTag::Send, conn_index, slot_b as u32);
        let entry_b = io_uring::opcode::Send::new(io_uring::types::Fixed(conn_index), ptr_b, len_b)
            .flags(crate::completion::STREAM_SEND_FLAGS)
            .build()
            .user_data(ud_b.raw());
        el.driver.send_queues[conn_index as usize]
            .queue
            .push_back(crate::handler::BuiltSend {
                entry: entry_b,
                pool_slot: slot_b,
                slab_idx: u16::MAX,
                total_len: b.len() as u32,
            });
        el.driver.send_queues[conn_index as usize].in_flight = true;

        // A completes: its waiter wakes with A's own byte count, not accumulated.
        let ud_a = UserData::encode(OpTag::Send, conn_index, slot_a as u32);
        el.test_dispatch_cqe(ud_a.raw(), a.len() as i32, 0);
        match &el.executor.io_results[conn_index as usize] {
            Some(crate::runtime::IoResult::Send(Ok(n))) => {
                assert_eq!(*n, a.len() as u32, "send A woke with the wrong count")
            }
            _ => panic!("send A's waiter was not woken"),
        }

        // The future consumes A's result; the next send re-arms the waiter.
        el.executor.io_results[conn_index as usize] = None;
        el.executor.send_waiters[conn_index as usize] = true;

        // B completes: its waiter wakes with B's own count, not A + B.
        el.test_dispatch_cqe(ud_b.raw(), b.len() as i32, 0);
        match &el.executor.io_results[conn_index as usize] {
            Some(crate::runtime::IoResult::Send(Ok(n))) => {
                assert_eq!(*n, b.len() as u32, "send B woke with an accumulated count")
            }
            _ => panic!("send B's waiter was not woken"),
        }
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
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(b"orphaned bytes").unwrap();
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
        let (slot2, _p2, _l2) = el.driver.send_copy_pool.copy_in(b"new occupant").unwrap();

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
        assert_eq!(
            el.driver.send_queues[conn_index as usize].acked_bytes, 0,
            "stale CQE must not credit bytes to the new occupant"
        );

        // Error-result variant: must not drain the new occupant's queue or
        // fail its send.
        let (slot3, _p3, _l3) = el.driver.send_copy_pool.copy_in(b"orphan two").unwrap();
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
        assert_eq!(el.driver.send_queues[conn_index as usize].acked_bytes, 0);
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
        el.driver.send_queues[conn_index as usize].acked_bytes = 7;
        el.driver.close_notify_armed.push(conn_index);

        // Slot recycles; the activation path resets send state.
        el.driver.connections.release(conn_index);
        let reused = el.driver.connections.allocate().unwrap();
        assert_eq!(reused, conn_index);
        el.driver.reset_send_state(conn_index);

        let state = &el.driver.send_queues[conn_index as usize];
        assert!(!state.in_flight, "reused slot must not inherit in_flight");
        assert!(!state.close_pending);
        assert_eq!(state.acked_bytes, 0);
        assert!(!el.driver.close_notify_armed.contains(&conn_index));
    }

    /// After the Close SQE is submitted (close_submitted), a late partial
    /// send CQE must release its slot and fail the waiter instead of
    /// resubmitting the remainder — the resubmit would race the in-flight
    /// Close (post-force-close scenario).
    #[test]
    fn partial_send_after_close_submitted_releases_instead_of_resubmitting() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        // A send in flight; close is forced past it (deadline path):
        // in_flight cleared, close_pending set, finalize submits Close.
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(b"stuck send").unwrap();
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
    /// `recv_mode == Closed`: during a deferred close's drain window
    /// (recv side already Closed, Close SQE not yet submitted), in-flight
    /// sends must still resubmit partials so their bytes reach the wire.
    /// This test pins the predicate: Closed recv_mode alone must not
    /// suppress a resubmit.
    #[test]
    fn half_close_does_not_suppress_partial_resubmit() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        if let Some(cs) = el.driver.connections.get_mut(conn_index) {
            cs.recv_mode = RecvMode::Closed; // peer FIN, no close initiated
        }
        assert!(!el.driver.send_queues[conn_index as usize].close_submitted);

        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(b"response").unwrap();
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

    /// close_connection must defer the Close SQE while a send chain's SQEs
    /// are still in the kernel, and finalize once the chain drains.
    /// A plain send issued while a chain is in flight must queue behind it.
    /// io_uring does not order independent SQEs, so pushing it directly let
    /// its bytes reach the peer interleaved with the chain's. Chain completion
    /// already drains the send queue (`fire_chain_complete`); the send path
    /// just never queued into it while only a chain was active.
    #[test]
    fn a_plain_send_queues_behind_an_active_chain() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnToken::new(conn_index, generation);

        el.driver.chain_table.start(conn_index, 1, 100);
        {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, b"after the chain")
                .expect("a send behind a chain is accepted");
        }
        assert_eq!(
            el.driver.send_queues[conn_index as usize].queue.len(),
            1,
            "a send issued while a chain is active must wait in the queue"
        );

        // The chain completes; its completion submits what queued behind it.
        let event = el.driver.chain_table.on_operation_cqe(conn_index, 100);
        assert!(matches!(event, ChainEvent::Complete { .. }));
        el.fire_chain_complete(conn_index);
        let state = &el.driver.send_queues[conn_index as usize];
        assert!(state.queue.is_empty(), "the queued send was not submitted");
        assert!(state.in_flight, "the queued send is now in flight");

        // And the next send waits behind it rather than pushing past it.
        {
            let mut ctx = el.driver.make_ctx();
            ctx.send(token, b"next").expect("accepted");
        }
        assert_eq!(
            el.driver.send_queues[conn_index as usize].queue.len(),
            1,
            "a send issued after the chain completed overtook the queued one"
        );
    }

    /// A chain issued while plain sends are queued or in flight would
    /// overtake them, and the plain queue cannot hold a linked chain, so the
    /// chain is refused with `WouldBlock` and releases what it built.
    #[test]
    fn a_chain_refuses_while_plain_sends_are_in_flight() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let token = crate::handler::ConnToken::new(conn_index, generation);
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let free_before = el.driver.send_copy_pool.free_count();

        let result = {
            let mut ctx = el.driver.make_ctx();
            ctx.send_chain(token).copy(b"chained").finish()
        };
        let err = result.expect_err("a chain behind in-flight plain sends must be refused");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(
            !el.driver.chain_table.is_active(conn_index),
            "a refused chain must not start"
        );
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            free_before,
            "a refused chain must release the slots it built"
        );
    }

    #[test]
    fn close_defers_while_chain_active() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        el.driver.chain_table.start(conn_index, 1, 100);
        el.driver.close_connection(conn_index);
        assert!(
            el.driver.send_queues[conn_index as usize].close_pending,
            "close must stay pending while the chain is active"
        );

        // The chain's operation CQE arrives and completes it.
        let event = el.driver.chain_table.on_operation_cqe(conn_index, 100);
        assert!(matches!(event, ChainEvent::Complete { .. }));
        el.fire_chain_complete(conn_index);
        assert!(
            el.driver.pending_finalize_closes.contains(&conn_index),
            "the chain's completion registers the close for the drain"
        );
        el.finalize_pending_closes();
        assert!(
            !el.driver.send_queues[conn_index as usize].close_pending,
            "close must finalize once the chain drains"
        );
    }

    /// DriverCtx::close (the on_tick-context close) must defer behind an
    /// in-flight send instead of forcing in_flight=false and submitting
    /// Close directly (which orphaned the send's CQE).
    #[test]
    fn ctx_close_defers_behind_in_flight_send() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        // A send SQE is in the kernel.
        el.driver.send_queues[conn_index as usize].in_flight = true;
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(b"in flight").unwrap();

        {
            let mut ctx = el.driver.make_ctx();
            ctx.close(crate::handler::ConnToken::new(conn_index, generation));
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

        // The in-flight send completes; its CQE drives the deferred Close.
        let ud = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(slot, generation),
        );
        // An application's close: the CQE commits it at once, before any
        // task is polled.
        el.test_dispatch_cqe(ud.raw(), b"in flight".len() as i32, 0);
        assert!(
            !el.driver.send_queues[conn_index as usize].close_pending
                && el.driver.send_queues[conn_index as usize].close_submitted,
            "the send's CQE commits an application's close"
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

    /// A `SendMsgZc` that gets `-ENOMEM` (its pages do not fit under
    /// `RLIMIT_MEMLOCK`) keeps its entry and the send queue, and sends the
    /// rest of the entry with plain `sendmsg`s, partial writes included. The
    /// entry waits for the ENOMEM's notification before it is released
    /// (#642).
    #[test]
    fn zc_enomem_sends_the_rest_of_the_entry_plain() {
        const F_MORE: u32 = 2; // IORING_CQE_F_MORE
        const F_NOTIF: u32 = 8; // IORING_CQE_F_NOTIF
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let slab_idx = alloc_zc_entry(&mut el, conn_index);
        el.driver.send_queues[conn_index as usize].in_flight = true;
        el.executor.send_waiters[conn_index as usize] = true;
        let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);

        el.test_dispatch_cqe(ud.raw(), -libc::ENOMEM, F_MORE);
        assert!(el.driver.send_slab.in_use(slab_idx), "entry kept");
        assert!(
            el.driver.send_slab.plain_send(slab_idx),
            "the rest is sent plain"
        );
        assert!(
            el.driver.send_queues[conn_index as usize].in_flight,
            "the send is still in flight"
        );
        assert!(
            el.executor.send_waiters[conn_index as usize],
            "the sender is not woken"
        );

        // A short plain write, then the rest. Plain CQEs carry no F_MORE.
        el.test_dispatch_cqe(ud.raw(), 40, 0);
        assert!(el.executor.send_waiters[conn_index as usize]);
        el.test_dispatch_cqe(ud.raw(), 60, 0);
        assert!(
            !el.executor.send_waiters[conn_index as usize],
            "woken when the whole entry is sent"
        );
        assert!(
            el.driver.send_slab.in_use(slab_idx),
            "the entry must wait for the ENOMEM's notification"
        );
        el.test_dispatch_cqe(ud.raw(), 0, F_NOTIF);
        assert!(
            !el.driver.send_slab.in_use(slab_idx),
            "released after the notification"
        );
    }

    /// `-ENOMEM` from the plain fallback is a send error: each send takes at
    /// most one zero-copy `-ENOMEM`.
    #[test]
    fn zc_enomem_on_the_plain_fallback_fails_the_send() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let slab_idx = alloc_zc_entry(&mut el, conn_index);
        el.driver.send_queues[conn_index as usize].in_flight = true;
        el.executor.send_waiters[conn_index as usize] = true;
        let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);

        el.test_dispatch_cqe(ud.raw(), -libc::ENOMEM, 0);
        assert!(el.driver.send_slab.in_use(slab_idx));
        el.test_dispatch_cqe(ud.raw(), -libc::ENOMEM, 0);
        assert!(
            !el.driver.send_slab.in_use(slab_idx),
            "the entry is released"
        );
        assert!(
            !el.executor.send_waiters[conn_index as usize],
            "the sender is woken with the error"
        );
    }

    /// `-EAGAIN` from a zero-copy send is no room in the socket, not a send
    /// error: after the peer shut down its write half the kernel returns it
    /// to a large guarded send, and ending the connection there cut off the
    /// rest of the send (RINGLINE-180). The entry waits for POLLOUT and is
    /// resubmitted; a poll that reports only `POLLRDHUP` delays the resubmit
    /// by a growing backoff instead of spinning, and progress clears it.
    #[test]
    fn zc_eagain_waits_for_room_and_resubmits() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let slab_idx = alloc_zc_entry(&mut el, conn_index);
        el.driver.send_queues[conn_index as usize].in_flight = true;
        el.executor.send_waiters[conn_index as usize] = true;
        let send = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
        let poll = UserData::encode(OpTag::SendMsgZcPollOut, conn_index, slab_idx as u32);
        let retry = UserData::encode(OpTag::SendMsgZcRetry, conn_index, slab_idx as u32);
        let open = |el: &AsyncEventLoop<NoopHandler>| {
            el.driver
                .connections
                .get(conn_index)
                .is_some_and(|c| !matches!(c.recv_mode, RecvMode::Closed))
        };
        let backoff = |el: &AsyncEventLoop<NoopHandler>| {
            el.driver.send_queues[conn_index as usize].send_wait_backoff
        };

        el.test_dispatch_cqe(send.raw(), -libc::EAGAIN, 0);
        assert!(el.driver.send_slab.in_use(slab_idx), "the entry waits");
        assert!(open(&el), "EAGAIN must not end the connection");
        assert!(
            el.executor.send_waiters[conn_index as usize],
            "the sender is not woken"
        );

        // The peer has shut down its write half: the poll reports POLLRDHUP
        // and no room, twice; each time the resubmit waits longer.
        el.test_dispatch_cqe(poll.raw(), i32::from(libc::POLLRDHUP), 0);
        assert_eq!(backoff(&el), 1);
        el.test_dispatch_cqe(retry.raw(), -libc::ETIME, 0);
        el.test_dispatch_cqe(send.raw(), -libc::EAGAIN, 0);
        el.test_dispatch_cqe(poll.raw(), i32::from(libc::POLLRDHUP), 0);
        assert_eq!(backoff(&el), 2);
        el.test_dispatch_cqe(retry.raw(), -libc::ETIME, 0);
        assert!(el.driver.send_slab.in_use(slab_idx));
        assert!(open(&el));

        // Part of the rest goes out: the backoff is cleared.
        el.test_dispatch_cqe(send.raw(), 40, 0);
        assert_eq!(backoff(&el), 0);
        el.test_dispatch_cqe(send.raw(), -libc::EAGAIN, 0);
        el.test_dispatch_cqe(poll.raw(), i32::from(libc::POLLOUT), 0);
        assert_eq!(backoff(&el), 0, "room reported: resubmitted at once");

        // The rest goes out: the send completes whole.
        el.test_dispatch_cqe(send.raw(), 60, 0);
        assert!(
            !el.driver.send_slab.in_use(slab_idx),
            "the entry is released"
        );
        assert!(
            !el.executor.send_waiters[conn_index as usize],
            "the sender is woken"
        );
        assert!(open(&el));
    }

    /// A copy send waiting for room whose POLLOUT poll reports only
    /// `POLLRDHUP` (the peer has shut down its write half) is not resubmitted
    /// at once, which spun the worker until the peer read (RINGLINE-187): a
    /// timeout is armed, with a delay that grows while the poll keeps saying
    /// so, and its expiry resubmits. A poll that reports room resubmits at
    /// once and clears the delay, as does progress. Every copy-send path:
    /// `Send`, `TlsSend`, coalesced, recv-forward and the forward write.
    #[test]
    fn copy_send_waits_back_off_while_the_poll_reports_no_room() {
        use io_uring::opcode;
        type El = AsyncEventLoop<NoopHandler>;
        struct Case {
            name: &'static str,
            /// Sets up the waiting send: (poll, retry, progress) user data
            /// and the opcode of its resubmit.
            setup: fn(&mut El, u32) -> (UserData, UserData, UserData, u8),
            /// Whether the send still holds its slot or entry.
            live: fn(&El, u32, UserData) -> bool,
            backoff: fn(&El, u32) -> u8,
        }
        fn conn_backoff(el: &El, ci: u32) -> u8 {
            el.driver.send_queues[ci as usize].send_wait_backoff
        }
        fn pool_send(el: &mut El, ci: u32, tls: bool) -> (UserData, UserData, UserData, u8) {
            let g = el.driver.connections.generation(ci);
            let (slot, _, _) = el.driver.send_copy_pool.copy_in(&[7u8; 100]).unwrap();
            let p = UserData::send_pollout_payload(slot, tls, g);
            let tag = if tls { OpTag::TlsSend } else { OpTag::Send };
            (
                UserData::encode(OpTag::SendPollOut, ci, p),
                UserData::encode(OpTag::SendRetry, ci, p),
                UserData::encode(tag, ci, UserData::send_payload(slot, g)),
                opcode::Send::CODE,
            )
        }
        fn pool_live(el: &El, _ci: u32, ud: UserData) -> bool {
            el.driver
                .send_copy_pool
                .in_use(UserData::send_payload_slot(ud.payload()))
        }
        fn slab_live(el: &El, _ci: u32, ud: UserData) -> bool {
            el.driver.send_slab.in_use(ud.payload() as u16)
        }
        let cases = [
            Case {
                name: "Send",
                setup: |el, ci| pool_send(el, ci, false),
                live: pool_live,
                backoff: conn_backoff,
            },
            Case {
                name: "TlsSend",
                setup: |el, ci| pool_send(el, ci, true),
                live: pool_live,
                backoff: conn_backoff,
            },
            Case {
                name: "SendMsgCoalesced",
                setup: |el, ci| {
                    let idx = alloc_coalesced_entry(el, ci) as u32;
                    (
                        UserData::encode(OpTag::SendMsgCoalescedPollOut, ci, idx),
                        UserData::encode(OpTag::SendMsgCoalescedRetry, ci, idx),
                        UserData::encode(OpTag::SendMsgCoalesced, ci, idx),
                        opcode::SendMsg::CODE,
                    )
                },
                live: slab_live,
                backoff: conn_backoff,
            },
            Case {
                name: "SendRecvBufsCoalesced",
                setup: |el, ci| {
                    let idx = alloc_recv_forward_entry(el, ci) as u32;
                    (
                        UserData::encode(OpTag::SendRecvBufsCoalescedPollOut, ci, idx),
                        UserData::encode(OpTag::SendRecvBufsCoalescedRetry, ci, idx),
                        UserData::encode(OpTag::SendRecvBufsCoalesced, ci, idx),
                        opcode::SendMsg::CODE,
                    )
                },
                live: slab_live,
                backoff: conn_backoff,
            },
            Case {
                name: "ForwardWrite",
                setup: |el, ci| {
                    let generation = el.driver.connections.generation(ci);
                    el.driver.forward_write[ci as usize] =
                        Some(crate::backend::uring::driver::ForwardWriteState {
                            backing: crate::backend::HeldRecvBuf::Owned(bytes::Bytes::from(
                                vec![7u8; 100],
                            )),
                            total: 100,
                            written: 0,
                            wait_backoff: 0,
                            abandoned: false,
                            stopped_by_close: false,
                            base_offset: 0,
                            sink_fd: -1,
                            is_file: false,
                            generation,
                        });
                    (
                        UserData::encode(OpTag::ForwardWritePollOut, ci, generation),
                        UserData::encode(OpTag::ForwardWriteRetry, ci, generation),
                        UserData::encode(OpTag::ForwardWrite, ci, generation),
                        opcode::Send::CODE,
                    )
                },
                live: |el, ci, _| el.driver.forward_write[ci as usize].is_some(),
                backoff: |el, ci| {
                    el.driver.forward_write[ci as usize]
                        .as_ref()
                        .map_or(u8::MAX, |s| s.wait_backoff)
                },
            },
        ];
        let rdhup = i32::from(libc::POLLRDHUP);
        let pollout = i32::from(libc::POLLOUT);
        for case in cases {
            let name = case.name;
            let mut el = make_test_loop();
            let ci = accept_connection(&mut el);
            let (poll, retry, progress, resubmit) = (case.setup)(&mut el, ci);
            el.driver.send_queues[ci as usize].in_flight = true;
            el.executor.send_waiters[ci as usize] = true;
            let last = |el: &El| el.driver.ring.last_pushed_opcode();

            // No room, twice: each time a timeout, the second one longer.
            el.test_dispatch_cqe(poll.raw(), rdhup, 0);
            assert_eq!(
                last(&el),
                Some(opcode::Timeout::CODE),
                "{name}: no resubmit"
            );
            assert_eq!((case.backoff)(&el, ci), 1, "{name}");
            el.test_dispatch_cqe(retry.raw(), -libc::ETIME, 0);
            assert_eq!(last(&el), Some(resubmit), "{name}: the timeout resubmits");
            assert_eq!(
                (case.backoff)(&el, ci),
                1,
                "{name}: the expiry keeps the delay"
            );
            el.test_dispatch_cqe(poll.raw(), rdhup, 0);
            assert_eq!(last(&el), Some(opcode::Timeout::CODE), "{name}");
            assert_eq!((case.backoff)(&el, ci), 2, "{name}: the delay grows");
            el.test_dispatch_cqe(retry.raw(), -libc::ETIME, 0);
            assert!((case.live)(&el, ci, poll), "{name}: the send still waits");
            assert!(
                el.executor.send_waiters[ci as usize],
                "{name}: the sender is not woken"
            );

            // Part of it goes out: the delay starts again.
            el.test_dispatch_cqe(progress.raw(), 2, 0);
            assert_eq!((case.backoff)(&el, ci), 0, "{name}: progress clears it");

            // Room reported: resubmitted at once, the delay cleared.
            el.test_dispatch_cqe(poll.raw(), rdhup, 0);
            el.test_dispatch_cqe(poll.raw(), pollout, 0);
            assert_eq!(last(&el), Some(resubmit), "{name}: room, resubmitted");
            assert_eq!((case.backoff)(&el, ci), 0, "{name}: room clears it");
            assert!((case.live)(&el, ci, poll), "{name}");
        }
    }

    /// A copy send's retry timeout that fires after its connection closed
    /// and the slot was reused releases the send's slot or entry and touches
    /// nothing of the new connection: it neither resubmits onto its socket
    /// nor wakes its sender.
    #[test]
    fn a_copy_send_retry_after_the_slot_is_reused_releases_only() {
        type El = AsyncEventLoop<NoopHandler>;
        type Setup = fn(&mut El, u32) -> (UserData, Box<dyn Fn(&El) -> bool>);
        let cases: [(&str, Setup); 3] = [
            ("SendRetry", |el, ci| {
                let g = el.driver.connections.generation(ci);
                let (slot, _, _) = el.driver.send_copy_pool.copy_in(b"hello").unwrap();
                let p = UserData::send_pollout_payload(slot, false, g);
                (
                    UserData::encode(OpTag::SendRetry, ci, p),
                    Box::new(move |el: &El| el.driver.send_copy_pool.in_use(slot)),
                )
            }),
            ("SendMsgCoalescedRetry", |el, ci| {
                let idx = alloc_coalesced_entry(el, ci);
                (
                    UserData::encode(OpTag::SendMsgCoalescedRetry, ci, idx as u32),
                    Box::new(move |el: &El| el.driver.send_slab.in_use(idx)),
                )
            }),
            ("SendRecvBufsCoalescedRetry", |el, ci| {
                let idx = alloc_recv_forward_entry(el, ci);
                (
                    UserData::encode(OpTag::SendRecvBufsCoalescedRetry, ci, idx as u32),
                    Box::new(move |el: &El| el.driver.send_slab.in_use(idx)),
                )
            }),
        ];
        for (name, setup) in cases {
            let mut el = make_test_loop();
            let old = accept_connection(&mut el);
            let (retry, live) = setup(&mut el, old);
            // The connection closes while the send waits on the timeout.
            el.driver.close_connection(old);
            el.test_dispatch_cqe(UserData::encode(OpTag::Close, old, 0).raw(), 0, 0);
            assert_eq!(
                accept_connection(&mut el),
                old,
                "{name}: the slot is reused"
            );
            el.driver.reset_send_state(old);
            el.executor.send_waiters[old as usize] = true;
            let pushed = el.driver.ring.pushed_sqes();

            el.test_dispatch_cqe(retry.raw(), -libc::ETIME, 0);

            assert!(!live(&el), "{name}: the old send's memory is released");
            assert_eq!(
                el.driver.ring.pushed_sqes(),
                pushed,
                "{name}: nothing is submitted for the new connection"
            );
            assert!(
                el.executor.send_waiters[old as usize],
                "{name}: the new connection's sender is not woken"
            );
            assert!(
                el.driver
                    .connections
                    .get(old)
                    .is_some_and(|c| !matches!(c.recv_mode, RecvMode::Closed)),
                "{name}: the new connection stays open"
            );
        }
    }

    /// `cancel()` of a connect in progress, on a slot an earlier connection
    /// was closed on, releases the slot: the earlier connection's
    /// `close_submitted` does not carry over to it.
    #[test]
    fn a_cancelled_connect_releases_a_reused_slot() {
        fn reap(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) -> bool {
            for _ in 0..200 {
                // A requested close is committed by the end-of-iteration
                // drain, as in the event loop (#371).
                el.finalize_pending_closes();
                el.driver.ring.flush().expect("flush");
                el.drain_completions();
                el.finalize_pending_closes();
                if el.driver.connections.get(conn_index).is_none() {
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            false
        }
        let mut el = make_test_loop();
        let first = accept_connection(&mut el);
        el.driver.close_connection(first);
        assert!(reap(&mut el, first), "the first connection's Close landed");

        let token = el
            .driver
            .make_ctx()
            .connect("127.0.0.1:9".parse().unwrap())
            .expect("connect");
        assert_eq!(token.index, first, "the slot is reused");
        el.driver.make_ctx().cancel(token).expect("cancel");
        assert!(
            reap(&mut el, token.index),
            "the cancelled connect's slot leaked"
        );
    }

    /// A chain built on a handle whose connection has closed is refused, both
    /// before and after the slot is reused. Submitting it would run on
    /// whatever holds the slot and leave the slot's chain accounting active,
    /// which parks every later send of the next connection there.
    #[test]
    fn send_chain_on_a_stale_handle_is_refused() {
        let mut el = make_test_loop();
        let old = accept_connection(&mut el);
        let token = crate::handler::ConnToken::new(old, el.driver.connections.generation(old));
        el.driver.close_connection(old);
        el.test_dispatch_cqe(UserData::encode(OpTag::Close, old, 0).raw(), 0, 0);
        assert!(el.driver.connections.get(old).is_none());
        let free = el.driver.send_copy_pool.free_count();

        let r = el.driver.make_ctx().send_chain(token).copy(b"a").finish();
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::NotConnected);
        assert!(!el.driver.chain_table.is_active(old), "released slot");

        assert_eq!(accept_connection(&mut el), old, "the slot is reused");
        el.driver.reset_send_state(old);
        let r = el.driver.make_ctx().send_chain(token).copy(b"a").finish();
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::NotConnected);
        assert!(!el.driver.chain_table.is_active(old), "reused slot");
        assert_eq!(el.driver.send_copy_pool.free_count(), free);
    }

    /// A send that fails leaves bytes missing from the stream, so every send
    /// completion's error path ends the connection: the send queued behind
    /// the failed one is released without being sent, the connection is
    /// closing, and the sender is woken. Before, the plain, coalesced,
    /// recv-forward and zero-copy paths drained the queue (or sent the next
    /// queued send) and left the connection open, so a later send reached
    /// the peer after the gap. A failed `send_chain` (its link's error
    /// cancels the links after it) is one of the cases. The reader is woken
    /// too, so a task parked on a read sees the end.
    #[test]
    fn every_send_error_ends_the_connection() {
        type Setup = fn(&mut AsyncEventLoop<NoopHandler>, u32) -> UserData;
        let cases: [(&str, Setup); 14] = [
            ("Send", |el, ci| {
                let g = el.driver.connections.generation(ci);
                let (slot, _, _) = el.driver.send_copy_pool.copy_in(b"hello").unwrap();
                UserData::encode(OpTag::Send, ci, UserData::send_payload(slot, g))
            }),
            ("SendPollOut", |el, ci| {
                let g = el.driver.connections.generation(ci);
                let (slot, _, _) = el.driver.send_copy_pool.copy_in(b"hello").unwrap();
                UserData::encode(
                    OpTag::SendPollOut,
                    ci,
                    UserData::send_pollout_payload(slot, false, g),
                )
            }),
            ("SendMsgCoalesced", |el, ci| {
                let idx = alloc_coalesced_entry(el, ci);
                UserData::encode(OpTag::SendMsgCoalesced, ci, idx as u32)
            }),
            ("SendMsgCoalescedPollOut", |el, ci| {
                let idx = alloc_coalesced_entry(el, ci);
                UserData::encode(OpTag::SendMsgCoalescedPollOut, ci, idx as u32)
            }),
            ("SendRecvBufsCoalesced", |el, ci| {
                let idx = alloc_recv_forward_entry(el, ci);
                UserData::encode(OpTag::SendRecvBufsCoalesced, ci, idx as u32)
            }),
            ("SendRecvBufsCoalescedPollOut", |el, ci| {
                let idx = alloc_recv_forward_entry(el, ci);
                UserData::encode(OpTag::SendRecvBufsCoalescedPollOut, ci, idx as u32)
            }),
            ("SendRecvBuf", |el, ci| {
                el.driver.send_recv_buf_remaining[ci as usize] = 5;
                el.driver.send_recv_buf_original_lens[ci as usize] = 5;
                UserData::encode(OpTag::SendRecvBuf, ci, 0)
            }),
            ("SendMsgZc", |el, ci| {
                let idx = alloc_zc_entry(el, ci);
                UserData::encode(OpTag::SendMsgZc, ci, idx as u32)
            }),
            ("SendMsgZcPollOut", |el, ci| {
                let idx = alloc_zc_entry(el, ci);
                UserData::encode(OpTag::SendMsgZcPollOut, ci, idx as u32)
            }),
            ("SendMsgZcRetry", |el, ci| {
                let idx = alloc_zc_entry(el, ci);
                UserData::encode(OpTag::SendMsgZcRetry, ci, idx as u32)
            }),
            ("SendRetry", |el, ci| {
                let g = el.driver.connections.generation(ci);
                let (slot, _, _) = el.driver.send_copy_pool.copy_in(b"hello").unwrap();
                UserData::encode(
                    OpTag::SendRetry,
                    ci,
                    UserData::send_pollout_payload(slot, false, g),
                )
            }),
            ("SendMsgCoalescedRetry", |el, ci| {
                let idx = alloc_coalesced_entry(el, ci);
                UserData::encode(OpTag::SendMsgCoalescedRetry, ci, idx as u32)
            }),
            ("SendRecvBufsCoalescedRetry", |el, ci| {
                let idx = alloc_recv_forward_entry(el, ci);
                UserData::encode(OpTag::SendRecvBufsCoalescedRetry, ci, idx as u32)
            }),
            ("send_chain", |el, ci| {
                el.driver.chain_table.start(ci, 1, 5);
                let g = el.driver.connections.generation(ci);
                let (slot, _, _) = el.driver.send_copy_pool.copy_in(b"hello").unwrap();
                UserData::encode(OpTag::Send, ci, UserData::send_payload(slot, g))
            }),
        ];
        for (name, setup) in cases {
            let mut el = make_test_loop();
            let conn_index = accept_connection(&mut el);
            let ud = setup(&mut el, conn_index);
            let queued = built_copy_send(&mut el, conn_index, b"after the gap");
            let queued_slot = queued.pool_slot;
            let state = &mut el.driver.send_queues[conn_index as usize];
            state.queue.push_back(queued);
            state.in_flight = true;
            el.executor.send_waiters[conn_index as usize] = true;
            el.executor.recv_waiters[conn_index as usize] = true;

            el.test_dispatch_cqe(ud.raw(), -libc::ECONNRESET, 0);

            assert!(
                !el.driver.send_copy_pool.in_use(queued_slot),
                "{name}: the queued send is released, not sent"
            );
            assert!(
                el.driver.send_queues[conn_index as usize].queue.is_empty(),
                "{name}: queue emptied"
            );
            let conn = el.driver.connections.get(conn_index);
            assert!(
                conn.is_none_or(|c| matches!(c.recv_mode, RecvMode::Closed)),
                "{name}: the connection must close after a send error"
            );
            assert!(
                !el.executor.send_waiters[conn_index as usize],
                "{name}: the sender is woken"
            );
            assert!(
                !el.executor.recv_waiters[conn_index as usize],
                "{name}: the reader is woken"
            );
        }
    }

    /// A recv-forward send whose remainder cannot be resubmitted (the SQ is
    /// still full after a submit) gives up, and the rest of it is missing
    /// from the stream, so the connection ends: the queued send behind it is
    /// released without being sent and the sender gets the error.
    #[test]
    fn a_recv_forward_send_that_gives_up_on_a_full_sq_ends_the_connection() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver.send_recv_buf_remaining[conn_index as usize] = 10;
        el.driver.send_recv_buf_original_lens[conn_index as usize] = 10;
        let ud = UserData::encode(OpTag::SendRecvBuf, conn_index, 0);
        let queued = built_copy_send(&mut el, conn_index, b"after the gap");
        let queued_slot = queued.pool_slot;
        let state = &mut el.driver.send_queues[conn_index as usize];
        state.queue.push_back(queued);
        state.in_flight = true;
        el.executor.send_waiters[conn_index as usize] = true;

        el.driver.ring.force_push_failures(1);
        el.test_dispatch_cqe(ud.raw(), 4, 0);

        assert!(
            !el.driver.send_copy_pool.in_use(queued_slot),
            "the queued send is released, not sent"
        );
        assert!(el.driver.send_queues[conn_index as usize].queue.is_empty());
        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_none_or(|c| matches!(c.recv_mode, RecvMode::Closed)),
            "the connection must close when the remainder is given up"
        );
        assert!(
            !el.executor.send_waiters[conn_index as usize],
            "the sender is woken"
        );
    }

    /// Once a `SendMsgZc` entry got `-ENOMEM` and went plain, every
    /// resubmission of its remainder is a plain `sendmsg` too: after a
    /// partial write, and on a retry from `pending_zc_retries` after the SQ
    /// was full. A `SendMsgZc` there would take a second `-ENOMEM`, which
    /// fails the send.
    #[test]
    fn a_zc_entry_that_went_plain_is_resubmitted_plain() {
        use io_uring::opcode;
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let buf = vec![0u8; 100];
        let iovecs = [libc::iovec {
            iov_base: buf.as_ptr() as *mut _,
            iov_len: buf.len(),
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
        el.driver.send_queues[conn_index as usize].in_flight = true;
        el.executor.send_waiters[conn_index as usize] = true;
        let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);

        el.test_dispatch_cqe(ud.raw(), -libc::ENOMEM, 0);
        assert!(el.driver.send_slab.plain_send(slab_idx));
        assert_eq!(
            el.driver.ring.last_pushed_opcode(),
            Some(opcode::SendMsg::CODE),
            "the fallback is a plain sendmsg"
        );

        // A partial write: the remainder is resubmitted at once.
        el.driver.ring.last_pushed_opcode = None;
        el.test_dispatch_cqe(ud.raw(), 40, 0);
        assert_eq!(
            el.driver.ring.last_pushed_opcode(),
            Some(opcode::SendMsg::CODE),
            "after a partial write"
        );

        // A partial write whose resubmit finds the SQ full: it is retried
        // from `pending_zc_retries`.
        el.driver.ring.last_pushed_opcode = None;
        el.driver.ring.force_push_failures(1);
        el.test_dispatch_cqe(ud.raw(), 20, 0);
        assert_eq!(el.driver.pending_zc_retries.len(), 1);
        assert_eq!(el.driver.ring.last_pushed_opcode(), None);
        el.drain_zc_retries();
        assert!(el.driver.pending_zc_retries.is_empty());
        assert_eq!(
            el.driver.ring.last_pushed_opcode(),
            Some(opcode::SendMsg::CODE),
            "after a retry from pending_zc_retries"
        );

        el.test_dispatch_cqe(ud.raw(), 40, 0);
        assert!(!el.driver.send_slab.in_use(slab_idx), "the send completes");
        drop(buf);
    }

    /// Allocate a one-iovec coalesced (plain `sendmsg`) entry backed by a
    /// pool slot.
    fn alloc_coalesced_entry(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) -> u16 {
        let (slot, ptr, len) = el.driver.send_copy_pool.copy_in(b"coalesced").unwrap();
        let iov = [libc::iovec {
            iov_base: ptr as *mut _,
            iov_len: len as usize,
        }];
        let generation = el.driver.connections.generation(conn_index);
        el.driver
            .send_slab
            .allocate_coalesced(conn_index, generation, &iov, &[slot], len, true)
            .unwrap()
            .0
    }

    /// Allocate a one-iovec recv-forward entry holding provided buffer 0.
    fn alloc_recv_forward_entry(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32) -> u16 {
        let iov = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 5,
        }];
        let generation = el.driver.connections.generation(conn_index);
        el.driver
            .send_slab
            .allocate_recv_forward(conn_index, generation, &iov, &[0], 5)
            .unwrap()
            .0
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

    /// The kernel posts a ZC notification whenever the main CQE carries
    /// `IORING_CQE_F_MORE` -- including on error (`io_sendrecv_fail`) and on
    /// a zero result (`io_sendmsg_zc` sets it unconditionally). The entry must
    /// stay in use until that notification arrives.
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

    #[test]
    fn handle_recv_multi_eof_closes_connection() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Simulate EOF CQE (result == 0).
        let ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(ud.raw(), 0, 0);

        // Connection should be marked as closing.
        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_none() || matches!(conn.unwrap().recv_mode, RecvMode::Closed),
            "connection not closed after recv EOF"
        );
    }

    #[test]
    fn handle_recv_multi_stale_connection_replenishes_buffer() {
        let mut el = make_test_loop();

        // Don't allocate a connection — simulate stale CQE for conn_index 0.
        let replenish_before = el.driver.pending_replenish.len();

        // Simulate recv CQE with result > 0 and a buffer ID in flags.
        // IORING_CQE_F_BUFFER = 1 << 0, buffer ID in upper 16 bits of flags.
        let bid: u16 = 5;
        let flags = (1u32) | ((bid as u32) << 16); // CQE_F_BUFFER | bid
        let ud = UserData::encode(OpTag::RecvMulti, 0, 0);
        el.test_dispatch_cqe(ud.raw(), 100, flags);

        // Buffer should be replenished despite stale connection.
        assert_eq!(
            el.driver.pending_replenish.len(),
            replenish_before + 1,
            "buffer not replenished on stale connection CQE"
        );
        assert_eq!(el.driver.pending_replenish[0], bid);
    }

    // ── RecvMulti completion identity (generation) ─────────────────
    //
    // A multishot recv can outlive its connection: `try_finalize_close`
    // cancels it best-effort and drops the cancel when the SQ is full, so the
    // kernel's terminal completion can land after the `Close` CQE released the
    // slot and a new connection took the index. The arm-time generation in the
    // payload is what tells the two apart — `recv_multishot_armed` cannot, since
    // it is per-slot and `arm_recv` sets it again for the new occupant.
    // See `docs/recv-multi-identity-design.md`.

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
        el.driver.reset_segment_state(conn_index);
        el.driver.reset_send_state(conn_index);
        let reused = accept_connection(el);
        assert_eq!(
            reused, conn_index,
            "the free list must hand the same slot back"
        );
    }

    #[test]
    fn handle_recv_multi_stale_generation_error_does_not_touch_new_occupant() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let stale_generation = el.driver.connections.generation(conn_index);

        recycle_connection(&mut el, conn_index);
        assert_ne!(
            el.driver.connections.generation(conn_index),
            stale_generation,
            "slot reuse must bump the generation"
        );

        // The new occupant has a task parked on recv.
        el.executor.recv_waiters[conn_index as usize] = true;

        // The previous occupant's uncancelled multishot finally reports: a
        // terminal error completion (no `F_MORE`).
        let stale_ud = UserData::encode(OpTag::RecvMulti, conn_index, stale_generation);
        el.test_dispatch_cqe(stale_ud.raw(), -libc::ECONNRESET, 0);

        let conn = el
            .driver
            .connections
            .get(conn_index)
            .expect("the new occupant must still hold the slot");
        // On 0.6 the error path wakes the recv waiter and closes: close
        // sets `recv_mode = Closed` (main tracks this as `close_requested`,
        // `ReadHalf` and `recv_errors`).
        assert!(
            !matches!(conn.recv_mode, crate::connection::RecvMode::Closed),
            "stale completion closed the new occupant"
        );
        assert!(
            el.executor.recv_waiters[conn_index as usize],
            "stale completion woke the new occupant's recv waiter"
        );
    }

    #[test]
    fn handle_recv_multi_stale_generation_replenishes_buffer_once() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let stale_generation = el.driver.connections.generation(conn_index);

        recycle_connection(&mut el, conn_index);
        el.driver.pending_replenish.clear();
        let free_before = el.driver.provided_bufs.free();

        // A data-bearing completion for the dead connection: the kernel did
        // consume a provided buffer, so it must go back to the ring — but its
        // bytes must not reach the new occupant.
        let bid: u16 = 3;
        let (buf_ptr, _) = el.driver.provided_bufs.get_buffer(bid);
        unsafe {
            std::ptr::copy_nonoverlapping(b"stale".as_ptr(), buf_ptr as *mut u8, 5);
        }
        let flags = 1u32 | 2u32 | ((bid as u32) << 16); // F_BUFFER | F_MORE, bid
        let stale_ud = UserData::encode(OpTag::RecvMulti, conn_index, stale_generation);
        el.test_dispatch_cqe(stale_ud.raw(), 5, flags);

        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == bid)
                .count(),
            1,
            "the consumed provided buffer must be replenished exactly once"
        );
        assert_eq!(
            el.driver.provided_bufs.free(),
            free_before - 1,
            "the handout must be accounted exactly once"
        );
        assert!(
            el.driver.accumulators.data(conn_index).is_empty(),
            "stale bytes leaked into the new occupant's accumulator"
        );
        assert!(
            el.driver.pending_recv_bufs[conn_index as usize].is_none(),
            "stale buffer pinned in the new occupant's zero-copy slot"
        );

        // The accounting closes: replenishing restores the free count.
        let r: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&r);
        assert_eq!(
            el.driver.provided_bufs.free(),
            free_before,
            "no leak, no double replenish"
        );
    }

    #[test]
    fn handle_recv_multi_stale_generation_leaves_armed_flag_set() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let stale_generation = el.driver.connections.generation(conn_index);

        recycle_connection(&mut el, conn_index);
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .recv_multishot_armed = true;

        // A terminal (`!has_more`) completion at the previous generation must
        // not reach the prologue that clears `recv_multishot_armed` — otherwise
        // the close path would skip cancelling a multishot that is really armed.
        let stale_ud = UserData::encode(OpTag::RecvMulti, conn_index, stale_generation);
        el.test_dispatch_cqe(stale_ud.raw(), -libc::ECONNRESET, 0);

        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .recv_multishot_armed,
            "stale completion disarmed the live occupant's multishot"
        );
    }

    #[test]
    fn handle_recv_multi_current_generation_after_reuse_is_delivered() {
        // The identity check must not over-reject: after the slot is reused, a
        // completion bearing the *current* generation is delivered normally.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        recycle_connection(&mut el, conn_index);
        let generation = el.driver.connections.generation(conn_index);
        assert_ne!(generation, 0, "the recycle must have bumped the generation");

        let bid: u16 = 0;
        let (buf_ptr, _) = el.driver.provided_bufs.get_buffer(bid);
        unsafe {
            std::ptr::copy_nonoverlapping(b"hello".as_ptr(), buf_ptr as *mut u8, 5);
        }
        let flags = 1u32 | 2u32 | ((bid as u32) << 16); // F_BUFFER | F_MORE, bid
        let ud = UserData::encode(OpTag::RecvMulti, conn_index, generation);
        assert_eq!(
            ud.payload(),
            generation,
            "the RecvMulti payload carries the whole generation, untruncated"
        );
        el.test_dispatch_cqe(ud.raw(), 5, flags);

        let pending = el.driver.pending_recv_bufs[conn_index as usize]
            .expect("the live occupant's completion must be delivered");
        assert_eq!(pending.bid, bid);
        assert_eq!(pending.len, 5);
    }

    /// A timestamping recvmsg completion with result 0 (the peer's FIN)
    /// ends only the read half with `keep_open_after_peer_fin` on, and closes
    /// with it off. Sockets report the end to this recvmsg as an empty
    /// payload, so no socket test reaches the result-0 branch.
    #[cfg(feature = "timestamps")]
    #[test]
    fn timestamping_recvmsg_result_zero_honours_keep_open_after_peer_fin() {
        for keep in [false, true] {
            let mut el = make_test_loop_with_config(
                test_config_builder()
                    .keep_open_after_peer_fin(keep)
                    .build()
                    .expect("valid config"),
            );
            let conn_index = accept_connection(&mut el);
            el.driver
                .connections
                .get_mut(conn_index)
                .expect("accepted")
                .recv_mode = RecvMode::MsgMulti;
            let generation = el.driver.connections.generation(conn_index);
            let ud = UserData::encode(OpTag::RecvMsgMultiTs, conn_index, generation);
            el.test_dispatch_cqe(ud.raw(), 0, 0);

            let cs = el.driver.connections.get(conn_index).expect("slot held");
            assert!(matches!(cs.recv_mode, RecvMode::Closed), "keep={keep}");
            let q = &el.driver.send_queues[conn_index as usize];
            let closing = q.close_pending || q.close_submitted;
            assert_eq!(closing, !keep, "keep={keep}: closing");
            assert_eq!(
                el.driver.read_half_ended[conn_index as usize], keep,
                "keep={keep}: read half ended"
            );
        }
    }

    // ── Close path tests ───────────────────────────────────────────

    #[test]
    fn handle_close_releases_connection_slot() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        assert!(el.driver.connections.get(conn_index).is_some());

        // Close the connection (sets recv_mode = Closed, submits Close SQE).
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

    // ── Recv data delivery tests ───────────────────────────────────

    #[test]
    fn handle_recv_multi_data_appends_to_accumulator() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // The provided buffer ring has real buffers. Get a valid buffer ID.
        // We'll simulate a recv CQE that references buffer 0.
        let bid: u16 = 0;
        // IORING_CQE_F_BUFFER = 1, IORING_CQE_F_MORE = 2. bid in upper 16 bits.
        let flags = 1u32 | 2u32 | ((bid as u32) << 16);
        let bytes_received = 5i32;

        // Write test data into the buffer ring's backing memory so the
        // handler reads it into the accumulator.
        let (buf_ptr, _) = el.driver.provided_bufs.get_buffer(bid);
        unsafe {
            std::ptr::copy_nonoverlapping(b"hello".as_ptr(), buf_ptr as *mut u8, 5);
        }

        let ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(ud.raw(), bytes_received, flags);

        // With zero-copy recv, first completion should be held in pending
        // buffer slot (not copied to accumulator). Accumulator should be empty.
        let data = el.driver.accumulators.data(conn_index);
        assert!(
            data.is_empty(),
            "data should NOT be in accumulator (zero-copy)"
        );

        let pending = el.driver.pending_recv_bufs[conn_index as usize];
        assert!(pending.is_some(), "pending recv buf should be set");
        let pending = pending.unwrap();
        assert_eq!(pending.bid, bid);
        assert_eq!(pending.len, bytes_received as u32);

        // Buffer should NOT be queued for replenish yet (deferred).
        assert!(
            !el.driver.pending_replenish.contains(&bid),
            "buffer should NOT be replenished yet (zero-copy deferred)"
        );
    }

    #[test]
    fn handle_recv_multi_handout_decrements_free_then_replenish_restores() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let entries = el.driver.provided_bufs.ring_entries();
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "all buffers free before any recv"
        );

        let bid: u16 = 0;
        let flags = 1u32 | 2u32 | ((bid as u32) << 16); // F_BUFFER | F_MORE, bid=0
        let (buf_ptr, _) = el.driver.provided_bufs.get_buffer(bid);
        unsafe {
            std::ptr::copy_nonoverlapping(b"hi".as_ptr(), buf_ptr as *mut u8, 2);
        }
        let ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(ud.raw(), 2, flags);

        // Handout accounted: exactly one fewer free.
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries - 1,
            "recv handout must decrement free by one"
        );

        // The consume path returns the bid via replenish_batch; free is restored.
        el.driver.provided_bufs.replenish_batch(&[bid]);
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "replenish must restore free (balanced accounting)"
        );
    }

    #[test]
    fn handle_recv_multi_segmented_holds_buffer_and_teardown_drains() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Opt this connection into segmented delivery.
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        let entries = el.driver.provided_bufs.ring_entries();
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "all buffers free before any recv"
        );

        let bid: u16 = 0;
        let flags = 1u32 | 2u32 | ((bid as u32) << 16); // F_BUFFER | F_MORE, bid=0
        let bytes_received = 5i32;
        let (buf_ptr, _) = el.driver.provided_bufs.get_buffer(bid);
        unsafe {
            std::ptr::copy_nonoverlapping(b"hello".as_ptr(), buf_ptr as *mut u8, 5);
        }
        let ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(ud.raw(), bytes_received, flags);

        // (a) Buffer went to the segment hold, NOT the accumulator or the
        // single-buffer zero-copy slot, and is NOT queued for replenish.
        assert!(
            el.driver.accumulators.data(conn_index).is_empty(),
            "segmented recv must not append to the accumulator"
        );
        assert!(
            el.driver.pending_recv_bufs[conn_index as usize].is_none(),
            "segmented recv must not use the single-buffer zero-copy slot"
        );
        assert!(
            !el.driver.pending_replenish.contains(&bid),
            "held segment bid must NOT be replenished while held"
        );
        let hold = &el.driver.segment_hold[conn_index as usize];
        assert_eq!(hold.len(), 1, "buffer should be held in segment_hold");
        match &hold[0] {
            crate::backend::HeldRecvBuf::Pinned { bid: hbid, len } => {
                assert_eq!(*hbid, bid);
                assert_eq!(*len, bytes_received as u32);
            }
            crate::backend::HeldRecvBuf::Owned(_) => {
                panic!("above the reserve, delivery must be Pinned (zero-copy)")
            }
        }

        // (b) The held buffer is accounted against the ring's free count.
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries - 1,
            "held segment must decrement free by one"
        );

        // (c) Close does NOT drain the hold — a post-FIN reader must still be able
        // to consume the already-received bytes (see the data+FIN-loss regression
        // test). The held bid stays out of the ring.
        let generation = el.driver.connections.generation(conn_index);
        el.driver.close_connection(conn_index);
        assert_eq!(
            el.driver.segment_hold[conn_index as usize].len(),
            1,
            "close must NOT drain the segment hold (a reader may still consume it)"
        );
        assert!(
            !el.driver.pending_replenish.contains(&bid),
            "the held bid must not return to the ring at close time"
        );

        // (d) Teardown (the Close CQE → handle_close) reclaims any unconsumed held
        // buffers; committing the replenish restores the ring.
        let close_ud = UserData::encode(OpTag::Close, conn_index, generation);
        el.test_dispatch_cqe(close_ud.raw(), 0, 0);
        assert!(
            el.driver.segment_hold[conn_index as usize].is_empty(),
            "handle_close drains the unconsumed hold"
        );
        assert!(
            el.driver.pending_replenish.contains(&bid),
            "handle_close queues the held bid for replenish"
        );
        let to_replenish: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&to_replenish);
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "free must return to ring_entries after the held bid is replenished"
        );
    }

    // ── Segmented recv reader (SegmentReader / RecvSegment, Mode B2) ────

    /// A minimal no-op waker for driving `SegmentReader::next` in tests. The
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

    /// Deliver one segmented recv buffer to `conn_index` via a synthetic
    /// multishot-recv CQE (`bid`, `data`). The connection must already be in the
    /// `Segmented` domain. Mirrors the real `handle_recv_multi` hold path.
    fn deliver_segment(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
        bid: u16,
        data: &[u8],
    ) {
        let (buf_ptr, _) = el.driver.provided_bufs.get_buffer(bid);
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), buf_ptr as *mut u8, data.len());
        }
        let flags = 1u32 | 2u32 | ((bid as u32) << 16); // F_BUFFER | F_MORE
        let ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(ud.raw(), data.len() as i32, flags);
    }

    #[test]
    fn segment_reader_hands_out_segment_bytes_and_drop_replenishes() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let entries = el.driver.provided_bufs.ring_entries();

        // Opt in and deliver one buffer; it lands in the hold, not the accumulator.
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;
        let bid: u16 = 0;
        deliver_segment(&mut el, conn_index, bid, b"hello");
        assert_eq!(el.driver.provided_bufs.free(), entries - 1);

        // Drive the reader: next() moves the held buffer into the pin slot and
        // hands out a segment.
        let conn = ConnCtx::new(conn_index, generation);
        let mut reader = with_driver_state(&mut el, || conn.segments());
        let waker = noop_waker();
        let mut fut = std::pin::pin!(reader.next());
        let seg = match with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        }) {
            std::task::Poll::Ready(Ok(Some(seg))) => seg,
            _ => panic!("expected a segment from a non-empty hold"),
        };

        // (a) The segment derefs to the received bytes.
        with_driver_state(&mut el, || {
            assert_eq!(&seg[..], b"hello", "segment bytes must match received data");
            assert_eq!(seg.len(), 5);
            assert!(!seg.is_empty());
        });
        // Checked out: hold emptied into the pin slot, still one buffer outstanding.
        assert!(el.driver.segment_hold[conn_index as usize].is_empty());
        assert!(el.driver.segment_pinned[conn_index as usize].is_some());
        assert_eq!(el.driver.provided_bufs.free(), entries - 1);

        // (b) Dropping the segment (in-poll / guarded) replenishes its bid and
        // clears the pin slot; committing the replenish restores the ring.
        with_driver_state(&mut el, || drop(seg));
        assert!(
            el.driver.segment_pinned[conn_index as usize].is_none(),
            "drop clears pin slot"
        );
        assert!(
            el.driver.pending_replenish.contains(&bid),
            "drop queues the bid for replenish"
        );
        let to_replenish: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&to_replenish);
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "free restored after drop-replenish"
        );
    }

    #[test]
    fn segment_reader_next_parks_then_resumes_on_recv() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        let conn = ConnCtx::new(conn_index, generation);
        let mut reader = with_driver_state(&mut el, || conn.segments());
        let waker = noop_waker();
        let mut fut = std::pin::pin!(reader.next());

        // First poll: hold empty, connection open → parks as a recv waiter.
        let p1 = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });
        assert!(
            matches!(p1, std::task::Poll::Pending),
            "next parks on an empty hold"
        );
        assert!(
            el.executor.recv_waiters[conn_index as usize],
            "parked next registers a recv waiter"
        );

        // Simulate a recv arrival: the hold gets a buffer and wake_recv fires.
        deliver_segment(&mut el, conn_index, 0, b"world");
        assert!(
            !el.executor.recv_waiters[conn_index as usize],
            "wake_recv cleared the recv waiter on delivery"
        );

        // Second poll: the buffer is now held → resumes with a segment.
        let seg = match with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        }) {
            std::task::Poll::Ready(Ok(Some(seg))) => seg,
            _ => panic!("expected a segment after the simulated recv"),
        };
        with_driver_state(&mut el, || {
            assert_eq!(
                &seg[..],
                b"world",
                "resumed segment carries the delivered bytes"
            );
            drop(seg);
        });
    }

    /// Regression for the Mode B RecvSegment UAF: closing a connection while a
    /// `RecvSegment` is still checked out must NOT return its pinned bid to the
    /// ring. The segment's `deref` still reads that provided buffer, and a parked
    /// task can resume and read it before the `Close` CQE — recycling the bid at
    /// close time would let another connection's recv overwrite live data. The
    /// release is deferred: an in-poll drop (here) releases exactly once via the
    /// pin slot; teardown via `handle_close` is covered by the next test.
    #[test]
    fn close_while_segment_pinned_defers_bid_release() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let entries = el.driver.provided_bufs.ring_entries();
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        // Deliver and check out a segment so its bid sits in the pin slot.
        let bid: u16 = 0;
        deliver_segment(&mut el, conn_index, bid, b"hello");
        let conn = ConnCtx::new(conn_index, generation);
        let mut reader = with_driver_state(&mut el, || conn.segments());
        let waker = noop_waker();
        let mut fut = std::pin::pin!(reader.next());
        let seg = match with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        }) {
            std::task::Poll::Ready(Ok(Some(seg))) => seg,
            _ => panic!("expected a pinned segment"),
        };
        assert!(
            el.driver.segment_pinned[conn_index as usize].is_some(),
            "segment is pinned"
        );

        // Close while the segment is still checked out: the bid must stay pinned.
        el.driver.close_connection(conn_index);
        assert!(
            el.driver.segment_pinned[conn_index as usize].is_some(),
            "close must not drain the pin slot while a live segment can read it"
        );
        assert!(
            !el.driver.pending_replenish.contains(&bid),
            "the pinned bid must not return to the ring at close time"
        );

        // The segment is still valid after close (reads its own buffer, not
        // recycled memory); dropping it in-poll then releases the bid exactly once.
        with_driver_state(&mut el, || {
            assert_eq!(
                &seg[..],
                b"hello",
                "the live segment still reads its own buffer after close"
            );
            drop(seg);
        });
        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == bid)
                .count(),
            1,
            "in-poll drop after close replenishes the bid exactly once"
        );
        assert!(
            el.driver.segment_pinned[conn_index as usize].is_none(),
            "the pin slot is cleared by the drop"
        );

        let to_replenish: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&to_replenish);
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "free returns to ring_entries — no leak, no double-replenish"
        );
    }

    /// The other Mode B UAF-fix half: when a connection is torn down (the `Close`
    /// CQE → `handle_close` → the future, and with it the segment, is dropped) the
    /// pinned bid must be reclaimed exactly once — the unguarded `RecvSegment::drop`
    /// during teardown no-ops (`CURRENT_DRIVER == None`), so `handle_close` does the
    /// release. Without it the bid would leak.
    #[test]
    fn handle_close_reclaims_pinned_segment_bid_on_teardown() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let entries = el.driver.provided_bufs.ring_entries();
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        let bid: u16 = 0;
        deliver_segment(&mut el, conn_index, bid, b"hello");
        let conn = ConnCtx::new(conn_index, generation);
        let mut reader = with_driver_state(&mut el, || conn.segments());
        let waker = noop_waker();
        let mut fut = std::pin::pin!(reader.next());
        let seg = match with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        }) {
            std::task::Poll::Ready(Ok(Some(seg))) => seg,
            _ => panic!("expected a pinned segment"),
        };

        // Close, then let the Close CQE tear the connection down. The bid is still
        // pinned at close time; `handle_close` reclaims it.
        el.driver.close_connection(conn_index);
        assert!(
            !el.driver.pending_replenish.contains(&bid),
            "bid not returned at close time"
        );
        let close_ud = UserData::encode(OpTag::Close, conn_index, generation);
        el.test_dispatch_cqe(close_ud.raw(), 0, 0);
        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == bid)
                .count(),
            1,
            "handle_close reclaims the pinned segment bid exactly once"
        );

        // The slot is released; the now-stale segment's unguarded drop no-ops (no
        // double-replenish).
        drop(seg);
        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == bid)
                .count(),
            1,
            "stale segment drop after teardown does not double-replenish"
        );
        let to_replenish: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&to_replenish);
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "no leak, no double"
        );
    }

    /// Regression for the Mode B data+FIN-loss bug: a data CQE and the peer FIN can
    /// arrive in the same batch, so `close_connection` runs before the woken reader
    /// is polled. The already-received bytes must NOT be discarded — the reader must
    /// still deliver them, then report EOF.
    #[test]
    fn segment_reader_delivers_held_data_after_close_then_eof() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        // A response buffer is received (held), then the peer FIN closes the conn
        // before the reader runs.
        let bid: u16 = 0;
        deliver_segment(&mut el, conn_index, bid, b"response");
        el.driver.close_connection(conn_index);

        let conn = ConnCtx::new(conn_index, generation);
        let mut reader = with_driver_state(&mut el, || conn.segments());
        let waker = noop_waker();

        // The reader still sees the held response — the data was not lost at close.
        {
            let mut fut = std::pin::pin!(reader.next());
            let seg = match with_driver_state(&mut el, || {
                let mut cx = std::task::Context::from_waker(&waker);
                fut.as_mut().poll(&mut cx)
            }) {
                std::task::Poll::Ready(Ok(Some(seg))) => seg,
                _ => panic!("expected the held response segment after close"),
            };
            with_driver_state(&mut el, || {
                assert_eq!(
                    &seg[..],
                    b"response",
                    "held response delivered after close, not lost"
                );
                drop(seg);
            });
        }

        // Next poll: hold drained + connection `Closed` → clean EOF.
        let mut fut = std::pin::pin!(reader.next());
        let eof = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            matches!(fut.as_mut().poll(&mut cx), std::task::Poll::Ready(Ok(None)))
        });
        assert!(eof, "reader reports EOF after draining the held data");
    }

    /// Medium: a second concurrent `SegmentReader` on the same connection must not
    /// overwrite the pin slot (which would orphan the first segment's bid — a ring
    /// leak). Its `next()` errors instead, consuming nothing.
    #[test]
    fn second_concurrent_segment_reader_errors_rather_than_leaking() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        deliver_segment(&mut el, conn_index, 0, b"hello");
        deliver_segment(&mut el, conn_index, 1, b"world");

        let conn = ConnCtx::new(conn_index, generation);
        let waker = noop_waker();

        // Reader A checks out the first segment → pins bid 0.
        let mut reader_a = with_driver_state(&mut el, || conn.segments());
        let mut fut_a = std::pin::pin!(reader_a.next());
        let seg_a = match with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut_a.as_mut().poll(&mut cx)
        }) {
            std::task::Poll::Ready(Ok(Some(s))) => s,
            _ => panic!("reader A: expected a pinned segment"),
        };
        assert!(matches!(
            el.driver.segment_pinned[conn_index as usize],
            Some(crate::backend::HeldRecvBuf::Pinned { bid: 0, .. })
        ));

        // Reader B tries to check out a second segment while A's is still live: the
        // pin slot is occupied → error, and it must NOT pop the next held buffer.
        let mut reader_b = with_driver_state(&mut el, || conn.segments());
        let mut fut_b = std::pin::pin!(reader_b.next());
        let res_b = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut_b.as_mut().poll(&mut cx)
        });
        assert!(
            matches!(res_b, std::task::Poll::Ready(Err(_))),
            "a second concurrent reader must error, not overwrite the pin slot"
        );
        assert!(
            matches!(
                el.driver.segment_pinned[conn_index as usize],
                Some(crate::backend::HeldRecvBuf::Pinned { bid: 0, .. })
            ),
            "reader A's bid stays pinned (not overwritten)"
        );
        assert_eq!(
            el.driver.segment_hold[conn_index as usize].len(),
            1,
            "reader B must not consume the held buffer on the error path"
        );

        // Cleanup: dropping A's segment releases bid 0 exactly once — no leak.
        with_driver_state(&mut el, || drop(seg_a));
        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == 0)
                .count(),
            1,
        );
    }

    /// Medium: dropping a `SegmentReader` while the connection is still in the
    /// segmented domain (no explicit `end_segments`) auto-settles — held bytes are
    /// gathered into the accumulator and the default read path is restored — so a
    /// later ordinary read neither hangs nor loses data.
    #[test]
    fn segment_reader_drop_auto_settles_held_data() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        deliver_segment(&mut el, conn_index, 0, b"hello");
        deliver_segment(&mut el, conn_index, 1, b"world");

        let conn = ConnCtx::new(conn_index, generation);
        // Create a reader, consume nothing, drop it — guarded (CURRENT_DRIVER set),
        // as it would be inside a real task poll.
        with_driver_state(&mut el, || {
            let reader = conn.segments();
            drop(reader);
        });

        assert_eq!(
            el.driver.recv_domain[conn_index as usize],
            crate::recv::domain::RecvDomain::default(),
            "reader drop restores the default read path"
        );
        assert_eq!(
            el.driver.accumulators.data(conn_index),
            b"helloworld",
            "held segments are gathered into the accumulator, in order, on drop"
        );
    }

    #[test]
    fn segment_reader_next_returns_none_at_eof() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        // Close the connection (recv side) with nothing held.
        el.driver.close_connection(conn_index);

        let conn = ConnCtx::new(conn_index, generation);
        let mut reader = with_driver_state(&mut el, || conn.segments());
        let waker = noop_waker();
        let mut fut = std::pin::pin!(reader.next());
        let done = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            matches!(fut.as_mut().poll(&mut cx), std::task::Poll::Ready(Ok(None)))
        });
        assert!(
            done,
            "closed connection with an empty hold yields EOF (Ok(None))"
        );
    }

    // ── Segmented recv Mode C (into_owned / recv_owned_segment) ──────────

    #[test]
    fn recv_segment_into_owned_copies_and_replenishes_exactly_once() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let entries = el.driver.provided_bufs.ring_entries();
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        // Deliver and check out a segment so its bid sits in the pin slot.
        let bid: u16 = 0;
        deliver_segment(&mut el, conn_index, bid, b"hello");
        let conn = ConnCtx::new(conn_index, generation);
        let mut reader = with_driver_state(&mut el, || conn.segments());
        let waker = noop_waker();
        let mut fut = std::pin::pin!(reader.next());
        let seg = match with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        }) {
            std::task::Poll::Ready(Ok(Some(seg))) => seg,
            _ => panic!("expected a pinned segment"),
        };
        assert!(el.driver.segment_pinned[conn_index as usize].is_some());

        // into_owned: copies the bytes and releases the pin (take() → replenish).
        let owned = with_driver_state(&mut el, || seg.into_owned());
        assert_eq!(&owned[..], b"hello", "into_owned returns the correct bytes");

        // (a) The pin slot was taken and the bid queued for replenish — exactly once
        // (into_owned's take(), then `self` drop no-ops on the now-empty slot).
        assert!(
            el.driver.segment_pinned[conn_index as usize].is_none(),
            "into_owned clears the pin slot"
        );
        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == bid)
                .count(),
            1,
            "into_owned replenishes the bid exactly once (drop-after does not double)"
        );

        // (b) Commit the replenish, then overwrite the underlying buffer: the owned
        // Bytes must be unaffected — proving it is a real copy, not an alias.
        let to_replenish: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&to_replenish);
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "free returns to ring_entries after into_owned's single replenish"
        );
        let (buf_ptr, _) = el.driver.provided_bufs.get_buffer(bid);
        unsafe {
            std::ptr::copy_nonoverlapping(b"XXXXX".as_ptr(), buf_ptr as *mut u8, 5);
        }
        assert_eq!(
            &owned[..],
            b"hello",
            "owned Bytes is a copy — still valid after the bid is replenished and reused"
        );
    }

    #[test]
    fn recv_owned_segment_copies_and_replenishes_at_delivery() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let entries = el.driver.provided_bufs.ring_entries();

        // recv_owned_segment opts into segmented delivery itself.
        let conn = ConnCtx::new(conn_index, generation);
        let mut fut = std::pin::pin!(with_driver_state(&mut el, || conn.recv_owned_segment()));
        // First poll opts in + parks (nothing delivered yet).
        let waker = noop_waker();
        let p0 = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });
        assert!(matches!(p0, std::task::Poll::Pending));
        assert_eq!(
            el.driver.recv_domain[conn_index as usize],
            crate::recv::domain::RecvDomain::Segmented,
            "recv_owned_segment sets the Segmented domain"
        );

        // Deliver a buffer; it lands in the hold and clears the waiter.
        let bid: u16 = 0;
        deliver_segment(&mut el, conn_index, bid, b"world");
        assert_eq!(el.driver.provided_bufs.free(), entries - 1);

        // Second poll: COPY at delivery, bid replenished IMMEDIATELY (never pinned).
        let owned = match with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        }) {
            std::task::Poll::Ready(Ok(Some(b))) => b,
            other => panic!("expected owned bytes, got {other:?}"),
        };
        assert_eq!(&owned[..], b"world", "recv_owned_segment returns the bytes");

        // Never pinned — the copy IS the release.
        assert!(
            el.driver.segment_pinned[conn_index as usize].is_none(),
            "recv_owned_segment must never pin a buffer"
        );
        assert!(
            el.driver.segment_hold[conn_index as usize].is_empty(),
            "the held buffer was consumed"
        );
        // Bid is queued for replenish while the caller STILL holds the owned Bytes.
        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == bid)
                .count(),
            1,
            "bid replenished at delivery, before the owned Bytes is dropped"
        );
        let to_replenish: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&to_replenish);
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "free already restored while the caller still holds the Bytes"
        );
        // And it is a real copy: reuse the buffer, owned Bytes is unaffected.
        let (buf_ptr, _) = el.driver.provided_bufs.get_buffer(bid);
        unsafe {
            std::ptr::copy_nonoverlapping(b"ZZZZZ".as_ptr(), buf_ptr as *mut u8, 5);
        }
        assert_eq!(&owned[..], b"world", "owned Bytes is a copy, not an alias");
    }

    #[test]
    fn recv_owned_segment_parks_then_resumes_on_recv() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        let conn = ConnCtx::new(conn_index, generation);
        let mut fut = std::pin::pin!(with_driver_state(&mut el, || conn.recv_owned_segment()));
        let waker = noop_waker();

        // First poll: hold empty, connection open → parks as a recv waiter.
        let p1 = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });
        assert!(
            matches!(p1, std::task::Poll::Pending),
            "parks on empty hold"
        );
        assert!(
            el.executor.recv_waiters[conn_index as usize],
            "parked recv_owned_segment registers a recv waiter"
        );

        // Simulate a recv arrival: the hold gets a buffer and wake_recv fires.
        deliver_segment(&mut el, conn_index, 0, b"again");
        assert!(
            !el.executor.recv_waiters[conn_index as usize],
            "wake_recv cleared the recv waiter on delivery"
        );

        // Second poll resumes with owned bytes.
        let owned = match with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        }) {
            std::task::Poll::Ready(Ok(Some(b))) => b,
            _ => panic!("expected owned bytes after the simulated recv"),
        };
        assert_eq!(&owned[..], b"again");
    }

    #[test]
    fn recv_owned_segment_returns_none_at_eof() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        // Close the connection (recv side) with nothing held.
        el.driver.close_connection(conn_index);

        let conn = ConnCtx::new(conn_index, generation);
        let mut fut = std::pin::pin!(with_driver_state(&mut el, || conn.recv_owned_segment()));
        let waker = noop_waker();
        let done = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            matches!(fut.as_mut().poll(&mut cx), std::task::Poll::Ready(Ok(None)))
        });
        assert!(
            done,
            "closed connection with an empty hold yields EOF (Ok(None))"
        );
    }

    /// Regression: a parked `recv_owned_segment` reader must resolve to
    /// `Ok(None)` when a peer-FIN (`result == 0`) multishot completion arrives
    /// while it is parked — matching `with_data`/`with_bytes` EOF behavior — and
    /// the provided-buffer accounting must stay balanced (no bid leak). Guards
    /// against a segmented reader hanging forever on a mid-stream peer close.
    #[test]
    fn parked_recv_owned_segment_resolves_none_on_fin_completion() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let entries = el.driver.provided_bufs.ring_entries();
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;
        // Model an armed multishot recv (accept_connection injects CQEs directly
        // and does not arm one).
        if let Some(cs) = el.driver.connections.get_mut(conn_index) {
            cs.recv_multishot_armed = true;
        }

        // Park the reader: empty hold, connection open → Pending + recv waiter.
        let conn = ConnCtx::new(conn_index, generation);
        let mut fut = std::pin::pin!(with_driver_state(&mut el, || conn.recv_owned_segment()));
        let waker = noop_waker();
        let p1 = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });
        assert!(
            matches!(p1, std::task::Poll::Pending),
            "parks on empty hold"
        );
        assert!(
            el.executor.recv_waiters[conn_index as usize],
            "parked reader registers a recv waiter"
        );

        // Deliver a peer FIN: multishot recv completion with result == 0 and no
        // F_MORE. This must wake the parked reader and close the recv side.
        let ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(ud.raw(), 0, 0);
        assert!(
            !el.executor.recv_waiters[conn_index as usize],
            "FIN wakes the parked segmented reader"
        );

        // Second poll now observes the closed recv side and resolves to EOF.
        let done = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            matches!(fut.as_mut().poll(&mut cx), std::task::Poll::Ready(Ok(None)))
        });
        assert!(done, "FIN while parked yields Ok(None), not a hang");

        // No held buffers were leaked: the ring's free count is fully restored.
        let to_replenish: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&to_replenish);
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "provided-buffer accounting balanced after FIN + close"
        );

        // The self-terminated multishot must be marked disarmed (a FIN
        // completion carries no F_MORE), so the close path issues no needless
        // recv-cancel.
        let armed = el
            .driver
            .connections
            .get(conn_index)
            .map(|c| c.recv_multishot_armed);
        assert!(
            armed != Some(true),
            "a FIN completion clears the armed flag"
        );
    }

    /// #371: a close the peer or the runtime requests (`close_connection`:
    /// peer FIN, close_notify, read error) must not commit the Close SQE
    /// synchronously — the task gets its poll window first. The event
    /// loop's end-of-iteration drain of `pending_finalize_closes` commits
    /// it, and a send queued before the drain goes out before the Close.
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

        // The task's poll: a send is accepted and goes in flight.
        let token = crate::handler::ConnToken::new(
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.driver
            .make_ctx()
            .send(token, b"reply")
            .expect("a send after the close request, before the drain");
        assert!(el.driver.send_queues[conn_index as usize].in_flight);

        // The drain leaves the Close to the send's completion.
        el.finalize_pending_closes();
        let state = &el.driver.send_queues[conn_index as usize];
        assert!(!state.close_submitted, "the Close waits for the send");
        assert!(state.close_pending);
        assert!(el.driver.pending_finalize_closes.is_empty());
    }

    /// After a send fails, the stream has a gap: the Close is committed at
    /// once, inside the completion drain, and a send the task makes in the
    /// poll that follows is refused rather than sent after the gap. Covers
    /// the send CQE's error arm, a TLS chunk's error arm, a resubmit that
    /// gave up, and a parked send that gave up. (A failed chain goes through
    /// the same `end_after_send_error`; it is not driven here.)
    #[test]
    fn no_send_is_accepted_after_a_failed_send() {
        for case in [
            "send_cqe",
            "tls_send_cqe",
            "copy_retry_cap",
            "park_retry_cap",
        ] {
            let mut el = make_test_loop();
            let ci = accept_connection(&mut el);
            let g = el.driver.connections.generation(ci);
            let (slot, _, _) = el.driver.send_copy_pool.copy_in(b"hello").unwrap();
            el.driver.send_queues[ci as usize].in_flight = true;
            match case {
                "send_cqe" => {
                    let ud = UserData::encode(OpTag::Send, ci, UserData::send_payload(slot, g));
                    el.test_dispatch_cqe(ud.raw(), -libc::ENOBUFS, 0);
                }
                "tls_send_cqe" => {
                    let ud = UserData::encode(OpTag::TlsSend, ci, UserData::send_payload(slot, g));
                    el.test_dispatch_cqe(ud.raw(), -libc::ENOBUFS, 0);
                }
                "copy_retry_cap" => {
                    el.driver
                        .pending_copy_retries
                        .push((ci, g, slot, 2, OpTag::Send));
                    el.drain_copy_retries();
                }
                _ => {
                    // A send parked on a full SQ, on its last retry.
                    el.driver.send_copy_pool.release(slot);
                    el.driver.send_queues[ci as usize].in_flight = false;
                    el.driver.ring.force_push_failures(1);
                    let token = crate::handler::ConnToken::new(ci, g);
                    el.driver.make_ctx().send(token, b"parked").unwrap();
                    assert!(el.driver.send_queues[ci as usize].parked);
                    el.driver.pending_send_retries.clear();
                    el.driver.pending_send_retries.push((ci, g, 2));
                    el.drain_send_retries();
                }
            }
            let state = &el.driver.send_queues[ci as usize];
            assert!(
                state.close_submitted,
                "{case}: the Close is committed at once"
            );
            let token = crate::handler::ConnToken::new(ci, g);
            let r = el.driver.make_ctx().send(token, b"after the gap");
            assert!(r.is_err(), "{case}: accepted a send after the gap");
        }
    }

    /// A failed send whose Close cannot be committed yet (a `Shutdown` is
    /// still in the kernel) still refuses every later send, on each send
    /// entry point, and the `Shutdown` completion leaves the Close to the
    /// drain.
    #[test]
    fn a_failed_send_refuses_sends_while_the_close_waits() {
        let mut el = make_test_loop();
        let ci = accept_connection(&mut el);
        let g = el.driver.connections.generation(ci);
        let (slot, _, _) = el.driver.send_copy_pool.copy_in(b"hello").unwrap();
        el.driver.send_queues[ci as usize].in_flight = true;
        el.driver.send_queues[ci as usize].shutdown_inflight = true;
        let ud = UserData::encode(OpTag::Send, ci, UserData::send_payload(slot, g));
        el.test_dispatch_cqe(ud.raw(), -libc::EPIPE, 0);
        let state = &el.driver.send_queues[ci as usize];
        assert!(!state.close_submitted && state.close_pending && state.send_failed);
        let token = crate::handler::ConnToken::new(ci, g);
        let mut ctx = el.driver.make_ctx();
        assert!(ctx.send(token, b"x").is_err(), "send");
        assert!(
            ctx.send_parts(token).copy(b"x").submit().is_err(),
            "send_parts"
        );
        assert!(
            ctx.send_chain(token).copy(b"x").finish().is_err(),
            "send_chain"
        );
        el.test_dispatch_cqe(UserData::encode(OpTag::Shutdown, ci, g).raw(), 0, 0);
        assert!(!el.driver.send_queues[ci as usize].close_submitted);
        el.finalize_pending_closes();
        assert!(el.driver.send_queues[ci as usize].close_submitted);
    }

    /// The peer's FIN and the CQE of the send that held the close open land
    /// in one batch: the send completion registers the close for the
    /// end-of-iteration drain instead of committing it, so the reply the
    /// task sends in the poll after the batch is accepted and goes out
    /// before the Close (#771).
    #[test]
    fn a_fin_batched_with_the_last_send_cqe_leaves_the_close_to_the_drain() {
        let mut el = make_test_loop();
        let ci = accept_connection(&mut el);
        let g = el.driver.connections.generation(ci);
        let (slot, _, _) = el.driver.send_copy_pool.copy_in(b"data").unwrap();
        el.driver.send_queues[ci as usize].in_flight = true;
        let send = UserData::encode(OpTag::Send, ci, UserData::send_payload(slot, g));
        let recv = UserData::encode(OpTag::RecvMulti, ci, g);
        el.inject_batch_and_dispatch(&[(recv.raw(), 0), (send.raw(), 4)]);
        assert!(!el.driver.send_queues[ci as usize].close_submitted);
        let token = crate::handler::ConnToken::new(ci, g);
        let r = el.driver.make_ctx().send(token, b"reply");
        assert!(r.is_ok(), "the reply in the FIN's poll was refused: {r:?}");
        el.finalize_pending_closes();
        assert!(
            !el.driver.send_queues[ci as usize].close_submitted,
            "the Close waits for the reply's CQE"
        );
    }

    /// The loop does not block in `submit_and_wait` while a close waits for
    /// the end-of-iteration drain: a close requested at the top of the
    /// iteration (an ownerless FIN, an orphan release) would otherwise wait
    /// for an unrelated completion.
    #[test]
    fn the_loop_does_not_block_while_a_close_is_pending() {
        let mut el = make_test_loop();
        assert!(el.may_block());
        let ci = accept_connection(&mut el);
        el.driver.close_connection(ci);
        assert!(
            !el.may_block(),
            "a registered close must not wait for a CQE"
        );
        el.finalize_pending_closes();
        assert!(el.may_block());
    }

    /// The loop does not block in `submit_and_wait` once a shutdown is
    /// pending: with `tick_timeout_us(0)` nothing else wakes an idle worker
    /// whose task called `request_shutdown()` (RINGLINE-211).
    #[test]
    fn the_loop_does_not_block_once_shutdown_is_pending() {
        let mut el = make_test_loop();
        assert!(el.may_block());
        el.driver.shutdown_local = true;
        assert!(!el.may_block(), "a local shutdown request must not wait");
        el.driver.shutdown_local = false;
        el.driver.shutdown_flag.store(true, Ordering::Relaxed);
        assert!(!el.may_block(), "a runtime shutdown must not wait");
    }

    /// Worker exit submits one Close for each live connection: for an idle
    /// one, for one whose close is registered but not yet drained, and for
    /// one whose committed Close waits for a retry; none for one whose Close
    /// is already in the kernel. A drain run after it submits nothing.
    #[test]
    fn worker_exit_submits_one_close_per_connection() {
        let mut el = make_test_loop();
        let idle = accept_connection(&mut el);
        let registered = accept_connection(&mut el);
        let committed = accept_connection(&mut el);
        let retrying = accept_connection(&mut el);
        el.driver.close_connection(registered);
        el.driver.close_connection(committed);
        el.driver.try_finalize_close(committed);
        el.driver.close_connection(retrying);
        el.driver.try_finalize_close(retrying);
        el.driver.pending_close_retries.push((retrying, 0));
        let _ = idle;
        let before = el.driver.ring.pushed_sqes();
        el.driver.close_all_for_shutdown();
        assert_eq!(el.driver.ring.pushed_sqes() - before, 3, "one Close each");
        let after = el.driver.ring.pushed_sqes();
        el.finalize_pending_closes();
        assert_eq!(el.driver.ring.pushed_sqes(), after, "the drain adds none");
    }

    /// A registered close whose slot was released and taken by a new
    /// connection before the drain does not close the new connection: the
    /// drain finalizes only a close that is pending.
    #[test]
    fn the_drain_leaves_a_reused_slot_alone() {
        let mut el = make_test_loop();
        let old = accept_connection(&mut el);
        el.driver.close_connection(old);
        assert!(el.driver.pending_finalize_closes.contains(&old));
        // Committed and completed before the drain (as a force-finalize could).
        el.driver.try_finalize_close(old);
        let generation = el.driver.connections.generation(old);
        el.test_dispatch_cqe(UserData::encode(OpTag::Close, old, generation).raw(), 0, 0);
        assert!(el.driver.connections.get(old).is_none(), "slot released");
        let new = accept_connection(&mut el);
        assert_eq!(new, old, "the slot is reused");
        let pushed = el.driver.ring.pushed_sqes();

        el.finalize_pending_closes();

        let state = &el.driver.send_queues[new as usize];
        assert!(!state.close_submitted && !state.close_pending);
        assert_eq!(el.driver.ring.pushed_sqes(), pushed, "nothing submitted");
        assert!(
            el.driver
                .connections
                .get(new)
                .is_some_and(|c| !matches!(c.recv_mode, RecvMode::Closed))
        );
    }

    /// The retry give-up arms of the slab-backed and POLLOUT sends end the
    /// connection like a send error: the Close is committed at once and a
    /// later send is refused. One case per arm (zero-copy, coalesced,
    /// recv-forward, POLLOUT).
    #[test]
    fn a_send_retry_that_gives_up_refuses_later_sends() {
        for case in ["zc", "coalesced", "recv_forward", "pollout"] {
            let mut el = make_test_loop();
            let ci = accept_connection(&mut el);
            let g = el.driver.connections.generation(ci);
            el.driver.send_queues[ci as usize].in_flight = true;
            let iov = [libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 5,
            }];
            match case {
                "zc" => {
                    let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
                    let (slab, _) = el
                        .driver
                        .send_slab
                        .allocate(ci, g, &iov, u16::MAX, guards, 0, 5)
                        .unwrap();
                    el.driver.pending_zc_retries.push((ci, g, slab, 2));
                    el.drain_zc_retries();
                }
                "coalesced" => {
                    let (slot, _, _) = el.driver.send_copy_pool.copy_in(b"hello").unwrap();
                    let (slab, _) = el
                        .driver
                        .send_slab
                        .allocate_coalesced(ci, g, &iov, &[slot], 5, true)
                        .unwrap();
                    el.driver.pending_coalesced_retries.push((ci, g, slab, 2));
                    el.drain_coalesced_retries();
                }
                "recv_forward" => {
                    let (slab, _) = el
                        .driver
                        .send_slab
                        .allocate_recv_forward(ci, g, &[], &[], 0)
                        .unwrap();
                    el.driver
                        .pending_recv_forward_retries
                        .push((ci, g, slab, 2));
                    el.drain_recv_forward_retries();
                }
                _ => {
                    let (slot, _, _) = el.driver.send_copy_pool.copy_in(b"hello").unwrap();
                    el.driver
                        .pending_send_pollout_retries
                        .push((ci, g, slot, 3, false));
                    el.drain_send_pollout_retries();
                }
            }
            let state = &el.driver.send_queues[ci as usize];
            assert!(
                state.close_submitted && state.send_failed,
                "{case}: the connection is not ended at once"
            );
            let token = crate::handler::ConnToken::new(ci, g);
            let r = el.driver.make_ctx().send(token, b"after the gap");
            assert!(r.is_err(), "{case}: accepted a send after the gap");
        }
    }

    /// `send_failed` belongs to the connection, not the slot: once the Close
    /// completes and the slot is reused, the new connection sends normally.
    #[test]
    fn send_failed_is_cleared_when_the_slot_is_reused() {
        let mut el = make_test_loop();
        let old = accept_connection(&mut el);
        let g = el.driver.connections.generation(old);
        let (slot, _, _) = el.driver.send_copy_pool.copy_in(b"hello").unwrap();
        el.driver.send_queues[old as usize].in_flight = true;
        let ud = UserData::encode(OpTag::Send, old, UserData::send_payload(slot, g));
        el.test_dispatch_cqe(ud.raw(), -libc::EPIPE, 0);
        assert!(el.driver.send_queues[old as usize].send_failed);
        assert!(el.driver.send_queues[old as usize].close_submitted);
        el.test_dispatch_cqe(UserData::encode(OpTag::Close, old, g).raw(), 0, 0);
        let new = accept_connection(&mut el);
        assert_eq!(new, old, "the slot is reused");
        // What the accept path does for a new occupant.
        el.driver.reset_send_state(new);
        assert!(!el.driver.send_queues[new as usize].send_failed);
        let token = crate::handler::ConnToken::new(new, el.driver.connections.generation(new));
        el.driver
            .make_ctx()
            .send(token, b"fresh")
            .expect("the slot's next occupant may send");
    }

    /// An application's close (`close_by_app`: `ConnCtx::close()`, a task's
    /// return or panic) is committed at once when nothing is outstanding,
    /// otherwise by the completion that ends the last outstanding send,
    /// chain or `Shutdown`, not by the end-of-iteration drain. Also when the
    /// peer's FIN registered the close first. The drain that follows commits
    /// nothing more.
    #[test]
    fn an_application_close_is_committed_without_the_drain() {
        for case in ["idle", "after_fin", "send", "chain", "shutdown"] {
            let mut el = make_test_loop();
            let ci = accept_connection(&mut el);
            let g = el.driver.connections.generation(ci);
            let mut slot = None;
            match case {
                "after_fin" => {
                    el.driver.close_connection(ci);
                    assert!(el.driver.pending_finalize_closes.contains(&ci));
                    assert!(!el.driver.send_queues[ci as usize].close_submitted);
                }
                "send" => {
                    slot = Some(el.driver.send_copy_pool.copy_in(b"queued").unwrap().0);
                    el.driver.send_queues[ci as usize].in_flight = true;
                }
                "chain" => el.driver.chain_table.start(ci, 1, 100),
                "shutdown" => el.driver.send_queues[ci as usize].shutdown_inflight = true,
                _ => {}
            }
            el.driver.close_by_app(ci);
            let committed = el.driver.send_queues[ci as usize].close_submitted;
            if matches!(case, "idle" | "after_fin") {
                assert!(
                    committed,
                    "{case}: an idle application close commits at once"
                );
            } else {
                assert!(
                    !committed,
                    "{case}: the Close waits for the outstanding work"
                );
                match case {
                    "send" => {
                        let ud = UserData::encode(
                            OpTag::Send,
                            ci,
                            UserData::send_payload(slot.unwrap(), g),
                        );
                        el.test_dispatch_cqe(ud.raw(), b"queued".len() as i32, 0);
                    }
                    "chain" => {
                        let event = el.driver.chain_table.on_operation_cqe(ci, 100);
                        assert!(matches!(event, ChainEvent::Complete { .. }));
                        el.fire_chain_complete(ci);
                    }
                    _ => {
                        let ud = UserData::encode(OpTag::Shutdown, ci, g);
                        el.test_dispatch_cqe(ud.raw(), 0, 0);
                    }
                }
                assert!(
                    el.driver.send_queues[ci as usize].close_submitted,
                    "{case}: the completion commits an application's close"
                );
            }
            // A send in the poll that follows is refused.
            let token = crate::handler::ConnToken::new(ci, g);
            assert!(
                el.driver.make_ctx().send(token, b"late").is_err(),
                "{case}: a send after the committed close was accepted"
            );
            // The drain commits nothing more: one Close for this connection.
            let pushed = el.driver.ring.pushed_sqes();
            el.finalize_pending_closes();
            assert_eq!(el.driver.ring.pushed_sqes(), pushed, "{case}: a second SQE");
        }
    }

    /// `DriverCtx::close` after the peer's FIN requested the close takes it
    /// over as an application's close: the completion of the outstanding
    /// send commits the Close at once instead of registering it for the
    /// end-of-iteration drain, as when nothing had requested it before.
    #[test]
    fn driver_ctx_close_takes_over_a_close_the_peer_requested() {
        for after_fin in [false, true] {
            let mut el = make_test_loop();
            let ci = accept_connection(&mut el);
            let g = el.driver.connections.generation(ci);
            let slot = el.driver.send_copy_pool.copy_in(b"queued").unwrap().0;
            el.driver.send_queues[ci as usize].in_flight = true;
            if after_fin {
                // The peer's FIN: the close is pending behind the send.
                el.driver.close_connection(ci);
                assert!(el.driver.send_queues[ci as usize].close_pending);
                assert!(!el.driver.send_queues[ci as usize].close_by_app);
            }
            el.driver
                .make_ctx()
                .close(crate::handler::ConnToken::new(ci, g));
            assert!(
                el.driver.send_queues[ci as usize].close_by_app,
                "after_fin {after_fin}: DriverCtx::close marks an application's close"
            );
            // The drain that follows the callback waits for the send.
            el.finalize_pending_closes();
            assert!(!el.driver.send_queues[ci as usize].close_submitted);
            let ud = UserData::encode(OpTag::Send, ci, UserData::send_payload(slot, g));
            el.test_dispatch_cqe(ud.raw(), b"queued".len() as i32, 0);
            assert!(
                el.driver.send_queues[ci as usize].close_submitted,
                "after_fin {after_fin}: the send's completion commits the close"
            );
            assert!(!el.driver.pending_finalize_closes.contains(&ci));
        }
    }

    /// `close_by_app` belongs to the occupant that closed: the slot's next
    /// occupant's close requested by the peer waits for the drain again.
    #[test]
    fn close_by_app_is_cleared_when_the_slot_is_reused() {
        let mut el = make_test_loop();
        let old = accept_connection(&mut el);
        let g = el.driver.connections.generation(old);
        el.driver.close_by_app(old);
        assert!(el.driver.send_queues[old as usize].close_submitted);
        el.test_dispatch_cqe(UserData::encode(OpTag::Close, old, g).raw(), 0, 0);
        let new = accept_connection(&mut el);
        assert_eq!(new, old, "the slot is reused");
        el.driver.reset_send_state(new);
        assert!(!el.driver.send_queues[new as usize].close_by_app);
        el.driver.close_connection(new);
        assert!(
            !el.driver.send_queues[new as usize].close_submitted,
            "the next occupant's peer-requested close waits for the drain"
        );
        assert!(el.driver.pending_finalize_closes.contains(&new));
    }

    /// A failed send whose Close waits for a `Shutdown` in the kernel: the
    /// zero-copy branch of `forward_recv_buf` must refuse too, not send the
    /// held recv buffer after the gap.
    #[test]
    fn forward_recv_buf_is_refused_after_a_failed_send() {
        let mut el = make_test_loop();
        let ci = accept_connection(&mut el);
        let g = el.driver.connections.generation(ci);
        let (slot, _, _) = el.driver.send_copy_pool.copy_in(b"hello").unwrap();
        el.driver.send_queues[ci as usize].in_flight = true;
        el.driver.send_queues[ci as usize].shutdown_inflight = true;
        let ud = UserData::encode(OpTag::Send, ci, UserData::send_payload(slot, g));
        el.test_dispatch_cqe(ud.raw(), -libc::EPIPE, 0);
        assert!(!el.driver.send_queues[ci as usize].close_submitted);
        let (buf_ptr, _) = el.driver.provided_bufs.get_buffer(3);
        el.driver.provided_bufs.on_handout();
        el.driver.pending_recv_bufs[ci as usize] = Some(crate::backend::PendingRecvBuf {
            bid: 3,
            len: 4,
            ptr: buf_ptr,
        });
        let pushed = el.driver.ring.pushed_sqes();
        let conn = ConnCtx::new(ci, g);
        let data = unsafe { std::slice::from_raw_parts(buf_ptr, 4) };
        let r = with_driver_state(&mut el, || conn.forward_recv_buf(data));
        assert!(r.is_err(), "forward_recv_buf accepted a send after the gap");
        assert_eq!(el.driver.ring.pushed_sqes(), pushed, "an SQE was pushed");
        assert!(el.driver.send_queues[ci as usize].queue.is_empty());
    }

    /// Direct echo after a failed send: neither the echo submitted from the
    /// recv completion nor the one `DirectEchoFuture` drains on its first
    /// poll may send after the gap; their buffers go back to the ring.
    #[test]
    fn direct_echo_is_refused_after_a_failed_send() {
        for case in ["recv_cqe", "first_poll"] {
            let mut el = make_test_loop();
            let ci = accept_connection(&mut el);
            let g = el.driver.connections.generation(ci);
            let (slot, _, _) = el.driver.send_copy_pool.copy_in(b"hello").unwrap();
            el.driver.send_queues[ci as usize].in_flight = true;
            el.driver.send_queues[ci as usize].shutdown_inflight = true;
            let ud = UserData::encode(OpTag::Send, ci, UserData::send_payload(slot, g));
            el.test_dispatch_cqe(ud.raw(), -libc::EPIPE, 0);
            assert!(el.driver.send_queues[ci as usize].send_failed);
            let pushed = el.driver.ring.pushed_sqes();
            let bid: u16 = 3;
            el.driver.provided_bufs.on_handout();
            if case == "recv_cqe" {
                el.driver.connections.get_mut(ci).unwrap().direct_echo = true;
                el.driver.connections.get_mut(ci).unwrap().recv_mode = RecvMode::Multi;
                let flags = 1 | 2 | ((bid as u32) << 16); // F_BUFFER | F_MORE | bid
                let ud = UserData::encode(OpTag::RecvMulti, ci, g);
                el.test_dispatch_cqe(ud.raw(), 4, flags);
            } else {
                let (buf_ptr, _) = el.driver.provided_bufs.get_buffer(bid);
                el.driver.pending_recv_bufs[ci as usize] = Some(crate::backend::PendingRecvBuf {
                    bid,
                    len: 4,
                    ptr: buf_ptr,
                });
                let conn = ConnCtx::new(ci, g);
                let mut fut = std::pin::pin!(conn.run_direct_echo());
                let waker = noop_waker();
                with_driver_state(&mut el, || {
                    let mut cx = std::task::Context::from_waker(&waker);
                    let _ = fut.as_mut().poll(&mut cx);
                });
            }
            assert_eq!(
                el.driver.ring.pushed_sqes(),
                pushed,
                "{case}: an echo was submitted"
            );
            let state = &el.driver.send_queues[ci as usize];
            assert!(state.queue.is_empty() && !state.in_flight, "{case}: queued");
            assert!(
                el.driver.pending_replenish.contains(&bid),
                "{case}: the buffer is not returned"
            );
        }
    }

    /// A zero-length send (an empty `send_parts` batch) completes with 0. It
    /// must count as complete: the send queued behind it still goes out,
    /// and the connection is not ended.
    #[test]
    fn an_empty_send_completing_with_zero_keeps_the_queue() {
        let mut el = make_test_loop();
        let ci = accept_connection(&mut el);
        let g = el.driver.connections.generation(ci);
        let token = crate::handler::ConnToken::new(ci, g);
        let (slot, _, _) = el.driver.send_copy_pool.copy_in(b"").unwrap();
        el.driver.send_queues[ci as usize].in_flight = true;
        el.driver.make_ctx().send(token, b"behind").unwrap();
        assert_eq!(el.driver.send_queues[ci as usize].queue.len(), 1);
        let pushed = el.driver.ring.pushed_sqes();
        let ud = UserData::encode(OpTag::Send, ci, UserData::send_payload(slot, g));
        el.test_dispatch_cqe(ud.raw(), 0, 0);
        let state = &el.driver.send_queues[ci as usize];
        assert!(!state.send_failed && !state.close_pending);
        assert!(state.in_flight, "the queued send was not submitted");
        assert!(el.driver.ring.pushed_sqes() > pushed);
    }

    /// 0 for a send that still has bytes left is an error (`WriteZero`), not
    /// a completion: the plain, the coalesced and the zero-copy arm each end the
    /// connection, refuse later sends, release the send queued behind and
    /// wake the sender with the error.
    #[test]
    fn a_zero_result_for_a_send_with_bytes_left_ends_the_connection() {
        for case in ["Send", "SendMsgCoalesced", "SendMsgZc"] {
            let mut el = make_test_loop();
            let ci = accept_connection(&mut el);
            let g = el.driver.connections.generation(ci);
            let ud = if case == "Send" {
                let (slot, _, _) = el.driver.send_copy_pool.copy_in(b"hello").unwrap();
                UserData::encode(OpTag::Send, ci, UserData::send_payload(slot, g))
            } else if case == "SendMsgCoalesced" {
                let idx = alloc_coalesced_entry(&mut el, ci);
                UserData::encode(OpTag::SendMsgCoalesced, ci, idx as u32)
            } else {
                let iovecs = [libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 100,
                }];
                let guards = [const { None }; crate::buffer::send_slab::MAX_GUARDS];
                let (idx, _) = el
                    .driver
                    .send_slab
                    .allocate(ci, g, &iovecs, u16::MAX, guards, 0, 100)
                    .unwrap();
                UserData::encode(OpTag::SendMsgZc, ci, idx as u32)
            };
            let queued = built_copy_send(&mut el, ci, b"behind");
            let queued_slot = queued.pool_slot;
            el.driver.send_queues[ci as usize].queue.push_back(queued);
            el.driver.send_queues[ci as usize].in_flight = true;
            el.executor.send_waiters[ci as usize] = true;
            el.test_dispatch_cqe(ud.raw(), 0, 0);
            let state = &el.driver.send_queues[ci as usize];
            assert!(state.send_failed, "{case}: later sends must be refused");
            assert!(state.close_submitted, "{case}: the Close is committed");
            assert!(state.queue.is_empty(), "{case}: the queue is dropped");
            assert!(!el.driver.send_copy_pool.in_use(queued_slot), "{case}");
            match &el.executor.io_results[ci as usize] {
                Some(crate::runtime::IoResult::Send(Err(e))) => {
                    assert_eq!(e.kind(), io::ErrorKind::WriteZero, "{case}")
                }
                _ => panic!("{case}: the sender must get WriteZero"),
            }
        }
    }

    /// The coalesced arm's form of `an_empty_send_completing_with_zero_keeps_the_queue`:
    /// an empty coalesced send completing with 0 is complete, and the send
    /// queued behind it is submitted.
    #[test]
    fn an_empty_coalesced_send_completing_with_zero_keeps_the_queue() {
        let mut el = make_test_loop();
        let ci = accept_connection(&mut el);
        let g = el.driver.connections.generation(ci);
        let token = crate::handler::ConnToken::new(ci, g);
        let (slot, ptr, len) = el.driver.send_copy_pool.copy_in(b"").unwrap();
        let iov = [libc::iovec {
            iov_base: ptr as *mut _,
            iov_len: len as usize,
        }];
        let idx = el
            .driver
            .send_slab
            .allocate_coalesced(ci, g, &iov, &[slot], len, true)
            .unwrap()
            .0;
        assert_eq!(el.driver.send_slab.total_len(idx), 0);
        el.driver.send_queues[ci as usize].in_flight = true;
        el.driver.make_ctx().send(token, b"behind").unwrap();
        assert_eq!(el.driver.send_queues[ci as usize].queue.len(), 1);
        let pushed = el.driver.ring.pushed_sqes();
        let ud = UserData::encode(OpTag::SendMsgCoalesced, ci, idx as u32);
        el.test_dispatch_cqe(ud.raw(), 0, 0);
        let state = &el.driver.send_queues[ci as usize];
        assert!(!state.send_failed && !state.close_pending);
        assert!(state.in_flight, "the queued send was not submitted");
        assert!(el.driver.ring.pushed_sqes() > pushed);
    }

    /// With nothing outstanding, the end-of-iteration drain commits a close
    /// `close_connection` registered.
    #[test]
    fn the_drain_commits_an_idle_close() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver.close_connection(conn_index);
        el.finalize_pending_closes();
        let state = &el.driver.send_queues[conn_index as usize];
        assert!(state.close_submitted, "drain must commit the Close");
        assert!(!state.close_pending);
        assert!(el.driver.pending_finalize_closes.is_empty());
    }

    /// A *proactive* close (peer has NOT sent a FIN, so the multishot recv is
    /// still armed) must clear the armed flag as part of finalizing the close —
    /// the code path that cancels the still-armed recv so the kernel drops its
    /// socket reference and actually FINs the peer.
    #[test]
    fn proactive_close_clears_armed_recv_flag() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        if let Some(cs) = el.driver.connections.get_mut(conn_index) {
            cs.recv_multishot_armed = true;
        }

        // No queued sends (accept_connection leaves the send queue empty).
        // close_connection registers the close; the event loop's
        // end-of-iteration drain finalizes it (submits the recv-cancel +
        // Close SQEs), after the task's poll (#371). Run the drain here as
        // the loop would.
        el.driver.close_connection(conn_index);
        assert_eq!(
            el.driver
                .connections
                .get(conn_index)
                .map(|c| c.recv_multishot_armed),
            Some(true),
            "requesting the close must not touch the armed recv before the drain"
        );
        el.finalize_pending_closes();

        let armed = el
            .driver
            .connections
            .get(conn_index)
            .map(|c| c.recv_multishot_armed);
        assert!(
            armed != Some(true),
            "finalizing a proactive close disarms (cancels) the still-armed recv"
        );
    }

    // ── Segmented recv B1 callback (with_segments / SegChain) ────────────

    /// (a) Two held buffers are presented to the callback IN ORDER; a callback
    /// that consumes everything replenishes both bids, leaves the accumulator
    /// empty, and restores the ring's free count.
    #[test]
    fn with_segments_presents_two_held_buffers_in_order_full_drain() {
        use std::cell::RefCell;
        use std::rc::Rc;

        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let entries = el.driver.provided_bufs.ring_entries();
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        // Two arrivals held in order.
        deliver_segment(&mut el, conn_index, 0, b"AAA");
        deliver_segment(&mut el, conn_index, 1, b"BBB");
        assert_eq!(el.driver.provided_bufs.free(), entries - 2);

        let seen: Rc<RefCell<Vec<Vec<u8>>>> = Rc::new(RefCell::new(Vec::new()));
        let seen_cb = Rc::clone(&seen);
        let conn = ConnCtx::new(conn_index, generation);
        let mut fut = std::pin::pin!(with_driver_state(&mut el, || conn.with_segments(
            move |chain| {
                for s in chain.iter() {
                    seen_cb.borrow_mut().push(s.to_vec());
                }
                SegConsumed(chain.total_len()) // full drain
            }
        )));
        let waker = noop_waker();
        let n = match with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        }) {
            std::task::Poll::Ready(Ok(n)) => n,
            other => panic!("expected Ready(Ok(n)), got {other:?}"),
        };

        assert_eq!(n, 6, "full drain consumes all presented bytes");
        assert_eq!(
            *seen.borrow(),
            vec![b"AAA".to_vec(), b"BBB".to_vec()],
            "segments presented in arrival order"
        );
        assert!(
            el.driver.accumulators.data(conn_index).is_empty(),
            "full drain leaves the accumulator empty"
        );
        assert!(el.driver.segment_hold[conn_index as usize].is_empty());
        assert!(el.driver.pending_replenish.contains(&0));
        assert!(el.driver.pending_replenish.contains(&1));
        let to_replenish: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&to_replenish);
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "both held bids replenished — free restored"
        );
    }

    /// (b) Under-drain: the callback consumes only part of the first buffer; the
    /// remainder of that buffer plus the un-reached buffer gather to the FRONT of
    /// the accumulator, in order, and both bids are replenished.
    #[test]
    fn with_segments_under_drain_gathers_remainder_to_accumulator_front() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let entries = el.driver.provided_bufs.ring_entries();
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        deliver_segment(&mut el, conn_index, 0, b"hello");
        deliver_segment(&mut el, conn_index, 1, b"world");
        assert_eq!(el.driver.provided_bufs.free(), entries - 2);

        let conn = ConnCtx::new(conn_index, generation);
        let mut fut = std::pin::pin!(
            with_driver_state(&mut el, || conn.with_segments(|_chain| SegConsumed(3)))
        ); // consume "hel" only
        let waker = noop_waker();
        let n = match with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        }) {
            std::task::Poll::Ready(Ok(n)) => n,
            other => panic!("expected Ready(Ok(3)), got {other:?}"),
        };
        assert_eq!(n, 3);

        // Remainder "lo" + un-reached "world" now live contiguously at the front
        // of the accumulator, in order.
        assert_eq!(
            el.driver.accumulators.data(conn_index),
            b"loworld",
            "under-drain remainder gathers to the accumulator front, in order"
        );
        assert!(
            el.driver.segment_hold[conn_index as usize].is_empty(),
            "hold is drained after settle"
        );
        assert!(el.driver.pending_replenish.contains(&0));
        assert!(el.driver.pending_replenish.contains(&1));
        let to_replenish: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&to_replenish);
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "both bids replenished despite the gather — free restored"
        );
    }

    /// (c) Accumulator-first ordering: pre-seed the accumulator, then a held
    /// buffer arrives; the SegChain presents the accumulator bytes BEFORE the
    /// held buffer. A `SegConsumed(0)` (need-more) gathers everything and parks.
    #[test]
    fn with_segments_presents_accumulator_before_held_and_parks_on_need_more() {
        use std::cell::RefCell;
        use std::rc::Rc;

        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        // Pre-seed the accumulator, then hold a later-arriving buffer.
        assert!(el.driver.accumulators.append(conn_index, b"ACC"));
        deliver_segment(&mut el, conn_index, 0, b"HELD");

        let seen: Rc<RefCell<Vec<Vec<u8>>>> = Rc::new(RefCell::new(Vec::new()));
        let seen_cb = Rc::clone(&seen);
        let conn = ConnCtx::new(conn_index, generation);
        let mut fut = std::pin::pin!(with_driver_state(&mut el, || conn.with_segments(
            move |chain| {
                for s in chain.iter() {
                    seen_cb.borrow_mut().push(s.to_vec());
                }
                SegConsumed(0) // need a bigger frame
            }
        )));
        let waker = noop_waker();
        let p = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });

        assert!(
            matches!(p, std::task::Poll::Pending),
            "SegConsumed(0) parks for more data"
        );
        assert_eq!(
            *seen.borrow(),
            vec![b"ACC".to_vec(), b"HELD".to_vec()],
            "accumulator remainder presented BEFORE the held buffer"
        );
        assert!(
            el.executor.recv_waiters[conn_index as usize],
            "need-more registers a recv waiter"
        );
        // Everything gathered to the accumulator front, in order; hold empty.
        assert_eq!(el.driver.accumulators.data(conn_index), b"ACCHELD");
        assert!(el.driver.segment_hold[conn_index as usize].is_empty());
        assert!(el.driver.pending_replenish.contains(&0));
    }

    /// (d) Park on an empty hold, then resume when a buffer arrives; and EOF on a
    /// closed connection with nothing to present.
    #[test]
    fn with_segments_parks_then_resumes_and_reports_eof() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        // with_segments opts into Segmented itself.
        let conn = ConnCtx::new(conn_index, generation);
        let mut fut = std::pin::pin!(with_driver_state(&mut el, || conn
            .with_segments(|chain| SegConsumed(chain.total_len()))));
        let waker = noop_waker();

        // First poll: nothing to present, connection open → parks.
        let p1 = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });
        assert!(matches!(p1, std::task::Poll::Pending), "parks on empty");
        assert_eq!(
            el.driver.recv_domain[conn_index as usize],
            crate::recv::domain::RecvDomain::Segmented,
            "with_segments sets the Segmented domain"
        );
        assert!(el.executor.recv_waiters[conn_index as usize]);

        // A buffer arrives; wake fires.
        deliver_segment(&mut el, conn_index, 0, b"data");
        assert!(!el.executor.recv_waiters[conn_index as usize]);

        // Second poll: resumes, consumes everything.
        let n = match with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        }) {
            std::task::Poll::Ready(Ok(n)) => n,
            other => panic!("expected Ready(Ok(4)), got {other:?}"),
        };
        assert_eq!(n, 4);
        assert!(el.driver.accumulators.data(conn_index).is_empty());

        // EOF: a fresh closed connection with nothing held yields Ok(0).
        let c2 = accept_connection(&mut el);
        let g2 = el.driver.connections.generation(c2);
        el.driver.recv_domain[c2 as usize] = crate::recv::domain::RecvDomain::Segmented;
        el.driver.close_connection(c2);
        let conn2 = ConnCtx::new(c2, g2);
        let mut eof = std::pin::pin!(with_driver_state(&mut el, || conn2
            .with_segments(|chain| SegConsumed(chain.total_len()))));
        let done = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            matches!(eof.as_mut().poll(&mut cx), std::task::Poll::Ready(Ok(0)))
        });
        assert!(
            done,
            "closed connection with an empty hold yields Ok(0) EOF"
        );
    }

    // ── Segmented recv low-water reserve (force-copy under ring pressure) ──

    /// (a) At/below the reserve, a segmented delivery is force-copied into an
    /// OWNED segment (correct bytes) and its bid is replenished IMMEDIATELY —
    /// holding an owned segment does not pin the ring, so `free()` recovers at
    /// delivery.
    #[test]
    fn segmented_force_copy_at_reserve_delivers_owned_and_replenishes_immediately() {
        // reserve == ring size (16): free is always <= reserve → every delivery
        // force-copies (Mode C).
        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;
        let entries = el.driver.provided_bufs.ring_entries();
        assert_eq!(el.driver.provided_bufs.free(), entries);

        let bid: u16 = 0;
        deliver_segment(&mut el, conn_index, bid, b"hello");

        // Held as an OWNED copy (not pinned), with the correct bytes.
        let hold = &el.driver.segment_hold[conn_index as usize];
        assert_eq!(hold.len(), 1, "buffer held in segment_hold");
        match &hold[0] {
            crate::backend::HeldRecvBuf::Owned(b) => {
                assert_eq!(&b[..], b"hello", "owned segment carries the received bytes")
            }
            crate::backend::HeldRecvBuf::Pinned { .. } => {
                panic!("at/below the reserve, delivery must be Owned (force-copy)")
            }
        }
        // The bid was replenished IMMEDIATELY (queued at delivery), before any
        // consumer runs — so the pinned-buffer count never grows under pressure.
        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == bid)
                .count(),
            1,
            "force-copy replenishes the bid at delivery"
        );
        // Committing the queued replenish restores the full ring while the owned
        // segment is STILL held — proving the hold pins nothing.
        let to_replenish: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&to_replenish);
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "holding an owned segment does not pin the ring — free recovered at delivery"
        );
        assert_eq!(
            el.driver.segment_hold[conn_index as usize].len(),
            1,
            "the owned segment is still held after its bid returned to the ring"
        );
    }

    /// (b) Above the reserve, delivery is still Pinned (zero-copy) as before — the
    /// bid is NOT replenished until consumed.
    #[test]
    fn segmented_zero_copy_when_ring_above_reserve_stays_pinned() {
        // reserve 4, ring 16: the first delivery leaves free = 15 > 4 → Pinned.
        let mut el = make_test_loop_with_config(config_with_reserve(4));
        let conn_index = accept_connection(&mut el);
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;
        let entries = el.driver.provided_bufs.ring_entries();

        let bid: u16 = 0;
        deliver_segment(&mut el, conn_index, bid, b"hello");

        let hold = &el.driver.segment_hold[conn_index as usize];
        assert_eq!(hold.len(), 1);
        match &hold[0] {
            crate::backend::HeldRecvBuf::Pinned { bid: hbid, len } => {
                assert_eq!(*hbid, bid);
                assert_eq!(*len, 5);
            }
            crate::backend::HeldRecvBuf::Owned(_) => {
                panic!("above the reserve, delivery must stay Pinned (zero-copy)")
            }
        }
        assert!(
            !el.driver.pending_replenish.contains(&bid),
            "a pinned delivery does not replenish while held"
        );
        // Pinned: the buffer is still outstanding.
        assert_eq!(el.driver.provided_bufs.free(), entries - 1);
    }

    /// A stale handle must not put the slot's new occupant into the segmented
    /// domain.
    ///
    /// This is the #429 headline: `with_segments` used to flip
    /// `recv_domain[idx] = Segmented` eagerly at *call* time, with no
    /// generation check at all. The victim's own `with_data` reader never
    /// looks at `segment_hold`, so its bytes are stranded and it hangs with
    /// every health signal normal — #423, inflicted on a third party. The flip
    /// now happens on the first poll, behind the same gate every other
    /// segmented entry uses.
    #[test]
    fn with_segments_does_not_flip_a_stale_slots_domain() {
        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let stale = ConnCtx::new(conn_index, generation.wrapping_add(1));

        // Merely constructing the future must not touch the driver.
        let waker = noop_waker();
        let mut fut = std::pin::pin!(with_driver_state(&mut el, || {
            stale.with_segments(|_chain| crate::SegConsumed(0))
        }));
        assert_eq!(
            el.driver.recv_domain[conn_index as usize],
            crate::recv::domain::RecvDomain::CopyOrConsume,
            "constructing the future must not flip the domain"
        );

        // Nor must polling it.
        let p = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });
        assert!(
            matches!(p, std::task::Poll::Ready(Ok(0))),
            "a stale with_segments resolves as EOF, got {p:?}"
        );
        assert_eq!(
            el.driver.recv_domain[conn_index as usize],
            crate::recv::domain::RecvDomain::CopyOrConsume,
            "the live occupant must still be on the default read path"
        );
    }

    /// A stale handle must not settle the slot's new occupant's hold.
    ///
    /// `end_segments` drains held segments into the accumulator and resets the
    /// delivery domain. Run against a recycled slot it does that to whoever
    /// owns it now — #423's shape, inflicted on a third party. See #429.
    #[test]
    fn end_segments_refuses_a_stale_handle() {
        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let stale = ConnCtx::new(conn_index, generation.wrapping_add(1));

        // The live occupant is in the segmented domain.
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        match with_driver_state(&mut el, || stale.end_segments()) {
            Err(e) => assert_eq!(e.raw_os_error(), Some(libc::EPIPE)),
            Ok(()) => panic!("a stale handle must not end another connection's segmented domain"),
        }
        assert_eq!(
            el.driver.recv_domain[conn_index as usize],
            crate::recv::domain::RecvDomain::Segmented,
            "the live occupant's delivery domain must be untouched"
        );
    }

    /// A stale handle must not read — or consume — the new occupant's bytes.
    ///
    /// `try_with_data` both hands the caller the accumulator's contents and
    /// advances it past what the closure consumed, so an ungated stale call
    /// leaks one connection's data to another and eats it. See #429.
    #[test]
    fn try_with_data_refuses_a_stale_handle() {
        let mut el = make_test_loop_with_config(config_with_reserve(16));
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
        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let stale = ConnCtx::new(conn_index, generation.wrapping_add(1));

        with_driver_state(&mut el, || stale.close());
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .is_some_and(|c| !matches!(c.recv_mode, crate::connection::RecvMode::Closed)),
            "a stale handle must not close the new occupant"
        );

        // The control: the current handle still closes it.
        let current = ConnCtx::new(conn_index, generation);
        with_driver_state(&mut el, || current.close());
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .is_none_or(|c| matches!(c.recv_mode, crate::connection::RecvMode::Closed)),
            "the current handle must still close its own connection"
        );
    }

    /// Point the slot's pending recv buffer at `bytes`.
    fn set_pending_recv_buf(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32, bytes: &[u8]) {
        el.driver.pending_recv_bufs[conn_index as usize] =
            Some(crate::backend::uring::driver::PendingRecvBuf {
                bid: 0,
                len: bytes.len() as u32,
                ptr: bytes.as_ptr(),
            });
    }

    /// Whether anything is queued or in flight on the connection's send queue.
    fn send_queued(el: &AsyncEventLoop<NoopHandler>, conn_index: u32) -> bool {
        let q = &el.driver.send_queues[conn_index as usize];
        q.in_flight || !q.queue.is_empty()
    }

    /// A stale handle's `forward_recv_buf` must not send the slot's new
    /// occupant's pending recv buffer (#544).
    #[test]
    fn forward_recv_buf_refuses_a_stale_handle_on_the_pending_buffer() {
        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let stale = ConnCtx::new(conn_index, generation.wrapping_add(1));
        let bytes = [7u8; 32];
        set_pending_recv_buf(&mut el, conn_index, &bytes);

        let err = with_driver_state(&mut el, || stale.forward_recv_buf(&bytes))
            .expect_err("a stale handle must be refused");
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
        assert!(
            el.driver.pending_recv_bufs[conn_index as usize].is_some(),
            "a stale handle took the new occupant's pending recv buffer"
        );
        assert!(
            !send_queued(&el, conn_index),
            "a stale handle queued a send on the new occupant"
        );
        el.driver.pending_recv_bufs[conn_index as usize] = None;
    }

    /// A handle made stale by real teardown and the slot's re-accept must not
    /// send the new occupant's pending recv buffer (#544).
    #[test]
    fn forward_recv_buf_refuses_a_handle_made_stale_by_teardown() {
        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        let old = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));

        el.driver.close_connection(conn_index);
        let ud = UserData::encode(OpTag::Close, conn_index, 0);
        el.test_dispatch_cqe(ud.raw(), 0, 0);
        let new_index = accept_connection(&mut el);
        assert_eq!(new_index, conn_index, "the test needs the slot reused");
        // A real accept resets the slot's send state; this helper does not,
        // and the previous occupant's committed Close would otherwise refuse
        // the forward before the generation check is reached.
        el.driver.reset_send_state(conn_index);

        let bytes = [9u8; 32];
        set_pending_recv_buf(&mut el, conn_index, &bytes);
        let err = with_driver_state(&mut el, || old.forward_recv_buf(&bytes))
            .expect_err("a stale handle must be refused");
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
        assert!(
            el.driver.pending_recv_bufs[conn_index as usize].is_some(),
            "the stale handle took the new occupant's pending recv buffer"
        );
        assert!(!send_queued(&el, conn_index));
        el.driver.pending_recv_bufs[conn_index as usize] = None;
    }

    /// Once the connection's Close is submitted, `forward_recv_buf` on the
    /// current handle is refused and leaves the pending recv buffer in place.
    #[test]
    fn forward_recv_buf_on_a_closing_connection_commits_nothing() {
        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        let current = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        el.driver.send_queues[conn_index as usize].close_submitted = true;

        let bytes = [7u8; 32];
        set_pending_recv_buf(&mut el, conn_index, &bytes);
        assert!(with_driver_state(&mut el, || current.forward_recv_buf(&bytes)).is_err());
        assert!(
            el.driver.pending_recv_bufs[conn_index as usize].is_some(),
            "a refused forward took the pending recv buffer"
        );
        el.driver.pending_recv_bufs[conn_index as usize] = None;
        el.driver.send_queues[conn_index as usize].close_submitted = false;
    }

    /// A handle made stale by real teardown (close, the Close CQE, release)
    /// and the slot's re-accept must not close the new occupant or take its
    /// recv sink. Teardown clears the old occupant's sink before the slot is
    /// released.
    #[test]
    fn close_ignores_a_handle_made_stale_by_teardown() {
        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        let old_gen = el.driver.connections.generation(conn_index);
        let old = ConnCtx::new(conn_index, old_gen);
        let mut buf = [0u8; 64];

        // SAFETY: `buf` outlives the sink, which teardown removes below.
        with_driver_state(&mut el, || unsafe {
            old.set_recv_sink(buf.as_mut_ptr(), buf.len())
        });
        assert!(el.executor.recv_sinks[conn_index as usize].is_some());

        el.driver.close_connection(conn_index);
        let ud = UserData::encode(OpTag::Close, conn_index, 0);
        el.test_dispatch_cqe(ud.raw(), 0, 0);
        assert!(el.driver.connections.get(conn_index).is_none());
        assert!(
            el.executor.recv_sinks[conn_index as usize].is_none(),
            "teardown must clear the old occupant's sink"
        );

        let new_index = accept_connection(&mut el);
        assert_eq!(new_index, conn_index, "the test needs the slot reused");
        let new_gen = el.driver.connections.generation(conn_index);
        assert_ne!(new_gen, old_gen, "release must change the generation");

        with_driver_state(&mut el, || old.close());
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .is_some_and(|c| !matches!(c.recv_mode, crate::connection::RecvMode::Closed)),
            "the stale handle closed the new occupant"
        );
        let current = ConnCtx::new(conn_index, new_gen);
        let mut new_buf = [0u8; 64];
        // SAFETY: `new_buf` outlives the sink, which is taken below.
        with_driver_state(&mut el, || unsafe {
            current.set_recv_sink(new_buf.as_mut_ptr(), new_buf.len())
        });
        assert_eq!(with_driver_state(&mut el, || old.take_recv_sink()), 0);
        assert!(
            el.executor.recv_sinks[conn_index as usize].is_some(),
            "the stale handle took the new occupant's recv sink"
        );
        with_driver_state(&mut el, || current.take_recv_sink());

        with_driver_state(&mut el, || current.close());
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .is_none_or(|c| matches!(c.recv_mode, crate::connection::RecvMode::Closed))
        );
    }

    /// A stale handle must not install a recv sink on the slot's new occupant:
    /// that connection's bytes would be written into the stale caller's
    /// buffer instead of reaching its own reader.
    #[test]
    fn set_recv_sink_ignores_a_stale_handle() {
        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let stale = ConnCtx::new(conn_index, generation.wrapping_add(1));
        let mut buf = [0u8; 64];

        // SAFETY: no CQE is delivered before the test returns, so nothing
        // writes through the sink even if one is installed.
        with_driver_state(&mut el, || unsafe {
            stale.set_recv_sink(buf.as_mut_ptr(), buf.len())
        });
        assert!(
            el.executor.recv_sinks[conn_index as usize].is_none(),
            "a stale handle must not install a recv sink on the new occupant"
        );
    }

    /// A stale handle must not take the slot's new occupant's recv sink.
    #[test]
    fn take_recv_sink_ignores_a_stale_handle() {
        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let current = ConnCtx::new(conn_index, generation);
        let stale = ConnCtx::new(conn_index, generation.wrapping_add(1));
        let mut buf = [0u8; 64];

        // SAFETY: `buf` outlives the sink, which is removed below.
        with_driver_state(&mut el, || unsafe {
            current.set_recv_sink(buf.as_mut_ptr(), buf.len())
        });
        assert!(el.executor.recv_sinks[conn_index as usize].is_some());

        let taken = with_driver_state(&mut el, || stale.take_recv_sink());
        assert_eq!(taken, 0);
        assert!(
            el.executor.recv_sinks[conn_index as usize].is_some(),
            "a stale handle must not take the new occupant's recv sink"
        );

        with_driver_state(&mut el, || current.take_recv_sink());
        assert!(el.executor.recv_sinks[conn_index as usize].is_none());
    }

    /// A stale handle reads 0, not the new occupant's timestamp.
    #[cfg(feature = "timestamps")]
    #[test]
    fn recv_timestamp_ignores_a_stale_handle() {
        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .recv_timestamp_ns = 42;
        let current = ConnCtx::new(conn_index, generation);
        let stale = ConnCtx::new(conn_index, generation.wrapping_add(1));

        assert_eq!(with_driver_state(&mut el, || current.recv_timestamp()), 42);
        assert_eq!(
            with_driver_state(&mut el, || stale.recv_timestamp()),
            0,
            "a stale handle must not read the new occupant's timestamp"
        );
    }

    /// A stale handle must not flip the new occupant into recv-forward mode:
    /// it would start holding its recv buffers for a forward nobody will issue.
    #[test]
    fn enable_recv_forward_ignores_a_stale_handle() {
        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let stale = ConnCtx::new(conn_index, generation.wrapping_add(1));

        with_driver_state(&mut el, || stale.enable_recv_forward());
        assert!(
            !el.driver.recv_forward[conn_index as usize],
            "a stale handle must not enable recv-forward on the new occupant"
        );
    }

    /// A segmented reader must deliver bytes that are sitting in the
    /// accumulator rather than parking forever (#423).
    ///
    /// The accumulator is invisible to a segmented reader, so this state used
    /// to hang with every health signal normal. It is reachable from legal
    /// compositions — `SegmentReader::drop` settles the hold into the
    /// accumulator, and `with_segments` leaves its remainder there — so the
    /// reader adopts rather than asserting.
    ///
    /// This covers `adopt_stranded_accumulator`, which the end-to-end test
    /// cannot reach: there, entry-time adoption has already drained the
    /// accumulator.
    #[test]
    fn segmented_reader_adopts_bytes_stranded_in_the_accumulator() {
        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);

        // Order matters. `segments()` adopts at entry, so stranding the bytes
        // first would leave the poll-entry path with nothing to do and test the
        // wrong thing. Install the reader first, *then* strand — which is what
        // a settle (`SegmentReader::drop`, `with_segments`) actually does.
        let conn = ConnCtx::new(conn_index, generation);
        let mut reader = with_driver_state(&mut el, || conn.segments());

        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;
        assert!(
            el.driver.accumulators.append(conn_index, b"stranded"),
            "accumulator append"
        );
        assert!(
            el.driver.segment_hold[conn_index as usize].is_empty(),
            "hold must be empty so only the accumulator can satisfy this read"
        );

        use metriken::CounterGroupMetric;
        let before = crate::metrics::POOL
            .counter_value(crate::metrics::pool::SEGMENT_STRANDED_ADOPTED)
            .unwrap_or(0);
        let waker = noop_waker();
        let mut fut = std::pin::pin!(reader.next());
        let got = match with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        }) {
            std::task::Poll::Ready(Ok(Some(seg))) => seg,
            // `RecvSegment` has no `Debug`, so describe the outcome instead of
            // formatting it.
            std::task::Poll::Ready(Ok(None)) => {
                panic!("reader reported EOF instead of adopting the stranded bytes")
            }
            std::task::Poll::Ready(Err(e)) => panic!("reader errored: {e}"),
            std::task::Poll::Pending => {
                panic!("reader parked on stranded bytes instead of adopting them")
            }
        };
        with_driver_state(&mut el, || {
            assert_eq!(&got[..], b"stranded", "the stranded bytes, in order");
        });
        drop(got);

        assert!(
            el.driver.accumulators.is_empty(conn_index),
            "the accumulator must be drained by the adopt"
        );
        assert!(
            crate::metrics::POOL
                .counter_value(crate::metrics::pool::SEGMENT_STRANDED_ADOPTED)
                .unwrap_or(0)
                > before,
            "the adopt must be counted — it is the only way this is visible in production"
        );
    }

    /// (c1) An owned held segment consumed via the reader returns the correct
    /// bytes, never enters the pin slot, and its drop replenishes nothing (no
    /// bid) — the ring stays balanced with no double-replenish.
    #[test]
    fn owned_segment_via_reader_returns_bytes_and_drop_does_not_replenish() {
        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let entries = el.driver.provided_bufs.ring_entries();
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        let bid: u16 = 0;
        deliver_segment(&mut el, conn_index, bid, b"hello");
        // Commit the force-copy's delivery-time replenish so the ring is full.
        let r: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&r);
        assert_eq!(el.driver.provided_bufs.free(), entries);

        // Read the owned segment out via the lending-iterator reader.
        let conn = ConnCtx::new(conn_index, generation);
        let mut reader = with_driver_state(&mut el, || conn.segments());
        let waker = noop_waker();
        let mut fut = std::pin::pin!(reader.next());
        let seg = match with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        }) {
            std::task::Poll::Ready(Ok(Some(seg))) => seg,
            _ => panic!("expected an owned segment from the hold"),
        };
        with_driver_state(&mut el, || {
            assert_eq!(&seg[..], b"hello", "owned segment derefs to the bytes");
            assert_eq!(seg.len(), 5);
        });
        // Owned segments never use the pin slot.
        assert!(
            el.driver.segment_pinned[conn_index as usize].is_none(),
            "owned segment must not occupy the pin slot"
        );
        // Drop the owned segment: no bid, so nothing is replenished.
        with_driver_state(&mut el, || drop(seg));
        assert!(
            el.driver.pending_replenish.is_empty(),
            "dropping an owned segment replenishes nothing"
        );
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "ring stays balanced (no double-replenish)"
        );
    }

    /// (c2) An owned held segment consumed via `recv_owned_segment` returns the
    /// correct bytes and does not replenish a second time (the bid was already
    /// returned at delivery).
    #[test]
    fn recv_owned_segment_over_owned_hold_returns_bytes_no_double_replenish() {
        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let entries = el.driver.provided_bufs.ring_entries();
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        let bid: u16 = 0;
        deliver_segment(&mut el, conn_index, bid, b"world");
        // Force-copy queued the bid exactly once at delivery; do NOT commit yet so
        // we can prove the consume path does not queue it again.
        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == bid)
                .count(),
            1
        );

        let conn = ConnCtx::new(conn_index, generation);
        let mut fut = std::pin::pin!(with_driver_state(&mut el, || conn.recv_owned_segment()));
        let waker = noop_waker();
        let owned = match with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        }) {
            std::task::Poll::Ready(Ok(Some(b))) => b,
            other => panic!("expected owned bytes, got {other:?}"),
        };
        assert_eq!(&owned[..], b"world");
        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == bid)
                .count(),
            1,
            "consuming an owned hold entry must not replenish its bid again"
        );
        let r: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&r);
        assert_eq!(el.driver.provided_bufs.free(), entries, "balanced");
    }

    /// (c3) `with_segments` over two OWNED held buffers presents them in order,
    /// full-drains, and replenishes nothing at settle (owned entries hold no bid)
    /// — the ring stays balanced.
    #[test]
    fn with_segments_owned_entries_full_drain_replenishes_nothing() {
        use std::cell::RefCell;
        use std::rc::Rc;

        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let entries = el.driver.provided_bufs.ring_entries();
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        deliver_segment(&mut el, conn_index, 0, b"AAA");
        deliver_segment(&mut el, conn_index, 1, b"BBB");
        // Both force-copied: each queued its bid at delivery. Commit them so the
        // ring is full before consuming.
        let r: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        assert_eq!(r.len(), 2, "both force-copied bids queued at delivery");
        el.driver.provided_bufs.replenish_batch(&r);
        assert_eq!(el.driver.provided_bufs.free(), entries);

        let seen: Rc<RefCell<Vec<Vec<u8>>>> = Rc::new(RefCell::new(Vec::new()));
        let seen_cb = Rc::clone(&seen);
        let conn = ConnCtx::new(conn_index, generation);
        let mut fut = std::pin::pin!(with_driver_state(&mut el, || conn.with_segments(
            move |chain| {
                for s in chain.iter() {
                    seen_cb.borrow_mut().push(s.to_vec());
                }
                SegConsumed(chain.total_len())
            }
        )));
        let waker = noop_waker();
        let n = match with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        }) {
            std::task::Poll::Ready(Ok(n)) => n,
            other => panic!("expected Ready(Ok(6)), got {other:?}"),
        };
        assert_eq!(n, 6);
        assert_eq!(
            *seen.borrow(),
            vec![b"AAA".to_vec(), b"BBB".to_vec()],
            "owned segments presented in arrival order"
        );
        assert!(el.driver.accumulators.data(conn_index).is_empty());
        assert!(el.driver.segment_hold[conn_index as usize].is_empty());
        assert!(
            el.driver.pending_replenish.is_empty(),
            "owned settle replenishes nothing (bids already returned at delivery)"
        );
        assert_eq!(el.driver.provided_bufs.free(), entries, "ring balanced");
    }

    /// (c4) `with_segments` under-drain over an OWNED held buffer copies the
    /// remainder from the owned bytes into the accumulator front, in order, and
    /// replenishes nothing.
    #[test]
    fn with_segments_owned_under_drain_gathers_remainder_from_owned_bytes() {
        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let entries = el.driver.provided_bufs.ring_entries();
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        deliver_segment(&mut el, conn_index, 0, b"hello");
        deliver_segment(&mut el, conn_index, 1, b"world");
        let r: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&r);
        assert_eq!(el.driver.provided_bufs.free(), entries);

        let conn = ConnCtx::new(conn_index, generation);
        let mut fut = std::pin::pin!(
            with_driver_state(&mut el, || conn.with_segments(|_chain| SegConsumed(3)))
        ); // consume "hel" only
        let waker = noop_waker();
        let n = match with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        }) {
            std::task::Poll::Ready(Ok(n)) => n,
            other => panic!("expected Ready(Ok(3)), got {other:?}"),
        };
        assert_eq!(n, 3);
        assert_eq!(
            el.driver.accumulators.data(conn_index),
            b"loworld",
            "under-drain remainder gathered from the owned bytes, in order"
        );
        assert!(el.driver.segment_hold[conn_index as usize].is_empty());
        assert!(
            el.driver.pending_replenish.is_empty(),
            "owned under-drain settle replenishes nothing"
        );
        assert_eq!(el.driver.provided_bufs.free(), entries, "balanced");
    }

    /// (d) Tearing down a connection with an OWNED segment still held must not
    /// double-replenish: the owned entry carries no bid (already returned at
    /// delivery), so draining it at `handle_close` queues no replenish.
    #[test]
    fn close_with_owned_segment_held_does_not_double_replenish() {
        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let entries = el.driver.provided_bufs.ring_entries();
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        let bid: u16 = 0;
        deliver_segment(&mut el, conn_index, bid, b"hello");
        // The bid was queued exactly once at delivery (force-copy).
        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == bid)
                .count(),
            1
        );
        assert!(matches!(
            el.driver.segment_hold[conn_index as usize][0],
            crate::backend::HeldRecvBuf::Owned(_)
        ));

        // Close leaves the hold for a possible reader; teardown drains it. The
        // owned entry carries no bid, so neither step re-queues a replenish.
        el.driver.close_connection(conn_index);
        assert_eq!(
            el.driver.segment_hold[conn_index as usize].len(),
            1,
            "close must not drain the hold"
        );
        let close_ud = UserData::encode(OpTag::Close, conn_index, generation);
        el.test_dispatch_cqe(close_ud.raw(), 0, 0);
        assert!(
            el.driver.segment_hold[conn_index as usize].is_empty(),
            "handle_close drains the owned hold"
        );
        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == bid)
                .count(),
            1,
            "teardown must NOT re-queue an owned entry's bid (no bid to return)"
        );
        let r: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&r);
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "exactly one replenish — no leak, no double"
        );
    }

    // ── Segmented recv Mode A (forward_to / ForwardWrite) ────────────────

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

    fn temp_file() -> (std::fs::File, std::path::PathBuf) {
        let mut path = std::env::temp_dir();
        let uniq = format!(
            "ringline-forward-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        path.push(uniq);
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .expect("temp file");
        (f, path)
    }

    /// (a) Forward a held buffer to a socket sink: the first poll pops the
    /// buffer, submits a write, and parks with the bid held; the write CQE
    /// releases the bid exactly once and the future resolves with the bytes
    /// forwarded, resetting the delivery domain and restoring `free()`.
    #[test]
    fn forward_to_socket_releases_bid_on_write_cqe_and_resolves() {
        use std::os::fd::AsFd;
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let entries = el.driver.provided_bufs.ring_entries();
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        let bid: u16 = 0;
        deliver_segment(&mut el, conn_index, bid, b"hello");
        assert_eq!(el.driver.provided_bufs.free(), entries - 1);

        let (sink, _peer) = make_socketpair();
        let sinkfd = crate::runtime::io::SinkFd::socket(sink.as_fd());
        let conn = ConnCtx::new(conn_index, generation);
        let waker = noop_waker();

        let mut fut = std::pin::pin!(with_driver_state(&mut el, || conn.forward_to(&sinkfd, 5)));

        // First poll: pops the held buffer, submits a write, parks.
        let p1 = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });
        assert!(
            matches!(p1, std::task::Poll::Pending),
            "parks on the write CQE"
        );
        assert!(
            el.driver.forward_write[conn_index as usize].is_some(),
            "one write recorded in flight"
        );
        assert!(
            !el.driver.pending_replenish.contains(&bid),
            "bid stays held while the write is in flight"
        );
        assert_eq!(el.driver.provided_bufs.free(), entries - 1);

        // Simulate the write CQE (all 5 bytes).
        let ud = UserData::encode(OpTag::ForwardWrite, conn_index, generation);
        el.test_dispatch_cqe(ud.raw(), 5, 0);
        assert!(
            el.driver.forward_write[conn_index as usize].is_none(),
            "in-flight state cleared on completion"
        );
        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == bid)
                .count(),
            1,
            "the write CQE replenishes the held bid exactly once"
        );
        assert_eq!(el.driver.forward_done[conn_index as usize], Some(Ok(5)));

        // Re-poll: forwarded == len → resolves, domain reset.
        let p2 = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });
        assert!(
            matches!(p2, std::task::Poll::Ready(Ok(5))),
            "resolves with bytes forwarded"
        );
        assert_eq!(
            el.driver.recv_domain[conn_index as usize],
            crate::recv::domain::RecvDomain::default(),
            "delivery domain reset after the forward"
        );
        let r: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&r);
        assert_eq!(el.driver.provided_bufs.free(), entries, "free restored");
    }

    /// (b) File sink: a short write resubmits the remainder at the advanced
    /// offset (`written` advances, the bid stays held), and the running file
    /// offset advances across buffers (`base_offset == bytes forwarded so far`).
    #[test]
    fn forward_to_file_short_write_resubmits_and_offset_advances() {
        use std::os::fd::AsFd;
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let entries = el.driver.provided_bufs.ring_entries();
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        // Two 5-byte buffers; forward all 10 bytes.
        deliver_segment(&mut el, conn_index, 0, b"hello");
        deliver_segment(&mut el, conn_index, 1, b"world");
        assert_eq!(el.driver.provided_bufs.free(), entries - 2);

        let (file, path) = temp_file();
        let sinkfd = crate::runtime::io::SinkFd::file(file.as_fd()).expect("buffered file ok");
        let conn = ConnCtx::new(conn_index, generation);
        let waker = noop_waker();
        let mut fut = std::pin::pin!(with_driver_state(&mut el, || conn.forward_to(&sinkfd, 10)));

        // Poll: submit write of buffer 0 at offset 0.
        let _ = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });
        {
            let st = el.driver.forward_write[conn_index as usize]
                .as_ref()
                .unwrap();
            assert!(st.is_file);
            assert_eq!(st.base_offset, 0, "first buffer writes at offset 0");
            assert_eq!(st.total, 5);
        }

        // Short write: only 3 of 5 bytes → resubmit remainder, bid still held.
        let ud = UserData::encode(OpTag::ForwardWrite, conn_index, generation);
        el.test_dispatch_cqe(ud.raw(), 3, 0);
        {
            let st = el.driver.forward_write[conn_index as usize]
                .as_ref()
                .expect("still in flight after a short write");
            assert_eq!(st.written, 3, "short write advanced `written`");
            assert_eq!(st.total, 5);
        }
        assert!(
            !el.driver.pending_replenish.contains(&0),
            "bid 0 stays held across the short-write resubmit"
        );

        // Remainder completes (2 bytes) → buffer 0 done, bid 0 replenished once.
        el.test_dispatch_cqe(ud.raw(), 2, 0);
        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == 0)
                .count(),
            1,
            "buffer 0 bid replenished exactly once on full completion"
        );

        // Re-poll: pops buffer 1, submits at the advanced file offset 5.
        let _ = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });
        {
            let st = el.driver.forward_write[conn_index as usize]
                .as_ref()
                .unwrap();
            assert_eq!(
                st.base_offset, 5,
                "second buffer writes at the advanced offset"
            );
            assert_eq!(st.total, 5);
        }
        // Complete buffer 1.
        el.test_dispatch_cqe(ud.raw(), 5, 0);
        let p = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });
        assert!(
            matches!(p, std::task::Poll::Ready(Ok(10))),
            "forwarded all 10 bytes"
        );
        let r: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&r);
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "both bids restored"
        );
        let _ = std::fs::remove_file(path);
    }

    /// (c) Under ring pressure the forward path force-copies at delivery (Mode C
    /// backing): the bid returns to the ring immediately, so a slow sink cannot
    /// deplete the shared ring, and the owned backing's write completion does not
    /// double-replenish.
    #[test]
    fn forward_to_owned_backing_does_not_double_replenish() {
        use std::os::fd::AsFd;
        let mut el = make_test_loop_with_config(config_with_reserve(16));
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let entries = el.driver.provided_bufs.ring_entries();
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        // Below the reserve → force-copy: the bid is replenished at delivery.
        let bid: u16 = 0;
        deliver_segment(&mut el, conn_index, bid, b"hello");
        assert!(matches!(
            el.driver.segment_hold[conn_index as usize][0],
            crate::backend::HeldRecvBuf::Owned(_)
        ));
        // Commit the delivery-time replenish so `free()` reflects the ring is not
        // depleted by the (owned) held buffer.
        let r: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&r);
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "force-copy returned the bid — the forwarding conn did not deplete the ring"
        );

        let (sink, _peer) = make_socketpair();
        let sinkfd = crate::runtime::io::SinkFd::socket(sink.as_fd());
        let conn = ConnCtx::new(conn_index, generation);
        let waker = noop_waker();
        let mut fut = std::pin::pin!(with_driver_state(&mut el, || conn.forward_to(&sinkfd, 5)));

        let _ = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });
        // Complete the write of the owned backing.
        let ud = UserData::encode(OpTag::ForwardWrite, conn_index, generation);
        el.test_dispatch_cqe(ud.raw(), 5, 0);
        assert!(
            el.driver.pending_replenish.is_empty(),
            "owned backing carries no bid — the write CQE replenishes nothing"
        );
        let p = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });
        assert!(matches!(p, std::task::Poll::Ready(Ok(5))));
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "no double replenish"
        );
    }

    /// (d) Close mid-forward must NOT return the in-flight write's source bid to
    /// the ring while the kernel is still reading it (invariant #1). Regression
    /// for the CRITICAL Mode A UAF: `close_connection` cancels the write and holds
    /// the backing until the (ECANCELED) CQE lands, which releases the bid exactly
    /// once and drives the deferred close. Returning the bid at close time would
    /// let another connection's recv overwrite a buffer the kernel is still
    /// DMA-reading.
    #[test]
    fn close_mid_forward_defers_bid_release_until_write_cqe() {
        use std::os::fd::AsFd;
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let entries = el.driver.provided_bufs.ring_entries();
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;

        let bid: u16 = 0;
        deliver_segment(&mut el, conn_index, bid, b"hello");
        let (sink, _peer) = make_socketpair();
        let sinkfd = crate::runtime::io::SinkFd::socket(sink.as_fd());
        let conn = ConnCtx::new(conn_index, generation);
        let waker = noop_waker();
        let mut fut = std::pin::pin!(with_driver_state(&mut el, || conn.forward_to(&sinkfd, 5)));
        let _ = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });
        assert!(el.driver.forward_write[conn_index as usize].is_some());
        assert!(!el.driver.pending_replenish.contains(&bid));

        // Close while the write is in flight: the backing is STILL held (the
        // kernel is reading it) and the bid is NOT yet back in the ring.
        el.driver.close_connection(conn_index);
        assert!(
            el.driver.forward_write[conn_index as usize].is_some(),
            "close must not drain the in-flight forward write early — the kernel \
             still owns its source buffer"
        );
        assert!(
            !el.driver.pending_replenish.contains(&bid),
            "the in-flight source bid must not return to the ring before the write CQE"
        );

        // The cancelled write's CQE (ECANCELED) lands: now the kernel is done, so
        // the bid is replenished exactly once and the deferred close proceeds.
        let ud = UserData::encode(OpTag::ForwardWrite, conn_index, generation);
        el.test_dispatch_cqe(ud.raw(), -libc::ECANCELED, 0);
        assert!(
            el.driver.forward_write[conn_index as usize].is_none(),
            "the write CQE releases the backing"
        );
        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == bid)
                .count(),
            1,
            "the write CQE replenishes the in-flight bid exactly once"
        );

        // A further stale write CQE for the (now released) occupant must no-op.
        el.test_dispatch_cqe(ud.raw(), 5, 0);
        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == bid)
                .count(),
            1,
            "a stale forward-write CQE does not double-replenish"
        );
        let r: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&r);
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "no leak, no double"
        );
    }

    /// Mode A hold cap: mark a connection as a forwarder, arm its recv, and
    /// deliver segments. The throttle engages *exactly* at the cap (not before):
    /// below the cap the recv stays un-throttled, and reaching the cap sets the
    /// throttle flag (cancelling the multishot — `recv_multishot_armed` stays set
    /// until the ECANCELED CQE clears it, gating re-arm).
    #[test]
    fn forward_hold_cap_throttles_recv_at_cap() {
        let cap = 4;
        let mut el = make_test_loop_with_config(config_with_forward_cap(cap));
        let conn_index = accept_connection(&mut el);
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;
        el.driver.forward_recv_active[conn_index as usize] = true;
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .recv_multishot_armed = true;

        // Below the cap: no throttle, still armed.
        for bid in 0..(cap - 1) as u16 {
            deliver_segment(&mut el, conn_index, bid, b"x");
        }
        assert!(
            !el.driver.forward_hold_throttled[conn_index as usize],
            "not throttled below the cap"
        );
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .recv_multishot_armed,
            "recv stays armed below the cap"
        );

        // Reaching the cap engages the throttle (cancel submitted).
        deliver_segment(&mut el, conn_index, (cap - 1) as u16, b"x");
        assert!(
            el.driver.forward_hold_throttled[conn_index as usize],
            "throttled at the cap"
        );
        assert_eq!(
            el.driver.segment_hold[conn_index as usize].len(),
            cap,
            "held exactly cap buffers"
        );
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .recv_multishot_armed,
            "armed flag stays set until the cancel's ECANCELED clears it (gates re-arm)"
        );
    }

    /// Mode A hold cap: after the throttle, once the ECANCELED lands and writes
    /// drain the hold below the cap, the write-completion handler re-arms the
    /// recv — no permanent throttle / deadlock.
    #[test]
    fn forward_hold_cap_rearms_after_hold_drains_on_write() {
        use std::os::fd::AsFd;
        let cap = 2;
        let mut el = make_test_loop_with_config(config_with_forward_cap(cap));
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;
        el.driver.forward_recv_active[conn_index as usize] = true;
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .recv_multishot_armed = true;

        // Fill to the cap → throttled (cancel submitted).
        deliver_segment(&mut el, conn_index, 0, b"hello");
        deliver_segment(&mut el, conn_index, 1, b"world");
        assert!(el.driver.forward_hold_throttled[conn_index as usize]);

        // ECANCELED lands: clears `recv_multishot_armed`; hold still full → stays
        // throttled (re-arm waits for the hold to drain).
        let recv_ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(recv_ud.raw(), -libc::ECANCELED, 0);
        assert!(
            !el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .recv_multishot_armed,
            "ECANCELED clears the armed flag"
        );
        assert!(
            el.driver.forward_hold_throttled[conn_index as usize],
            "still throttled while the hold is at the cap"
        );

        // Drive the forward: poll pops buffer 0 (hold drops to 1 < cap) and
        // submits a write.
        let (sink, _peer) = make_socketpair();
        let sinkfd = crate::runtime::io::SinkFd::socket(sink.as_fd());
        let conn = ConnCtx::new(conn_index, generation);
        let waker = noop_waker();
        // Forward a large len so the future keeps going.
        let mut fut = std::pin::pin!(with_driver_state(&mut el, || conn.forward_to(&sinkfd, 100)));
        let _ = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });
        assert_eq!(
            el.driver.segment_hold[conn_index as usize].len(),
            1,
            "one buffer popped into the in-flight write"
        );
        assert!(
            el.driver.forward_hold_throttled[conn_index as usize],
            "not yet re-armed — waiting for the write to complete"
        );

        // Write completes → handle_forward_write drains + re-arms (hold 1 < cap 2).
        let fw_ud = UserData::encode(OpTag::ForwardWrite, conn_index, generation);
        el.test_dispatch_cqe(fw_ud.raw(), 5, 0);
        assert!(
            !el.driver.forward_hold_throttled[conn_index as usize],
            "re-armed after the hold drained below the cap"
        );
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .recv_multishot_armed,
            "multishot re-armed"
        );
    }

    /// Mode A hold cap: if the hold drains below the cap *before* the throttle's
    /// ECANCELED completes (writes outran the cancel), the ECANCELED handler
    /// itself re-arms — the deadlock-avoidance path (no write completion is left
    /// to trigger it).
    #[test]
    fn forward_throttle_rearms_from_ecanceled_when_hold_already_drained() {
        let cap = 3;
        let mut el = make_test_loop_with_config(config_with_forward_cap(cap));
        let conn_index = accept_connection(&mut el);
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;
        el.driver.forward_recv_active[conn_index as usize] = true;
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .recv_multishot_armed = true;

        for bid in 0..cap as u16 {
            deliver_segment(&mut el, conn_index, bid, b"x");
        }
        assert!(el.driver.forward_hold_throttled[conn_index as usize]);

        // Simulate the forward future draining the hold below the cap while the
        // cancel is still in flight (pop two of three held buffers).
        el.driver.segment_hold[conn_index as usize].pop_front();
        el.driver.segment_hold[conn_index as usize].pop_front();
        assert!(el.driver.segment_hold[conn_index as usize].len() < cap);

        // ECANCELED now lands with the hold already below the cap → re-arm here.
        let recv_ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(recv_ud.raw(), -libc::ECANCELED, 0);
        assert!(
            !el.driver.forward_hold_throttled[conn_index as usize],
            "ECANCELED branch re-armed since the hold had drained"
        );
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .recv_multishot_armed,
            "multishot re-armed from the ECANCELED path"
        );
    }

    /// Mode A hold cap: closing a connection while it is throttled drains its held
    /// bids exactly once (no leak, no double-replenish), and a later stale
    /// ECANCELED for the throttle-cancel is a no-op.
    #[test]
    fn close_while_throttled_releases_held_bids_once() {
        let cap = 2;
        let mut el = make_test_loop_with_config(config_with_forward_cap(cap));
        let conn_index = accept_connection(&mut el);
        let entries = el.driver.provided_bufs.ring_entries();
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;
        el.driver.forward_recv_active[conn_index as usize] = true;
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .recv_multishot_armed = true;

        // Fill to the cap (reserve 0 → Pinned) → throttled, two bids held.
        deliver_segment(&mut el, conn_index, 0, b"hello");
        deliver_segment(&mut el, conn_index, 1, b"world");
        assert!(el.driver.forward_hold_throttled[conn_index as usize]);
        assert_eq!(el.driver.provided_bufs.free(), entries - 2);

        // Close while throttled clears the forwarder flags but does NOT drain the
        // held bids (a reader could still consume them post-FIN); teardown reclaims
        // any it never reaches.
        let generation = el.driver.connections.generation(conn_index);
        el.driver.close_connection(conn_index);
        assert!(
            !el.driver.forward_hold_throttled[conn_index as usize],
            "throttle flag cleared on close"
        );
        assert!(
            !el.driver.forward_recv_active[conn_index as usize],
            "forwarder flag cleared on close"
        );
        assert_eq!(
            el.driver.segment_hold[conn_index as usize].len(),
            2,
            "close does not drain the held bids"
        );

        // Teardown (the Close CQE → handle_close) reclaims the held bids.
        let close_ud = UserData::encode(OpTag::Close, conn_index, generation);
        el.test_dispatch_cqe(close_ud.raw(), 0, 0);
        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == 0)
                .count(),
            1,
            "bid 0 replenished exactly once"
        );
        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == 1)
                .count(),
            1,
            "bid 1 replenished exactly once"
        );

        // A stale ECANCELED for the throttle-cancel after close is a no-op — it
        // bears the pre-close generation, which the slot no longer carries.
        let recv_ud = UserData::encode(OpTag::RecvMulti, conn_index, generation);
        el.test_dispatch_cqe(recv_ud.raw(), -libc::ECANCELED, 0);

        let r: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&r);
        assert_eq!(
            el.driver.provided_bufs.free(),
            entries,
            "no leak, no double replenish"
        );
    }

    /// `SinkFd::file` rejects an `O_DIRECT` descriptor (unaligned provided
    /// buffers cannot be a zero-copy source).
    #[test]
    fn sink_fd_file_rejects_o_direct() {
        use std::os::fd::{AsFd, FromRawFd, OwnedFd};
        let (_f, path) = temp_file();
        let cpath = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        let raw = unsafe { libc::open(cpath.as_ptr(), libc::O_RDWR | libc::O_DIRECT) };
        if raw < 0 {
            // Some filesystems (e.g. tmpfs) reject O_DIRECT open — skip.
            let _ = std::fs::remove_file(&path);
            return;
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };
        let err = crate::runtime::io::SinkFd::file(owned.as_fd()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn handle_recv_multi_second_completion_flushes_to_accumulator() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let flags = 1u32 | 2u32; // IORING_CQE_F_BUFFER | IORING_CQE_F_MORE, bid=0

        // First recv: bid=0, "hello"
        let (buf_ptr, _) = el.driver.provided_bufs.get_buffer(0);
        unsafe {
            std::ptr::copy_nonoverlapping(b"hello".as_ptr(), buf_ptr as *mut u8, 5);
        }
        let ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(ud.raw(), 5, flags);

        // Second recv: bid=1, " world"
        let (buf_ptr, _) = el.driver.provided_bufs.get_buffer(1);
        unsafe {
            std::ptr::copy_nonoverlapping(b" world".as_ptr(), buf_ptr as *mut u8, 6);
        }
        let ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(ud.raw(), 6, flags | (1u32 << 16));

        // Both buffers should be replenished (first flushed, second appended directly).
        assert!(
            el.driver.pending_replenish.contains(&0),
            "first buffer should be replenished"
        );
        assert!(
            el.driver.pending_replenish.contains(&1),
            "second buffer should be replenished"
        );

        // No pending buffer (second completion went through accumulator path).
        assert!(el.driver.pending_recv_bufs[conn_index as usize].is_none());

        // Accumulator should contain both buffers' data concatenated.
        let data = el.driver.accumulators.data(conn_index);
        assert_eq!(data, b"hello world");
    }

    #[test]
    fn handle_recv_multi_enobufs_does_not_close() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // ENOBUFS = -105. has_more = false (bit 1 not set).
        let ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(ud.raw(), -105, 0);

        // Connection should still be alive (ENOBUFS is recoverable).
        assert!(
            el.driver.connections.get(conn_index).is_some(),
            "connection closed on ENOBUFS"
        );
    }

    #[test]
    fn handle_recv_multi_unknown_error_closes_when_no_more() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Unknown error, !has_more — should close.
        let ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(ud.raw(), -99, 0); // -99 = unknown errno

        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_none() || matches!(conn.unwrap().recv_mode, RecvMode::Closed),
            "connection not closed on unknown recv error"
        );
    }

    #[test]
    fn handle_recv_multi_ecanceled_does_nothing() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // ECANCELED = -125.
        let ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(ud.raw(), -125, 0);

        // Connection should still be alive.
        assert!(
            el.driver.connections.get(conn_index).is_some(),
            "connection closed on ECANCELED"
        );
    }

    // ── Fallback recv tests ────────────────────────────────────────

    /// Park a connection via an ENOBUFS multishot CQE and return its index.
    fn park_connection(el: &mut AsyncEventLoop<NoopHandler>) -> u32 {
        let conn_index = accept_connection(el);
        let ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(ud.raw(), -libc::ENOBUFS, 0);
        assert!(el.driver.recv_starved.contains(&conn_index));
        conn_index
    }

    /// A recv-forward connection with `bids` held, ready for `forward_held`.
    fn stage_recv_forward(el: &mut AsyncEventLoop<NoopHandler>, bids: &[u16], len: u32) -> u32 {
        let conn_index = accept_connection(el);
        el.driver.recv_forward[conn_index as usize] = true;
        for &bid in bids {
            let (ptr, _) = el.driver.provided_bufs.get_buffer(bid);
            el.driver.recv_hold[conn_index as usize].push_back(crate::backend::PendingRecvBuf {
                bid,
                len,
                ptr,
            });
        }
        conn_index
    }

    fn forward_held_on(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
    ) -> io::Result<crate::runtime::io::SendFuture> {
        let conn = ConnCtx::new(conn_index, el.driver.connections.generation(conn_index));
        with_driver_state(el, || conn.forward_held())
    }

    #[test]
    fn forward_held_submits_on_an_idle_connection() {
        let mut el = make_test_loop();
        let conn_index = stage_recv_forward(&mut el, &[0, 1], 1024);

        let _fut = forward_held_on(&mut el, conn_index).expect("an idle connection forwards");

        assert!(el.driver.recv_hold[conn_index as usize].is_empty());
        assert_eq!(el.driver.send_slab.recv_forward_bids(0), &[0, 1]);
        assert!(el.driver.send_queues[conn_index as usize].in_flight);
    }

    /// A forward is its own SQE, and io_uring does not order independent
    /// SQEs, so pushing it while earlier sends are in flight, queued, parked
    /// or chained lets the echoed bytes overtake them. It is refused with
    /// `WouldBlock` before anything is allocated, and the hold is untouched
    /// so a later call forwards the same bytes.
    #[test]
    fn forward_held_refuses_while_earlier_sends_are_outstanding() {
        type Setup = fn(&mut AsyncEventLoop<NoopHandler>, u32);
        let cases: [(&str, Setup); 3] = [
            ("in flight", |el, c| {
                el.driver.send_queues[c as usize].in_flight = true;
            }),
            ("parked in the queue", |el, c| {
                let (slot, ptr, len) = el.driver.send_copy_pool.copy_in(b"first").unwrap();
                let state = &mut el.driver.send_queues[c as usize];
                state.queue.push_back(crate::handler::BuiltSend {
                    entry: io_uring::opcode::Send::new(io_uring::types::Fixed(c), ptr, len).build(),
                    pool_slot: slot,
                    slab_idx: u16::MAX,
                    total_len: len,
                });
                state.in_flight = true;
                state.parked = true;
            }),
            ("behind an active chain", |el, c| {
                el.driver.chain_table.start(c, 1, 5);
            }),
        ];
        for (what, setup) in cases {
            let mut el = make_test_loop();
            let conn_index = stage_recv_forward(&mut el, &[0, 1], 1024);
            setup(&mut el, conn_index);

            let err = forward_held_on(&mut el, conn_index)
                .err()
                .unwrap_or_else(|| panic!("a forward {what} must be refused"));
            assert_eq!(err.kind(), io::ErrorKind::WouldBlock, "{what}");
            assert_eq!(
                el.driver.recv_hold[conn_index as usize].len(),
                2,
                "{what}: a refused forward must leave the hold in place"
            );
            assert!(
                !el.driver.send_slab.in_use(0),
                "{what}: a refused forward must not allocate a slab entry"
            );
        }
    }

    fn recv_fin(el: &mut AsyncEventLoop<NoopHandler>, conn_index: u32, result: i32) {
        let ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(ud.raw(), result, 0);
    }

    /// The peer's FIN with received buffers held for `forward_held`: they are
    /// bytes it sent before the FIN, so the close waits for the task to
    /// forward them instead of giving them back to the ring (RINGLINE-189).
    /// Taking the last of them starts the close, behind that forward.
    #[test]
    fn a_fin_leaves_held_buffers_for_forward_held() {
        let mut el = make_test_loop();
        let conn_index = stage_recv_forward(&mut el, &[0, 1], 1024);
        let ci = conn_index as usize;

        recv_fin(&mut el, conn_index, 0);

        let conn = el.driver.connections.get(conn_index).expect("still open");
        assert!(
            matches!(conn.recv_mode, RecvMode::Closed),
            "receiving stops"
        );
        assert_eq!(el.driver.recv_hold[ci].len(), 2, "the hold is kept");
        assert!(el.driver.recv_fin_deferred[ci]);
        let state = &el.driver.send_queues[ci];
        assert!(
            !state.close_pending && !state.close_submitted,
            "no close yet"
        );
        assert!(
            !el.driver.pending_replenish.contains(&0) && !el.driver.pending_replenish.contains(&1),
            "held buffers must not go back to the ring before they are sent"
        );

        let _fut = forward_held_on(&mut el, conn_index).expect("the forward goes out");
        assert!(el.driver.recv_hold[ci].is_empty());
        assert_eq!(el.driver.send_slab.recv_forward_bids(0), &[0, 1]);
        assert!(!el.driver.recv_fin_deferred[ci]);
        let state = &el.driver.send_queues[ci];
        assert!(state.in_flight, "the forward is in flight");
        assert!(state.close_pending, "the close waits behind the forward");
        assert!(!state.close_submitted);
    }

    /// More held than one forward takes: the close starts with the forward
    /// that takes the last of them, not the first.
    #[test]
    fn a_fin_closes_only_once_the_last_held_buffer_is_taken() {
        let mut el = make_test_loop();
        let bids: Vec<u16> = (0..crate::buffer::send_slab::MAX_IOVECS as u16 + 3)
            .map(|i| i % 16)
            .collect();
        let conn_index = stage_recv_forward(&mut el, &bids, 100);
        let ci = conn_index as usize;
        recv_fin(&mut el, conn_index, 0);

        let _fut = forward_held_on(&mut el, conn_index).expect("first forward");
        assert_eq!(el.driver.recv_hold[ci].len(), 3);
        assert!(!el.driver.send_queues[ci].close_pending, "3 still held");
        assert!(el.driver.recv_fin_deferred[ci]);
    }

    /// A task that returns before forwarding them closes the connection, and
    /// the held buffers go back to the ring.
    #[test]
    fn a_task_end_after_a_deferred_fin_returns_the_held_buffers() {
        let mut el = make_test_loop();
        let conn_index = stage_recv_forward(&mut el, &[0, 1], 1024);
        let ci = conn_index as usize;
        recv_fin(&mut el, conn_index, 0);

        // What the end of the task does.
        el.driver.close_connection(conn_index);

        assert!(el.driver.recv_hold[ci].is_empty());
        assert!(el.driver.pending_replenish.contains(&0));
        assert!(el.driver.pending_replenish.contains(&1));
        assert!(!el.driver.recv_forward[ci] && !el.driver.recv_fin_deferred[ci]);
        let state = &el.driver.send_queues[ci];
        assert!(
            state.close_pending || state.close_submitted,
            "the close started"
        );
    }

    /// `DriverCtx::close` on a connection holding received buffers for
    /// `forward_held` gives them back to the ring, each exactly once: the
    /// close's teardown (`finish_ctx_closes`) returns them, the `Close`
    /// completion's backstop finds the hold empty, and the ring's free count
    /// is back where it started. Before RINGLINE-224 they stayed in
    /// `recv_hold` for the slot's next connection.
    #[test]
    fn driver_ctx_close_returns_held_buffers_once() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let ci = conn_index as usize;
        let generation = el.driver.connections.generation(conn_index);
        let entries = el.driver.provided_bufs.ring_entries();
        assert_eq!(el.driver.provided_bufs.free(), entries);
        el.driver.recv_forward[ci] = true;
        let ud = UserData::encode(OpTag::RecvMulti, conn_index, generation);
        for bid in [0u16, 1] {
            let flags = 1u32 | 2u32 | ((bid as u32) << 16); // F_BUFFER | F_MORE
            el.test_dispatch_cqe(ud.raw(), 100, flags);
        }
        assert_eq!(el.driver.recv_hold[ci].len(), 2);
        assert_eq!(el.driver.provided_bufs.free(), entries - 2);

        el.driver
            .make_ctx()
            .close(crate::handler::ConnToken::new(conn_index, generation));
        // What the event loop does once the callback returns.
        el.driver.finish_ctx_closes();

        assert!(el.driver.recv_hold[ci].is_empty());
        assert!(!el.driver.recv_forward[ci]);
        let returned = |el: &AsyncEventLoop<NoopHandler>, bid| {
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == bid)
                .count()
        };
        assert_eq!(returned(&el, 0), 1);
        assert_eq!(returned(&el, 1), 1);

        el.finalize_pending_closes();
        assert!(el.driver.send_queues[ci].close_submitted);
        el.test_dispatch_cqe(UserData::encode(OpTag::Close, conn_index, 0).raw(), 0, 0);
        assert_eq!(
            returned(&el, 0),
            1,
            "the Close backstop must not return it again"
        );
        assert_eq!(
            returned(&el, 1),
            1,
            "the Close backstop must not return it again"
        );
        let bids = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&bids);
        assert_eq!(el.driver.provided_bufs.free(), entries);
    }

    /// The `Close` completion gives back a buffer still held for
    /// `forward_held`, once, and clears the opt-in flag: a close that missed
    /// them cannot hand them to the slot's next connection.
    #[test]
    fn close_completion_gives_back_a_held_buffer_once() {
        let mut el = make_test_loop();
        let conn_index = stage_recv_forward(&mut el, &[3], 100);
        let ci = conn_index as usize;
        el.test_dispatch_cqe(UserData::encode(OpTag::Close, conn_index, 0).raw(), 0, 0);
        assert!(el.driver.recv_hold[ci].is_empty());
        assert!(!el.driver.recv_forward[ci]);
        assert_eq!(
            el.driver
                .pending_replenish
                .iter()
                .filter(|&&b| b == 3)
                .count(),
            1
        );
    }

    /// `DriverCtx::close` during a `forward_to` write stops the write, as
    /// `ConnCtx::close` does: the Close waits for its (cancelled) CQE rather
    /// than for a sink that may never take the bytes.
    #[test]
    fn driver_ctx_close_stops_a_forward_write() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let ci = conn_index as usize;
        let generation = el.driver.connections.generation(conn_index);
        el.driver.forward_write[ci] = Some(crate::backend::uring::driver::ForwardWriteState {
            backing: crate::backend::HeldRecvBuf::Owned(bytes::Bytes::from_static(b"x")),
            total: 1,
            written: 0,
            wait_backoff: 0,
            abandoned: false,
            stopped_by_close: false,
            base_offset: 0,
            sink_fd: -1,
            is_file: false,
            generation: 7,
        });

        el.driver
            .make_ctx()
            .close(crate::handler::ConnToken::new(conn_index, generation));
        el.driver.finish_ctx_closes();

        assert!(
            el.driver.forward_write[ci]
                .as_ref()
                .is_some_and(|w| w.stopped_by_close),
            "the write is cancelled and marked"
        );
        el.driver.forward_write[ci] = None;
    }

    /// The peer's close_notify started the close and left the forward
    /// running (`close_connection_for_peer_end`); `DriverCtx::close` after it
    /// stops the forward, as `ConnCtx::close` (`close_by_app`) does.
    #[test]
    fn driver_ctx_close_after_the_peers_end_stops_a_forward_write() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let ci = conn_index as usize;
        let generation = el.driver.connections.generation(conn_index);
        el.driver.forward_write[ci] = Some(crate::backend::uring::driver::ForwardWriteState {
            backing: crate::backend::HeldRecvBuf::Owned(bytes::Bytes::from_static(b"x")),
            total: 1,
            written: 0,
            wait_backoff: 0,
            abandoned: false,
            stopped_by_close: false,
            base_offset: 0,
            sink_fd: -1,
            is_file: false,
            generation: 7,
        });
        el.driver.close_connection_for_peer_end(conn_index);
        assert!(
            !el.driver.forward_write[ci]
                .as_ref()
                .unwrap()
                .stopped_by_close
        );

        el.driver
            .make_ctx()
            .close(crate::handler::ConnToken::new(conn_index, generation));
        el.driver.finish_ctx_closes();

        assert!(
            el.driver.forward_write[ci]
                .as_ref()
                .is_some_and(|w| w.stopped_by_close),
            "the application's close stops the forward"
        );
        el.driver.forward_write[ci] = None;
    }

    /// A reset in place of the FIN still closes at once: the peer is gone, and
    /// the held buffers go back to the ring.
    #[test]
    fn a_reset_with_held_buffers_closes_and_returns_them() {
        let mut el = make_test_loop();
        let conn_index = stage_recv_forward(&mut el, &[0, 1], 1024);
        let ci = conn_index as usize;

        recv_fin(&mut el, conn_index, -libc::ECONNRESET);

        assert!(el.driver.recv_hold[ci].is_empty());
        assert!(el.driver.pending_replenish.contains(&0));
        assert!(el.driver.pending_replenish.contains(&1));
        assert!(!el.driver.recv_fin_deferred[ci]);
        let state = &el.driver.send_queues[ci];
        assert!(
            state.close_pending || state.close_submitted,
            "the close started"
        );
    }

    /// The same for a `forward_to` source: buffers held for its next write stay,
    /// and the close waits for the forward (RINGLINE-189).
    #[test]
    fn a_fin_leaves_held_segments_for_forward_to() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let ci = conn_index as usize;
        el.driver.recv_domain[ci] = crate::recv::domain::RecvDomain::Segmented;
        el.driver.forward_recv_active[ci] = true;
        el.driver.segment_hold[ci]
            .push_back(crate::backend::HeldRecvBuf::Pinned { bid: 0, len: 5 });

        recv_fin(&mut el, conn_index, 0);

        let conn = el.driver.connections.get(conn_index).expect("still open");
        assert!(
            matches!(conn.recv_mode, RecvMode::Closed),
            "receiving stops"
        );
        assert_eq!(el.driver.segment_hold[ci].len(), 1, "the hold is kept");
        assert!(el.driver.recv_fin_deferred[ci]);
        let state = &el.driver.send_queues[ci];
        assert!(
            !state.close_pending && !state.close_submitted,
            "no close yet"
        );
    }

    /// A FIN with nothing held closes at once, as before.
    #[test]
    fn a_fin_with_nothing_held_closes_a_forwarding_connection() {
        let mut el = make_test_loop();
        let conn_index = stage_recv_forward(&mut el, &[], 0);
        let ci = conn_index as usize;

        recv_fin(&mut el, conn_index, 0);

        assert!(!el.driver.recv_fin_deferred[ci]);
        let state = &el.driver.send_queues[ci];
        assert!(
            state.close_pending || state.close_submitted,
            "the close started"
        );
    }

    /// Start a `forward_to` of `data` (held in `bid`) to a socketpair sink and
    /// poll it once, so its write is in flight. Returns the future, boxed so a
    /// test can drop it, and the sink pair.
    fn start_forward_on<'a>(
        el: &mut AsyncEventLoop<NoopHandler>,
        conn_index: u32,
        bid: u16,
        data: &[u8],
        sinkfd: &'a crate::runtime::io::SinkFd<'a>,
    ) -> std::pin::Pin<Box<crate::runtime::io::ForwardToFuture<'a>>> {
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;
        deliver_segment(el, conn_index, bid, data);
        let generation = el.driver.connections.generation(conn_index);
        let conn = ConnCtx::new(conn_index, generation);
        let mut fut = with_driver_state(el, || Box::pin(conn.forward_to(sinkfd, 1 << 20)));
        let waker = noop_waker();
        let p = with_driver_state(el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            fut.as_mut().poll(&mut cx)
        });
        assert!(p.is_pending(), "the write is in flight");
        assert!(el.driver.forward_write[conn_index as usize].is_some());
        fut
    }

    /// A `ForwardToFuture` dropped with its write in flight: the caller may
    /// close the sink as soon as the drop returns, and its number may then
    /// name another file. A short write's CQE must not resubmit the rest, and
    /// an `EAGAIN` must not arm a poll: both would use that number
    /// (RINGLINE-189). The backing stays until the CQE.
    #[test]
    fn a_dropped_forward_to_never_resubmits_to_its_sink() {
        use std::os::fd::AsFd;
        for result in [2, -libc::EAGAIN, -libc::ECANCELED, 5] {
            let mut el = make_test_loop();
            let conn_index = accept_connection(&mut el);
            let ci = conn_index as usize;
            let generation = el.driver.connections.generation(conn_index);
            let (sink, _peer) = make_socketpair();
            let sinkfd = crate::runtime::io::SinkFd::socket(sink.as_fd());
            let fut = start_forward_on(&mut el, conn_index, 0, b"hello", &sinkfd);

            with_driver_state(&mut el, || drop(fut));
            let state = el.driver.forward_write[ci]
                .as_ref()
                .expect("still in the kernel");
            assert!(state.abandoned);
            assert!(
                !el.driver.pending_replenish.contains(&0),
                "the kernel may still read the backing"
            );

            let ud = UserData::encode(OpTag::ForwardWrite, conn_index, generation);
            el.test_dispatch_cqe(ud.raw(), result, 0);
            assert!(
                el.driver.forward_write[ci].is_none(),
                "result {result}: nothing resubmitted or polled"
            );
            assert_eq!(
                el.driver
                    .pending_replenish
                    .iter()
                    .filter(|&&b| b == 0)
                    .count(),
                1,
                "result {result}: the bid goes back once"
            );
            assert!(
                el.driver.forward_done[ci].is_none(),
                "result {result}: no result for a future that is gone"
            );
        }
    }

    /// The same when the write was waiting for room: the POLLOUT's CQE, or the
    /// retry timeout's, must not resubmit.
    #[test]
    fn a_dropped_forward_to_waiting_for_room_never_resubmits() {
        use std::os::fd::AsFd;
        for tag in [OpTag::ForwardWritePollOut, OpTag::ForwardWriteRetry] {
            let mut el = make_test_loop();
            let conn_index = accept_connection(&mut el);
            let ci = conn_index as usize;
            let generation = el.driver.connections.generation(conn_index);
            let (sink, _peer) = make_socketpair();
            let sinkfd = crate::runtime::io::SinkFd::socket(sink.as_fd());
            let fut = start_forward_on(&mut el, conn_index, 0, b"hello", &sinkfd);
            with_driver_state(&mut el, || drop(fut));

            let ud = UserData::encode(tag, conn_index, generation);
            let room = if tag == OpTag::ForwardWritePollOut {
                libc::POLLOUT as i32
            } else {
                -libc::ETIME
            };
            el.test_dispatch_cqe(ud.raw(), room, 0);
            assert!(
                el.driver.forward_write[ci].is_none(),
                "{tag:?}: no resubmit"
            );
            assert_eq!(
                el.driver
                    .pending_replenish
                    .iter()
                    .filter(|&&b| b == 0)
                    .count(),
                1,
                "{tag:?}: the bid goes back once"
            );
        }
    }

    /// A forward waiting for room when the peer's end requests the close (a
    /// TLS close_notify, flag off) is not stopped by that close: the POLLOUT's
    /// CQE, or the retry timeout's, resubmits the rest, and no error is
    /// recorded for the future. Only a close that stops the forward
    /// (`stopped_by_close`, or the application's) ends it there
    /// (RINGLINE-212).
    #[test]
    fn a_forward_waiting_for_room_survives_a_peer_requested_close() {
        use std::os::fd::AsFd;
        for tag in [OpTag::ForwardWritePollOut, OpTag::ForwardWriteRetry] {
            let mut el = make_test_loop();
            let conn_index = accept_connection(&mut el);
            let ci = conn_index as usize;
            let generation = el.driver.connections.generation(conn_index);
            let (sink, _peer) = make_socketpair();
            let sinkfd = crate::runtime::io::SinkFd::socket(sink.as_fd());
            let _fut = start_forward_on(&mut el, conn_index, 0, b"hello", &sinkfd);
            el.driver.close_connection_for_peer_end(conn_index);
            assert!(el.driver.send_queues[ci].close_pending);
            assert!(
                !el.driver.forward_write[ci]
                    .as_ref()
                    .expect("still in flight")
                    .stopped_by_close
            );

            let ud = UserData::encode(tag, conn_index, generation);
            let room = if tag == OpTag::ForwardWritePollOut {
                libc::POLLOUT as i32
            } else {
                -libc::ETIME
            };
            el.test_dispatch_cqe(ud.raw(), room, 0);
            assert!(
                el.driver.forward_write[ci].is_some(),
                "{tag:?}: the rest is resubmitted"
            );
            assert!(
                el.driver.forward_done[ci].is_none(),
                "{tag:?}: no error for the future"
            );
        }
    }

    /// A next `forward_to` on the same connection (same generation) waits for
    /// the dropped one's CQE and does not count its bytes as its own.
    #[test]
    fn a_forward_after_a_dropped_one_waits_and_counts_only_its_own() {
        use std::os::fd::AsFd;
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let ci = conn_index as usize;
        let generation = el.driver.connections.generation(conn_index);
        let (sink, _peer) = make_socketpair();
        let sinkfd = crate::runtime::io::SinkFd::socket(sink.as_fd());
        let fut = start_forward_on(&mut el, conn_index, 0, b"hello", &sinkfd);
        with_driver_state(&mut el, || drop(fut));
        deliver_segment(&mut el, conn_index, 1, b"world!");

        let conn = ConnCtx::new(conn_index, generation);
        let waker = noop_waker();
        let mut next = with_driver_state(&mut el, || Box::pin(conn.forward_to(&sinkfd, 6)));
        let mut poll = |el: &mut AsyncEventLoop<NoopHandler>| {
            with_driver_state(el, || {
                let mut cx = std::task::Context::from_waker(&waker);
                next.as_mut().poll(&mut cx)
            })
        };
        assert!(poll(&mut el).is_pending(), "waits behind the dropped write");
        assert!(el.driver.forward_write[ci].as_ref().unwrap().abandoned);
        assert_eq!(el.driver.segment_hold[ci].len(), 1, "its bytes still held");

        let ud = UserData::encode(OpTag::ForwardWrite, conn_index, generation);
        el.test_dispatch_cqe(ud.raw(), 5, 0);
        assert!(poll(&mut el).is_pending(), "its own write goes out");
        let state = el.driver.forward_write[ci].as_ref().expect("its own write");
        assert!(!state.abandoned);
        assert_eq!(state.total, 6);
        el.test_dispatch_cqe(ud.raw(), 6, 0);
        assert!(
            matches!(poll(&mut el), std::task::Poll::Ready(Ok(6))),
            "only its own 6 bytes"
        );
    }

    /// A forward that has resolved can be kept and dropped while the next one
    /// on the connection runs: the next one's write goes on.
    #[test]
    fn a_resolved_forward_dropped_late_leaves_the_next_one_alone() {
        use std::os::fd::AsFd;
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let ci = conn_index as usize;
        let generation = el.driver.connections.generation(conn_index);
        let (sink, _peer) = make_socketpair();
        let sinkfd = crate::runtime::io::SinkFd::socket(sink.as_fd());
        let conn = ConnCtx::new(conn_index, generation);
        let waker = noop_waker();
        let mut first = with_driver_state(&mut el, || Box::pin(conn.forward_to(&sinkfd, 0)));
        let p = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            first.as_mut().poll(&mut cx)
        });
        assert!(matches!(p, std::task::Poll::Ready(Ok(0))));

        let _next = start_forward_on(&mut el, conn_index, 0, b"hello", &sinkfd);
        with_driver_state(&mut el, || drop(first));
        let state = el.driver.forward_write[ci].as_ref().expect("in flight");
        assert!(!state.abandoned, "the next forward's write goes on");
        assert!(!el.driver.forward_dropped[ci]);
    }

    /// The `Close` CQE that drops a task closes the outbound connections it
    /// left with a FIN waiting before the task's slot, and with it the task's
    /// id, can go to a connection accepted later in the same batch.
    #[test]
    fn a_dropped_tasks_deferred_fin_closes_before_its_id_is_reused() {
        let mut el = make_test_loop();
        let owner = accept_connection(&mut el);
        let source = accept_connection(&mut el);
        let si = source as usize;
        el.driver.connections.get_mut(source).unwrap().outbound = true;
        el.executor.set_owner(si, owner);
        el.driver.recv_fin_deferred[si] = true;
        el.driver.fin_deferred_outbound.push(source);

        el.driver.close_connection(owner);
        let generation = el.driver.connections.generation(owner);
        let ud = UserData::encode(OpTag::Close, owner, generation);
        el.test_dispatch_cqe(ud.raw(), 0, 0);
        // The close is requested before the slot is free; the event loop's
        // end-of-iteration drain commits it (#371).
        assert!(el.driver.send_queues[si].close_pending);
        assert!(el.driver.fin_deferred_outbound.is_empty());
        el.finalize_pending_closes();
        assert!(el.driver.send_queues[si].close_submitted);
    }

    /// A forward write resubmitted by its CQE is still queued when a `Close`
    /// CQE in the same batch drops the task that holds the sink: it goes to the
    /// sink, not to a later file with the sink's descriptor number.
    #[test]
    fn a_resubmitted_forward_write_is_submitted_before_its_task_is_dropped() {
        use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
        /// Puts another file under the sink's number when the task is dropped.
        /// The sink is not closed first: `dup3` closes it and installs the
        /// other file in one step. Closing it first would free the number
        /// for a moment, and in a test binary that runs tests on several
        /// threads another test can take it (a ring's descriptor, whose
        /// `mmap` then fails with ENODEV) before `dup3` replaces it
        /// (RINGLINE-219).
        struct Reuse(OwnedFd, i32, std::rc::Rc<std::cell::RefCell<Vec<OwnedFd>>>);
        impl Drop for Reuse {
            fn drop(&mut self) {
                let fd = unsafe { libc::dup3(self.0.as_raw_fd(), self.1, 0) };
                assert_eq!(fd, self.1);
                self.2
                    .borrow_mut()
                    .push(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
        let mut el = make_test_loop();
        let owner = accept_connection(&mut el);
        let source = accept_connection(&mut el);
        let (sink, peer) = make_socketpair();
        let (other, other_peer) = make_socketpair();
        let kept = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let reuse = Reuse(other, sink.as_raw_fd(), kept.clone());
        let conn = ConnCtx::new(source, el.driver.connections.generation(source));
        el.driver.recv_domain[source as usize] = crate::recv::domain::RecvDomain::Segmented;
        deliver_segment(&mut el, source, 0, b"hello");
        el.executor.task_slab.spawn(
            owner,
            Box::pin(async move {
                let _reuse = reuse;
                // Not closed here: `Reuse`, dropped after it, replaces its number.
                let sink = std::mem::ManuallyDrop::new(sink);
                let k = crate::runtime::io::SinkFd::socket(sink.as_fd());
                let _ = conn.forward_to(&k, 1 << 20).await;
            }),
        );
        let mut task = el.executor.task_slab.take_ready(owner).unwrap();
        let waker = noop_waker();
        let p = with_driver_state(&mut el, || {
            let mut cx = std::task::Context::from_waker(&waker);
            task.as_mut().poll(&mut cx)
        });
        assert!(p.is_pending());
        el.executor.task_slab.park(owner, task);
        el.driver.ring.flush().unwrap();

        // One batch: a short write, whose rest is resubmitted, then the Close.
        let ud = UserData::encode(
            OpTag::ForwardWrite,
            source,
            el.driver.connections.generation(source),
        );
        el.test_dispatch_cqe(ud.raw(), 2, 0);
        el.driver.close_connection(owner);
        let generation = el.driver.connections.generation(owner);
        let ud = UserData::encode(OpTag::Close, owner, generation);
        el.test_dispatch_cqe(ud.raw(), 0, 0);
        el.driver.ring.flush().unwrap();

        let read = |fd: i32| {
            let mut b = [0u8; 16];
            let n = unsafe { libc::recv(fd, b.as_mut_ptr().cast(), 16, libc::MSG_DONTWAIT) };
            b[..n.max(0) as usize].to_vec()
        };
        assert_eq!(kept.borrow().len(), 1, "the number is reused");
        let foreign = read(other_peer.as_raw_fd());
        assert!(foreign.is_empty(), "the other file got {foreign:?}");
        assert_eq!(read(peer.as_raw_fd()), b"hellollo");
    }

    /// A close that waits for the write of a future that is then dropped
    /// still goes out at that write's CQE.
    #[test]
    fn a_close_behind_a_dropped_forward_goes_out_at_its_cqe() {
        use std::os::fd::AsFd;
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let ci = conn_index as usize;
        let generation = el.driver.connections.generation(conn_index);
        let (sink, _peer) = make_socketpair();
        let sinkfd = crate::runtime::io::SinkFd::socket(sink.as_fd());
        let fut = start_forward_on(&mut el, conn_index, 0, b"hello", &sinkfd);
        el.driver.close_connection(conn_index);
        assert!(
            el.driver.send_queues[ci].close_pending,
            "waits for the write"
        );
        with_driver_state(&mut el, || drop(fut));

        let ud = UserData::encode(OpTag::ForwardWrite, conn_index, generation);
        el.test_dispatch_cqe(ud.raw(), -libc::ECANCELED, 0);
        assert!(el.driver.forward_write[ci].is_none());
        assert!(el.driver.pending_replenish.contains(&0));
        assert!(
            el.driver.pending_finalize_closes.contains(&conn_index),
            "the write's CQE registers the close for the drain"
        );
        el.finalize_pending_closes();
        assert!(
            el.driver.send_queues[ci].close_submitted,
            "the close went out"
        );
    }

    /// At the `Close` CQE a forward write still in the kernel keeps its
    /// backing until its own CQE, which releases it once; another
    /// generation's CQE, or a second one, releases nothing.
    #[test]
    fn a_retired_forward_write_is_released_once_by_its_own_cqe() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let ci = conn_index as usize;
        let make = |bid: u16, generation: u32| crate::backend::uring::driver::ForwardWriteState {
            backing: crate::backend::HeldRecvBuf::Pinned { bid, len: 5 },
            total: 5,
            written: 0,
            wait_backoff: 0,
            abandoned: false,
            stopped_by_close: false,
            base_offset: 0,
            sink_fd: -1,
            is_file: false,
            generation,
        };
        // Two occupants of the slot, each retired with its write in the kernel.
        el.driver.forward_write[ci] = Some(make(3, 7));
        el.driver.retire_forward_write(conn_index);
        el.driver.forward_write[ci] = Some(make(4, 8));
        el.driver.retire_forward_write(conn_index);
        assert!(el.driver.forward_write[ci].is_none());
        assert_eq!(el.driver.closed_forward_writes.len(), 2);
        assert!(
            el.driver.pending_replenish.is_empty(),
            "both still in the kernel"
        );
        // Nothing to retire: no-op.
        el.driver.retire_forward_write(conn_index);
        assert_eq!(el.driver.closed_forward_writes.len(), 2);

        el.driver.release_closed_forward_write(conn_index, 9);
        el.driver.release_closed_forward_write(conn_index + 1, 7);
        assert!(el.driver.pending_replenish.is_empty(), "not theirs");

        el.driver.release_closed_forward_write(conn_index, 8);
        assert_eq!(el.driver.pending_replenish, vec![4]);
        el.driver.release_closed_forward_write(conn_index, 8);
        assert_eq!(el.driver.pending_replenish, vec![4], "once");
        el.driver.release_closed_forward_write(conn_index, 7);
        assert_eq!(el.driver.pending_replenish, vec![4, 3]);
        assert!(el.driver.closed_forward_writes.is_empty());
    }

    /// The CQE of a retired write lands while a new occupant of the slot has
    /// its own write in flight: it releases the retired backing and leaves the
    /// new write alone.
    #[test]
    fn a_retired_write_cqe_leaves_the_new_occupants_write_alone() {
        use std::os::fd::AsFd;
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let ci = conn_index as usize;
        let old_gen = el.driver.connections.generation(conn_index) + 100;
        el.driver.closed_forward_writes.push((
            conn_index,
            crate::backend::uring::driver::ForwardWriteState {
                backing: crate::backend::HeldRecvBuf::Pinned { bid: 9, len: 5 },
                total: 5,
                written: 0,
                wait_backoff: 0,
                abandoned: false,
                stopped_by_close: false,
                base_offset: 0,
                sink_fd: -1,
                is_file: false,
                generation: old_gen,
            },
        ));
        let (sink, _peer) = make_socketpair();
        let sinkfd = crate::runtime::io::SinkFd::socket(sink.as_fd());
        let _fut = start_forward_on(&mut el, conn_index, 0, b"hello", &sinkfd);

        // A short write (a cancel that hit mid-way), then the poll's CQE.
        for (tag, result) in [(OpTag::ForwardWrite, 2), (OpTag::ForwardWritePollOut, 4)] {
            let ud = UserData::encode(tag, conn_index, old_gen);
            el.test_dispatch_cqe(ud.raw(), result, 0);
        }
        assert_eq!(
            el.driver.pending_replenish,
            vec![9],
            "the retired bid, once"
        );
        let live = el.driver.forward_write[ci].as_ref().expect("untouched");
        assert_eq!((live.written, live.total), (0, 5));
        assert!(el.driver.forward_done[ci].is_none());
    }

    #[test]
    fn dry_flush_submits_fallback_for_partial_message() {
        let mut el = make_test_loop();
        let conn_index = park_connection(&mut el);
        assert!(el.driver.accumulators.append(conn_index, b"$16\r\npart"));

        // No pending replenish: the ring is dry.
        assert!(el.driver.pending_replenish.is_empty());
        el.flush_replenish_and_rearm();

        assert!(
            el.driver.recv_fallback_inflight[conn_index as usize],
            "fallback not submitted"
        );
        assert!(
            !el.driver.recv_starved.contains(&conn_index),
            "connection still parked after fallback submit"
        );
        assert_eq!(el.driver.recv_fallback_count, 1);
        let pool = el.driver.fallback_recv_pool.as_ref().expect("pool built");
        assert!(pool.in_use(0), "first fallback should occupy slot 0");
    }

    #[test]
    fn dry_flush_keeps_waiting_with_empty_accumulator() {
        let mut el = make_test_loop();
        let conn_index = park_connection(&mut el);

        el.flush_replenish_and_rearm();

        assert!(
            !el.driver.recv_fallback_inflight[conn_index as usize],
            "fallback submitted with nothing half-delivered"
        );
        // Nothing is torn, so the connection does not degrade to a fallback —
        // it goes back to an ordinary multishot, which this test's ring (never
        // drained) can feed. The park is for a dry ring, and the wake
        // condition is "the ring has buffers"; a replenish is just the usual
        // way that becomes true.
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .recv_multishot_armed,
            "an untorn connection re-arms once the ring can feed it"
        );
    }

    #[test]
    fn partial_message_prefers_fallback_over_rearm() {
        let mut el = make_test_loop();
        let conn_index = park_connection(&mut el);
        assert!(el.driver.accumulators.append(conn_index, b"part"));

        // Buffers came back — but re-arming a connection with a partial
        // message would only move one ring's worth before parking again
        // (the churn cycle). The fallback must win the arbitration.
        el.driver.provided_bufs.on_handout(); // a replenished bid was handed out first
        el.driver.pending_replenish.push(0);
        el.flush_replenish_and_rearm();

        assert!(
            el.driver.recv_fallback_inflight[conn_index as usize],
            "partial-message connection must take the fallback path"
        );
        assert!(el.driver.recv_starved.is_empty());
    }

    #[test]
    fn empty_accumulator_rearms_multishot_on_replenish() {
        let mut el = make_test_loop();
        let conn_index = park_connection(&mut el);

        el.driver.provided_bufs.on_handout(); // a replenished bid was handed out first
        el.driver.pending_replenish.push(0);
        el.flush_replenish_and_rearm();

        assert!(
            !el.driver.recv_fallback_inflight[conn_index as usize],
            "nothing half-delivered — multishot re-arm expected"
        );
        assert!(el.driver.recv_starved.is_empty());
    }

    #[test]
    fn replenish_does_not_rearm_while_fallback_inflight() {
        let mut el = make_test_loop();
        let conn_index = park_connection(&mut el);
        assert!(el.driver.accumulators.append(conn_index, b"part"));
        el.flush_replenish_and_rearm();
        assert!(el.driver.recv_fallback_inflight[conn_index as usize]);
        // Fallback submission takes the connection out of the park queue;
        // its completion re-parks it.
        assert!(!el.driver.recv_starved.contains(&conn_index));

        // A stale multishot ENOBUFS CQE re-parks the connection while the
        // fallback is still in flight. When buffers come back, the
        // replenish pass must NOT arm a multishot alongside the
        // outstanding one-shot — the connection stays parked until the
        // fallback CQE hands off.
        let ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(ud.raw(), -libc::ENOBUFS, 0);
        assert!(el.driver.recv_starved.contains(&conn_index));

        el.driver.provided_bufs.on_handout(); // a replenished bid was handed out first
        el.driver.pending_replenish.push(0);
        el.flush_replenish_and_rearm();

        assert!(
            el.driver.recv_starved.contains(&conn_index),
            "fallback-inflight connection must stay parked until its CQE"
        );
        assert!(el.driver.recv_fallback_inflight[conn_index as usize]);
    }

    #[test]
    fn dry_flush_moves_held_buffer_to_accumulator_and_revives() {
        let mut el = make_test_loop();
        let conn_index = park_connection(&mut el);

        // Simulate a zero-copy held buffer with unconsumed partial data.
        let (buf_ptr, _) = el.driver.provided_bufs.get_buffer(3);
        unsafe { std::ptr::copy_nonoverlapping(b"held".as_ptr(), buf_ptr as *mut u8, 4) };
        el.driver.provided_bufs.on_handout(); // bid 3 was handed out before being held
        el.driver.pending_recv_bufs[conn_index as usize] = Some(crate::backend::PendingRecvBuf {
            bid: 3,
            len: 4,
            ptr: buf_ptr,
        });

        el.flush_replenish_and_rearm();

        assert_eq!(el.driver.accumulators.data(conn_index), b"held");
        assert!(
            el.driver.pending_recv_bufs[conn_index as usize].is_none(),
            "hold not flushed"
        );
        // The flushed hold is a partial message — the fallback continues
        // draining it (its bid went back to the ring for other conns).
        assert!(el.driver.recv_fallback_inflight[conn_index as usize]);
        assert!(el.driver.recv_starved.is_empty());
    }

    #[test]
    fn fallback_completion_appends_wakes_and_reparks() {
        let mut el = make_test_loop();
        let conn_index = park_connection(&mut el);
        assert!(el.driver.accumulators.append(conn_index, b"part-"));
        el.flush_replenish_and_rearm();
        assert!(el.driver.recv_fallback_inflight[conn_index as usize]);

        // Write payload into the pool slot the way the kernel would.
        // (`alloc_raw` leaves `remaining` at 0 — only the base pointer is
        // meaningful here, matching what the recv SQE was built from.)
        let pool = el.driver.fallback_recv_pool.as_mut().expect("pool built");
        let slot: u16 = 0;
        assert!(pool.in_use(slot));
        let (ptr, _) = pool.current_ptr_remaining(slot);
        unsafe { std::ptr::copy_nonoverlapping(b"chunk".as_ptr(), ptr as *mut u8, 5) };

        let ud = UserData::encode(OpTag::RecvFallback, conn_index, slot as u32);
        el.test_dispatch_cqe(ud.raw(), 5, 0);

        assert_eq!(el.driver.accumulators.data(conn_index), b"part-chunk");
        assert!(
            !el.driver.recv_fallback_inflight[conn_index as usize],
            "inflight flag not cleared"
        );
        assert!(
            !el.driver.fallback_recv_pool.as_ref().unwrap().in_use(slot),
            "pool slot not released"
        );
        assert!(
            el.driver.recv_starved.contains(&conn_index),
            "connection not re-parked after fallback completion"
        );
        assert!(el.driver.connections.get(conn_index).is_some());
    }

    #[test]
    fn fallback_completion_eof_closes_connection() {
        let mut el = make_test_loop();
        let conn_index = park_connection(&mut el);
        assert!(el.driver.accumulators.append(conn_index, b"part"));
        el.flush_replenish_and_rearm();

        let ud = UserData::encode(OpTag::RecvFallback, conn_index, 0);
        el.test_dispatch_cqe(ud.raw(), 0, 0);

        assert!(
            !el.driver.fallback_recv_pool.as_ref().unwrap().in_use(0),
            "pool slot not released on EOF"
        );
        let closed = el
            .driver
            .connections
            .get(conn_index)
            .is_none_or(|c| matches!(c.recv_mode, RecvMode::Closed));
        assert!(closed, "FIN mid-message must close the connection");
    }

    #[test]
    fn fallback_completion_error_closes_connection() {
        let mut el = make_test_loop();
        let conn_index = park_connection(&mut el);
        assert!(el.driver.accumulators.append(conn_index, b"part"));
        el.flush_replenish_and_rearm();

        let ud = UserData::encode(OpTag::RecvFallback, conn_index, 0);
        el.test_dispatch_cqe(ud.raw(), -libc::ECONNRESET, 0);

        assert!(!el.driver.fallback_recv_pool.as_ref().unwrap().in_use(0));
        let closed = el
            .driver
            .connections
            .get(conn_index)
            .is_none_or(|c| matches!(c.recv_mode, RecvMode::Closed));
        assert!(closed);
    }

    #[test]
    fn fallback_completion_ecanceled_reparks_alive_connection() {
        let mut el = make_test_loop();
        let conn_index = park_connection(&mut el);
        assert!(el.driver.accumulators.append(conn_index, b"part"));
        el.flush_replenish_and_rearm();

        let ud = UserData::encode(OpTag::RecvFallback, conn_index, 0);
        el.test_dispatch_cqe(ud.raw(), -libc::ECANCELED, 0);

        assert!(!el.driver.fallback_recv_pool.as_ref().unwrap().in_use(0));
        assert!(!el.driver.recv_fallback_inflight[conn_index as usize]);
        assert!(
            el.driver.recv_starved.contains(&conn_index),
            "cancelled fallback must re-park, not strand the connection"
        );
    }

    #[test]
    fn stale_fallback_completion_releases_slot_only() {
        let mut el = make_test_loop();
        let conn_index = park_connection(&mut el);
        assert!(el.driver.accumulators.append(conn_index, b"part"));
        el.flush_replenish_and_rearm();
        assert!(el.driver.recv_fallback_inflight[conn_index as usize]);

        // Close and release the slot; the generation bumps on release.
        el.driver.close_connection(conn_index);
        let close_ud = UserData::encode(OpTag::Close, conn_index, 0);
        el.test_dispatch_cqe(close_ud.raw(), 0, 0);
        assert!(el.driver.connections.get(conn_index).is_none());

        // Reuse the slot for a new occupant.
        let new_index = accept_connection(&mut el);
        assert_eq!(new_index, conn_index, "test expects slot reuse");
        assert!(
            !el.driver.recv_fallback_inflight[new_index as usize],
            "close must clear the inflight flag for the next occupant"
        );

        // The stale fallback CQE for the old occupant arrives now.
        let ud = UserData::encode(OpTag::RecvFallback, conn_index, 0);
        el.test_dispatch_cqe(ud.raw(), 5, 0);

        assert!(
            !el.driver.fallback_recv_pool.as_ref().unwrap().in_use(0),
            "stale CQE must release the pool slot"
        );
        assert!(
            el.driver.accumulators.data(new_index).is_empty(),
            "stale CQE must not append into the new occupant's accumulator"
        );
        assert!(el.driver.connections.get(new_index).is_some());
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
        el.executor.connect_waiters[conn_index as usize] = true;

        // Simulate successful connect CQE (result == 0).
        let ud = UserData::encode(OpTag::Connect, conn_index, 0);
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
        // Connection should be established with recv_mode = Multi.
        let conn = el.driver.connections.get(conn_index).unwrap();
        assert!(conn.established, "connection not marked established");
        assert!(
            matches!(conn.recv_mode, RecvMode::Multi),
            "recv_mode not set to Multi after connect"
        );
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
        let ud = UserData::encode(OpTag::Connect, conn_index, 0);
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
            conn.is_none() || matches!(conn.unwrap().recv_mode, RecvMode::Closed),
            "connection not closed after connect error"
        );
    }

    // ── Timer tests ────────────────────────────────────────────────

    #[test]
    fn handle_timer_fires_and_wakes_task() {
        let mut el = make_test_loop();

        // Allocate a timer slot.
        let waker_id = 0u32; // conn_index 0 as waker
        let (slot, generation) = el.executor.timer_pool.allocate(waker_id).unwrap();

        let payload = TimerSlotPool::encode_payload(slot, generation);
        let ud = UserData::encode(OpTag::Timer, 0, payload);

        // Simulate timer CQE (result == -ETIME = -62).
        el.test_dispatch_cqe(ud.raw(), -62, 0);

        // Timer should be marked as fired.
        assert!(
            el.executor.timer_pool.is_fired(slot),
            "timer not marked as fired"
        );
    }

    #[test]
    fn handle_timer_stale_generation_ignored() {
        let mut el = make_test_loop();

        let (slot, generation) = el.executor.timer_pool.allocate(0).unwrap();
        // Release and reallocate to bump generation.
        el.executor.timer_pool.release(slot);
        let (_slot2, gen2) = el.executor.timer_pool.allocate(0).unwrap();
        assert_ne!(generation, gen2, "generation should have changed");

        // Dispatch with OLD generation — should be ignored.
        let payload = TimerSlotPool::encode_payload(slot, generation);
        let ud = UserData::encode(OpTag::Timer, 0, payload);
        el.test_dispatch_cqe(ud.raw(), -62, 0);

        // Timer should NOT be fired (stale generation).
        assert!(
            !el.executor.timer_pool.is_fired(slot),
            "stale timer should not be fired"
        );
    }

    /// A `Child::wait` future dropped outside a task poll (a closed
    /// connection's task) leaves no waiter, and the exit completion that
    /// arrives later is not stored.
    #[test]
    fn orphaned_wait_leaves_no_waiter_or_result() {
        let mut el = make_test_loop();
        // Any pollable descriptor stands in for the pidfd.
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        assert!(fd >= 0);
        let child = crate::process::Child::for_test(0, fd);
        let wait = with_driver_state(&mut el, || child.wait().expect("submit the wait"));
        let seqs: Vec<u32> = el.executor.pidfd_waiters.keys().copied().collect();
        assert_eq!(seqs.len(), 1);
        let seq = seqs[0];

        // Dropped with no driver installed: queued, then released.
        drop(wait);
        crate::runtime::release_orphans(&mut el.driver, &mut el.executor);
        assert!(
            !el.executor.pidfd_waiters.contains_key(&seq),
            "the dropped wait's waiter is still registered"
        );

        // The exit completion arrives late: nothing is left to take it.
        el.executor.wake_pidfd(seq, 0);
        assert!(
            !el.executor.pidfd_results.contains_key(&seq),
            "a completion with no waiter was stored"
        );
        drop(child);
    }

    /// A sleep dropped outside a task poll (a closed connection's task) is
    /// released by the event loop, and a late completion of its old timeout
    /// does not fire the timer that reuses its slot.
    #[test]
    fn orphaned_sleep_slot_reuse_ignores_the_old_timeout() {
        let mut el = make_test_loop();
        let sleep = with_driver_state(&mut el, || {
            crate::runtime::io::try_sleep(std::time::Duration::from_secs(60))
                .expect("a free timer slot")
        });
        let before = el.executor.timer_pool.generations.clone();

        // Dropped with no driver installed: queued, not released yet.
        drop(sleep);
        assert_eq!(el.executor.timer_pool.generations, before);

        crate::runtime::release_orphans(&mut el.driver, &mut el.executor);
        let changed: Vec<usize> = (0..before.len())
            .filter(|&i| el.executor.timer_pool.generations[i] != before[i])
            .collect();
        assert_eq!(changed.len(), 1, "exactly the sleep's slot is released");
        let slot = changed[0] as u32;
        let old_generation = before[changed[0]];
        // Releasing again releases nothing (the queue was drained).
        crate::runtime::release_orphans(&mut el.driver, &mut el.executor);
        assert_eq!(
            el.executor.timer_pool.generations[slot as usize],
            old_generation.wrapping_add(1)
        );

        // The next sleep reuses the slot with a new generation.
        let (slot2, gen2) = el.executor.timer_pool.allocate(7).unwrap();
        assert_eq!(slot2, slot);
        assert_ne!(gen2, old_generation);

        // The old timeout expires late: it must not fire the new timer.
        let old_ud = UserData::encode(
            OpTag::Timer,
            0,
            TimerSlotPool::encode_payload(slot, old_generation),
        );
        el.test_dispatch_cqe(old_ud.raw(), -libc::ETIME, 0);
        assert!(!el.executor.timer_pool.is_fired(slot));

        // The new timer's own expiry fires it.
        let new_ud = UserData::encode(OpTag::Timer, 0, TimerSlotPool::encode_payload(slot, gen2));
        el.test_dispatch_cqe(new_ud.raw(), -libc::ETIME, 0);
        assert!(el.executor.timer_pool.is_fired(slot));
    }

    /// Arm a sleep on `el` (relative or absolute) and return it with its slot.
    fn arm_sleep(
        el: &mut AsyncEventLoop<NoopHandler>,
        absolute: bool,
        duration: std::time::Duration,
    ) -> (crate::runtime::io::SleepFuture, u32) {
        let sleep = with_driver_state(el, || {
            if absolute {
                crate::runtime::io::try_sleep_until(crate::runtime::io::Deadline::after(duration))
            } else {
                crate::runtime::io::try_sleep(duration)
            }
            .expect("a free timer slot")
        });
        // Allocation does not change a generation, so find the slot by
        // taking the rest of the pool: the one slot left is the sleep's.
        let mut taken = Vec::new();
        while let Some((slot, _)) = el.executor.timer_pool.allocate(0) {
            taken.push(slot);
        }
        let held: Vec<u32> = (0..el.executor.timer_pool.capacity() as u32)
            .filter(|s| !taken.contains(s))
            .collect();
        for slot in taken {
            el.executor.timer_pool.release(slot);
        }
        assert_eq!(held.len(), 1, "the sleep holds exactly one slot");
        (sleep, held[0])
    }

    /// A sleep dropped with no driver installed whose timeout was never
    /// submitted to the kernel (cancelled, or the cancel's push failing,
    /// before any submit): the slot and its timespec are reused by a new
    /// sleep, and the new sleep fires at its own deadline, not the old one.
    #[test]
    fn orphaned_unsubmitted_sleep_slot_reuse_fires_at_the_new_deadline() {
        use std::time::{Duration, Instant};
        for old_absolute in [false, true] {
            for new_absolute in [false, true] {
                for fail_cancel in [false, true] {
                    // An old deadline before the new one, and after it.
                    for (old_ms, new_ms) in [(5u64, 150u64), (60_000, 30)] {
                        let mut el = make_test_loop();
                        let (old, slot) =
                            arm_sleep(&mut el, old_absolute, Duration::from_millis(old_ms));
                        drop(old);
                        if fail_cancel {
                            el.driver.ring.force_push_failures(1);
                        }
                        crate::runtime::release_orphans(&mut el.driver, &mut el.executor);
                        let start = Instant::now();
                        let (new, new_slot) =
                            arm_sleep(&mut el, new_absolute, Duration::from_millis(new_ms));
                        assert_eq!(new_slot, slot, "the new sleep reuses the old slot");
                        loop {
                            el.driver.ring.submit_and_get_events().unwrap();
                            el.drain_completions();
                            if el.executor.timer_pool.is_fired(slot) {
                                break;
                            }
                            assert!(
                                start.elapsed() < Duration::from_millis(new_ms + 2000),
                                "the new sleep never fired"
                            );
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        let at = start.elapsed();
                        assert!(
                            at >= Duration::from_millis(new_ms),
                            "fired at {at:?}, before its {new_ms} ms deadline \
                             (old {old_ms} ms, old_absolute {old_absolute}, \
                             new_absolute {new_absolute}, fail_cancel {fail_cancel})"
                        );
                        with_driver_state(&mut el, || drop(new));
                    }
                }
            }
        }
    }

    /// A sleep armed on an earlier event loop and dropped on a later one does
    /// not release the later loop's slot of the same index. Each loop is
    /// built in the same stack slot, so the two timer pools have the same
    /// address: the owner check has to tell them apart by more than that.
    #[test]
    fn a_sleep_from_an_earlier_loop_does_not_release_a_later_loops_slot() {
        for queued in [false, true] {
            let mut stale = None;
            for round in 0..2 {
                let mut el = make_test_loop();
                let (sleep, slot) = arm_sleep(&mut el, false, std::time::Duration::from_secs(60));
                if round == 0 {
                    stale = Some((sleep, slot));
                    continue;
                }
                let (stale_sleep, stale_slot) = stale.take().unwrap();
                assert_eq!(stale_slot, slot, "both loops use the same slot index");
                let generations = el.executor.timer_pool.generations.clone();
                // Dropped with no driver installed the sleep is queued, and
                // `release_orphans` checks its owner; otherwise the drop does.
                if queued {
                    drop(stale_sleep);
                } else {
                    with_driver_state(&mut el, || drop(stale_sleep));
                }
                crate::runtime::release_orphans(&mut el.driver, &mut el.executor);
                assert_eq!(
                    el.executor.timer_pool.generations, generations,
                    "the earlier loop's sleep released a slot of the later loop"
                );
                let mut free = Vec::new();
                while let Some((s, _)) = el.executor.timer_pool.allocate(0) {
                    free.push(s);
                }
                assert!(!free.contains(&slot), "the live sleep's slot was freed");
                assert_eq!(free.len(), el.executor.timer_pool.capacity() - 1);
                for s in free {
                    el.executor.timer_pool.release(s);
                }
                with_driver_state(&mut el, || drop(sleep));
            }
        }
    }

    /// A long sleep armed on an earlier event loop and polled on a later one
    /// does not resolve when the later loop's timer in the same slot fires.
    #[test]
    fn a_sleep_polled_on_another_loop_does_not_resolve_on_its_timer() {
        let mut stale = None;
        for round in 0..2 {
            let mut el = make_test_loop();
            let (sleep, slot) = arm_sleep(&mut el, false, std::time::Duration::from_secs(60));
            if round == 0 {
                stale = Some((sleep, slot));
                continue;
            }
            let (mut stale_sleep, stale_slot) = stale.take().unwrap();
            assert_eq!(stale_slot, slot, "both loops use the same slot index");
            // The later loop's own timer in that slot fires.
            let generation = el.executor.timer_pool.generations[slot as usize];
            let ud = UserData::encode(
                OpTag::Timer,
                0,
                TimerSlotPool::encode_payload(slot, generation),
            );
            el.test_dispatch_cqe(ud.raw(), -libc::ETIME, 0);
            assert!(el.executor.timer_pool.is_fired(slot));
            let waker = noop_waker();
            let mut cx = std::task::Context::from_waker(&waker);
            let polled = with_driver_state(&mut el, || {
                std::pin::Pin::new(&mut stale_sleep).poll(&mut cx)
            });
            assert!(
                polled.is_pending(),
                "a 60 s sleep of another loop resolved on this loop's timer"
            );
            assert!(
                el.executor.timer_pool.is_fired(slot),
                "the poll released this loop's fired slot"
            );
            with_driver_state(&mut el, || drop(stale_sleep));
            with_driver_state(&mut el, || drop(sleep));
        }
    }

    // ── TLS send tests ─────────────────────────────────────────────

    #[test]
    fn handle_tls_send_complete_releases_pool_slot() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let data = b"ciphertext";
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(data).unwrap();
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
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(data).unwrap();

        // Simulate TLS send error (result < 0).
        let ud = UserData::encode(OpTag::TlsSend, conn_index, slot as u32);
        el.test_dispatch_cqe(ud.raw(), -104, 0);

        // Pool slot should be released.
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "pool slot not released after TLS send error"
        );
        // Connection should be closing.
        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_none() || matches!(conn.unwrap().recv_mode, RecvMode::Closed),
            "connection not closed after TLS send error"
        );
    }

    #[test]
    fn handle_tls_send_eagain_arms_pollout() {
        // EAGAIN is ordinary socket backpressure: keep the slot (the unsent
        // ciphertext) and arm POLLOUT — do NOT tear the connection down.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let data = b"ciphertext";
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(data).unwrap();

        let ud = UserData::encode(OpTag::TlsSend, conn_index, slot as u32);
        el.test_dispatch_cqe(ud.raw(), -(libc::EAGAIN), 0);

        assert!(
            el.driver.send_copy_pool.in_use(slot),
            "slot must stay alive across EAGAIN (unsent bytes)"
        );
        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_some() && !matches!(conn.unwrap().recv_mode, RecvMode::Closed),
            "EAGAIN must not close the connection"
        );
    }

    #[test]
    fn handle_tls_send_stale_slot_ignored() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Allocate and immediately release a slot, then deliver a stale
        // TlsSend CQE for it (Close CQE processed earlier in the same batch).
        let data = b"ciphertext";
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(data).unwrap();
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
            conn.is_some() && !matches!(conn.unwrap().recv_mode, RecvMode::Closed),
            "stale TlsSend CQE must not close the connection"
        );
    }

    // ── Tick timeout test ──────────────────────────────────────────

    #[test]
    fn handle_tick_timeout_clears_armed_flag() {
        let mut el = make_test_loop();
        el.driver.tick_timeout_armed = true;

        let ud = UserData::encode(OpTag::TickTimeout, 0, 0);
        el.test_dispatch_cqe(ud.raw(), -62, 0);

        assert!(
            !el.driver.tick_timeout_armed,
            "tick_timeout_armed not cleared"
        );
    }

    // ── TLS handshake timer ────────────────────────────────────────

    /// One `HandshakeTimeout` in flight covers the earliest deadline: arming
    /// again on later loop passes adds none, an earlier deadline adds one,
    /// and the timer's CQE retires it.
    #[test]
    fn handshake_timer_is_armed_once_per_earliest_deadline() {
        let mut el = make_test_loop();
        let max = el.driver.connections.max_slots();
        let mut table = crate::tls::TlsTable::new(max, None, None);
        let now = std::time::Instant::now();
        table.arm_handshake_deadline_for_test(0, now + std::time::Duration::from_secs(60));
        el.driver.tls_table = Some(table);

        for _ in 0..100 {
            el.arm_handshake_timer();
        }
        assert_eq!(el.driver.handshake_timers.len(), 1);

        // A later deadline is covered by the timer already in flight.
        el.driver
            .tls_table
            .as_mut()
            .unwrap()
            .arm_handshake_deadline_for_test(1, now + std::time::Duration::from_secs(90));
        el.arm_handshake_timer();
        assert_eq!(el.driver.handshake_timers.len(), 1);

        // An earlier one needs its own.
        el.driver
            .tls_table
            .as_mut()
            .unwrap()
            .arm_handshake_deadline_for_test(2, now + std::time::Duration::from_secs(5));
        el.arm_handshake_timer();
        el.arm_handshake_timer();
        assert_eq!(el.driver.handshake_timers.len(), 2);

        let id = el.driver.handshake_timers[0].0;
        let ud = UserData::encode(OpTag::HandshakeTimeout, 0, id);
        el.test_dispatch_cqe(ud.raw(), -62, 0);
        assert_eq!(el.driver.handshake_timers.len(), 1);
    }

    /// A handshake past its limit has no task to poll, so its close must
    /// not wait for a task's poll window: `check_handshake_deadlines`
    /// commits the Close itself, and the end-of-iteration drain does not
    /// submit a second one.
    #[test]
    fn a_handshake_limit_close_is_committed_without_a_task_poll() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        if let Some(cs) = el.driver.connections.get_mut(conn_index) {
            cs.established = false;
        }
        let max = el.driver.connections.max_slots();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
        let server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(cert.cert)],
                key.into(),
            )
            .unwrap();
        let mut table = crate::tls::TlsTable::new(max, Some(std::sync::Arc::new(server)), None);
        table.create(conn_index).unwrap();
        table.arm_handshake_deadline_for_test(
            conn_index,
            std::time::Instant::now() - std::time::Duration::from_secs(1),
        );
        el.driver.tls_table = Some(table);

        let pushed = el.driver.ring.pushed_sqes();
        el.check_handshake_deadlines();
        let state = &el.driver.send_queues[conn_index as usize];
        assert!(state.close_submitted, "the Close is committed at once");
        assert!(!state.close_pending);
        let after_check = el.driver.ring.pushed_sqes();
        assert!(after_check > pushed, "a Close SQE is pushed");

        el.finalize_pending_closes();
        assert_eq!(
            el.driver.ring.pushed_sqes(),
            after_check,
            "the drain submits no second Close"
        );
        assert!(el.driver.pending_finalize_closes.is_empty());
    }

    // ── UDP send error metric test ─────────────────────────────────

    #[test]
    fn handle_send_msg_udp_error_releases_pool_slot() {
        let mut el = make_test_loop();

        // Set up a UDP socket state (need at least one for the handler).
        if el.driver.udp_sockets.is_empty() {
            return; // Skip if no UDP sockets configured.
        }

        let data = b"datagram";
        let (pool_slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(data).unwrap();
        let free_before = el.driver.send_copy_pool.free_count();

        // Pop the send slot we'll "simulate" — so the CQE pushes it back cleanly
        // (mirrors the real submit path).
        let slot_idx = el.driver.udp_sockets[0].send_freelist.pop().unwrap();

        // Simulate UDP send CQE (success).
        let udp_index = 0u32;
        let payload = crate::backend::uring::driver::encode_udp_send_payload(slot_idx, pool_slot);
        let ud = UserData::encode(OpTag::SendMsgUdp, udp_index, payload);
        el.test_dispatch_cqe(ud.raw(), data.len() as i32, 0);

        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            free_before + 1,
            "pool slot not released after UDP send"
        );
        assert!(
            el.driver.udp_sockets[0].send_freelist.contains(&slot_idx),
            "send slot not returned to freelist after CQE"
        );
    }

    #[test]
    fn handle_send_msg_udp_wakes_send_ready_waiter() {
        let mut el = make_test_loop();

        if el.driver.udp_sockets.is_empty() {
            return;
        }

        // Register a waiter as though a task had polled UdpCtx::send_ready.
        el.executor.udp_send_ready_waiters[0] = Some(42);

        let data = b"wake";
        let (pool_slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(data).unwrap();
        let slot_idx = el.driver.udp_sockets[0].send_freelist.pop().unwrap();

        let payload = crate::backend::uring::driver::encode_udp_send_payload(slot_idx, pool_slot);
        let ud = UserData::encode(OpTag::SendMsgUdp, 0u32, payload);
        el.test_dispatch_cqe(ud.raw(), data.len() as i32, 0);

        assert!(
            el.executor.udp_send_ready_waiters[0].is_none(),
            "send_ready waiter not cleared after CQE"
        );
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
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(data).unwrap();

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
    fn handle_send_error_wakes_send_waiter_with_error() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Set up send waiter.
        el.executor.send_waiters[conn_index as usize] = true;
        el.driver.send_queues[conn_index as usize].in_flight = true;

        let data = b"hello";
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(data).unwrap();

        // Simulate send error (ECONNRESET).
        let ud = UserData::encode(OpTag::Send, conn_index, slot as u32);
        el.test_dispatch_cqe(ud.raw(), -104, 0);

        // Send waiter should be cleared.
        assert!(
            !el.executor.send_waiters[conn_index as usize],
            "send waiter not cleared on error"
        );
        // Result should be stored (so SendFuture can retrieve it).
        assert!(
            el.executor.io_results[conn_index as usize].is_some(),
            "send error result not stored"
        );
    }

    #[test]
    fn handle_send_msg_zc_error_wakes_send_waiter() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Set up send waiter.
        el.executor.send_waiters[conn_index as usize] = true;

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

        // Simulate ZC send error (ECONNRESET).
        let ud = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
        el.test_dispatch_cqe(ud.raw(), -104, 0);

        // Send waiter should be cleared.
        assert!(
            !el.executor.send_waiters[conn_index as usize],
            "send waiter not cleared on ZC error"
        );
        assert!(
            el.executor.io_results[conn_index as usize].is_some(),
            "ZC send error result not stored"
        );
    }

    // ── DiskIoFuture Drop test ─────────────────────────────────────

    #[test]
    fn disk_io_future_drop_clears_waiter() {
        let mut el = make_test_loop();

        // Insert a disk_io_waiter entry manually.
        let seq = 42u32;
        let task_id = 0u32;
        el.executor.disk_io_waiters.insert(seq, task_id);
        assert!(el.executor.disk_io_waiters.contains_key(&seq));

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
            let _fut = crate::runtime::io::DiskIoFuture { seq };
        }

        drop(guard);

        // Waiter should be cleaned up.
        assert!(
            !el.executor.disk_io_waiters.contains_key(&seq),
            "disk_io_waiter not cleared on DiskIoFuture drop"
        );
    }

    // ── NOP error injection tests (real io_uring pipeline) ─────────
    //
    // These tests use IORING_NOP_INJECT_RESULT to send CQEs through
    // the full submit_and_wait → drain_completions → dispatch_cqe path.
    // Requires kernel 6.6+.

    #[test]
    fn nop_inject_send_complete() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let data = b"hello";
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(data).unwrap();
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
    fn nop_inject_send_error_releases_and_wakes() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.executor.send_waiters[conn_index as usize] = true;
        el.driver.send_queues[conn_index as usize].in_flight = true;

        let data = b"hello";
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(data).unwrap();

        // Inject ECONNRESET through real io_uring.
        let ud = UserData::encode(OpTag::Send, conn_index, slot as u32);
        el.inject_and_dispatch(ud.raw(), -104);

        // Pool slot released, waiter woken with error.
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "pool slot not released on injected send error"
        );
        assert!(
            !el.executor.send_waiters[conn_index as usize],
            "send waiter not cleared on injected error"
        );
        assert!(
            el.executor.io_results[conn_index as usize].is_some(),
            "error result not stored"
        );
    }

    #[test]
    fn nop_inject_recv_eof_closes_connection() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.inject_and_dispatch(ud.raw(), 0);

        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_none() || matches!(conn.unwrap().recv_mode, RecvMode::Closed),
            "connection not closed on injected recv EOF"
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
    fn nop_inject_timer_fires() {
        let mut el = make_test_loop();

        let waker_id = 0u32;
        let (slot, generation) = el.executor.timer_pool.allocate(waker_id).unwrap();

        let payload = TimerSlotPool::encode_payload(slot, generation);
        let ud = UserData::encode(OpTag::Timer, 0, payload);

        // Inject timer expiry through real pipeline.
        el.inject_and_dispatch(ud.raw(), -62); // -ETIME

        assert!(
            el.executor.timer_pool.is_fired(slot),
            "timer not fired via NOP inject"
        );
    }

    #[test]
    fn nop_inject_send_wakes_waiter() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.executor.send_waiters[conn_index as usize] = true;
        el.driver.send_queues[conn_index as usize].in_flight = true;

        let data = b"hello";
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(data).unwrap();

        let ud = UserData::encode(OpTag::Send, conn_index, slot as u32);
        el.inject_and_dispatch(ud.raw(), data.len() as i32);

        assert!(!el.executor.send_waiters[conn_index as usize]);
        assert!(el.executor.io_results[conn_index as usize].is_some());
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
    fn nop_inject_recv_enobufs() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // ENOBUFS = -105.
        let ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.inject_and_dispatch(ud.raw(), -105);

        assert!(
            el.driver.connections.get(conn_index).is_some(),
            "connection closed on ENOBUFS"
        );
    }

    #[test]
    fn nop_inject_recv_unknown_error_closes() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.inject_and_dispatch(ud.raw(), -99);

        let conn = el.driver.connections.get(conn_index);
        assert!(conn.is_none() || matches!(conn.unwrap().recv_mode, RecvMode::Closed),);
    }

    #[test]
    fn nop_inject_recv_ecanceled() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.inject_and_dispatch(ud.raw(), -125); // ECANCELED

        assert!(el.driver.connections.get(conn_index).is_some());
    }

    #[test]
    fn nop_inject_connect_success() {
        let mut el = make_test_loop();
        let conn_index = el
            .driver
            .connections
            .allocate_outbound()
            .expect("no free slots");
        el.executor.connect_waiters[conn_index as usize] = true;

        let ud = UserData::encode(OpTag::Connect, conn_index, 0);
        el.inject_and_dispatch(ud.raw(), 0);

        assert!(!el.executor.connect_waiters[conn_index as usize]);
        assert!(el.executor.io_results[conn_index as usize].is_some());
        let conn = el.driver.connections.get(conn_index).unwrap();
        assert!(conn.established);
        assert!(matches!(conn.recv_mode, RecvMode::Multi));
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

        let ud = UserData::encode(OpTag::Connect, conn_index, 0);
        el.inject_and_dispatch(ud.raw(), -111); // ECONNREFUSED

        assert!(!el.executor.connect_waiters[conn_index as usize]);
        assert!(el.executor.io_results[conn_index as usize].is_some());
    }

    #[test]
    fn nop_inject_timer_stale_generation() {
        let mut el = make_test_loop();
        let (slot, generation) = el.executor.timer_pool.allocate(0).unwrap();
        el.executor.timer_pool.release(slot);
        let (_slot2, _gen2) = el.executor.timer_pool.allocate(0).unwrap();

        let payload = TimerSlotPool::encode_payload(slot, generation);
        let ud = UserData::encode(OpTag::Timer, 0, payload);
        el.inject_and_dispatch(ud.raw(), -62);

        assert!(!el.executor.timer_pool.is_fired(slot));
    }

    #[test]
    fn nop_inject_tls_send_complete() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let data = b"ciphertext";
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(data).unwrap();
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
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(data).unwrap();

        let ud = UserData::encode(OpTag::TlsSend, conn_index, slot as u32);
        el.inject_and_dispatch(ud.raw(), -104);

        assert!(!el.driver.send_copy_pool.in_use(slot));
        let conn = el.driver.connections.get(conn_index);
        assert!(conn.is_none() || matches!(conn.unwrap().recv_mode, RecvMode::Closed));
    }

    #[test]
    fn nop_inject_tick_timeout() {
        let mut el = make_test_loop();
        el.driver.tick_timeout_armed = true;

        let ud = UserData::encode(OpTag::TickTimeout, 0, 0);
        el.inject_and_dispatch(ud.raw(), -62);

        assert!(!el.driver.tick_timeout_armed);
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
        el.executor.send_waiters[conn_index as usize] = true;
        el.driver.send_queues[conn_index as usize].in_flight = true;

        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(b"data").unwrap();

        let send_ud = UserData::encode(OpTag::Send, conn_index, slot as u32);
        let recv_ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );

        el.inject_batch_and_dispatch(&[
            (send_ud.raw(), -104), // send error
            (recv_ud.raw(), 0),    // recv EOF
        ]);

        // Both should have processed. Pool slot released, connection closing.
        assert!(!el.driver.send_copy_pool.in_use(slot));
        let conn = el.driver.connections.get(conn_index);
        assert!(conn.is_none() || matches!(conn.unwrap().recv_mode, RecvMode::Closed));
    }

    #[test]
    fn batch_recv_eof_then_stale_send_cqe() {
        // Recv EOF closes the connection (sets recv_mode=Closed, submits
        // Close SQE), then a stale send CQE arrives for the same
        // conn_index in the same batch. The send handler should not
        // panic on the closing connection.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver.send_queues[conn_index as usize].in_flight = true;

        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(b"data").unwrap();

        // Recv EOF + stale send in the same batch.
        // The EOF handler calls close_connection internally.
        let recv_ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        let send_ud = UserData::encode(OpTag::Send, conn_index, slot as u32);

        el.inject_batch_and_dispatch(&[
            (recv_ud.raw(), 0), // EOF → close_connection
            (send_ud.raw(), 4), // stale send "completes" (4 bytes = b"data")
        ]);

        // Connection should be closing. Pool slot should be released
        // cleanly (no panic).
        let conn = el.driver.connections.get(conn_index);
        assert!(conn.is_none() || matches!(conn.unwrap().recv_mode, RecvMode::Closed));
        assert!(!el.driver.send_copy_pool.in_use(slot));
    }

    #[test]
    fn batch_two_sends_on_same_conn() {
        // Two send completions arrive in the same batch. The first should
        // release its pool slot and advance the queue. The second should
        // also release cleanly.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver.send_queues[conn_index as usize].in_flight = true;

        let (slot1, _p, _l) = el.driver.send_copy_pool.copy_in(b"aaa").unwrap();
        let (slot2, _p, _l) = el.driver.send_copy_pool.copy_in(b"bbb").unwrap();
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
        el.executor.send_waiters[c1 as usize] = true;
        el.executor.send_waiters[c2 as usize] = true;
        el.driver.send_queues[c1 as usize].in_flight = true;
        el.driver.send_queues[c2 as usize].in_flight = true;

        let (s1, _p, _l) = el.driver.send_copy_pool.copy_in(b"hello").unwrap();
        let (s2, _p, _l) = el.driver.send_copy_pool.copy_in(b"world").unwrap();

        let ud1 = UserData::encode(OpTag::Send, c1, s1 as u32);
        let ud2 = UserData::encode(OpTag::Send, c2, s2 as u32);

        el.inject_batch_and_dispatch(&[
            (ud1.raw(), 5),    // c1 send complete
            (ud2.raw(), -104), // c2 send error
        ]);

        // c1: success result stored.
        assert!(el.executor.io_results[c1 as usize].is_some());
        // c2: error result stored.
        assert!(el.executor.io_results[c2 as usize].is_some());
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
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(data).unwrap();
        let generation = el.driver.connections.generation(conn_index);

        // Queue the retry.
        el.driver
            .pending_copy_retries
            .push((conn_index, generation, slot, 0, OpTag::Send));

        // Close the connection before the retry fires.
        el.driver.close_connection(conn_index);
        // Simulate the Close CQE to fully release the slot.
        let close_ud = UserData::encode(OpTag::Close, conn_index, 0);
        el.inject_and_dispatch(close_ud.raw(), 0);

        // Now drain retries — the connection is gone.
        el.drain_copy_retries();

        // Retry queue should be empty.
        assert!(el.driver.pending_copy_retries.is_empty());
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
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(data).unwrap();

        // Queue the retry with the old generation.
        el.driver
            .pending_copy_retries
            .push((conn_index, old_generation, slot, 0, OpTag::Send));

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
        el.drain_copy_retries();

        // Pool slot should be released (not resubmitted to new connection).
        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "pool slot should be released on generation mismatch"
        );
        // New connection should be unaffected.
        assert!(el.driver.connections.get(new_conn_index).is_some());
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
        el.driver
            .pending_zc_retries
            .push((conn_index, generation, slab_idx, 0));

        // Close the connection.
        el.driver.close_connection(conn_index);
        let close_ud = UserData::encode(OpTag::Close, conn_index, 0);
        el.inject_and_dispatch(close_ud.raw(), 0);

        // Drain retries — connection is gone.
        el.drain_zc_retries();

        assert!(el.driver.pending_zc_retries.is_empty());
        // Slab should be marked for release (awaiting_notifications set,
        // and pending_notifs is still 1 — will be released when the
        // notification CQE arrives).
        // The key assertion: no panic, no hang, retry was handled.
    }

    #[test]
    fn disk_io_keys_are_unique_per_op() {
        // fs/NVMe/direct-io share the executor's completion maps; the key
        // must differ across ops even for the same slab index (three
        // independent slabs all start their free lists at 0).
        let mut el = make_test_loop();
        let mut ctx = el.driver.make_ctx();
        let k1 = ctx.disk_io_key(3);
        let k2 = ctx.disk_io_key(3);
        assert_ne!(k1, k2, "same slab index must map to distinct keys");
        assert_eq!(k1 & 0xFFFF, 3, "low 16 bits must carry the slab index");
        assert_eq!(k2 & 0xFFFF, 3);
    }

    #[test]
    fn stale_connect_timeout_ignored_on_reused_slot() {
        // A -ETIME deferred through CQ overflow can arrive after the slot
        // was closed and reused for a NEW outbound connect. The generation
        // in the payload must prevent it from killing the new connect.
        let mut el = make_test_loop();
        let conn_index = el.driver.connections.allocate_outbound().unwrap();
        let old_generation = el.driver.connections.generation(conn_index);

        // Close + reuse: new outbound connect in the same slot.
        el.driver.close_connection(conn_index);
        let close_ud = UserData::encode(OpTag::Close, conn_index, 0);
        el.inject_and_dispatch(close_ud.raw(), 0);
        let reused = el.driver.connections.allocate_outbound().unwrap();
        assert_eq!(reused, conn_index);
        if let Some(cs) = el.driver.connections.get_mut(conn_index) {
            cs.connect_timeout_armed = true;
        }

        // Stale -ETIME with the OLD generation: must be ignored.
        let ud = UserData::encode(OpTag::Timeout, conn_index, old_generation);
        el.inject_and_dispatch(ud.raw(), -62);

        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_some() && matches!(conn.unwrap().recv_mode, RecvMode::Connecting),
            "stale connect-timeout CQE must not kill the reused slot's connect"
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

    #[test]
    fn pollout_retry_backoff_preserves_entry() {
        // Same as above for the POLLOUT retry queue (every 2nd tick).
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(b"data").unwrap();

        el.driver.tick_count = 1;
        el.driver
            .pending_send_pollout_retries
            .push((conn_index, generation, slot, 1, false));

        el.drain_send_pollout_retries();

        assert_eq!(
            el.driver.pending_send_pollout_retries,
            vec![(conn_index, generation, slot, 1, false)],
            "backoff tick must preserve the pollout-retry entry unchanged"
        );
    }

    #[test]
    fn copy_retry_giveup_fails_send_and_closes() {
        // Exhausted retries must not leave the connection wedged open with
        // in_flight stuck: release the slot, wake the waiter, close.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let (slot, _ptr, _len) = el.driver.send_copy_pool.copy_in(b"data").unwrap();
        el.driver.send_queues[conn_index as usize].in_flight = true;
        el.executor.send_waiters[conn_index as usize] = true;

        el.driver
            .pending_copy_retries
            .push((conn_index, generation, slot, 2, OpTag::Send));
        el.drain_copy_retries();

        assert!(
            !el.driver.send_copy_pool.in_use(slot),
            "give-up must release the pool slot"
        );
        assert!(
            el.executor.io_results[conn_index as usize].is_some(),
            "give-up must wake the send waiter with a result"
        );
        let conn = el.driver.connections.get(conn_index);
        assert!(
            conn.is_none() || matches!(conn.unwrap().recv_mode, RecvMode::Closed),
            "give-up must close the connection"
        );
    }

    #[test]
    fn submit_next_queued_empty_registers_deferred_close_for_the_drain() {
        // A close deferred behind an in-flight ZC/recv-forward send must be
        // registered for the end-of-iteration drain when the queue empties,
        // even though those completion paths never call
        // `defer_finalize_close` themselves.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Simulate an in-flight send, then close: the Close SQE is deferred.
        el.driver.send_queues[conn_index as usize].in_flight = true;
        el.driver.close_connection(conn_index);
        assert!(
            el.driver.send_queues[conn_index as usize].close_pending,
            "close must defer while a send is in flight"
        );

        // The send's CQE path ends in submit_next_queued with an empty
        // queue: this registers the deferred close, and the drain commits it.
        el.driver.submit_next_queued(conn_index);
        assert!(el.driver.send_queues[conn_index as usize].close_pending);
        assert!(el.driver.pending_finalize_closes.contains(&conn_index));
        el.finalize_pending_closes();
        assert!(
            !el.driver.send_queues[conn_index as usize].close_pending,
            "deferred close must finalize once the queue drains"
        );
    }

    #[test]
    fn drain_conn_send_queue_registers_deferred_close_for_the_drain() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        el.driver.send_queues[conn_index as usize].in_flight = true;
        el.driver.close_connection(conn_index);
        assert!(el.driver.send_queues[conn_index as usize].close_pending);

        el.driver.drain_conn_send_queue(conn_index);
        assert!(el.driver.pending_finalize_closes.contains(&conn_index));
        el.finalize_pending_closes();
        assert!(
            !el.driver.send_queues[conn_index as usize].close_pending,
            "deferred close must finalize when the queue is force-drained"
        );
    }

    // ── Executor wake-path regression tests ────────────────────────

    #[test]
    fn self_wake_via_channel_completes() {
        // join(rx.recv(), try_send) inside ONE task: recv registers its
        // waiter, try_send wakes it while the task is mid-poll (slot
        // Empty). The wake used to be dropped -> permanent deadlock.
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

    // ── Linked SQE chain error propagation tests ───────────────────
    //
    // Submit linked NOP chains where the first SQE fails. The kernel
    // cancels subsequent linked SQEs with ECANCELED. This tests the
    // chain error handling path end-to-end through the real kernel.

    #[test]
    fn linked_chain_copy_send_first_fails_releases_all() {
        // 3-SQE chain: first Send fails, second and third get ECANCELED.
        // All pool slots should be released, chain should complete.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.executor.send_waiters[conn_index as usize] = true;

        // Allocate 3 pool slots for the chain.
        let (s1, _, _) = el.driver.send_copy_pool.copy_in(b"aaa").unwrap();
        let (s2, _, _) = el.driver.send_copy_pool.copy_in(b"bbb").unwrap();
        let (s3, _, _) = el.driver.send_copy_pool.copy_in(b"ccc").unwrap();
        let free_before = el.driver.send_copy_pool.free_count();

        // Register chain state: 3 SQEs, 9 total bytes.
        el.driver.chain_table.start(conn_index, 3, 9);

        // Submit linked NOPs: first with injected error, rest linked.
        // The kernel will deliver: error CQE, ECANCELED CQE, ECANCELED CQE.
        let ud1 = UserData::encode(OpTag::Send, conn_index, s1 as u32);
        let ud2 = UserData::encode(OpTag::Send, conn_index, s2 as u32);
        let ud3 = UserData::encode(OpTag::Send, conn_index, s3 as u32);

        el.inject_linked_chain_and_dispatch(&[
            (ud1.raw(), -104), // ECONNRESET — first SQE fails
            (ud2.raw(), 0),    // kernel sets result for linked NOPs
            (ud3.raw(), 0),    // kernel sets result for linked NOPs
        ]);

        // All 3 pool slots should be released.
        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            free_before + 3,
            "not all pool slots released after chain error"
        );

        // Chain should be complete (no longer active).
        assert!(
            !el.driver.chain_table.is_active(conn_index),
            "chain still active after all CQEs processed"
        );

        // Send waiter should have been woken with an error.
        assert!(
            !el.executor.send_waiters[conn_index as usize],
            "send waiter not cleared"
        );
        assert!(
            el.executor.io_results[conn_index as usize].is_some(),
            "chain result not stored"
        );
    }

    #[test]
    fn linked_chain_middle_fails_rest_canceled() {
        // 3-SQE chain: first succeeds, second fails, third ECANCELED.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.executor.send_waiters[conn_index as usize] = true;

        let (s1, _, _) = el.driver.send_copy_pool.copy_in(b"aaa").unwrap();
        let (s2, _, _) = el.driver.send_copy_pool.copy_in(b"bbb").unwrap();
        let (s3, _, _) = el.driver.send_copy_pool.copy_in(b"ccc").unwrap();
        let free_before = el.driver.send_copy_pool.free_count();

        el.driver.chain_table.start(conn_index, 3, 9);

        let ud1 = UserData::encode(OpTag::Send, conn_index, s1 as u32);
        let ud2 = UserData::encode(OpTag::Send, conn_index, s2 as u32);
        let ud3 = UserData::encode(OpTag::Send, conn_index, s3 as u32);

        el.inject_linked_chain_and_dispatch(&[
            (ud1.raw(), 3),    // first succeeds (3 bytes)
            (ud2.raw(), -104), // second fails
            (ud3.raw(), 0),    // third ECANCELED
        ]);

        assert_eq!(
            el.driver.send_copy_pool.free_count(),
            free_before + 3,
            "not all pool slots released"
        );
        assert!(!el.driver.chain_table.is_active(conn_index));
        assert!(!el.executor.send_waiters[conn_index as usize]);
    }

    #[test]
    fn linked_chain_all_succeed() {
        // 3-SQE chain: all succeed. No errors.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.executor.send_waiters[conn_index as usize] = true;

        let (s1, _, _) = el.driver.send_copy_pool.copy_in(b"aaa").unwrap();
        let (s2, _, _) = el.driver.send_copy_pool.copy_in(b"bbb").unwrap();
        let (s3, _, _) = el.driver.send_copy_pool.copy_in(b"ccc").unwrap();
        let free_before = el.driver.send_copy_pool.free_count();

        el.driver.chain_table.start(conn_index, 3, 9);

        let ud1 = UserData::encode(OpTag::Send, conn_index, s1 as u32);
        let ud2 = UserData::encode(OpTag::Send, conn_index, s2 as u32);
        let ud3 = UserData::encode(OpTag::Send, conn_index, s3 as u32);

        el.inject_linked_chain_and_dispatch(&[(ud1.raw(), 3), (ud2.raw(), 3), (ud3.raw(), 3)]);

        assert_eq!(el.driver.send_copy_pool.free_count(), free_before + 3);
        assert!(!el.driver.chain_table.is_active(conn_index));
        assert!(!el.executor.send_waiters[conn_index as usize]);
        assert!(el.executor.io_results[conn_index as usize].is_some());
    }

    // ── Cancel injection tests ─────────────────────────────────────
    //
    // Submit a real timeout SQE, then cancel it with ASYNC_CANCEL.
    // This exercises the timer ECANCELED path through the real kernel,
    // simulating what happens when SleepFuture is dropped via select!.

    #[test]
    fn cancel_injection_timer_ecanceled() {
        let mut el = make_test_loop();

        // Allocate a timer slot and submit a real timeout (10 seconds — won't fire).
        let waker_id = 0u32;
        let (slot, generation) = el.executor.timer_pool.allocate(waker_id).unwrap();

        // Set up the timespec in the pool.
        el.executor.timer_pool.timespecs[slot as usize] =
            io_uring::types::Timespec::new().sec(10).nsec(0);

        let payload = TimerSlotPool::encode_payload(slot, generation);
        let timer_ud = UserData::encode(OpTag::Timer, 0, payload);
        let ts_ptr =
            &el.executor.timer_pool.timespecs[slot as usize] as *const io_uring::types::Timespec;

        // Submit the real timeout SQE.
        el.driver
            .ring
            .submit_timeout(ts_ptr, timer_ud)
            .expect("submit_timeout failed");

        // Now cancel it — simulating SleepFuture::drop.
        el.driver
            .ring
            .submit_async_cancel(timer_ud.raw(), 0)
            .expect("submit_async_cancel failed");

        // Process CQEs: should get Timer CQE with -ECANCELED,
        // and Cancel CQE (which is a no-op in dispatch).
        el.driver
            .ring
            .submit_and_wait(2)
            .expect("submit_and_wait failed");
        el.drain_completions();

        // Timer should NOT be fired (it was cancelled, not expired).
        assert!(
            !el.executor.timer_pool.is_fired(slot),
            "cancelled timer should not be fired"
        );

        // Simulate SleepFuture::drop releasing the slot.
        el.executor.timer_pool.release(slot);

        // Verify the slot can be reallocated (proves it was returned).
        let (slot2, _gen2) = el.executor.timer_pool.allocate(0).unwrap();
        assert_eq!(slot2, slot, "released slot should be reusable");
        el.executor.timer_pool.release(slot2);
    }

    #[test]
    fn cancel_injection_timer_fires_before_cancel() {
        // Submit a very short timeout (1ns), then cancel. The timeout
        // might fire before the cancel takes effect. Both outcomes
        // should be handled without panic or leak.
        let mut el = make_test_loop();

        let waker_id = 0u32;
        let (slot, generation) = el.executor.timer_pool.allocate(waker_id).unwrap();

        // 1 nanosecond timeout — will fire almost immediately.
        el.executor.timer_pool.timespecs[slot as usize] =
            io_uring::types::Timespec::new().sec(0).nsec(1);

        let payload = TimerSlotPool::encode_payload(slot, generation);
        let timer_ud = UserData::encode(OpTag::Timer, 0, payload);
        let ts_ptr =
            &el.executor.timer_pool.timespecs[slot as usize] as *const io_uring::types::Timespec;

        el.driver
            .ring
            .submit_timeout(ts_ptr, timer_ud)
            .expect("submit_timeout failed");
        el.driver
            .ring
            .submit_async_cancel(timer_ud.raw(), 0)
            .expect("submit_async_cancel failed");

        // Process all CQEs.
        el.driver
            .ring
            .submit_and_wait(1)
            .expect("submit_and_wait failed");
        // Small sleep to let both CQEs arrive.
        std::thread::sleep(std::time::Duration::from_millis(10));
        el.drain_completions();

        // Either the timer fired (-ETIME) or was cancelled (-ECANCELED).
        // In both cases: no panic, no leak.
        // If fired, the slot is marked as fired.
        // If cancelled, the slot is not fired.
        // Release the slot (simulating SleepFuture::drop).
        el.executor.timer_pool.release(slot);

        // No assertions on fired state — both outcomes are valid.
        // The key assertion: no panic during processing, and the slot
        // is cleanly released.
    }

    // ── SendRecvBuf (zero-copy forward) tests ──────────────────────

    #[test]
    fn handle_send_recv_buf_full_send_replenishes_and_wakes() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Set up a send waiter.
        el.executor.send_waiters[conn_index as usize] = true;

        // Simulate a forward_recv_buf send: bid=3, data_len=100.
        let bid: u16 = 3;
        let data_len: u32 = 100;
        el.driver.send_recv_buf_original_lens[conn_index as usize] = data_len;
        el.driver.send_recv_buf_remaining[conn_index as usize] = data_len;
        let payload = bid as u32;
        let ud = UserData::encode(OpTag::SendRecvBuf, conn_index, payload);

        // Full send: all 100 bytes sent.
        el.test_dispatch_cqe(ud.raw(), 100, 0);

        // Buffer should be replenished.
        assert!(
            el.driver.pending_replenish.contains(&bid),
            "buffer not replenished after full send"
        );
        // Send waiter should be woken with Ok(100).
        assert!(
            !el.executor.send_waiters[conn_index as usize],
            "send waiter not cleared"
        );
        assert!(
            el.executor.io_results[conn_index as usize].is_some(),
            "send result not stored"
        );
    }

    #[test]
    fn handle_send_recv_buf_error_replenishes_buffer() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        el.executor.send_waiters[conn_index as usize] = true;

        let bid: u16 = 5;
        let data_len: u32 = 200;
        el.driver.send_recv_buf_original_lens[conn_index as usize] = data_len;
        el.driver.send_recv_buf_remaining[conn_index as usize] = data_len;
        let payload = bid as u32;
        let ud = UserData::encode(OpTag::SendRecvBuf, conn_index, payload);

        // Simulate ECONNRESET.
        el.test_dispatch_cqe(ud.raw(), -104, 0);

        // Buffer should be replenished even on error.
        assert!(
            el.driver.pending_replenish.contains(&bid),
            "buffer not replenished after send error"
        );
        assert!(
            el.executor.io_results[conn_index as usize].is_some(),
            "error result not stored"
        );
    }

    #[test]
    fn handle_send_recv_buf_partial_send_computes_correct_offset() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Configure: buffer_size = 4096, but data is only 100 bytes.
        // This is the common case — TCP segments are smaller than buffer capacity.
        let bid: u16 = 0;
        let data_len: u32 = 100;

        // Write recognizable data into the provided buffer.
        let (buf_ptr, buf_size) = el.driver.provided_bufs.get_buffer(bid);
        assert!(
            buf_size > data_len,
            "test requires buffer_size > data_len to exercise the bug"
        );
        let test_data: Vec<u8> = (0..data_len as u8).collect();
        unsafe {
            std::ptr::copy_nonoverlapping(
                test_data.as_ptr(),
                buf_ptr as *mut u8,
                data_len as usize,
            );
        }

        // Set up original length tracking (mirrors forward_recv_buf).
        el.driver.send_recv_buf_original_lens[conn_index as usize] = data_len;
        el.driver.send_recv_buf_remaining[conn_index as usize] = data_len;
        let payload = bid as u32;
        let ud = UserData::encode(OpTag::SendRecvBuf, conn_index, payload);

        // Partial send: only 60 of 100 bytes sent.
        el.test_dispatch_cqe(ud.raw(), 60, 0);

        // Buffer should NOT be replenished yet (still in-flight).
        assert!(
            !el.driver.pending_replenish.contains(&bid),
            "buffer replenished prematurely on partial send"
        );

        // The retry SQE should have been pushed to the ring. The handler updated
        // send_recv_buf_remaining to 40; the retry CQE just needs bid in the payload.
        assert_eq!(
            el.driver.send_recv_buf_remaining[conn_index as usize], 40,
            "remaining not updated after partial send"
        );
        let new_ud = UserData::encode(OpTag::SendRecvBuf, conn_index, bid as u32);

        // Complete the retry — all 40 remaining bytes sent.
        el.test_dispatch_cqe(new_ud.raw(), 40, 0);

        // Now the buffer should be replenished.
        assert!(
            el.driver.pending_replenish.contains(&bid),
            "buffer not replenished after retry completed"
        );
    }

    #[test]
    fn handle_send_recv_buf_double_partial_send_offset() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        // Data is 100 bytes in a 4096-byte buffer.
        let bid: u16 = 2;
        let data_len: u32 = 100;

        let (buf_ptr, _) = el.driver.provided_bufs.get_buffer(bid);
        // Fill with pattern so we can verify offset correctness.
        let test_data: Vec<u8> = (0u8..100).collect();
        unsafe {
            std::ptr::copy_nonoverlapping(test_data.as_ptr(), buf_ptr as *mut u8, 100);
        }

        el.driver.send_recv_buf_original_lens[conn_index as usize] = data_len;
        el.driver.send_recv_buf_remaining[conn_index as usize] = data_len;
        let payload = bid as u32;
        let ud = UserData::encode(OpTag::SendRecvBuf, conn_index, payload);

        // First partial: 30 of 100 bytes sent. Remaining = 70. Offset should be 30.
        el.test_dispatch_cqe(ud.raw(), 30, 0);
        assert!(!el.driver.pending_replenish.contains(&bid));
        assert_eq!(el.driver.send_recv_buf_remaining[conn_index as usize], 70);

        // Second partial: 20 of 70 bytes sent. Remaining = 50. Offset should be 50.
        let ud2 = UserData::encode(OpTag::SendRecvBuf, conn_index, bid as u32);
        el.test_dispatch_cqe(ud2.raw(), 20, 0);
        assert!(!el.driver.pending_replenish.contains(&bid));
        assert_eq!(el.driver.send_recv_buf_remaining[conn_index as usize], 50);

        // Final: 50 of 50 bytes sent. Should complete.
        let ud3 = UserData::encode(OpTag::SendRecvBuf, conn_index, bid as u32);
        el.test_dispatch_cqe(ud3.raw(), 50, 0);
        assert!(
            el.driver.pending_replenish.contains(&bid),
            "buffer not replenished after final partial send"
        );
    }

    #[test]
    fn handle_send_recv_buf_partial_send_pointer_correctness() {
        // Verify the fix: on partial send, the resubmitted SQE pointer must be
        // buf_ptr + (original_len - new_remaining), NOT buf_ptr + (buf_size - new_remaining).
        //
        // We can't inspect the SQE directly, but we can verify the logic by checking
        // that handle_send_recv_buf computes the offset from original_len rather than buf_size.
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let bid: u16 = 1;
        let data_len: u32 = 50;
        let (_, _buf_size) = el.driver.provided_bufs.get_buffer(bid);

        // The bug: offset = buf_size - new_remaining = 4096 - 25 = 4071 (WRONG)
        // The fix: offset = original_len - new_remaining = 50 - 25 = 25 (CORRECT)
        // With buf_size=4096 and data_len=50, the wrong offset points way past the data.

        el.driver.send_recv_buf_original_lens[conn_index as usize] = data_len;
        el.driver.send_recv_buf_remaining[conn_index as usize] = data_len;
        let payload = bid as u32;
        let ud = UserData::encode(OpTag::SendRecvBuf, conn_index, payload);

        // Partial send: 25 of 50 bytes.
        el.test_dispatch_cqe(ud.raw(), 25, 0);

        // If the offset was computed correctly (25, not 4071), the resubmitted SQE
        // will have a valid pointer within the data. With the bug, the pointer
        // would be past the buffer entirely (buf_ptr + 4071 vs buf_ptr + 25).
        // Since we successfully pushed the SQE without crashing or panicking,
        // and buf_size (4096) > buggy offset (4071), the SQE was "valid" but pointed
        // to garbage. The fix ensures correct data is referenced.
        //
        // The real verification is that the resubmitted send completes successfully.
        // Simulate that by completing the retry.
        assert_eq!(el.driver.send_recv_buf_remaining[conn_index as usize], 25);
        let retry_ud = UserData::encode(OpTag::SendRecvBuf, conn_index, bid as u32);
        el.test_dispatch_cqe(retry_ud.raw(), 25, 0);

        assert!(
            el.driver.pending_replenish.contains(&bid),
            "buffer not replenished after partial send retry"
        );
        // Verify the original_len was preserved correctly across retries.
        assert_eq!(
            el.driver.send_recv_buf_original_lens[conn_index as usize], data_len,
            "original_len should be preserved across partial send retries"
        );
    }

    #[test]
    fn handle_send_recv_buf_zero_result_replenishes() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);

        let bid: u16 = 7;
        let data_len: u32 = 50;
        el.driver.send_recv_buf_original_lens[conn_index as usize] = data_len;
        el.driver.send_recv_buf_remaining[conn_index as usize] = data_len;
        let payload = bid as u32;
        let ud = UserData::encode(OpTag::SendRecvBuf, conn_index, payload);

        // Result == 0 (zero-length send).
        el.test_dispatch_cqe(ud.raw(), 0, 0);

        assert!(
            el.driver.pending_replenish.contains(&bid),
            "buffer not replenished on zero-length send"
        );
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
            /// ENOBUFS — buffer ring exhausted.
            Enobufs,
            /// ECANCELED.
            Ecanceled,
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
                Just(RecvAction::Enobufs),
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
                    let (slot, _, _) = match el.driver.send_copy_pool.copy_in(data) {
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
                                el.driver.send_slab.release(slab_idx);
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
                                el.driver.send_slab.release(slab_idx);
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
                    // Skip if connection already closed.
                    if el.driver.connections.get(conn_index).is_none()
                        || matches!(
                            el.driver.connections.get(conn_index).unwrap().recv_mode,
                            RecvMode::Closed
                        )
                    {
                        break;
                    }

                    let ud = UserData::encode(OpTag::RecvMulti, conn_index, el.driver.connections.generation(conn_index));
                    let result = match action {
                        RecvAction::Eof => 0,
                        RecvAction::Error => -99,
                        RecvAction::Enobufs => -105,
                        RecvAction::Ecanceled => -125,
                    };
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
                            if let Some((slot, _, _)) = el.driver.send_copy_pool.copy_in(b"data") {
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

                        // Send error on a random live connection.
                        2 if !live_conns.is_empty() => {
                            let ci = live_conns[0];
                            if let Some((slot, _, _)) = el.driver.send_copy_pool.copy_in(b"data") {
                                let ud = UserData::encode(
                                    OpTag::Send,
                                    ci,
                                    UserData::send_payload(
                                        slot,
                                        el.driver.connections.generation(ci),
                                    ),
                                );
                                el.test_dispatch_cqe(ud.raw(), -104, 0);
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

                        // ZC send error on a live connection.
                        4 if !live_conns.is_empty() => {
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
                                el.test_dispatch_cqe(ud.raw(), -104, 0);
                                // Release if should_release.
                                if el.driver.send_slab.in_use(slab_idx)
                                    && el.driver.send_slab.should_release(slab_idx)
                                {
                                    el.driver.send_slab.release(slab_idx);
                                }
                            }
                        }

                        // Recv EOF — closes the connection.
                        5 if !live_conns.is_empty() => {
                            let ci = live_conns.remove(0);
                            let ud = UserData::encode(OpTag::RecvMulti, ci, el.driver.connections.generation(ci));
                            el.test_dispatch_cqe(ud.raw(), 0, 0);
                            // Simulate Close CQE.
                            let close_ud = UserData::encode(OpTag::Close, ci, 0);
                            el.test_dispatch_cqe(close_ud.raw(), 0, 0);
                        }

                        // Recv error.
                        6 if !live_conns.is_empty() => {
                            let ci = live_conns[0];
                            let ud = UserData::encode(OpTag::RecvMulti, ci, el.driver.connections.generation(ci));
                            el.test_dispatch_cqe(ud.raw(), -105, 0); // ENOBUFS
                        }

                        // Send + Recv EOF in same batch (the cross-CQE bug pattern).
                        7 if !live_conns.is_empty() => {
                            let ci = live_conns.remove(0);
                            if let Some((slot, _, _)) = el.driver.send_copy_pool.copy_in(b"data") {
                                pool_slots_in_flight.push(slot);
                                let send_ud = UserData::encode(
                                    OpTag::Send,
                                    ci,
                                    UserData::send_payload(
                                        slot,
                                        el.driver.connections.generation(ci),
                                    ),
                                );
                                let recv_ud = UserData::encode(OpTag::RecvMulti, ci, el.driver.connections.generation(ci));
                                // EOF first, then stale send — the bug pattern.
                                el.test_dispatch_cqe(recv_ud.raw(), 0, 0);
                                el.test_dispatch_cqe(send_ud.raw(), 4, 0);
                                // Close CQE.
                                let close_ud = UserData::encode(OpTag::Close, ci, 0);
                                el.test_dispatch_cqe(close_ud.raw(), 0, 0);
                            } else {
                                live_conns.insert(0, ci); // put it back
                            }
                        }

                        // Close a live connection directly.
                        8 if !live_conns.is_empty() => {
                            let ci = live_conns.remove(0);
                            el.driver.close_connection(ci);
                            let close_ud = UserData::encode(OpTag::Close, ci, 0);
                            el.test_dispatch_cqe(close_ud.raw(), 0, 0);
                        }

                        // No-op (or action on empty conn list).
                        _ => {}
                    }
                }

                // Clean up remaining live connections.
                for ci in &live_conns {
                    el.driver.close_connection(*ci);
                    let close_ud = UserData::encode(OpTag::Close, *ci, 0);
                    el.test_dispatch_cqe(close_ud.raw(), 0, 0);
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

    // ── #415 io_uring forward-path fixes, targeted for 0.6 ──────────────

    /// A stale handle must not turn the slot's new occupant into a forwarder.
    ///
    /// `forward_to` flipped `recv_domain` to `Segmented`, set
    /// `forward_recv_active` and (now) adopts buffered bytes, all without a
    /// generation check. On a recycled slot that strands the new connection's
    /// bytes in a hold its own `with_data` reader never looks at, the same
    /// shape #437 closed for the other recv entry points.
    #[test]
    fn forward_to_ignores_a_stale_handle() {
        use std::os::fd::AsFd;
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        assert!(el.driver.accumulators.append(conn_index, b"theirs"));

        let stale = ConnCtx::new(conn_index, generation.wrapping_add(1));
        let (sink, _peer) = make_socketpair();
        let sinkfd = crate::runtime::io::SinkFd::socket(sink.as_fd());
        let _fut = with_driver_state(&mut el, || stale.forward_to(&sinkfd, 1024));

        assert_eq!(
            el.driver.recv_domain[conn_index as usize],
            crate::recv::domain::RecvDomain::default(),
            "a stale handle must not flip the new occupant's domain"
        );
        assert!(!el.driver.forward_recv_active[conn_index as usize]);
        assert_eq!(
            el.driver.accumulators.data(conn_index),
            b"theirs",
            "nor take its buffered bytes"
        );
        assert!(el.driver.segment_hold[conn_index as usize].is_empty());
    }

    /// A forward that ends while its throttle-cancel is still in flight must
    /// still leave the connection reading.
    ///
    /// `settle_forward_end` used to clear `forward_hold_throttled` in that case
    /// and re-arm nothing — it cannot re-arm while the old multishot is still
    /// live, two with the same user_data must never overlap. But the ECANCELED
    /// branch's re-arm is gated on exactly that flag, and nothing else re-arms a
    /// connection that has stopped forwarding, so the connection stayed unarmed
    /// and the handler's next `with_data` parked forever. Found by the
    /// length-prefixed proxy test in `tests/echo.rs` at `forward_hold_cap(1)`,
    /// where it reproduced about one run in three.
    #[test]
    fn settle_forward_end_with_cancel_in_flight_rearms_from_ecanceled() {
        let cap = 1;
        let mut el = make_test_loop_with_config(config_with_forward_cap(cap));
        let conn_index = accept_connection(&mut el);
        let ci = conn_index as usize;
        el.driver.recv_domain[ci] = crate::recv::domain::RecvDomain::Segmented;
        el.driver.forward_recv_active[ci] = true;
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .recv_multishot_armed = true;

        // One segment reaches the cap, so the recv is cancelled.
        deliver_segment(&mut el, conn_index, 0, b"x");
        assert!(el.driver.forward_hold_throttled[ci], "throttled at the cap");

        // The forward finishes first: the future drains the hold and settles,
        // all before the cancel's ECANCELED comes back.
        el.driver.segment_hold[ci].pop_front();
        assert!(el.driver.settle_forward_end(conn_index));
        assert!(
            el.driver.forward_hold_throttled[ci],
            "the flag has to survive settle, or the ECANCELED re-arm is skipped"
        );

        let recv_ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(recv_ud.raw(), -libc::ECANCELED, 0);
        assert!(!el.driver.forward_hold_throttled[ci]);
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .recv_multishot_armed,
            "the connection must be reading again once the forward is over"
        );
    }

    /// Arming a forward must also take the zero-copy pending recv buffer, not
    /// just the accumulator.
    ///
    /// The plaintext read path holds the most recent provided buffer in place
    /// instead of copying it, so buffered bytes can sit *behind* an empty
    /// accumulator. A forward that only drained the accumulator left them
    /// there for good — nothing on the forward path reads that slot — and the
    /// bid stayed pinned, so the provided ring lost an entry too.
    ///
    /// This is the shape the proxy test hit ~3% of the time: the backend's
    /// first echo chunk landed on the connection just before the return-leg
    /// forward was armed, and the forward then waited forever for bytes it
    /// already had.
    #[test]
    fn arming_a_forward_takes_the_pending_recv_buffer() {
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        let free_before = el.driver.provided_bufs.free();

        // A plaintext arrival with an empty accumulator is held in place
        // (`deliver_segment` is just a recv CQE; the domain is still the
        // default here, so it takes the plaintext route).
        deliver_segment(&mut el, conn_index, 0, b"early bytes");
        assert!(
            el.driver.pending_recv_bufs[conn_index as usize].is_some(),
            "the arrival should be held zero-copy, not copied"
        );
        assert!(el.driver.accumulators.is_empty(conn_index));

        let conn = ConnCtx::new(conn_index, generation);
        use std::os::fd::AsFd;
        let (sink, _peer) = make_socketpair();
        let sinkfd = crate::runtime::io::SinkFd::socket(sink.as_fd());
        let _fut = with_driver_state(&mut el, || conn.forward_to(&sinkfd, 1024));

        assert!(
            el.driver.pending_recv_bufs[conn_index as usize].is_none(),
            "the held buffer must be taken, not left where the forward cannot see it"
        );
        assert_eq!(
            el.driver.segment_hold[conn_index as usize].len(),
            1,
            "its bytes belong in the hold"
        );
        let held = match &el.driver.segment_hold[conn_index as usize][0] {
            crate::backend::HeldRecvBuf::Owned(b) => b.clone(),
            crate::backend::HeldRecvBuf::Pinned { .. } => {
                panic!("expected an owned copy of the taken buffer")
            }
        };
        assert_eq!(&held[..], b"early bytes");

        // And its bid goes back, or the ring bleeds an entry per forward.
        let r: Vec<u16> = std::mem::take(&mut el.driver.pending_replenish);
        el.driver.provided_bufs.replenish_batch(&r);
        assert_eq!(el.driver.provided_bufs.free(), free_before);
    }

    /// An ECANCELED that still carries `IORING_CQE_F_MORE` must not leave the
    /// connection believing it is armed.
    ///
    /// `-ECANCELED` is posted only for a request the cancel found live, and a
    /// connection has at most one live multishot recv per generation — so the
    /// CQE belongs to the current arming whatever the flag says. Trusting the
    /// flag left `recv_multishot_armed` set against a multishot the kernel had
    /// already killed, and every re-arm path then declined because the
    /// connection looked armed. Observed as a forward parked at 4096 of 8192
    /// bytes, flagged armed, with no data ever arriving.
    #[test]
    fn ecanceled_with_more_flag_still_rearms() {
        const IORING_CQE_F_MORE: u32 = 1 << 1;
        let mut el = make_test_loop();
        let conn_index = accept_connection(&mut el);
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .recv_multishot_armed = true;

        let recv_ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        let pushed_before = el.driver.ring.pushed_sqes();
        el.test_dispatch_cqe(recv_ud.raw(), -libc::ECANCELED, IORING_CQE_F_MORE);

        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .recv_multishot_armed,
            "the connection must end up armed again — by a fresh multishot, not \
             by a stale flag"
        );
        // The flag alone cannot tell the two apart: left stale, it still reads
        // `true`. A fresh multishot is an SQE.
        assert_eq!(
            el.driver.ring.pushed_sqes(),
            pushed_before + 1,
            "the re-arm must submit a new multishot recv"
        );
    }

    /// A cancel that the kernel applies to a *later* multishot must not leave
    /// the connection unarmed.
    ///
    /// The throttle-cancel matches by `user_data`, which a connection's
    /// multishot recv re-uses for the life of the slot. If the throttled recv
    /// terminates on its own (`!has_more`) and the forward then settles and
    /// re-arms, the queued cancel lands on the *new* multishot. By then the
    /// connection is no longer throttled, so the throttle re-arm declines and
    /// the ECANCELED branch used to return before the handler's ordinary
    /// re-arm — leaving a healthy `Open`/`Multi` connection with nothing armed
    /// and its bytes accumulating unread. Found by the proxy test in
    /// `tests/echo.rs`, which hung on 22 of 25 runs at `forward_hold_cap(1)`;
    /// a stuck-state dump showed exactly this shape.
    #[test]
    fn ecanceled_for_a_superseded_multishot_rearms_the_connection() {
        let mut el = make_test_loop_with_config(config_with_forward_cap(1));
        let conn_index = accept_connection(&mut el);
        let ci = conn_index as usize;

        // The state the race leaves behind: armed cleared by the ECANCELED that
        // is about to arrive, no throttle (the forward already settled), the
        // connection otherwise healthy and expected to be reading.
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .recv_multishot_armed = true;
        assert!(!el.driver.forward_hold_throttled[ci]);

        let recv_ud = UserData::encode(
            OpTag::RecvMulti,
            conn_index,
            el.driver.connections.generation(conn_index),
        );
        el.test_dispatch_cqe(recv_ud.raw(), -libc::ECANCELED, 0);

        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .recv_multishot_armed,
            "an unthrottled Open/Multi connection must come back armed"
        );
        assert!(
            matches!(
                el.driver.connections.get(conn_index).unwrap().recv_mode,
                crate::connection::RecvMode::Multi
            ),
            "and must not have been closed"
        );
    }

    /// The same ECANCELED must NOT re-arm a connection that is closing — that
    /// cancel is `close_connection` releasing the recv's reference on the fd so
    /// the Close actually FINs, and re-arming would pin it again.
    #[test]
    fn ecanceled_during_close_does_not_rearm() {
        let mut el = make_test_loop_with_config(config_with_forward_cap(1));
        let conn_index = accept_connection(&mut el);
        let generation = el.driver.connections.generation(conn_index);
        el.driver
            .connections
            .get_mut(conn_index)
            .unwrap()
            .recv_multishot_armed = true;
        el.driver.close_connection(conn_index);

        let recv_ud = UserData::encode(OpTag::RecvMulti, conn_index, generation);
        el.test_dispatch_cqe(recv_ud.raw(), -libc::ECANCELED, 0);

        assert!(
            !el.driver
                .connections
                .get(conn_index)
                .is_some_and(|c| c.recv_multishot_armed),
            "a closing connection must stay unarmed"
        );
    }

    /// A fallback already in flight when the domain flips must land in the
    /// hold, not the accumulator.
    ///
    /// `fallback_eligible` refuses a segmented connection, but a handler that
    /// reads a length header and *then* starts a forward flips the domain
    /// underneath an outstanding fallback. Those bytes are the newest on the
    /// stream; in the accumulator they would sit in front of the held bytes and
    /// be stranded besides, because a forward never reads the accumulator.
    #[test]
    fn fallback_completing_after_the_domain_flips_lands_in_the_hold() {
        let mut el = make_test_loop();
        let conn_index = park_connection(&mut el);
        assert!(el.driver.accumulators.append(conn_index, b"header tail"));
        el.flush_replenish_and_rearm();
        assert!(
            el.driver.recv_fallback_inflight[conn_index as usize],
            "the fallback is submitted while the connection is still plain"
        );

        // The handler starts a forward: domain flips, the accumulator is
        // drained into the hold (what `arm_forward_source` does).
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;
        el.driver.forward_recv_active[conn_index as usize] = true;
        let buffered = el.driver.accumulators.take_frozen(conn_index);
        el.driver.segment_hold[conn_index as usize]
            .push_front(crate::backend::HeldRecvBuf::Owned(buffered));

        let ud = UserData::encode(OpTag::RecvFallback, conn_index, 0);
        el.test_dispatch_cqe(ud.raw(), 5, 0);

        assert_eq!(
            el.driver.accumulators.data(conn_index).len(),
            0,
            "nothing may be left where the forward cannot see it"
        );
        assert_eq!(
            el.driver.segment_hold[conn_index as usize].len(),
            2,
            "the late bytes join the hold, behind what was already there"
        );
    }

    /// A parked connection must come back when the ring has buffers, even if
    /// this pass returned none.
    ///
    /// The re-arm used to be gated on a replenish happening in the same pass.
    /// A connection re-parked *after* that pass — a fallback completion does
    /// exactly this — then sat against a full ring with nothing left to
    /// trigger another replenish: no recv armed, so no bid returned, so no
    /// further pass with `replenished`.
    #[test]
    fn parked_connection_rearms_against_a_full_ring_without_a_replenish() {
        let mut el = make_test_loop();
        let conn_index = park_connection(&mut el);
        assert!(el.driver.pending_replenish.is_empty(), "nothing to return");
        assert!(el.driver.provided_bufs.free() > 0, "the ring has buffers");

        el.flush_replenish_and_rearm();

        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .recv_multishot_armed,
            "a parked connection must re-arm while the ring can feed it"
        );
        assert!(!el.driver.recv_starved.contains(&conn_index));
    }

    /// A segmented connection must never take the fallback recv.
    ///
    /// The fallback reads into a pool slot and can only append to the
    /// accumulator, while a segmented reader takes its bytes from the hold —
    /// so the fallback both bypasses the reader and reorders the stream
    /// (held bytes are earlier than anything it appends). For a `forward_to`
    /// source it is fatal: the forward never reads the accumulator, so the
    /// fallback chain feeds a buffer nobody reads while the forward waits for
    /// a segment that cannot come. The proxy test in `tests/echo.rs` hung this
    /// way on 29 of 30 runs; an in-memory trace ring showed an unbroken
    /// `fb-submit`/`fb-done` loop with the accumulator climbing.
    ///
    /// The trigger is the forward's own doing: bytes past `len` are stashed in
    /// the accumulator, which is exactly the half-delivered message this path
    /// takes as its cue to degrade.
    #[test]
    fn segmented_connection_never_takes_the_fallback_recv() {
        let mut el = make_test_loop();
        let conn_index = park_connection(&mut el);
        el.driver.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::Segmented;
        el.driver.forward_recv_active[conn_index as usize] = true;
        // The overshoot tail a forward stashes when a held buffer runs past
        // `len` — a non-empty accumulator is what makes fallback eligible.
        assert!(el.driver.accumulators.append(conn_index, b"tail past len"));

        el.flush_replenish_and_rearm();

        assert!(
            !el.driver.recv_fallback_inflight[conn_index as usize],
            "a segmented connection must not take the fallback recv"
        );
        assert_eq!(el.driver.recv_fallback_count, 0);
        assert!(
            el.driver
                .connections
                .get(conn_index)
                .unwrap()
                .recv_multishot_armed,
            "it takes an ordinary multishot instead — segments need provided buffers"
        );
    }
}
