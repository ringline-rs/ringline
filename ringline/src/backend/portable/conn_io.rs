//! The portable driver's side of `runtime/io.rs`: its `DriverIo` impl, and
//! the connection operations whose form differs on this driver (a forward
//! the event loop relays, and the scatter-gather send builder: zero-copy on
//! `UringBackend`, copying on `MioBackend` and `RingkernBackend`).

use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use super::driver::{Driver, ForwardDone, ForwardSends, MioForwardState, RecvArm};
use crate::driver_ops::{DriverIo, DriverOps as _};
use crate::error::ForwardError;
use crate::handler::ConnId;
use crate::runtime::CURRENT_TASK_ID;
use crate::runtime::Executor;
use crate::runtime::io::{
    AsyncSendBuilder, BatchAdmission, ConnCtx, SendCompletion, WritableFuture, send_ctx,
    try_with_state, with_state, worker_exited, writable_error,
};
#[cfg(uring_engine_only)]
use crate::runtime::io::{WithdrawUnlessDisarmed, total_part_len};
use crate::runtime::waker::pending;

impl ConnCtx {
    /// See [`RecvHalf::forward_to_conn`](crate::RecvHalf::forward_to_conn).
    pub(crate) fn forward_to<'a>(
        &self,
        sink_index: u32,
        sink_generation: u32,
        len: usize,
    ) -> ForwardFuture<'a> {
        let source = self.conn_index;
        let generation = self.generation;
        let armed = try_with_state(|driver, executor| {
            let src = source as usize;
            // A stale source or sink, or a sink the application closed or
            // whose task returned (`ConnSendState::sends_ended`;
            // `forward_refusal` stops a forward into a sink whose close
            // comes later).
            if driver.connections.generation(source) != generation
                || driver.connections.generation(sink_index) != sink_generation
                || driver.send_queues[sink_index as usize].sends_ended()
            {
                return Err(io::Error::from_raw_os_error(libc::EPIPE));
            }
            // A sink whose write half is shut down refuses every send, a
            // forward's included, as on io_uring.
            if let Some(e) = driver.connections.get(sink_index).and_then(|c| {
                driver.send_queues[sink_index as usize]
                    .write_shutdown_refusal(c.write, sink_generation)
            }) {
                return Err(e);
            }
            // Returned, not asserted: `EBUSY` is a documented error of this
            // function, and a `debug_assert` here made that documented path
            // unreachable in every debug build — which is every test run and
            // all of CI. A caller matching on EBUSY worked in release and
            // panicked under test.
            if driver.forward_conn[src].is_some() {
                return Err(io::Error::from_raw_os_error(libc::EBUSY));
            }
            // A forward writes bytes onto the sink as they are — nothing on
            // this path encrypts. Queuing plaintext on a TLS connection would
            // put it on the wire in the clear, so refuse rather than do it.
            if driver.tls_table.as_ref().is_some_and(|t| t.has(sink_index)) {
                return Err(io::Error::from_raw_os_error(libc::EPROTOTYPE));
            }
            // A split bounded send is between pieces on the sink: the
            // forward's bytes would land between them.
            if let Some(e) = driver.send_queues[sink_index as usize].split_refusal(sink_generation)
            {
                return Err(e);
            }
            driver.forward_conn[src] = Some(MioForwardState::new(
                sink_index,
                sink_generation,
                len as u64,
            ));
            driver.forward_feeder[sink_index as usize] = Some(source);
            // Sends left by an earlier forward whose future was leaked
            // unpolled, or by an earlier occupant of the slot, are nobody's.
            let task = CURRENT_TASK_ID.with(|c| c.get());
            if let Some(old) = driver.forward_sends[src].replace(ForwardSends::new(
                generation,
                task,
                sink_index,
                sink_generation,
            )) {
                old.cancel(executor);
            }
            // A record left under this generation is not this forward's: the
            // `&mut` borrow of the source means its future was leaked
            // (`mem::forget`) before it took it. One under another
            // generation is left for that occupant's future, which finds it
            // by generation.
            if let Some((_, _, Some(sends))) = driver.take_forward_record(source, generation) {
                sends.cancel(executor);
            }

            // Bytes the connection already received but the handler never
            // consumed are part of the forward, as on io_uring, where the
            // forward sends from the accumulator. This
            // also settles a forward that is satisfied on the spot (`len == 0`,
            // or the accumulator already covered it), which must not park for a
            // read that is never coming.
            driver.forward_take_accumulated(executor, source);
            // If the source's read half has already finished (peer FIN or a
            // receive error behind buffered bytes), settle the forward now
            // instead of parking with no receive armed.
            if driver.forward_conn[src].is_some()
                && driver
                    .connections
                    .get(source)
                    .is_none_or(|c| c.recv_finished())
            {
                driver.finish_forward_at_close(source);
            } else if driver.forward_conn[src].is_some()
                && let Some(err) = driver.arm_recv(source, None)
            {
                executor.fail_recv(source, generation, err);
            }
            Ok(())
        })
        .unwrap_or_else(|| Err(io::Error::from_raw_os_error(libc::EPIPE)));
        ForwardFuture {
            conn_index: source,
            generation,
            installed: armed.is_ok(),
            refused: armed.err(),
            _borrow: PhantomData,
            _not_send: PhantomData,
        }
    }
}

// ── AsyncSendBuilder ────────────────────────────────────────────────
impl ConnCtx {
    /// See [`SendHalf::zero_copy_capped`](crate::SendHalf::zero_copy_capped).
    pub(crate) fn zero_copy_capped(&self) -> bool {
        #[cfg(uring_engine_only)]
        {
            try_with_state(|driver, _| {
                driver.connections.generation(self.conn_index) == self.generation
                    && !driver
                        .tls_table
                        .as_ref()
                        .is_some_and(|t| t.has(self.conn_index))
                    && driver.send_slab.zero_copy_over_cap(
                        self.conn_index,
                        self.generation,
                        driver.zero_copy_hold_cap,
                    )
            })
            .unwrap_or(false)
        }
        #[cfg(not(uring_engine_only))]
        {
            false
        }
    }

    /// See [`SendHalf::send_parts`](crate::SendHalf::send_parts).
    pub(crate) fn send_parts(&self) -> AsyncSendBuilder {
        AsyncSendBuilder {
            token: self.id(),
            _not_send: PhantomData,
        }
    }
}

#[cfg(uring_engine_only)]
impl AsyncSendBuilder {
    /// Build and submit the send by calling the provided closure with a
    /// `SendBuilder`, and return a [`SendCompletion`] that resolves with the
    /// total length of its parts once the send completes.
    ///
    /// The closure chains `.copy()` / `.guard()` calls and ends with
    /// `.submit()`. `submit` refuses a batch that carries no bytes with
    /// `InvalidInput`, and refuses with `Other` one that would take a
    /// send-pool slot while a bounded send waits on the connection. A `build`
    /// that submits nothing is refused with `InvalidInput`.
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), it returns `NotConnected` and does not
    /// call the closure.
    pub fn build<F>(self, f: F) -> io::Result<SendCompletion>
    where
        F: FnOnce(crate::handler::SendBuilder<'_, '_>) -> io::Result<()>,
    {
        try_with_state(|driver, executor| {
            if let Some(e) = crate::runtime::io::task_returned_refusal(driver, self.token) {
                return Err(e);
            }
            let conn_index = self.token.index;
            let id = executor.register_send(conn_index);
            let unwinding = WithdrawUnlessDisarmed(Some(id));
            let mut ctx = send_ctx(driver, executor, conn_index);
            let builder = ctx.send_parts_awaited(self.token, id);
            let built = f(builder);
            unwinding.disarm();
            if let Err(e) = built {
                executor.withdraw_send(id);
                return Err(e);
            }
            if !ctx.parts_id_carried {
                executor.withdraw_send(id);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the build closure submitted no send",
                ));
            }
            Ok(SendCompletion::pending(
                conn_index,
                self.token.generation,
                id,
            ))
        })
        .unwrap_or_else(|| Err(worker_exited()))
    }

    /// Submit a scatter-gather send from pre-classified `SendPart`s, and
    /// return the number of parts submitted (always `parts.len()`) with a
    /// [`SendCompletion`] that resolves when the batch has been sent.
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), it returns `NotConnected`.
    pub fn submit_batch(
        self,
        parts: Vec<crate::handler::SendPart<'_>>,
    ) -> io::Result<(usize, SendCompletion)> {
        use crate::handler::SendPart;
        try_with_state(|driver, executor| {
            if total_part_len(&parts) == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty send batch",
                ));
            }
            if let Some(e) = crate::runtime::io::task_returned_refusal(driver, self.token) {
                return Err(e);
            }
            let conn_index = self.token.index;
            let id = executor.register_send(conn_index);
            let unwinding = WithdrawUnlessDisarmed(Some(id));
            let mut ctx = send_ctx(driver, executor, conn_index);
            let mut builder = ctx.send_parts(self.token)?;
            let mut consumed = 0usize;
            for part in parts {
                match part {
                    SendPart::Copy(data) => {
                        builder = builder.copy(data);
                    }
                    SendPart::Guard(guard) => {
                        builder = builder.guard(guard);
                    }
                }
                consumed += 1;
            }
            let submitted = builder.submit_awaited(id);
            unwinding.disarm();
            if let Err(e) = submitted {
                executor.withdraw_send(id);
                return Err(e);
            }
            Ok((
                consumed,
                SendCompletion::pending(conn_index, self.token.generation, id),
            ))
        })
        .unwrap_or_else(|| Err(worker_exited()))
    }

    /// Submit a batch as [`submit_batch`](Self::submit_batch) does, after
    /// waiting in the worker's admission FIFO for its send-pool cost; a
    /// refusal returns every part. See [`BatchAdmission`].
    ///
    /// Nothing happens until the future is first polled.
    pub fn submit_batch_admitted<'a>(
        self,
        parts: Vec<crate::handler::SendPart<'a>>,
    ) -> BatchAdmission<'a> {
        BatchAdmission::new(self.token, parts)
    }
}

#[cfg(not(uring_engine_only))]
impl AsyncSendBuilder {
    /// Build and submit the send (concatenating parts into one copy on
    /// `MioBackend` and `RingkernBackend`), and return a [`SendCompletion`]
    /// that resolves with their total length once the bytes have been written
    /// to the socket.
    ///
    /// The closure chains `.copy()` / `.guard()` calls and ends with
    /// `.submit()`. `submit` refuses a batch that carries no bytes with
    /// `InvalidInput`, and a closure that returns `Ok` without a successful
    /// `submit` sends nothing: `build` returns `InvalidInput`. A `build` made
    /// while a bounded send waits on the connection is refused with `Other`.
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), it returns `NotConnected` and does not
    /// call the closure.
    pub fn build<F>(self, f: F) -> io::Result<SendCompletion>
    where
        F: FnOnce(MioSendBuilder<'_>) -> io::Result<()>,
    {
        try_with_state(|driver, executor| {
            if let Some(e) = crate::runtime::io::task_returned_refusal(driver, self.token) {
                return Err(e);
            }
            let mut buf = Vec::new();
            let mut submitted = false;
            f(MioSendBuilder {
                buf: &mut buf,
                submitted: &mut submitted,
            })?;
            if !submitted {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the build closure submitted no send",
                ));
            }
            let conn_index = self.token.index;
            let id = executor.register_send(conn_index);
            let mut ctx = send_ctx(driver, executor, conn_index);
            if let Err(e) = ctx.send_awaited(self.token, &buf, id) {
                executor.withdraw_send(id);
                return Err(e);
            }
            Ok(SendCompletion::pending(
                conn_index,
                self.token.generation,
                id,
            ))
        })
        .unwrap_or_else(|| Err(worker_exited()))
    }

    /// Submit a scatter-gather send from pre-classified `SendPart`s, and
    /// return the number of parts submitted with a [`SendCompletion`] that
    /// resolves when the batch has been written to the socket.
    ///
    /// On the mio backend, guard data is copied (no kernel zero-copy). A batch
    /// that is empty or carries no bytes is rejected with `InvalidInput`. A
    /// batch submitted while a bounded send waits on the connection, or while
    /// one is between two of its pieces, is refused with `Other`.
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), it returns `NotConnected`.
    pub fn submit_batch(
        self,
        parts: Vec<crate::handler::SendPart<'_>>,
    ) -> io::Result<(usize, SendCompletion)> {
        use crate::handler::SendPart;
        try_with_state(|driver, executor| {
            let conn_index = self.token.index;
            let mut buf = Vec::new();
            let mut consumed = 0usize;
            for part in &parts {
                match part {
                    SendPart::Copy(data) => buf.extend_from_slice(data),
                    SendPart::Guard(guard) => buf.extend_from_slice(guard.as_bytes()),
                }
                consumed += 1;
            }
            if buf.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty send batch",
                ));
            }
            if let Some(e) = crate::runtime::io::task_returned_refusal(driver, self.token) {
                return Err(e);
            }
            let id = executor.register_send(conn_index);
            let mut ctx = send_ctx(driver, executor, conn_index);
            if let Err(e) = ctx.send_awaited(self.token, &buf, id) {
                executor.withdraw_send(id);
                return Err(e);
            }
            Ok((
                consumed,
                SendCompletion::pending(conn_index, self.token.generation, id),
            ))
        })
        .unwrap_or_else(|| Err(worker_exited()))
    }

    /// Submit a batch as [`submit_batch`](Self::submit_batch) does, after
    /// waiting in the worker's admission FIFO for its send-pool cost; a
    /// refusal returns every part. See [`BatchAdmission`].
    ///
    /// Nothing happens until the future is first polled.
    pub fn submit_batch_admitted<'a>(
        self,
        parts: Vec<crate::handler::SendPart<'a>>,
    ) -> BatchAdmission<'a> {
        BatchAdmission::new(self.token, parts)
    }
}

/// Mio send builder — accumulates parts into a single buffer.
#[cfg(not(uring_engine_only))]
pub struct MioSendBuilder<'a> {
    buf: &'a mut Vec<u8>,
    /// Set by a successful [`submit`](Self::submit); `build` sends only then.
    submitted: &'a mut bool,
}

#[cfg(not(uring_engine_only))]
impl<'a> MioSendBuilder<'a> {
    /// Add a copy part.
    pub fn copy(self, data: &[u8]) -> Self {
        self.buf.extend_from_slice(data);
        self
    }

    /// Add a guard part (copies the data on `MioBackend` and
    /// `RingkernBackend`).
    pub fn guard(self, guard: crate::guard::GuardBox) -> Self {
        self.buf.extend_from_slice(guard.as_bytes());
        self
    }

    /// Submit the accumulated send: `build` sends it once the closure
    /// returns. A batch that carries no bytes is refused with `InvalidInput`.
    pub fn submit(self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty send batch",
            ));
        }
        *self.submitted = true;
        Ok(())
    }
}

/// Register the current task as `conn_index`'s receive waiter for a mio
/// `forward_to_conn`, which waits outside
/// [`park_recv`](crate::runtime::io::park_recv): the event loop arms the
/// source's receives itself while the forward runs.
fn park_forward_waiter(executor: &mut Executor, conn_index: u32) {
    executor.owner_task[conn_index as usize] = Some(CURRENT_TASK_ID.with(|c| c.get()));
    executor.recv_waiters[conn_index as usize] = true;
}

/// Future returned by [`RecvHalf::forward_to_conn`](crate::RecvHalf::forward_to_conn).
///
/// The event loop takes the source's bytes and queues them on the sink as
/// awaited sends whose ids the future's task owns (`Driver::forward_sends`).
/// The future parks on the source's recv waiter slot while the forward runs;
/// the event loop records how it ended in `Driver::forward_done` and calls
/// `wake_recv`, and each send's completion wakes the task. It resolves once
/// the forward has ended and its sends have settled, with the bytes whose
/// sends completed, or as soon as one of its sends fails, with that send's
/// error. Borrows the source and sink halves for its lifetime.
///
/// `!Send`: its connection index names a slot in its worker's table.
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ringline::ForwardFuture<'static>>();
/// ```
pub struct ForwardFuture<'a> {
    conn_index: u32,
    generation: u32,
    /// Set when the forward could not be installed at all (stale handle, or a
    /// forward already running); reported on the first poll.
    refused: Option<io::Error>,
    /// The forward was installed (`refused` was `None` at construction).
    installed: bool,
    _borrow: PhantomData<&'a ()>,
    /// Makes the type `!Send`: a poll on another worker would index that
    /// worker's table.
    _not_send: PhantomData<*const ()>,
}

impl Future for ForwardFuture<'_> {
    type Output = Result<usize, ForwardError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let me = self.get_mut();
        if let Some(e) = me.refused.take() {
            return Poll::Ready(Err(ForwardError::new(0, e)));
        }
        with_state(|driver, executor| {
            let idx = me.conn_index as usize;
            let task = CURRENT_TASK_ID.with(|c| c.get());
            let done_here = driver
                .forward_record_mut(me.conn_index, me.generation)
                .is_some();
            // Collect the sends that settled: the settled forward's, recorded
            // with its result, or the running one's. A record under another
            // generation belongs to another occupant of the slot.
            let sink_generation_now = driver
                .forward_sends_mut(me.conn_index, me.generation)
                .map(|s| s.sink_index)
                .map(|sink| driver.connections.generation(sink));
            let mut completed = 0;
            let mut sends_pending = false;
            let mut failed = None;
            if let Some(sink_generation_now) = sink_generation_now
                && let Some(sends) = driver.forward_sends_mut(me.conn_index, me.generation)
            {
                sends.collect(executor, sink_generation_now);
                sends.claim(executor, task);
                completed = sends.completed as usize;
                sends_pending = !sends.pending.is_empty();
                failed = sends.failed.take();
            }
            // A send on the sink failed: the forward ends with its error,
            // whatever else ended it, and takes no more bytes. Sends still
            // queued behind it go out or fail without it.
            if let Some(e) = failed {
                let sends = if done_here {
                    driver
                        .take_forward_record(me.conn_index, me.generation)
                        .and_then(|(_, _, s)| s)
                } else {
                    driver.end_forward(me.conn_index);
                    driver.forward_sends[idx].take()
                };
                if let Some(sends) = sends {
                    sends.cancel(executor);
                }
                return Poll::Ready(Err(ForwardError::new(completed, e)));
            }
            // The terminal result wins over a stale-handle check: the loop
            // records it before teardown releases the slot. It is taken once
            // the forward's sends have settled.
            if done_here {
                if sends_pending {
                    return pending(cx);
                }
                match driver
                    .take_forward_record(me.conn_index, me.generation)
                    .map(|(_, d, _)| d)
                {
                    Some(ForwardDone::Settled(Ok(()))) => return Poll::Ready(Ok(completed)),
                    Some(ForwardDone::Settled(Err(e))) => {
                        return Poll::Ready(Err(ForwardError::new(completed, e)));
                    }
                    Some(ForwardDone::SourceClosed) => {
                        return Poll::Ready(
                            match executor.take_recv_error(me.conn_index, me.generation) {
                                Some(e) => Err(ForwardError::new(completed, e)),
                                None => Ok(completed),
                            },
                        );
                    }
                    None => {}
                }
            }
            if driver.connections.generation(me.conn_index) != me.generation {
                // Teardown moves an active forward into `forward_done`, so a
                // `forward_conn` entry under another generation belongs to a
                // later connection and is not touched. Every forward that
                // settles leaves a record this future finds by generation
                // (above) until it takes it, so this is reached only by a
                // future with no forward recorded, which resolves with 0.
                return Poll::Ready(
                    match executor.take_recv_error(me.conn_index, me.generation) {
                        Some(e) => Err(ForwardError::new(0, e)),
                        None => Ok(0),
                    },
                );
            }
            park_forward_waiter(executor, idx as u32);
            pending(cx)
        })
    }
}

impl Drop for ForwardFuture<'_> {
    /// Cancel a forward that is dropped before it resolves.
    ///
    /// The event loop relays autonomously once the forward is installed, so
    /// a `select!` or `timeout` that drops the future would otherwise leave
    /// bytes flowing to the sink with nobody waiting for the result.
    /// Whatever was already queued on the sink stays queued — it is on its
    /// way and cannot be recalled — but no further bytes are taken from the
    /// source, and the queued sends' results are discarded.
    fn drop(&mut self) {
        // A refused future installed nothing, and a forward running on this
        // source belongs to another future.
        if !self.installed {
            return;
        }
        let _ = try_with_state(|driver, executor| {
            let idx = self.conn_index as usize;
            if driver.forward_sends[idx]
                .as_ref()
                .is_some_and(|s| s.generation == self.generation)
                && let Some(sends) = driver.forward_sends[idx].take()
            {
                sends.cancel(executor);
            }
            // This future's record, in `forward_done` or displaced from it
            // by a later connection's forward. A record under another
            // generation is that occupant's and is left alone.
            if let Some((_, _, Some(sends))) =
                driver.take_forward_record(self.conn_index, self.generation)
            {
                sends.cancel(executor);
            }
            if driver.connections.generation(self.conn_index) != self.generation {
                return;
            }
            driver.end_forward(self.conn_index);
        });
    }
}

impl DriverIo for Driver {
    const ZERO_COPY_FORWARD: bool = cfg!(uring_engine_only);

    #[inline]
    fn is_recv_direct(&self, conn_index: u32) -> bool {
        Driver::recv_direct(self, conn_index)
    }

    /// This driver derives it from the connection (`Driver::recv_direct`).
    #[inline]
    fn mark_recv_direct(&mut self, _conn_index: u32) {}

    /// A `Recv` into a plaintext connection's accumulator, or into a TLS
    /// connection's ciphertext buffer.
    #[inline]
    fn arm_reader(&mut self, executor: &mut Executor, conn_index: u32, need: Option<usize>) {
        let driver = self;
        // Under `defer_recv_arm`, a plaintext connection's `Recv` waits for
        // the event loop's next wait, as on the io_uring driver.
        if driver.defer_recv_arm
            && driver.recv_direct(conn_index)
            && driver.backend_conns[conn_index as usize].arm == RecvArm::Idle
        {
            let generation = driver.connections.generation(conn_index);
            driver.backend_conns[conn_index as usize].recv_deferred = true;
            driver
                .deferred_recv_arms
                .push((conn_index, generation, need));
            return;
        }
        if let Some(err) = driver.arm_recv(conn_index, need) {
            // The connection closed instead. Record why for the reader, then
            // poll again to resolve the read.
            let generation = driver.connections.generation(conn_index);
            executor.fail_recv(conn_index, generation, err);
            executor.wake_recv(conn_index);
        }
    }

    /// On `UringBackend`, read it unconditionally after every closure call,
    /// including the ones that report consuming nothing, or a stale count
    /// would shorten a later consume: the forward already removed the bytes,
    /// so the delivery path advances by what the closure reported consuming
    /// minus this. Always 0 elsewhere, where this driver forwards by copying.
    #[inline]
    fn take_forward_zc_consumed(&mut self, conn_index: u32) -> usize {
        #[cfg(uring_engine_only)]
        {
            let i = conn_index as usize;
            let forwarded = std::mem::replace(&mut self.forward_zc_consumed[i], 0);
            if forwarded != 0 {
                // The closure has returned, so nothing borrows the forwarded
                // bytes.
                self.forward_zc_held[i] = None;
            }
            forwarded as usize
        }
        #[cfg(not(uring_engine_only))]
        {
            let _ = conn_index;
            0
        }
    }

    /// On `UringBackend`, the io_uring driver's zero-copy forward: when
    /// `data` is the whole accumulator inside the connection's reader
    /// callback, detach the accumulator and send it under a guard. `None`
    /// elsewhere, where this driver forwards by copying.
    #[inline]
    fn forward_recv_buf_zero_copy(
        &mut self,
        executor: &mut Executor,
        conn: ConnId,
        data: &[u8],
    ) -> Option<io::Result<SendCompletion>> {
        #[cfg(uring_engine_only)]
        {
            forward_recv_buf_zero_copy(self, executor, conn, data)
        }
        #[cfg(not(uring_engine_only))]
        {
            let _ = (executor, conn, data);
            None
        }
    }

    /// Queue a TLS connection's close_notify behind any queued sends and
    /// request teardown (`Driver::close_connection_graceful`).
    #[inline]
    fn close_graceful(&mut self, conn_index: u32) {
        Driver::close_connection_graceful(self, conn_index);
    }

    /// Bring the executor's sealed-output tickets up to date on `UringBackend`;
    /// a no-op elsewhere (no sealed TLS output).
    #[inline]
    fn sync_sealed_output(&mut self, executor: &mut Executor) {
        #[cfg(uring_engine_only)]
        Driver::sync_sealed(self, executor);
        #[cfg(not(uring_engine_only))]
        let _ = executor;
    }

    /// Whether `conn_index` has sealed TLS output waiting for send-pool slots
    /// (`UringBackend` only).
    #[inline]
    fn sealed_output_waiting(&self, conn_index: u32) -> bool {
        #[cfg(uring_engine_only)]
        {
            Driver::sealed_waiting(self, conn_index)
        }
        #[cfg(not(uring_engine_only))]
        {
            let _ = conn_index;
            false
        }
    }

    #[inline]
    fn close_notify_queued(&self, conn_index: u32) -> bool {
        self.backend_conns[conn_index as usize].close_notify_queued
            || self
                .tls_table
                .as_ref()
                .is_some_and(|t| t.close_notify_sent(conn_index))
    }

    fn recorded_conn_error(&self, conn_index: u32, generation: u32) -> Option<io::Error> {
        let conn = self.connections.get(conn_index)?;
        if conn.generation != generation {
            return None;
        }
        if conn.abort_draining
            && let Some(Some(drain)) = self.abort_drains.get(conn_index as usize)
        {
            return Some(crate::backend::portable::driver::clone_io_error(&drain.err));
        }
        None
    }

    #[inline]
    fn register_writable(&mut self, conn_index: u32, task: u32, _blocked: bool) {
        self.send_queues[conn_index as usize].writable_task = Some(task);
    }

    #[inline]
    fn clear_writable(&mut self, conn_index: u32, task: Option<u32>) {
        let state = &mut self.send_queues[conn_index as usize];
        if task.is_some() && state.writable_task == task {
            state.writable_task = None;
        }
        let conn = &mut self.backend_conns[conn_index as usize];
        if matches!(conn.writable_event, Some((owner, _)) if Some(owner) == task) {
            conn.writable_event = None;
        }
    }

    fn poll_writable(
        &mut self,
        executor: &mut Executor,
        fut: &mut WritableFuture,
        task: u32,
        cx: &Context<'_>,
    ) -> Poll<io::Result<()>> {
        let driver = self;
        let ci = fut.conn_index as usize;
        // Bytes queued or in flight go first: until the backend has
        // taken them the connection is not writable. The completion
        // that leaves none wakes the task. A `Writable` completion
        // this future took meanwhile came before those bytes and
        // does not count.
        if driver.sends_outstanding(ci) {
            let state = &mut driver.backend_conns[ci];
            if matches!(state.writable_event, Some((owner, _)) if Some(owner) == fut.task) {
                state.writable_event = None;
            }
            fut.armed = false;
            fut.register(driver, task, true);
            return pending(cx);
        }
        let state = &mut driver.backend_conns[ci];
        let ours = matches!(state.writable_event, Some((owner, _)) if Some(owner) == fut.task);
        if ours && let Some((_, result)) = state.writable_event.take() {
            fut.stop_waiting(driver);
            if result >= 0 {
                return Poll::Ready(Ok(()));
            }
            let e = writable_error(driver, executor, fut.conn_index, fut.generation, -result);
            return Poll::Ready(Err(e));
        }
        // The `Writable` this future armed or joined is still in
        // flight; its completion wakes the task.
        if fut.armed
            && driver.backend_conns[ci].send == crate::backend::portable::driver::SendSide::Writable
        {
            fut.register(driver, task, false);
            return pending(cx);
        }
        // Start the wait on the socket with a `Writable`, or join the
        // one in flight. A send-side operation that is not a send
        // (`ShutdownWrite`) ends the write half, which the refusal
        // above reports.
        if !driver.want_writable(fut.conn_index) {
            fut.stop_waiting(driver);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "connection closed",
            )));
        }
        fut.armed = true;
        fut.register(driver, task, false);
        pending(cx)
    }

    fn poll_sock_opt(
        &mut self,
        conn_index: u32,
        generation: u32,
        req: crate::driver_ops::SockOptReq,
        submitted: &mut bool,
        task: u32,
        cx: &Context<'_>,
    ) -> Poll<io::Result<u64>> {
        use crate::backend::completion_backend::CompletionBackend as _;
        let driver = self;
        let idx = conn_index as usize;
        if *submitted {
            let read = &mut driver.sock_opts[idx];
            if let Some(result) = read.result.take() {
                *submitted = false;
                read.task = None;
                return Poll::Ready(if result < 0 {
                    Err(io::Error::from_raw_os_error(-result))
                } else {
                    Ok(result as u64)
                });
            }
            read.task = Some(task);
            return pending(cx);
        }
        let read = driver.sock_opts[idx];
        // An operation a dropped future left in flight answers this one
        // when it is the same request: a connection has at most one in
        // flight. For a different request the task waits for its
        // completion, which wakes it, and submits on the next poll.
        // `submitted` stays false while it waits, so a future dropped here
        // leaves its task id in the entry, and that completion wakes the
        // task holding that id once for nothing, which a task tolerates as
        // it does any spurious poll.
        let busy = read.in_flight && read.generation == generation;
        if busy && read.req != req {
            driver.sock_opts[idx].task = Some(task);
            return pending(cx);
        }
        if !busy {
            let Some(fd) = driver.backend_conns[idx].fd else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "no TCP socket on this connection",
                )));
            };
            let op = match sock_opt_op(fd, req) {
                Ok(op) => op,
                Err(e) => return Poll::Ready(Err(e)),
            };
            let user_data = crate::backend::portable::driver::encode_user_data(
                crate::backend::portable::driver::UD_SOCKOPT,
                conn_index,
                generation,
            );
            // SAFETY: the operation names no memory.
            if let Err(e) = unsafe { driver.backend.submit(op, user_data) } {
                return Poll::Ready(Err(e));
            }
        }
        driver.sock_opts[idx] = crate::backend::portable::driver::SockOptState {
            generation,
            req,
            in_flight: true,
            task: Some(task),
            result: None,
        };
        *submitted = true;
        pending(cx)
    }

    /// The operation stays registered until the future is dropped.
    #[inline]
    fn sock_opt_refused(&mut self, _conn_index: u32, _generation: u32, _submitted: &mut bool) {}

    /// The operation may still be in flight: its completion finds no task and
    /// is dropped, or answers the connection's next future.
    fn sock_opt_dropped(&mut self, conn_index: u32, generation: u32) {
        let driver = self;
        let read = &mut driver.sock_opts[conn_index as usize];
        if read.generation == generation {
            read.task = None;
            read.result = None;
        }
    }

    /// On `UringBackend`, copies `data` into the send pool and submits an
    /// asynchronous datagram send (`SendDatagram` or `SendMsgDatagram`, with
    /// `UDP_SEGMENT` when `segment_size` is set). Elsewhere, a synchronous
    /// non-blocking send; `WouldBlock` is surfaced as `PoolExhausted`, and
    /// `segment_size` sends one datagram per segment.
    fn udp_send(
        &mut self,
        udp_index: u32,
        peer: SocketAddr,
        data: &[u8],
        segment_size: Option<u16>,
    ) -> Result<(), crate::error::UdpSendError> {
        #[cfg(uring_engine_only)]
        {
            self.udp_send_to(udp_index, peer, data, segment_size)
        }
        #[cfg(not(uring_engine_only))]
        {
            let Some(segment_size) = segment_size else {
                return udp_send_one(self, udp_index, peer, data);
            };
            if segment_size == 0 || (segment_size as usize) > data.len() {
                return Err(crate::error::UdpSendError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "GSO segment_size invalid for data length",
                )));
            }
            let mut offset = 0;
            while offset < data.len() {
                let end = (offset + segment_size as usize).min(data.len());
                udp_send_one(self, udp_index, peer, &data[offset..end])?;
                offset = end;
            }
            Ok(())
        }
    }

    /// On `UringBackend`, returns and clears the first send completion error
    /// recorded on this socket since the last report. Elsewhere, reads and
    /// clears the socket's `SO_ERROR`.
    fn udp_take_error(&mut self, udp_index: u32) -> io::Result<Option<io::Error>> {
        #[cfg(uring_engine_only)]
        {
            if udp_index as usize >= self.udp_sockets.len() {
                return Err(io::Error::other("invalid UDP socket index"));
            }
            Ok(self.take_udp_send_error(udp_index))
        }
        #[cfg(not(uring_engine_only))]
        {
            let Some(sock) = self.udp_sockets.get(udp_index as usize) else {
                return Err(io::Error::other("invalid UDP socket index"));
            };
            self.backend.take_socket_error(sock.fd)
        }
    }

    /// On `UringBackend`, queue `bid` for return to socket `udp_index`'s
    /// provided buffer ring. Elsewhere, no provided buffers are handed out.
    #[inline]
    fn release_udp_buf(&mut self, udp_index: u32, bid: u16) {
        #[cfg(uring_engine_only)]
        {
            self.udp_pending_replenish.push((udp_index, bid));
        }
        #[cfg(not(uring_engine_only))]
        {
            let _ = (udp_index, bid);
        }
    }

    /// On `UringBackend`, resolves once socket `udp_index` has a free send
    /// slot and the worker's send copy pool has a free slot, suspending on
    /// `executor.udp_send_ready_waiters` otherwise. Elsewhere, sends are
    /// synchronous `send_to` calls that never queue, so yield once before
    /// resolving to avoid busy-looping inside a single task poll.
    #[inline]
    fn poll_udp_send_ready(
        &mut self,
        executor: &mut Executor,
        udp_index: u32,
        yielded: &mut bool,
        cx: &Context<'_>,
    ) -> Poll<()> {
        #[cfg(uring_engine_only)]
        {
            let _ = yielded;
            let idx = udp_index as usize;
            if idx < self.udp_sockets.len()
                && !self.udp_sockets[idx].send_freelist.is_empty()
                && self.send_copy_pool.free_count() > 0
            {
                return Poll::Ready(());
            }
            let task_id = CURRENT_TASK_ID.with(|c| c.get());
            if idx < executor.udp_send_ready_waiters.len() {
                executor.udp_send_ready_waiters[idx] = Some(task_id);
            }
            pending(cx)
        }
        #[cfg(not(uring_engine_only))]
        {
            let _ = (executor, udp_index);
            if !*yielded {
                *yielded = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Ready(())
        }
    }
}

/// One datagram of [`DriverIo::udp_send`].
#[cfg(not(uring_engine_only))]
fn udp_send_one(
    driver: &mut Driver,
    udp_index: u32,
    peer: SocketAddr,
    data: &[u8],
) -> Result<(), crate::error::UdpSendError> {
    let idx = udp_index as usize;
    if idx >= driver.udp_sockets.len() {
        return Err(crate::error::UdpSendError::Io(io::Error::other(
            "invalid UDP socket index",
        )));
    }
    // A send to the configured peer goes out with `send`
    // (`try_send_to`'s `connected`); the backend sends it again
    // after a reported ICMP error.
    let fd = driver.udp_sockets[idx].fd;
    let connected = driver.udp_sockets[idx].peer == Some(peer);
    use crate::backend::completion_backend::CompletionBackend as _;
    match driver.backend.try_send_to(fd, data, &peer, connected) {
        Ok(_) => {
            crate::metrics::UDP.increment(crate::metrics::udp::DATAGRAMS_SENT);
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            Err(crate::error::UdpSendError::PoolExhausted)
        }
        Err(e) => Err(crate::error::UdpSendError::Io(e)),
    }
}

/// The backend operation that performs `req` on `fd`. Setting
/// `SO_MAX_PACING_RATE` is refused with `Unsupported` off Linux, which has
/// no such option.
fn sock_opt_op(
    fd: crate::backend::portable::BackendFd,
    req: crate::driver_ops::SockOptReq,
) -> io::Result<crate::backend::completion_backend::Op<crate::backend::portable::BackendFd>> {
    use crate::backend::completion_backend::Op;
    use crate::driver_ops::SockOptReq;
    match req {
        SockOptReq::SendBuffer => Ok(Op::SockOpt {
            fd,
            level: libc::SOL_SOCKET,
            name: libc::SO_SNDBUF,
        }),
        #[cfg(target_os = "linux")]
        SockOptReq::SetMaxPacingRate(value) => Ok(Op::SetSockOpt {
            fd,
            level: libc::SOL_SOCKET,
            name: libc::SO_MAX_PACING_RATE,
            value,
        }),
        #[cfg(not(target_os = "linux"))]
        SockOptReq::SetMaxPacingRate(_) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SO_MAX_PACING_RATE is Linux-only",
        )),
    }
}

/// Zero-copy send guard over a detached slice of a connection's receive
/// accumulator, as on the io_uring driver.
///
/// `forward_recv_buf` uses this on `UringBackend` when the bytes it was
/// handed are the whole accumulator. Holding the `Bytes` keeps the
/// allocation alive until `UringBackend` reports the zero-copy notification
/// (on a Unix-domain connection, which it sends with a plain `sendmsg`,
/// until that send completes), so the message reaches the wire without being
/// copied into a send-pool slot. The memory is a plain heap allocation, not
/// a registered region.
#[cfg(uring_engine_only)]
pub(super) struct AccumulatorGuard(pub(super) bytes::Bytes);

#[cfg(uring_engine_only)]
impl crate::guard::SendGuard for AccumulatorGuard {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    fn region(&self) -> crate::buffer::fixed::RegionId {
        crate::buffer::fixed::RegionId::UNREGISTERED
    }
}

/// `DriverIo::forward_recv_buf_zero_copy` on `UringBackend`.
#[cfg(uring_engine_only)]
fn forward_recv_buf_zero_copy(
    driver: &mut Driver,
    executor: &mut Executor,
    conn: ConnId,
    data: &[u8],
) -> Option<io::Result<SendCompletion>> {
    let conn_index = conn.index;
    let i = conn_index as usize;
    // After `abort` the copy path's `send` refuses without committing
    // anything; let it, rather than detach the accumulator only to put it
    // back.
    if driver.send_queues[i].closing_refusal().is_some() {
        return None;
    }
    // Detach the accumulator (O(1) freeze) and send it under a guard, so the
    // message is not copied.
    //
    // Only when the forward covers the whole accumulator: then the detach is
    // a single `take_frozen` with no remainder to put back, and "forwarded"
    // and "consumed" cannot disagree about which bytes went out. Anything
    // else keeps the copy path.
    //
    // And only inside this connection's reader closure, whose delivery path
    // reads `forward_zc_consumed` when it returns. A slice kept from a
    // `with_bytes` callback can have the range `put_back` gave the
    // accumulator, so it matches the check below after the callback has
    // returned; detaching then would leave a count that makes the next read
    // consume less than its closure reports, so the read after it delivers
    // those bytes again.
    if !crate::runtime::io::in_reader_callback(conn_index) {
        return None;
    }
    let whole = {
        let acc = driver.accumulators.data(conn_index);
        !acc.is_empty() && acc.len() == data.len() && std::ptr::eq(acc.as_ptr(), data.as_ptr())
    };
    if !whole {
        return None;
    }
    let frozen = driver.accumulators.take_frozen(conn_index);
    debug_assert_eq!(frozen.len(), data.len());
    // The delivery future must not also advance past these bytes: they are
    // no longer in the accumulator.
    driver.forward_zc_consumed[i] = frozen.len() as u32;
    // A refused send drops the guard; this handle puts the bytes back, so
    // nothing is committed on `Err`. After a send that copied and dropped
    // the guard, it is what keeps `data` allocated while the caller's
    // closure runs.
    let keep = frozen.clone();
    // `guard()` honours the connection's guard threshold
    // (`guard_zc_threshold`), so a forward below it folds into a copy. The
    // id settles when the guarded (or folded) send completes.
    let id = executor.register_send(conn_index);
    let result = send_ctx(driver, executor, conn_index)
        .send_parts(conn)
        .and_then(|builder| {
            builder
                .without_zero_copy_cap()
                .guard(crate::guard::GuardBox::new(AccumulatorGuard(frozen)))
                .submit_awaited(id)
        });
    if let Err(e) = result {
        executor.withdraw_send(id);
        driver.accumulators.put_back(conn_index, keep);
        driver.forward_zc_consumed[i] = 0;
        return Some(Err(e));
    }
    driver.forward_zc_held[i] = Some(keep);
    driver.forwards_recv_buf[i] = true;
    Some(Ok(SendCompletion::pending(conn_index, conn.generation, id)))
}
