//! The io_uring driver's side of `runtime/io.rs`: its `DriverIo` impl, and
//! the connection operations only this driver has in this form (the
//! zero-copy forward, the zero-copy scatter-gather send builder).

use std::io;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;

use super::driver::Driver;
use crate::driver_ops::{DriverIo, DriverOps as _};
use crate::error::ForwardError;
use crate::handler::ConnId;
use crate::runtime::CURRENT_TASK_ID;
use crate::runtime::Executor;
use crate::runtime::io::{
    AsyncSendBuilder, BatchAdmission, ConnCtx, SendCompletion, WithdrawUnlessDisarmed,
    WritableFuture, park_recv, send_ctx, total_part_len, try_with_state, with_state, worker_exited,
    writable_error,
};
use crate::runtime::waker::pending;

/// Zero-copy send guard over a detached slice of a connection's receive
/// accumulator.
///
/// `forward_recv_buf` uses this when the bytes it was handed are
/// accumulator-backed rather than a single kernel buffer. Holding the `Bytes`
/// keeps the allocation alive until the kernel posts the ZC notification (on
/// a Unix-domain connection, until the plain `sendmsg` completes), so the
/// message reaches the wire without being copied into a send-pool slot.
/// The memory is a plain heap allocation, not a registered region.
struct AccumulatorGuard(bytes::Bytes);

impl crate::guard::SendGuard for AccumulatorGuard {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    fn region(&self) -> crate::buffer::fixed::RegionId {
        crate::buffer::fixed::RegionId::UNREGISTERED
    }
}

impl ConnCtx {
    /// A forward from this connection to the sink connection that sends from
    /// this connection's accumulator. Refuses, resolving on the first poll: a
    /// forward already running from this connection (`EBUSY`), a stale source
    /// or sink, a sink the application closed, or a sink whose write half is
    /// shut down (`EPIPE`), and a TLS sink (`EPROTOTYPE`).
    pub(crate) fn forward_to<'a>(
        &self,
        sink_index: u32,
        sink_generation: u32,
        len: usize,
    ) -> ForwardFuture<'a> {
        let refusal = try_with_state(|driver, _| {
            let errno = io::Error::from_raw_os_error;
            let refusal = if driver.connections.generation(self.conn_index) != self.generation {
                Some(errno(libc::EPIPE))
            } else if driver
                .connections
                .get(self.conn_index)
                .is_some_and(|c| c.direct_forwarding)
            {
                Some(errno(libc::EBUSY))
            } else if driver.connections.generation(sink_index) != sink_generation
                || driver.send_queues[sink_index as usize].sends_ended()
            {
                // A stale sink, or one the application closed or whose task
                // returned (`ConnSendState::app_closed`, `task_returned`).
                Some(errno(libc::EPIPE))
            } else if let Some(e) = driver.connections.get(sink_index).and_then(|c| {
                driver.send_queues[sink_index as usize]
                    .write_shutdown_refusal(c.write, sink_generation)
            }) {
                // A shut sink: `EPIPE`, or the message of a split send that
                // stopped between pieces (`ConnSendState::write_shutdown_refusal`).
                Some(e)
            } else if driver.tls_table.as_ref().is_some_and(|t| t.has(sink_index)) {
                Some(errno(libc::EPROTOTYPE))
            } else {
                None
            };
            if refusal.is_none()
                && let Some(cs) = driver.connections.get_mut(self.conn_index)
            {
                cs.direct_forwarding = true;
                driver.forward_feeder[sink_index as usize] =
                    Some((self.conn_index, self.generation));
            }
            refusal
        })
        .unwrap_or_else(|| Some(io::Error::from_raw_os_error(libc::EPIPE)));
        let installed = refusal.is_none();
        ForwardFuture {
            conn_index: self.conn_index,
            generation: self.generation,
            refused: refusal,
            direct: installed.then_some(DirectForward {
                sink_index,
                sink_generation,
                len: len as u64,
                forwarded: 0,
                in_flight: None,
            }),
            _borrow: PhantomData,
            _not_send: PhantomData,
        }
    }
}

impl ConnCtx {
    /// See [`SendHalf::zero_copy_capped`](crate::SendHalf::zero_copy_capped).
    pub(crate) fn zero_copy_capped(&self) -> bool {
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

    /// See [`SendHalf::send_parts`](crate::SendHalf::send_parts).
    pub(crate) fn send_parts(&self) -> AsyncSendBuilder {
        AsyncSendBuilder {
            token: self.id(),
            _not_send: PhantomData,
        }
    }
}

impl AsyncSendBuilder {
    /// Build and submit the send by calling the provided closure with a
    /// `SendBuilder`, and return a [`SendCompletion`] that resolves with the
    /// total length of its parts once the send completes.
    ///
    /// The closure chains `.copy()` / `.guard()` calls and ends with
    /// `.submit()`. `submit` refuses a batch that carries no bytes with
    /// `InvalidInput`, and refuses with `Other` one that would take a
    /// send-pool slot while a bounded send waits on the connection. A `build`
    /// that submits nothing is refused with
    /// `InvalidInput`: a closure that returns `Ok` without a successful
    /// `submit`, including one that discards `submit`'s error, sent nothing.
    ///
    /// # Example
    /// ```no_run
    /// # async fn example(tx: &mut ringline::SendHalf) -> std::io::Result<()> {
    /// let sent = tx.send_parts().build(|b| {
    ///     b.copy(b"header").submit()
    /// })?;
    /// sent.await?;
    /// # Ok(())
    /// # }
    /// ```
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
    /// This avoids the lifetime constraints of the closure-based [`build()`](Self::build),
    /// allowing callers to mix copy and guard parts in a single SQE from borrowed data.
    ///
    /// All parts go into a single SQE. If the batch exceeds the internal
    /// iovec or guard limits, or on a plaintext connection its copy parts
    /// together exceed one send-pool slot, the entire batch is rejected with
    /// `Err` (`InvalidInput`; nothing is sent, guard parts are dropped): the
    /// call never consumes a prefix. Callers wanting larger batches should
    /// split them (ringline-redis flushes at 8 guards or 17 iovecs). A batch
    /// that is empty or carries no bytes is rejected with `InvalidInput`.
    /// A batch that needs a send slab entry is rejected with `Other` when the
    /// slab is full, or when the connection holds
    /// [`zero_copy_hold_cap`](crate::ConfigBuilder::zero_copy_hold_cap)
    /// entries while the slab is over half used. A batch that would take a
    /// send-pool slot (copy parts, any batch on TLS, or one below the
    /// connection's guard threshold — `send_zc_threshold`, or every size
    /// once the kernel reported copying one of the connection's zero-copy
    /// sends) is rejected with `Other` while a bounded send
    /// waits on the connection. Any batch, a guard-only one included, is
    /// rejected with `Other` while a bounded send on the connection is
    /// between two of its pieces.
    ///
    /// Awaiting the future parks the task until the kernel signals the send,
    /// which returns control to the event loop so completions are reaped and
    /// send-pool slots recycled. Awaiting [`yield_now`](crate::yield_now) is not a substitute:
    /// the task resumes without waiting for the send to complete.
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
            // `submit` runs the guards' code: `SendGuard::as_bytes`,
            // `SendGuard::region`, and each guard's `Drop` when the batch is
            // refused.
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

/// Future returned by [`RecvHalf::forward_to_conn`](crate::RecvHalf::forward_to_conn). Borrows the source and sink
/// halves for its lifetime.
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
    /// Set when the forward could not be installed at all — a forward already
    /// running (`EBUSY`), a stale source or sink slot (`EPIPE`), or a TLS sink
    /// (`EPROTOTYPE`), or a shut sink (`EPIPE`, or the message of a split send that
    /// stopped between pieces). Reported on the first poll; nothing was mutated.
    refused: Option<io::Error>,
    /// The running forward; `None` once it resolved or if it was refused.
    direct: Option<DirectForward>,
    /// Ties the future to the source and sink the caller borrowed.
    _borrow: PhantomData<&'a ()>,
    /// Makes the type `!Send`: a poll on another worker would index that
    /// worker's table.
    _not_send: PhantomData<*const ()>,
}

/// State of a [`ForwardFuture`] that sends from its source's accumulator.
///
/// Each step takes the bytes the accumulator holds, up to what is left of
/// `len`, and sends them on the sink through its send queue under a guard:
/// zero-copy at or above the sink's guard threshold (`guard_zc_threshold`),
/// copied into a pool slot below it. One send is in flight at a time. While
/// it is, the source receives into an empty accumulator, so at most one more
/// chunk is buffered and the source's TCP window closes when the sink falls
/// behind.
struct DirectForward {
    sink_index: u32,
    sink_generation: u32,
    len: u64,
    forwarded: u64,
    /// The send in flight and the chunk it carries.
    in_flight: Option<(SendCompletion, Bytes)>,
}

/// Mark the direct forward from `source` into `sink_index` ended, so
/// another may start.
fn end_direct_forward(source: u32, generation: u32, sink_index: u32) {
    let _ = try_with_state(|driver, _| {
        if let Some(cs) = driver.connections.get_mut(source)
            && cs.generation == generation
        {
            cs.direct_forwarding = false;
        }
        let feeder = &mut driver.forward_feeder[sink_index as usize];
        if *feeder == Some((source, generation)) {
            *feeder = None;
        }
    });
}

/// One step of a direct forward, decided under the driver borrow.
enum DirectStep {
    /// The source closed or finished receiving: resolve with the count, or
    /// with the receive error the source recorded (`Executor::recv_errors`),
    /// which a FIN does not record.
    Done(Option<io::Error>),
    /// Nothing buffered; a receive is armed.
    Park,
    /// A chunk went to the sink.
    Sent(SendCompletion, Bytes),
    Fail(io::Error),
}

impl DirectForward {
    fn poll(
        &mut self,
        source: u32,
        generation: u32,
        cx: &mut Context<'_>,
    ) -> Poll<Result<usize, ForwardError>> {
        loop {
            if let Some((send, chunk)) = self.in_flight.as_mut() {
                match Pin::new(send).poll(cx) {
                    Poll::Pending => {
                        // Receive the next chunk while this one is sent.
                        with_state(|driver, executor| {
                            if driver
                                .connections
                                .get(source)
                                .is_some_and(|c| c.generation == generation && !c.recv_finished())
                                && driver.accumulators.is_empty(source)
                            {
                                park_recv(driver, executor, source, None);
                            }
                        });
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => {
                        let sink_gone = with_state(|driver, _| {
                            driver.connections.generation(self.sink_index) != self.sink_generation
                        });
                        self.in_flight = None;
                        let e = if sink_gone {
                            io::Error::from_raw_os_error(libc::EPIPE)
                        } else {
                            e
                        };
                        return Poll::Ready(Err(ForwardError::new(self.forwarded as usize, e)));
                    }
                    Poll::Ready(Ok(_)) => {
                        let chunk = chunk.clone();
                        self.forwarded += chunk.len() as u64;
                        self.in_flight = None;
                        // The next direct receive reuses the chunk's
                        // allocation if the guard has released it by then.
                        with_state(|driver, _| {
                            if driver.connections.generation(source) == generation
                                && driver.is_recv_direct(source)
                            {
                                driver.accumulators.keep_spent(source, chunk);
                            }
                        });
                    }
                }
            }
            if self.forwarded >= self.len {
                return Poll::Ready(Ok(self.forwarded as usize));
            }
            let step = with_state(|driver, executor| {
                match driver.connections.get(source) {
                    Some(c) if c.generation == generation => {}
                    _ => return DirectStep::Done(executor.take_recv_error(source, generation)),
                }
                // A sink gone, closed by the application, or whose task
                // returned, takes nothing more (`ConnSendState::sends_ended`).
                // The forward holds the sink's `&mut SendHalf`, so nothing
                // can `close()` it while this is polled, but the sink's
                // connection task can return, and the forward would then
                // hold the close open as a looping writer does. As the
                // portable driver's `forward_refusal`.
                if driver.connections.generation(self.sink_index) != self.sink_generation
                    || driver.send_queues[self.sink_index as usize].sends_ended()
                {
                    return DirectStep::Fail(io::Error::from_raw_os_error(libc::EPIPE));
                }
                // A sink whose write half shut (a failed send or receive, or
                // its task's `shutdown_write`) takes nothing more. After a
                // failure, and when the sink closes, a forward parked on its
                // source is woken (`shut_write_after_failure`,
                // `handle_close`).
                if let Some(e) = driver.connections.get(self.sink_index).and_then(|c| {
                    driver.send_queues[self.sink_index as usize]
                        .write_shutdown_refusal(c.write, self.sink_generation)
                }) {
                    return DirectStep::Fail(e);
                }
                if driver.accumulators.is_empty(source) {
                    if driver
                        .connections
                        .get(source)
                        .is_none_or(|c| c.recv_finished())
                    {
                        return DirectStep::Done(executor.take_recv_error(source, generation));
                    }
                    park_recv(driver, executor, source, None);
                    return DirectStep::Park;
                }
                let frozen = driver.accumulators.take_frozen(source);
                let take = (frozen.len() as u64).min(self.len - self.forwarded) as usize;
                let chunk = frozen.slice(..take);
                if take < frozen.len() {
                    driver.accumulators.put_back(source, frozen.slice(take..));
                }
                driver.accumulators.note_consumed(source, take);
                let id = executor.register_send(self.sink_index);
                let token = ConnId::new(self.sink_index, self.sink_generation);
                let submitted = {
                    let mut ctx = send_ctx(driver, executor, self.sink_index);
                    // At `zero_copy_hold_cap` a guarded send is refused, so the
                    // chunk is copied into the send pool instead.
                    if ctx.zero_copy_over_cap(token) {
                        ctx.send_awaited(token, &chunk, id)
                    } else {
                        ctx.send_parts(token).and_then(|builder| {
                            builder
                                .guard(crate::guard::GuardBox::new(AccumulatorGuard(chunk.clone())))
                                .submit_awaited(id)
                        })
                    }
                };
                match submitted {
                    Ok(()) => DirectStep::Sent(
                        SendCompletion::pending(self.sink_index, self.sink_generation, id),
                        chunk,
                    ),
                    Err(e) => {
                        // Nothing was sent: the chunk goes back in front of
                        // whatever the accumulator still holds.
                        executor.withdraw_send(id);
                        driver.accumulators.prepend(source, &chunk);
                        DirectStep::Fail(e)
                    }
                }
            });
            match step {
                DirectStep::Done(None) => return Poll::Ready(Ok(self.forwarded as usize)),
                DirectStep::Done(Some(e)) => {
                    return Poll::Ready(Err(ForwardError::new(self.forwarded as usize, e)));
                }
                DirectStep::Park => return pending(cx),
                DirectStep::Fail(e) => {
                    return Poll::Ready(Err(ForwardError::new(self.forwarded as usize, e)));
                }
                DirectStep::Sent(send, chunk) => self.in_flight = Some((send, chunk)),
            }
        }
    }
}

impl Drop for ForwardFuture<'_> {
    /// A chunk already submitted to the sink goes out; the rest stays
    /// buffered on the source.
    fn drop(&mut self) {
        if let Some(direct) = self.direct.as_ref() {
            end_direct_forward(self.conn_index, self.generation, direct.sink_index);
        }
    }
}

impl Future for ForwardFuture<'_> {
    type Output = Result<usize, ForwardError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let me = self.get_mut();
        let Some(direct) = me.direct.as_mut() else {
            // Refused at the call, or polled again after resolving.
            let e = me
                .refused
                .take()
                .unwrap_or_else(|| io::Error::from_raw_os_error(libc::EPIPE));
            return Poll::Ready(Err(ForwardError::new(0, e)));
        };
        let poll = direct.poll(me.conn_index, me.generation, cx);
        if poll.is_ready() {
            let sink_index = direct.sink_index;
            me.direct = None;
            end_direct_forward(me.conn_index, me.generation, sink_index);
        }
        poll
    }
}

impl DriverIo for Driver {
    const ZERO_COPY_FORWARD: bool = true;

    #[inline]
    fn is_recv_direct(&self, conn_index: u32) -> bool {
        self.connections
            .get(conn_index)
            .is_some_and(|cs| cs.recv_direct)
    }

    #[inline]
    fn mark_recv_direct(&mut self, conn_index: u32) {
        if let Some(cs) = self.connections.get_mut(conn_index) {
            cs.recv_direct = true;
        }
    }

    #[inline]
    fn arm_reader(&mut self, executor: &mut Executor, conn_index: u32, need: Option<usize>) {
        let driver = self;
        if driver.defer_recv_arm
            && let Some(cs) = driver.connections.get(conn_index)
            && cs.recv_direct
        {
            let generation = cs.generation;
            driver
                .deferred_recv_arms
                .push((conn_index, generation, need));
            return;
        }
        if driver.arm_direct_recv_or_close(conn_index, need) {
            // The connection closed instead. Record why for the reader, then
            // poll again to resolve the read.
            for (index, generation, err) in driver.take_recv_aborts() {
                executor.fail_recv(index, generation, err);
            }
            executor.wake_recv(conn_index);
        }
    }

    /// Read it unconditionally after every closure call, including the ones
    /// that report consuming nothing, or a stale count would shorten a later
    /// consume: the forward already removed the bytes, so the delivery path
    /// advances by what the closure reported consuming minus this.
    #[inline]
    fn take_forward_zc_consumed(&mut self, conn_index: u32) -> usize {
        let forwarded = std::mem::replace(&mut self.forward_zc_consumed[conn_index as usize], 0);
        if forwarded != 0 {
            // The closure has returned, so nothing borrows the forwarded bytes.
            self.forward_zc_held[conn_index as usize] = None;
        }
        forwarded as usize
    }

    #[inline]
    fn forward_recv_buf_zero_copy(
        &mut self,
        executor: &mut Executor,
        conn: ConnId,
        data: &[u8],
    ) -> Option<io::Result<SendCompletion>> {
        let driver = self;
        let conn_index = conn.index;
        // Once the Close is submitted, the copy path's `send` refuses
        // without committing anything; the zero-copy branch would queue
        // a send that is never driven.
        let closing = driver.send_queues[conn_index as usize].close_submitted;

        // The bytes are in the accumulator. Copying the whole message into
        // a send-pool slot is what made ringline lose to its own mio
        // fallback at 16 KiB (#397) — 93.9% of forwards took this path,
        // averaging 15 KB copied per operation. Detach the accumulator
        // instead (O(1) freeze) and send it under a guard, so the message
        // reaches the wire uncopied.
        //
        // Only when the forward covers the whole accumulator: then the
        // detach is a single `take_frozen` with no remainder to put back,
        // and "forwarded" and "consumed" cannot disagree about which bytes
        // went out. Anything else keeps the copy path.
        //
        // And only inside this connection's reader closure, whose
        // delivery path reads `forward_zc_consumed` when it returns. A
        // slice kept from a `with_bytes` callback can have the range
        // `put_back` gave the accumulator, so it matches the check below
        // after the callback has returned; detaching then would leave a
        // count that makes the next read consume less than its closure
        // reports, so the read after it delivers those bytes again.
        if !closing && crate::runtime::io::in_reader_callback(conn_index) {
            let whole = {
                let acc = driver.accumulators.data(conn_index);
                !acc.is_empty()
                    && acc.len() == data.len()
                    && std::ptr::eq(acc.as_ptr(), data.as_ptr())
            };
            if whole {
                let frozen = driver.accumulators.take_frozen(conn_index);
                debug_assert_eq!(frozen.len(), data.len());
                // The delivery future must not also advance past these
                // bytes — they are no longer in the accumulator.
                driver.forward_zc_consumed[conn_index as usize] = frozen.len() as u32;
                let token = conn;
                // A refused send drops the guard; this handle puts the
                // bytes back, so nothing is committed on `Err`. After a
                // send that copied and dropped the guard, it is what
                // keeps `data` allocated while the caller's closure runs.
                let keep = frozen.clone();
                // `guard()` honours the connection's guard threshold
                // (`guard_zc_threshold`), so a forward below it folds into a
                // copy. The id settles when the guarded (or folded) send
                // completes.
                let id = executor.register_send(conn_index);
                let result = send_ctx(driver, executor, conn_index)
                    .send_parts(token)
                    .and_then(|builder| {
                        builder
                            .without_zero_copy_cap()
                            .guard(crate::guard::GuardBox::new(AccumulatorGuard(frozen)))
                            .submit_awaited(id)
                    });
                if let Err(e) = result {
                    executor.withdraw_send(id);
                    driver.accumulators.put_back(conn_index, keep);
                    driver.forward_zc_consumed[conn_index as usize] = 0;
                    return Some(Err(e));
                }
                driver.forward_zc_held[conn_index as usize] = Some(keep);
                driver.forwards_recv_buf[conn_index as usize] = true;
                return Some(Ok(SendCompletion::pending(conn_index, conn.generation, id)));
            }
        }
        None
    }

    #[inline]
    fn close_graceful(&mut self, conn_index: u32) {
        Driver::close_connection_graceful(self, conn_index);
    }

    #[inline]
    fn sync_sealed_output(&mut self, executor: &mut Executor) {
        Driver::sync_sealed(self, executor);
    }

    #[inline]
    fn sealed_output_waiting(&self, conn_index: u32) -> bool {
        Driver::sealed_waiting(self, conn_index)
    }

    #[inline]
    fn close_notify_queued(&self, conn_index: u32) -> bool {
        self.tls_table
            .as_ref()
            .is_some_and(|t| t.close_notify_sent(conn_index))
    }

    fn recorded_conn_error(&self, conn_index: u32, generation: u32) -> Option<io::Error> {
        let conn = self.connections.get(conn_index)?;
        if conn.generation != generation {
            return None;
        }
        if conn.hangup_error != 0 {
            return Some(io::Error::from_raw_os_error(conn.hangup_error));
        }
        if conn.abort_draining
            && let Some(Some(drain)) = self.abort_drains.get(conn_index as usize)
        {
            let e = &drain.err;
            return Some(match e.raw_os_error() {
                Some(code) => io::Error::from_raw_os_error(code),
                None => io::Error::new(e.kind(), e.to_string()),
            });
        }
        None
    }

    #[inline]
    fn register_writable(&mut self, conn_index: u32, task: u32, blocked: bool) {
        let state = &mut self.send_queues[conn_index as usize];
        state.writable_task = Some(task);
        state.writable_blocked = blocked;
    }

    #[inline]
    fn clear_writable(&mut self, conn_index: u32, task: Option<u32>) {
        let state = &mut self.send_queues[conn_index as usize];
        if task.is_some() && state.writable_task == task {
            state.writable_task = None;
            state.writable_blocked = false;
        }
        if matches!(state.writable_event, Some((owner, _)) if Some(owner) == task) {
            state.writable_event = None;
        }
    }

    fn poll_writable(
        &mut self,
        executor: &mut Executor,
        fut: &mut WritableFuture,
        task: u32,
        cx: &Context<'_>,
    ) -> Poll<io::Result<()>> {
        use crate::handler::{SendPoll, WritableEvent};
        let driver = self;
        let ci = fut.conn_index as usize;
        let state = &mut driver.send_queues[ci];
        let ours = matches!(state.writable_event, Some((owner, _)) if Some(owner) == fut.task);
        let event = if ours {
            state.writable_event.take().map(|(_, event)| event)
        } else {
            None
        };
        // An error, a hangup or a cancel ends the wait, whatever is
        // queued.
        if let Some(WritableEvent::Failed(errno)) = event {
            let e = writable_error(driver, executor, fut.conn_index, fut.generation, errno);
            fut.stop_waiting(driver);
            return Poll::Ready(Err(e));
        }
        // A send was resubmitted on the `POLLOUT` and may take the
        // room: look again, from the check below, once it has left
        // the kernel (`rechecking`).
        if event == Some(WritableEvent::Recheck) {
            fut.armed = false;
            fut.rechecking = true;
        }
        // Bytes queued behind a send in the kernel, a send waiting
        // for room, or its resubmit parked on a retry list go first:
        // until they are in the kernel the connection is not
        // writable. After a `Recheck`, so does the send in the
        // kernel. The completion or push that leaves none wakes the
        // task. A `POLLOUT` meanwhile is no use.
        let state = &driver.send_queues[ci];
        if !state.queue.is_empty()
            || state.waiting_send.is_some()
            || state.resubmit_queued
            || (fut.rechecking && state.in_flight)
        {
            fut.armed = false;
            fut.register(driver, task, true);
            return pending(cx);
        }
        if fut.armed {
            if event == Some(WritableEvent::Room) {
                fut.stop_waiting(driver);
                return Poll::Ready(Ok(()));
            }
            fut.register(driver, task, false);
            return pending(cx);
        }
        // Start the wait on the socket. An event taken above came
        // before it and does not count.
        let poll = driver.send_queues[ci].send_poll;
        match poll {
            SendPoll::None => driver.arm_send_poll(fut.conn_index, false),
            // A poll is armed, or queued for retry: its completion
            // ends this wait too.
            SendPoll::Pending | SendPoll::OneShot => {}
            // It reports only changes: ask the socket now.
            SendPoll::Multi => driver.arm_send_probe(fut.conn_index),
        }
        fut.armed = true;
        fut.rechecking = false;
        fut.register(driver, task, false);
        pending(cx)
    }

    fn poll_sock_opt(
        &mut self,
        conn_index: u32,
        _generation: u32,
        req: crate::driver_ops::SockOptReq,
        submitted: &mut bool,
        task: u32,
        cx: &Context<'_>,
    ) -> Poll<io::Result<u64>> {
        let driver = self;
        let state = &mut driver.send_queues[conn_index as usize];
        if *submitted {
            if let Some(read) = state.sockopt_result.take() {
                *submitted = false;
                // A later install, one a dropped future left in flight,
                // finds nothing requested and only closes its fd.
                state.sockopt_req = None;
                return Poll::Ready(read.map_err(io::Error::from_raw_os_error));
            }
            state.sockopt_task = Some(task);
            return pending(cx);
        }
        state.sockopt_result = None;
        state.sockopt_req = Some(req);
        driver.submit_sockopt_install(conn_index);
        *submitted = true;
        driver.send_queues[conn_index as usize].sockopt_task = Some(task);
        pending(cx)
    }

    #[inline]
    fn sock_opt_refused(&mut self, conn_index: u32, generation: u32, submitted: &mut bool) {
        if std::mem::take(submitted) && self.connections.generation(conn_index) == generation {
            self.send_queues[conn_index as usize].sockopt_task = None;
            self.send_queues[conn_index as usize].sockopt_req = None;
        }
    }

    fn sock_opt_dropped(&mut self, conn_index: u32, generation: u32) {
        let driver = self;
        if driver.connections.generation(conn_index) == generation {
            let state = &mut driver.send_queues[conn_index as usize];
            state.sockopt_task = None;
            state.sockopt_req = None;
            state.sockopt_result = None;
            // An install still queued for a full SQ would otherwise
            // be submitted for the next future on the connection.
            driver
                .pending_sockopt_installs
                .retain(|&entry| entry != (conn_index, generation));
        }
    }

    #[inline]
    fn udp_send(
        &mut self,
        udp_index: u32,
        peer: SocketAddr,
        data: &[u8],
        segment_size: Option<u16>,
    ) -> Result<(), crate::error::UdpSendError> {
        self.udp_send_to(udp_index, peer, data, segment_size)
    }

    fn udp_take_error(&mut self, udp_index: u32) -> io::Result<Option<io::Error>> {
        if udp_index as usize >= self.udp_sockets.len() {
            return Err(io::Error::other("invalid UDP socket index"));
        }
        Ok(self.take_udp_send_error(udp_index))
    }

    #[inline]
    fn release_udp_buf(&mut self, udp_index: u32, bid: u16) {
        self.udp_pending_replenish.push((udp_index, bid));
    }

    fn poll_udp_send_ready(
        &mut self,
        executor: &mut Executor,
        udp_index: u32,
        _yielded: &mut bool,
        cx: &Context<'_>,
    ) -> Poll<()> {
        let driver = self;
        let idx = udp_index as usize;
        // `send_to` needs a socket send slot and a copy-pool slot; either
        // missing returns `PoolExhausted`. A copy-pool release wakes the
        // waiter (`wake_capacity_if_released`).
        if idx < driver.udp_sockets.len()
            && !driver.udp_sockets[idx].send_freelist.is_empty()
            && driver.send_copy_pool.free_count() > 0
        {
            return Poll::Ready(());
        }
        // `&mut self` allows one live future on this half. A dropped future
        // leaves its task id here, so an overwrite is correct.
        let task_id = CURRENT_TASK_ID.with(|c| c.get());
        if idx < executor.udp_send_ready_waiters.len() {
            executor.udp_send_ready_waiters[idx] = Some(task_id);
        }
        pending(cx)
    }
}
