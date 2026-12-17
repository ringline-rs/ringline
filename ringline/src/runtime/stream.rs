//! `ConnStream` — `futures-io` trait adapter for [`Connection`].
//!
//! Wraps a connection in the standard `AsyncRead + AsyncWrite + AsyncBufRead`
//! interface for ecosystem compatibility (codecs, tower, hyper, etc.).
//!
//! The callback-based [`Connection::with_data`] / [`Connection::with_bytes`] API
//! remains the zero-copy hot path for protocol implementations. `ConnStream`
//! is the streaming alternative when trait compatibility matters more than
//! minimising copies on the recv side.
//!
//! # Executor requirement
//!
//! All `poll_*` methods must be called from within the ringline executor
//! (connection task or standalone task). They access the thread-local driver
//! via [`with_state`] and will panic if called from an external runtime.
//!
//! # Errors and flush
//!
//! Reads: `poll_read` and `poll_fill_buf` deliver buffered bytes first. With
//! nothing buffered, a clean end of the stream (a peer FIN or close_notify,
//! or a local close) resolves `Ok(0)` or an empty slice. When the
//! connection recorded an error, the read resolves `Err` with it, once, and
//! later reads resolve `Ok(0)`. The recorded error is that of a receive
//! that failed (a reset, an I/O error, the accumulator cap, a TLS record
//! the engine could not process), of a send that failed and closed the
//! connection, or `ConnectionAborted` after `SendHalf::abort`, so a read
//! after a clean end can still return the error of a later failed send. A
//! stream polled after its connection has been torn down (its slot
//! released, and possibly reused) resolves the error its connection
//! recorded, once, unless a later connection on the same slot has recorded
//! an error, which replaces it; otherwise it resolves `Ok(0)`. It never
//! reads the error of the slot's new occupant.
//!
//! Writes: `poll_write` never returns `Pending`. It copies at most one send
//! pool slot (`send_copy_slot_size`) per call and returns the length copied.
//! When the pool is exhausted on io_uring, and in a
//! `--cfg ringline_uring_backend` build, it returns an `Err`; on mio outside
//! that build a plaintext connection's send queue is unbounded. A write after `poll_close` on an open connection fails
//! with `BrokenPipe` (`EPIPE`), on both backends, because `poll_close` calls
//! `shutdown_write`; writes made before it still go out ahead of the FIN.
//! `poll_flush` resolves when every send this stream has queued has
//! completed (the kernel took the bytes), and returns the error of the last
//! send if it failed.
//! `poll_close` shuts down the write half and does not wait for queued sends.
//!
//! # Waker note
//!
//! Wakeups are driven by the internal waiter-flag system (`recv_waiters`), which
//! is set inside `poll_read` before it returns `Poll::Pending`. `waker::pending`
//! keeps the `Context`'s waker if it is not the task's own. `poll_write`
//! keeps the returned `SendCompletion` for `poll_flush` and does not wait
//! for it.

use bytes::{Buf, Bytes};
use futures_io::{AsyncBufRead, AsyncRead, AsyncWrite};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use super::io::{Connection, SendCompletion, SendHalf, park_recv, with_state};
use super::waker::pending;

/// Wraps a [`Connection`] and implements [`AsyncRead`], [`AsyncWrite`], and
/// [`AsyncBufRead`].
///
/// Created via [`ConnStream::new`]. The write half is accessible via
/// [`send_half`](Self::send_half) for operations that have no trait equivalent.
///
/// # Copy profile
///
/// | Trait method | Copies (recv) | Mechanism |
/// |---|---|---|
/// | [`AsyncRead::poll_read`] | 1 | accumulator → caller buf |
/// | [`AsyncBufRead::poll_fill_buf`] | 0 | refcounted `Bytes` slice |
/// | [`AsyncWrite::poll_write`] | 1 | caller buf → send pool |
pub struct ConnStream {
    conn: Connection,
    write_closed: bool,
    /// Cached buffer detached from the accumulator for `AsyncBufRead`.
    /// Held until fully consumed, then dropped so new data flows from
    /// the accumulator on the next `poll_fill_buf`.
    fill_buf: Option<Bytes>,
    /// Completion of the most recent `poll_write`'s send. Sends on one
    /// connection complete in order, so it settling means every earlier
    /// write has settled; `poll_flush` waits on it.
    last_send: Option<SendCompletion>,
}

impl ConnStream {
    /// Wrap a [`Connection`] in a streaming adapter.
    pub fn new(conn: Connection) -> Self {
        ConnStream {
            conn,
            write_closed: false,
            fill_buf: None,
            last_send: None,
        }
    }

    /// The connection's write half.
    ///
    /// Useful for operations without a trait equivalent, such as
    /// [`SendHalf::peer_addr`] or [`SendHalf::close`]. The read half is not
    /// reachable here, because a read would pass bytes cached by
    /// `poll_fill_buf`.
    pub fn send_half(&mut self) -> &mut SendHalf {
        self.conn.send_half()
    }

    /// See [`Connection::eof_truncated`].
    pub fn eof_truncated(&self) -> bool {
        self.conn.eof_truncated()
    }

    /// See [`Connection::is_recv_direct`].
    pub fn is_recv_direct(&self) -> bool {
        self.conn.is_recv_direct()
    }

    /// Check whether the connection's recv side is closed.
    fn is_recv_closed(driver: &mut crate::backend::ActiveDriver, conn_index: u32) -> bool {
        driver
            .connections
            .get(conn_index)
            .map(|c| c.recv_finished())
            .unwrap_or(true)
    }
}

impl AsyncRead for ConnStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        // Drain any leftover from a prior poll_fill_buf call first.
        if let Some(ref mut cached) = self.fill_buf {
            if !cached.is_empty() {
                let n = cached.len().min(buf.len());
                buf[..n].copy_from_slice(&cached[..n]);
                cached.advance(n);
                if cached.is_empty() {
                    self.fill_buf = None;
                }
                return Poll::Ready(Ok(n));
            }
            self.fill_buf = None;
        }

        let ctx = self.conn.ctx();
        let (conn_index, generation) = (ctx.conn_index, ctx.generation);

        with_state(|driver, executor| {
            // Stale stream: the connection this stream was created for is
            // gone and the slot may belong to a new connection. Reading the
            // accumulator or registering waiters here would leak another
            // connection's bytes and hijack its recv wakeups. Report the
            // error this connection recorded, or EOF, as
            // WithDataResultFuture does after WithDataFuture's generation
            // check: the error slot is tagged with the generation and is
            // not cleared at teardown.
            if driver.connections.generation(conn_index) != generation {
                return Poll::Ready(
                    executor
                        .take_recv_error(conn_index, generation)
                        .map_or(Ok(0), Err),
                );
            }
            let data = driver.accumulators.data(conn_index);
            if !data.is_empty() {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                driver.accumulators.consume(conn_index, n);
                return Poll::Ready(Ok(n));
            }

            if Self::is_recv_closed(driver, conn_index) {
                return Poll::Ready(match executor.take_recv_error(conn_index, generation) {
                    Some(error) => Err(error),
                    None => Ok(0),
                });
            }

            park_recv(driver, executor, conn_index, None);
            pending(cx)
        })
    }
}

impl AsyncBufRead for ConnStream {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();

        // Return cached buffer if present and non-empty.
        if matches!(this.fill_buf.as_ref(), Some(b) if !b.is_empty()) {
            return Poll::Ready(Ok(this.fill_buf.as_ref().unwrap().as_ref()));
        }

        // Empty or absent — fetch from accumulator.
        this.fill_buf = None;
        let ctx = this.conn.ctx();
        let (conn_index, generation) = (ctx.conn_index, ctx.generation);

        // Try to detach the accumulator as a refcounted Bytes (O(1)).
        let frozen = with_state(|driver, executor| {
            // Stale stream (slot released or reused): the recorded error
            // or EOF; see poll_read.
            if driver.connections.generation(conn_index) != generation {
                return Ok(executor
                    .take_recv_error(conn_index, generation)
                    .map_or(Ok(None), Err));
            }
            let data = driver.accumulators.data(conn_index);
            if !data.is_empty() {
                return Ok(Ok(Some(driver.accumulators.take_frozen(conn_index))));
            }

            if Self::is_recv_closed(driver, conn_index) {
                return match executor.take_recv_error(conn_index, generation) {
                    Some(error) => Ok(Err(error)),
                    None => Ok(Ok(None)), // EOF
                };
            }

            park_recv(driver, executor, conn_index, None);
            Err(()) // Pending
        });

        match frozen {
            Err(()) => pending(cx),
            Ok(Err(error)) => Poll::Ready(Err(error)),
            Ok(Ok(None)) => {
                // EOF — return empty slice.
                Poll::Ready(Ok(&[]))
            }
            Ok(Ok(Some(bytes))) => {
                this.fill_buf = Some(bytes);
                Poll::Ready(Ok(this.fill_buf.as_ref().unwrap().as_ref()))
            }
        }
    }

    fn consume(mut self: Pin<&mut Self>, amt: usize) {
        if let Some(ref mut b) = self.fill_buf {
            let advance = amt.min(b.len());
            b.advance(advance);
            if b.is_empty() {
                self.fill_buf = None;
            }
        }
    }
}

impl AsyncWrite for ConnStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let ctx = self.conn.ctx();

        // Cap at the send pool's slot size so oversized writes become
        // partial writes (valid per the AsyncWrite contract).
        let max_len = with_state(|driver, _| driver.send_copy_pool.slot_size() as usize);
        let write_len = buf.len().min(max_len);

        // A write does not wait for its send; `poll_flush` does, through
        // the completion kept here.
        match ctx.send(&buf[..write_len]) {
            Ok(completion) => {
                self.last_send = Some(completion);
                Poll::Ready(Ok(write_len))
            }
            Err(e) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(completion) = self.last_send.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match Pin::new(completion).poll(cx) {
            Poll::Ready(result) => {
                self.last_send = None;
                Poll::Ready(result.map(|_| ()))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_close(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            self.write_closed = true;
            // Half-close: send TCP FIN so the peer sees EOF.
            // The full close happens when this stream drops or the connection
            // task returns.
            self.conn.shutdown_write();
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conn_stream_size() {
        // Connection (16 bytes) + bool + Option<Bytes> (32) +
        // Option<SendCompletion> (32), padded: 88 bytes on 64-bit targets.
        // One per connection, inside the task's future; `last_send` is not
        // boxed because a box would allocate on every `poll_write`.
        assert!(std::mem::size_of::<ConnStream>() <= 88);
    }
}
