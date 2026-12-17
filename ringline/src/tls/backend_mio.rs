//! mio-facing TLS entry points, dispatching by engine.
//!
//! The mio backend sends ciphertext from `Vec<u8>` buffers: the driver queues
//! each on the connection's send queue, and a `Send` or `SendV` operation
//! writes it (there is no send-pool slot lifecycle to respect). Both engines
//! therefore produce plain byte vectors here; only the engine that fills them
//! differs.
//!
//! Each function dispatches on the record layer compiled in, so
//! `backend/portable/{event_loop,driver,ctx}.rs` call one function for either
//! engine. This driver's halves of the
//! buffered engine live in the child module `buffered_engine` under
//! `*_buffered` names; the engine itself is [`super::buffered`].
//!
//! **Never drive the state machine to "flush" leftovers after encrypting or
//! queueing an alert.** rustls' `write_fragments` drains `sendable_tls` into
//! the *front* of the destination buffer ahead of the fragments it is about to
//! encrypt, and `check_required_size` reserves that space (verified against
//! ringline-tls 0.1.1's `CommonState`). Anything already queued — a TLS 1.3
//! `key_update`, most notably — therefore rides out inside the destination,
//! correctly ordered. Driving afterwards and queueing that output as a
//! separate send puts it *after* those records on the wire, and the peer fails
//! with `bad_record_mac`. See `docs/tls-unbuffered-design.md`.

use std::io;

use crate::accumulator::AccumulatorTable;

use super::{TlsConn, TlsRecvResult, TlsTable};

mod buffered_engine;

#[cfg(not(feature = "tls-buffered"))]
use super::unbuffered;

/// Feed the `received` bytes a receive from [`super::tls_recv_arm`] wrote to
/// the TLS connection: decrypted plaintext goes to the accumulator, and TLS
/// output (handshake responses, alerts) is appended to `out`, in order, for
/// the caller to queue as sends. `buf` is the receive target's `buf`. The
/// output is appended whatever the outcome: an alert generated on the way
/// to a fatal error still has to reach the peer.
///
/// # Safety
///
/// The receive must come from [`super::tls_recv_arm`] for this connection,
/// and the `received` bytes at the target's `ptr` must have been written,
/// within its `len`.
pub unsafe fn feed_tls_received_mio(
    tls_table: &mut TlsTable,
    accumulators: &mut AccumulatorTable,
    out: &mut Vec<Vec<u8>>,
    conn_index: u32,
    buf: Option<Vec<u8>>,
    received: usize,
) -> TlsRecvResult {
    #[cfg(not(feature = "tls-buffered"))]
    {
        debug_assert!(buf.is_none());
        let (conn_slot, write_buf) = borrow_conn_and_buf(tls_table, conn_index);
        let Some(tls_conn) = conn_slot.as_mut() else {
            return TlsRecvResult::Closed;
        };
        let Some(conn) = tls_conn.conn.as_unbuffered_mut() else {
            return TlsRecvResult::Closed;
        };
        // SAFETY: forwarded to the caller.
        unsafe { conn.recv_done(received) };
        write_buf.clear();
        let outcome = unbuffered::drive(tls_conn, Some(accumulators), write_buf, conn_index);
        if !write_buf.is_empty() {
            out.push(std::mem::take(write_buf));
        }
        match outcome {
            unbuffered::DriveOutcome::Ok => TlsRecvResult::Ok,
            unbuffered::DriveOutcome::HandshakeJustCompleted => {
                TlsRecvResult::HandshakeJustCompleted {
                    peer_closed: tls_conn.peer_sent_close_notify,
                }
            }
            unbuffered::DriveOutcome::Closed => TlsRecvResult::Closed,
            unbuffered::DriveOutcome::Error(e) => {
                TlsRecvResult::Error(super::record_layer_error(e))
            }
            unbuffered::DriveOutcome::Overflow => {
                TlsRecvResult::Error(crate::accumulator::recv_cap_exceeded())
            }
        }
    }
    #[cfg(feature = "tls-buffered")]
    {
        let Some(mut buf) = buf else {
            return TlsRecvResult::Closed;
        };
        // SAFETY: forwarded to the caller; `tls_recv_arm` hands out an
        // empty buffer, so the received bytes start at 0.
        unsafe { buf.set_len(received) };
        let result = buffered_engine::feed_tls_recv_mio_buffered(
            tls_table,
            accumulators,
            out,
            conn_index,
            &buf,
        );
        buf.clear();
        tls_table.recv_buffers.push(buf);
        result
    }
}

/// Append pending TLS output to `out`, for the caller to queue as a send.
/// Used on the client path to send the ClientHello once the TCP connect
/// completes.
pub fn flush_tls_output_mio_queued(
    tls_table: &mut TlsTable,
    out: &mut Vec<Vec<u8>>,
    conn_index: u32,
) {
    #[cfg(not(feature = "tls-buffered"))]
    {
        let (conn_slot, write_buf) = borrow_conn_and_buf(tls_table, conn_index);
        let Some(tls_conn) = conn_slot.as_mut() else {
            return;
        };
        write_buf.clear();
        // No ciphertext to add: driving an idle machine is what emits the
        // ClientHello (`EncodeTlsData` with an empty incoming buffer). `feed`
        // treats an empty slice as a deliberate flush for exactly this.
        let _ = unbuffered::feed(tls_conn, None, write_buf, &[], conn_index);
        if !write_buf.is_empty() {
            out.push(std::mem::take(write_buf));
        }
    }
    #[cfg(feature = "tls-buffered")]
    buffered_engine::flush_tls_output_mio_queued_buffered(tls_table, out, conn_index)
}

/// The connection's close_notify, encrypted behind any record rustls had
/// queued before the close, for the caller to queue as the connection's last
/// send. `None` when there is nothing to send.
///
/// Generating the alert is engine-specific. The buffered engine queues it
/// with `send_close_notify` and drains rustls' output; the unbuffered engine
/// has no such call (`CommonState::send_close_notify` is not reachable
/// through `UnbufferedConnectionCommon`), so the alert is encrypted via
/// `WriteTraffic::queue_close_notify`. A connection that never reached
/// traffic state and has nothing queued returns `None`, which is not an
/// error.
pub fn close_notify_mio(tls_table: &mut TlsTable, conn_index: u32) -> Option<Vec<u8>> {
    #[cfg(not(feature = "tls-buffered"))]
    {
        let (conn_slot, write_buf) = borrow_conn_and_buf(tls_table, conn_index);
        let tls_conn = conn_slot.as_mut()?;
        write_buf.clear();
        if unbuffered::queue_close_notify(tls_conn, write_buf).is_err() || write_buf.is_empty() {
            return None;
        }
        Some(std::mem::take(write_buf))
    }
    #[cfg(feature = "tls-buffered")]
    buffered_engine::close_notify_mio_buffered(tls_table, conn_index)
}

/// Encrypt application data for the connection's send queue.
pub fn encrypt_for_send_mio(
    tls_table: &mut TlsTable,
    conn_index: u32,
    plaintext: &[u8],
) -> io::Result<Vec<u8>> {
    #[cfg(not(feature = "tls-buffered"))]
    {
        let (conn_slot, _) = borrow_conn_and_buf(tls_table, conn_index);
        let tls_conn = conn_slot.as_mut().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "no TLS state for connection")
        })?;
        let mut out = Vec::new();
        unbuffered::encrypt_to_vec(tls_conn, plaintext, &mut out)?;
        Ok(out)
    }
    #[cfg(feature = "tls-buffered")]
    buffered_engine::encrypt_for_send_mio_buffered(tls_table, conn_index, plaintext)
}

/// Borrow a connection slot and the shared write_buf from a TlsTable simultaneously.
/// This is the borrow-splitting helper: `conns[i]` and `write_buf` are disjoint fields.
fn borrow_conn_and_buf(
    table: &mut TlsTable,
    conn_index: u32,
) -> (&mut Option<TlsConn>, &mut Vec<u8>) {
    (&mut table.conns[conn_index as usize], &mut table.write_buf)
}

impl TlsTable {
    /// Whether this side's close_notify has been generated on a connection.
    pub(crate) fn close_notify_sent(&self, conn_index: u32) -> bool {
        self.conns[conn_index as usize]
            .as_ref()
            .is_some_and(|c| c.close_notify_sent)
    }
}
