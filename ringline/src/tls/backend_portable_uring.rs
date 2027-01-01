//! Portable-driver TLS entry points on `UringBackend` (`uring_engine_only`),
//! dispatching by record-layer engine.
//!
//! Ciphertext lands in [`SendCopyPool`] slots whose lifetime the portable
//! driver's send queue and completion handlers own, mirroring
//! `tls::backend_uring` without constructing io_uring driver `Sqe`s. Each
//! function that produces ciphertext appends [`PoolChunk`]s to a vector the
//! caller passes in (for an application-data send, the driver's kept
//! `tls_send_chunks`) or places it in a [`TlsOutput`]. The portable driver
//! queues the chunks as `PendingSend::pool_slot` entries and coalesces
//! consecutive TLS ciphertext runs into `Op::SendZc` / `Op::SendV`.
//!
//! **Never drive the state machine to "flush" leftovers after encrypting or
//! queueing an alert.** rustls' `write_fragments` drains `sendable_tls` into
//! the *front* of the destination buffer ahead of the fragments it is about to
//! encrypt, and `check_required_size` reserves that space. Driving afterwards
//! and queueing that output as a separate send puts it *after* those records
//! on the wire, and the peer fails with `bad_record_mac`.

use std::io;

use crate::accumulator::AccumulatorTable;
use crate::buffer::send_copy::{SendCopyPool, SlotOwner, SlotReservation};

#[cfg(not(feature = "tls-buffered"))]
use super::unbuffered;
use super::{TlsRecvResult, TlsTable};

mod buffered_engine;

/// One filled `SendCopyPool` slot carrying sealed TLS ciphertext.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PoolChunk {
    pub(crate) slot: u16,
    pub(crate) ptr: *const u8,
    pub(crate) len: u32,
}

/// Copy `ciphertext` into pool slots and append the resulting chunks to `out`.
///
/// **All-or-nothing.** The slots the whole blob needs are reserved before the
/// first byte is copied; if the pool cannot cover them, nothing is taken or
/// appended and this returns `false`. Chunks appended to `out` by earlier calls
/// are untouched. An empty `ciphertext` appends nothing and succeeds.
pub(super) fn ciphertext_to_chunks(
    pool: &mut SendCopyPool,
    conn_index: u32,
    generation: u32,
    ciphertext: &[u8],
    out: &mut Vec<PoolChunk>,
) -> bool {
    let slot_size = pool.slot_size() as usize;
    let owner = SlotOwner::conn(conn_index, generation);
    let Ok(mut permit) = pool.reserve_slots(owner, ciphertext.len().div_ceil(slot_size)) else {
        return false;
    };
    for chunk in ciphertext.chunks(slot_size) {
        let (slot, ptr, len) = pool.copy_in_reserved(&mut permit, chunk);
        out.push(PoolChunk { slot, ptr, len });
    }
    pool.release_reservation(permit);
    true
}

/// Where TLS output produced outside an application send goes: the receive
/// path's handshake flights, session tickets and alerts, and the client's first
/// flight. Output is queued as pool chunks while the pool takes it and nothing
/// before it waits. From the first output the pool has no slots for, and from
/// the start when the connection already has sealed output waiting (`hold`),
/// every byte is appended to `held` instead, in order, for the connection's
/// sealed ticket.
pub(crate) struct TlsOutput<'a> {
    /// Pool chunks for the connection's send queue.
    pub(crate) chunks: &'a mut Vec<PoolChunk>,
    /// Bytes for the connection's sealed ticket.
    pub(crate) held: &'a mut Vec<u8>,
    /// The connection already has sealed output waiting.
    pub(crate) hold: bool,
}

impl TlsOutput<'_> {
    /// Whether output goes to `held`.
    pub(super) fn holding(&self) -> bool {
        self.hold || !self.held.is_empty()
    }

    /// Queue `bytes` as pool chunks, all or nothing, or append them to `held`.
    pub(super) fn place(
        &mut self,
        pool: &mut SendCopyPool,
        conn_index: u32,
        generation: u32,
        bytes: &[u8],
    ) {
        if bytes.is_empty() {
            return;
        }
        if self.holding() || !ciphertext_to_chunks(pool, conn_index, generation, bytes, self.chunks)
        {
            self.held.extend_from_slice(bytes);
        }
    }
}

/// Map an unbuffered drive's outcome to the backend result, after placing its
/// output.
#[cfg(not(feature = "tls-buffered"))]
fn finish_unbuffered_feed(
    peer_sent_close_notify: bool,
    outcome: unbuffered::DriveOutcome,
    send_copy_pool: &mut SendCopyPool,
    conn_index: u32,
    generation: u32,
    scratch: &[u8],
    out: &mut TlsOutput<'_>,
) -> TlsRecvResult {
    out.place(send_copy_pool, conn_index, generation, scratch);
    match outcome {
        unbuffered::DriveOutcome::Ok => TlsRecvResult::Ok,
        unbuffered::DriveOutcome::HandshakeJustCompleted => TlsRecvResult::HandshakeJustCompleted {
            peer_closed: peer_sent_close_notify,
        },
        unbuffered::DriveOutcome::Closed => TlsRecvResult::Closed,
        unbuffered::DriveOutcome::Error(e) => TlsRecvResult::Error(super::record_layer_error(e)),
        unbuffered::DriveOutcome::Overflow => {
            TlsRecvResult::Error(crate::accumulator::recv_cap_exceeded())
        }
    }
}

/// Feed the `received` bytes a receive from [`super::tls_recv_arm`] wrote to
/// the TLS connection: decrypted plaintext goes to the accumulator, and TLS
/// output (handshake responses, alerts) goes to `out`. Output is placed
/// whatever the outcome so alerts still reach the peer; the caller must queue
/// every chunk in `out.chunks` or their pool slots leak.
///
/// # Safety
///
/// The receive must come from [`super::tls_recv_arm`] for this connection, and
/// the `received` bytes at the target's `ptr` must have been written, within
/// its `len`.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn feed_tls_received(
    tls_table: &mut TlsTable,
    accumulators: &mut AccumulatorTable,
    send_copy_pool: &mut SendCopyPool,
    conn_index: u32,
    generation: u32,
    buf: Option<Vec<u8>>,
    received: usize,
    out: &mut TlsOutput<'_>,
) -> TlsRecvResult {
    #[cfg(not(feature = "tls-buffered"))]
    {
        debug_assert!(buf.is_none());
        let Some(tls_conn) = tls_table.get_mut(conn_index) else {
            return TlsRecvResult::Closed;
        };
        let Some(conn) = tls_conn.conn.as_unbuffered_mut() else {
            return TlsRecvResult::Closed;
        };
        // SAFETY: forwarded to the caller.
        unsafe { conn.recv_done(received) };
        let mut scratch = Vec::new();
        let outcome = unbuffered::drive(tls_conn, Some(accumulators), &mut scratch, conn_index);
        finish_unbuffered_feed(
            tls_conn.peer_sent_close_notify,
            outcome,
            send_copy_pool,
            conn_index,
            generation,
            &scratch,
            out,
        )
    }
    #[cfg(feature = "tls-buffered")]
    {
        let Some(mut buf) = buf else {
            return TlsRecvResult::Closed;
        };
        // SAFETY: forwarded to the caller; `tls_recv_arm` hands out an empty
        // buffer, so the received bytes start at 0.
        unsafe { buf.set_len(received) };
        let result = buffered_engine::feed_tls_recv_buffered(
            tls_table,
            accumulators,
            send_copy_pool,
            conn_index,
            generation,
            &buf,
            out,
        );
        buf.clear();
        tls_table.recv_buffers.push(buf);
        result
    }
}

/// Place pending TLS output in `out`. Used on the client path to push the
/// ClientHello once the connect completes.
///
/// Returns `false` if rustls failed to produce its output; chunks already in
/// `out` must still be queued by the caller.
pub(crate) fn flush_tls_output(
    tls_table: &mut TlsTable,
    send_copy_pool: &mut SendCopyPool,
    conn_index: u32,
    generation: u32,
    out: &mut TlsOutput<'_>,
) -> bool {
    #[cfg(not(feature = "tls-buffered"))]
    {
        let Some(tls_conn) = tls_table.get_mut(conn_index) else {
            return true;
        };
        let mut scratch = Vec::new();
        if matches!(
            unbuffered::feed(tls_conn, None, &mut scratch, &[], conn_index),
            unbuffered::DriveOutcome::Error(_) | unbuffered::DriveOutcome::Overflow
        ) {
            return false;
        }
        out.place(send_copy_pool, conn_index, generation, &scratch);
        true
    }
    #[cfg(feature = "tls-buffered")]
    buffered_engine::flush_tls_output_buffered(
        tls_table,
        send_copy_pool,
        conn_index,
        generation,
        out,
    )
}

/// Encrypt application data into `SendCopyPool` slots taken from `permit`,
/// appending a chunk to `out` for each slot filled, in transmission order.
///
/// On any failure every slot taken by this call is released and `out` is
/// left as it was before returning. Treat an error here as fatal for the
/// connection and close it: records encrypted before the failure spent TLS
/// sequence numbers.
pub(crate) fn encrypt_to_chunks(
    tls_table: &mut TlsTable,
    send_copy_pool: &mut SendCopyPool,
    conn_index: u32,
    plaintext: &[u8],
    permit: &mut SlotReservation,
    out: &mut Vec<PoolChunk>,
) -> io::Result<()> {
    #[cfg(not(feature = "tls-buffered"))]
    {
        let tls_conn = tls_table.get_mut(conn_index).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "no TLS state for connection")
        })?;

        // Chunks this call appended start here. A chunk is pushed with its
        // slot's base, which is where `set_filled` leaves the slot's bytes
        // (`current_ptr_remaining` reads the same address).
        let start = out.len();
        let mut offset = 0;
        while offset < plaintext.len() {
            let Some((slot, ptr, cap)) = send_copy_pool.alloc_raw_reserved(permit) else {
                debug_assert!(false, "TLS ciphertext bound beaten");
                release_all(send_copy_pool, out, start);
                return Err(io::Error::other("TLS ciphertext bound beaten"));
            };
            // SAFETY: `ptr`/`cap` are the base and size of the slot
            // `alloc_raw_reserved` just handed out; this call holds it
            // exclusively until `set_filled`/`release`, and the borrow ends
            // before either.
            let dst = unsafe { std::slice::from_raw_parts_mut(ptr, cap as usize) };
            let sealed = unbuffered::encrypt_chunk(tls_conn, &plaintext[offset..], dst);
            #[cfg(test)]
            let sealed = inject::apply(out.len() - start, sealed);
            match sealed {
                Ok((used_pt, used_ct)) if used_pt > 0 && used_ct > 0 => {
                    send_copy_pool.set_filled(slot, used_ct as u32);
                    out.push(PoolChunk {
                        slot,
                        ptr: ptr.cast_const(),
                        len: used_ct as u32,
                    });
                    offset += used_pt;
                }
                Ok(_) => {
                    send_copy_pool.release(slot);
                    release_all(send_copy_pool, out, start);
                    return Err(io::Error::other("TLS encryption made no progress"));
                }
                Err(e) => {
                    send_copy_pool.release(slot);
                    release_all(send_copy_pool, out, start);
                    return Err(e);
                }
            }
        }
        Ok(())
    }
    #[cfg(feature = "tls-buffered")]
    buffered_engine::encrypt_to_chunks_buffered(
        tls_table,
        send_copy_pool,
        conn_index,
        plaintext,
        permit,
        out,
    )
}

/// Test-only failure injection for `encrypt_to_chunks`' unbuffered loop.
#[cfg(all(test, not(feature = "tls-buffered")))]
pub(crate) mod inject {
    use std::cell::Cell;
    use std::io;

    /// How an injected chunk fails.
    #[derive(Clone, Copy, Debug)]
    pub(crate) enum Failure {
        /// The seal reports no progress (`Ok((0, 0))`).
        NoProgress,
        /// The seal returns an error.
        Error,
    }

    thread_local! {
        static AT: Cell<Option<(usize, Failure)>> = const { Cell::new(None) };
    }

    /// Fail the seal of the `chunk`th chunk (from 0) of the next
    /// `encrypt_to_chunks` call on this thread that reaches it.
    pub(crate) fn fail_chunk(chunk: usize, failure: Failure) {
        AT.with(|at| at.set(Some((chunk, failure))));
    }

    pub(super) fn apply(
        chunk: usize,
        sealed: io::Result<(usize, usize)>,
    ) -> io::Result<(usize, usize)> {
        match AT.with(Cell::get) {
            Some((at, failure)) if at == chunk => {
                AT.with(|at| at.set(None));
                match failure {
                    Failure::NoProgress => Ok((0, 0)),
                    Failure::Error => Err(io::Error::other("injected seal failure")),
                }
            }
            _ => sealed,
        }
    }
}

/// Return the slot of every chunk in `out` from `start` on to the pool, and
/// remove those chunks. Error paths only.
#[cfg(not(feature = "tls-buffered"))]
fn release_all(pool: &mut SendCopyPool, out: &mut Vec<PoolChunk>, start: usize) {
    for chunk in out.drain(start..) {
        pool.release(chunk.slot);
    }
}

// TlsTable operations used by the portable driver on `UringBackend`: sealed
// output and close_notify through the send pool.
impl TlsTable {
    /// Whether this side's close_notify has been generated on a connection.
    pub(crate) fn close_notify_sent(&self, conn_index: u32) -> bool {
        self.conns[conn_index as usize]
            .as_ref()
            .is_some_and(|c| c.close_notify_sent)
    }

    /// Generate a TLS close_notify alert, placing ciphertext in `out`: as
    /// pool-backed chunks when the pool takes it and no sealed output is
    /// already waiting, or in `out.held` behind any waiting sealed output.
    pub(crate) fn send_close_notify_queued(
        &mut self,
        conn_index: u32,
        generation: u32,
        send_copy_pool: &mut SendCopyPool,
        out: &mut TlsOutput<'_>,
    ) {
        let Some(tls_conn) = self.get_mut(conn_index) else {
            return;
        };
        #[cfg(not(feature = "tls-buffered"))]
        {
            let mut scratch = Vec::new();
            if unbuffered::queue_close_notify(tls_conn, &mut scratch).is_err() {
                return;
            }
            out.place(send_copy_pool, conn_index, generation, &scratch);
        }
        #[cfg(feature = "tls-buffered")]
        {
            let Some(b) = tls_conn.conn.as_buffered_mut() else {
                return;
            };
            b.send_close_notify();
            tls_conn.close_notify_sent = true;
            let Ok(scratch) = buffered_engine::drain_tls_output(tls_conn) else {
                return;
            };
            out.place(send_copy_pool, conn_index, generation, &scratch);
        }
    }

    /// Place a connection's sealed output (`ConnSendState::sealed`): appends
    /// the chunks to `out` and returns `true`, or appends nothing and returns
    /// `false` if the pool has no slots for all of it or the connection has no
    /// TLS state.
    pub(crate) fn place_sealed(
        &mut self,
        conn_index: u32,
        generation: u32,
        send_copy_pool: &mut SendCopyPool,
        sealed: &[u8],
        out: &mut Vec<PoolChunk>,
    ) -> bool {
        if !self.has(conn_index) {
            return false;
        }
        ciphertext_to_chunks(send_copy_pool, conn_index, generation, sealed, out)
    }

    /// Record that a connection's close_notify was dropped: the peer will read
    /// a bare FIN, so the connection must not say the alert went out.
    pub(crate) fn close_notify_dropped(&mut self, conn_index: u32) {
        if let Some(c) = self.get_mut(conn_index) {
            c.close_notify_sent = false;
        }
    }
}

#[cfg(all(test, not(feature = "tls-buffered")))]
mod tests {
    use super::*;

    /// `encrypt_to_chunks`' error path: the chunks this call appended, from
    /// `start` on, are removed and their slots returned; the ones before
    /// `start` are the caller's and stay.
    #[test]
    fn release_all_returns_only_this_calls_chunks() {
        let mut pool = SendCopyPool::new(3, 64);
        let mut out = Vec::new();
        for byte in [1u8, 2, 3] {
            let (slot, ptr, len) = pool
                .copy_in(SlotOwner::NONE, &[byte; 10])
                .expect("a free slot");
            out.push(PoolChunk { slot, ptr, len });
        }
        assert_eq!(pool.free_count(), 0);
        let kept = out[0].slot;
        release_all(&mut pool, &mut out, 1);
        assert_eq!(out.len(), 1, "the chunks from `start` on are removed");
        assert_eq!(out[0].slot, kept, "the earlier chunk stays");
        assert_eq!(pool.free_count(), 2, "their slots are returned");
    }

    #[test]
    fn ciphertext_to_chunks_is_all_or_nothing_on_exhaustion() {
        let mut pool = SendCopyPool::new(2, 64);
        let mut out = Vec::new();
        let ciphertext = vec![0xA5u8; 3 * 64];

        assert!(!ciphertext_to_chunks(
            &mut pool,
            0,
            0,
            &ciphertext,
            &mut out
        ));
        assert!(out.is_empty());
        assert_eq!(pool.free_count(), 2);
    }

    #[test]
    fn ciphertext_to_chunks_leaves_earlier_chunks_alone() {
        let mut pool = SendCopyPool::new(3, 64);
        let mut out = Vec::new();

        assert!(ciphertext_to_chunks(&mut pool, 0, 0, &[7u8; 16], &mut out));
        assert_eq!(out.len(), 1);
        assert!(!ciphertext_to_chunks(
            &mut pool,
            0,
            0,
            &[9u8; 3 * 64],
            &mut out
        ));
        assert_eq!(out.len(), 1);
        assert_eq!(pool.free_count(), 2);
    }

    #[test]
    fn ciphertext_to_chunks_splits_across_slots() {
        let mut pool = SendCopyPool::new(4, 64);
        let mut out = Vec::new();
        let ciphertext = vec![0x5Au8; 130];

        assert!(ciphertext_to_chunks(&mut pool, 0, 0, &ciphertext, &mut out));
        assert_eq!(out.len(), 3);
        assert_eq!(out.iter().map(|c| c.len).sum::<u32>(), 130);
        assert_eq!(out[2].len, 2);
        assert_eq!(pool.free_count(), 1);
    }

    #[test]
    fn ciphertext_to_chunks_accepts_an_empty_blob() {
        let mut pool = SendCopyPool::new(2, 64);
        let mut out = Vec::new();
        assert!(ciphertext_to_chunks(&mut pool, 0, 0, &[], &mut out));
        assert!(out.is_empty());
        assert_eq!(pool.free_count(), 2);
    }
}
