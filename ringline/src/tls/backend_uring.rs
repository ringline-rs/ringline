//! io_uring-facing TLS entry points, dispatching by engine.
//!
//! Each function keeps the name and signature the backend already called, so
//! `backend/uring/event_loop.rs` and `handler.rs` are unaware of which record
//! layer is compiled in. This driver's halves of the buffered engine live in
//! the child module `buffered_engine` under `*_buffered` names, the same
//! split `backend_mio` uses; the engine itself is [`super::buffered`].
//!
//! Unlike mio, ciphertext here lands in [`SendCopyPool`] slots whose lifetime
//! the completion handlers own, so the contract from
//! `docs/send-completion-design.md` is preserved verbatim: no CQE-skip, slots
//! live until their CQE, and a logical send that spans several slots tags the
//! intermediate ones [`OpTag::TlsSend`] and only the final one [`OpTag::Send`],
//! so an awaited send's id, on that final chunk, settles once. Every send built here
//! is routed through the per-connection send queue by the caller: io_uring does
//! not order independent SQEs, and interleaved TLS records are `bad_record_mac`
//! at the peer.
//!
//! Handshake output takes a scratch `Vec` on the way to those slots.
//! `unbuffered::drive` writes each record rustls hands out as `EncodeTlsData`
//! into one output buffer, on both backends, and [`ciphertext_to_sends`]
//! copies that buffer into slots, all of it or none. Each of those records
//! would fit one slot: with the unbuffered engine (the default),
//! `Config::validate` refuses a `send_copy_slot_size` smaller than one
//! worst-case record for the configured fragment size. Application data does
//! not come through that scratch: `WriteTraffic::encrypt` writes into the slot
//! directly. With the ring provider, on TLS 1.3 that is one copy of the
//! plaintext, against two on the buffered engine; with aws-lc-rs on AES-GCM
//! outside FIPS mode it is none. TLS 1.2 costs two on both engines (see the
//! `unbuffered` module docs).
//!
//! **Never drive the state machine to "flush" leftovers after encrypting or
//! queueing an alert.** rustls' `write_fragments` drains `sendable_tls` into
//! the *front* of the destination buffer ahead of the fragments it is about to
//! encrypt, and `check_required_size` reserves that space (verified against
//! ringline-tls 0.1.1's `CommonState`). Anything already queued — a TLS 1.3
//! `key_update`, most notably — therefore rides out inside the destination,
//! correctly ordered. Driving afterwards and queueing that output as a separate
//! send puts it *after* those records on the wire, and the peer fails with
//! `bad_record_mac`. See `docs/tls-unbuffered-design.md`.

use std::io;

use crate::accumulator::AccumulatorTable;
use crate::buffer::send_copy::{SendCopyPool, SlotOwner, SlotReservation};
use crate::completion::OpTag;
use crate::handler::BuiltSend;

use super::{TlsConn, TlsRecvResult, TlsTable};
#[cfg(not(feature = "tls-buffered"))]
use super::{TlsConnKind, unbuffered};

mod buffered_engine;

/// Copy `ciphertext` into pool slots and append the resulting sends to `out`,
/// all tagged [`OpTag::TlsSend`] — this only ever carries handshake records,
/// session tickets and alerts, which never complete a logical application
/// send.
///
/// **All-or-nothing.** The slots the whole blob needs are reserved before the
/// first byte is copied; if the pool cannot cover them, nothing is taken or
/// appended and this returns `false`. Appending a prefix would put a truncated
/// TLS record on the wire — half a Certificate message is strictly worse for
/// the peer than none of it. When `TlsOutput::place` gets `false`, it appends
/// the bytes to `TlsOutput::held`; when `TlsTable::place_sealed` gets it, the
/// bytes stay in the connection's sealed output. Sends appended to `out` by
/// *earlier* calls are untouched. The unbuffered engine's handshake and alert
/// output comes through here, as does the buffered engine's output that has no
/// `IoState` to size it (close_notify, `process_new_packets` errors, the
/// client's first flight); the buffered receive path writes through
/// `PoolWriter` (`buffered_engine::take_counted_tls_output_sends`).
///
/// An empty `ciphertext` appends nothing and succeeds.
pub(super) fn ciphertext_to_sends(
    pool: &mut SendCopyPool,
    conn_index: u32,
    generation: u32,
    ciphertext: &[u8],
    out: &mut Vec<BuiltSend>,
) -> bool {
    let slot_size = pool.slot_size() as usize;
    let owner = SlotOwner::conn(conn_index, generation);
    let Ok(mut permit) = pool.reserve_slots(owner, ciphertext.len().div_ceil(slot_size)) else {
        return false;
    };
    for chunk in ciphertext.chunks(slot_size) {
        // `submit_next_queued` may coalesce these chunks, with other queued
        // copy sends, into one `SendMsgCoalesced` (#628); queue order is
        // transmission order, so records stay in sequence. Only a slot that
        // carries a send id settles anything, so a coalesced run still wakes
        // each logical send once.
        let (slot, ptr, len) = pool.copy_in_reserved(&mut permit, chunk);
        out.push(build_pool_send(
            conn_index,
            generation,
            ptr,
            len,
            slot,
            OpTag::TlsSend,
        ));
    }
    pool.release_reservation(permit);
    true
}

/// Where TLS output produced outside a send goes: the receive path's
/// handshake flights, session tickets and alerts, and the client's first
/// flight. Output is queued as sends while the pool takes it and nothing
/// before it waits. From the first output the pool has no slots for, and
/// from the start when the connection already has sealed output waiting
/// (`hold`), every byte is appended to `held` instead, in order, for the
/// connection's sealed ticket (`docs/send-pool-partition-design.md`,
/// section 2).
pub struct TlsOutput<'a> {
    /// Sends for the connection's send queue.
    pub sends: &'a mut Vec<BuiltSend>,
    /// Bytes for the connection's sealed ticket.
    pub held: &'a mut Vec<u8>,
    /// The connection has sealed output waiting.
    pub hold: bool,
}

impl TlsOutput<'_> {
    /// Whether output goes to `held`.
    pub(super) fn holding(&self) -> bool {
        self.hold || !self.held.is_empty()
    }

    /// Queue `bytes` as sends, all or nothing, or append them to `held`.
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
        if self.holding() || !ciphertext_to_sends(pool, conn_index, generation, bytes, self.sends) {
            self.held.extend_from_slice(bytes);
        }
    }
}

/// Map an unbuffered drive's outcome to the backend result, after placing
/// its output.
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

/// Feed the `received` bytes a receive from [`tls_recv_arm`] wrote to the
/// TLS connection: decrypted plaintext goes to the accumulator, and TLS
/// output (handshake responses, alerts) goes to `out`. The output is placed
/// whatever the outcome, since an alert generated on the way to a fatal
/// error still has to reach the peer, and the caller must queue its sends
/// whatever the result, or the pool slots leak. `buf` is the target's
/// `buf`.
///
/// # Safety
///
/// The receive must come from [`tls_recv_arm`] for this connection, and the
/// `received` bytes at the target's `ptr` must have been written, within its
/// `len`.
#[allow(clippy::too_many_arguments)]
pub unsafe fn feed_tls_received(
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
        // SAFETY: forwarded to the caller; `tls_recv_arm` hands out an
        // empty buffer, so the received bytes start at 0.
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
/// ClientHello once the connect CQE lands.
///
/// Returns `false` if rustls failed to produce its output; sends already in
/// `out` must still be queued by the caller.
pub fn flush_tls_output(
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
        // No ciphertext to add: driving an idle machine is what emits the
        // ClientHello (`EncodeTlsData` with an empty incoming buffer). `feed`
        // treats an empty slice as a deliberate flush for exactly this.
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

/// Encrypt application data into pool-backed sends for the per-connection send
/// queue.
///
/// `WriteTraffic::encrypt` encrypts into the slot. With the ring provider, a
/// TLS 1.3 record is copied once, into the slot, and sealed there
/// (`MessageEncrypter::encrypt_into`). With aws-lc-rs on AES-GCM outside FIPS
/// mode it is sealed from the plaintext into the slot, with no copy. A TLS 1.2
/// record is sealed in a per-record buffer and then copied into the slot.
///
/// Every slot comes from `permit`, which the caller reserved against the
/// ciphertext bound (`TlsTable::ciphertext_capacity`) before calling. The
/// caller returns the slots left in `permit` afterwards. Running out of
/// `permit` means the bound was beaten: a debug build panics, and a release
/// build fails the send as below.
///
/// On any failure every slot taken by this call is released before
/// returning, so a rejected send leaks nothing and nothing reaches the send
/// queue. It is *not* retryable, though: records encrypted before the failure
/// consumed TLS sequence numbers that no longer have ciphertext on the wire, so
/// the connection is finished. Treat an error here as fatal for the connection
/// and close it, as `encrypt_tls_send` does; the buffered engine behaves the
/// same.
pub fn encrypt_to_sends(
    tls_table: &mut TlsTable,
    send_copy_pool: &mut SendCopyPool,
    conn_index: u32,
    generation: u32,
    plaintext: &[u8],
    permit: &mut SlotReservation,
) -> io::Result<Vec<BuiltSend>> {
    #[cfg(not(feature = "tls-buffered"))]
    {
        let tls_conn = tls_table.get_mut(conn_index).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "no TLS state for connection")
        })?;

        // (slot, ciphertext length) in transmission order.
        let mut filled: Vec<(u16, u32)> = Vec::new();
        let mut offset = 0;
        while offset < plaintext.len() {
            // `submit_next_queued` may coalesce these chunks with other queued
            // copy sends into one `SendMsgCoalesced` (#628); the send id rides
            // on the final chunk only, so the logical send settles once.
            let Some((slot, ptr, cap)) = send_copy_pool.alloc_raw_reserved(permit) else {
                debug_assert!(false, "TLS ciphertext bound beaten");
                release_all(send_copy_pool, &filled);
                return Err(io::Error::other("TLS ciphertext bound beaten"));
            };
            // SAFETY: `ptr`/`cap` are the base and size of the slot
            // `alloc_raw_reserved` just handed out; this call holds it exclusively until the
            // `set_filled`/`release` below, and the borrow ends before either.
            let dst = unsafe { std::slice::from_raw_parts_mut(ptr, cap as usize) };
            match unbuffered::encrypt_chunk(tls_conn, &plaintext[offset..], dst) {
                // `used_ct` can exceed this chunk's own records: rustls drains
                // anything it had queued (a TLS 1.3 `key_update`) into the front
                // of `dst`. Transmitting `dst` as-is is what keeps that ordered.
                Ok((used_pt, used_ct)) if used_pt > 0 && used_ct > 0 => {
                    send_copy_pool.set_filled(slot, used_ct as u32);
                    filled.push((slot, used_ct as u32));
                    offset += used_pt;
                }
                Ok(_) => {
                    send_copy_pool.release(slot);
                    release_all(send_copy_pool, &filled);
                    return Err(io::Error::other("TLS encryption made no progress"));
                }
                Err(e) => {
                    send_copy_pool.release(slot);
                    release_all(send_copy_pool, &filled);
                    return Err(e);
                }
            }
        }

        let mut built = Vec::with_capacity(filled.len());
        for (i, &(slot, len)) in filled.iter().enumerate() {
            let (ptr, _) = send_copy_pool.current_ptr_remaining(slot);
            // Final chunk completes the logical send (settles its id, drives
            // the queue via handle_send); intermediates are TLS-internal.
            let tag = if i + 1 == filled.len() {
                OpTag::Send
            } else {
                OpTag::TlsSend
            };
            built.push(build_pool_send(conn_index, generation, ptr, len, slot, tag));
        }
        Ok(built)
    }
    #[cfg(feature = "tls-buffered")]
    buffered_engine::encrypt_to_sends_buffered(
        tls_table,
        send_copy_pool,
        conn_index,
        generation,
        plaintext,
        permit,
    )
}

/// Return every slot in `filled` to the pool. Error paths only: a slot that
/// never becomes an SQE has no CQE coming to release it.
#[cfg(not(feature = "tls-buffered"))]
fn release_all(pool: &mut SendCopyPool, filled: &[(u16, u32)]) {
    for &(slot, _) in filled {
        pool.release(slot);
    }
}

// TlsTable operations only the io_uring driver uses: park hand-off, sealed
// output and close_notify through the send pool.
impl TlsTable {
    /// Take the TLS state of the connection at `conn_index` out of the table,
    /// to move it with the connection to another worker (park).
    pub(crate) fn take(&mut self, conn_index: u32) -> Option<TlsConn> {
        self.conns[conn_index as usize].take()
    }

    /// Install TLS state taken from another worker's table ([`Self::take`])
    /// for the connection at `conn_index`.
    pub(crate) fn install(&mut self, conn_index: u32, conn: TlsConn) {
        self.conns[conn_index as usize] = Some(conn);
    }

    /// Whether the connection at `conn_index` holds decrypted plaintext that
    /// has not reached its accumulator: plaintext the unbuffered engine
    /// found on the send path and stashed. The receive path drains it first,
    /// so it is normally empty.
    pub(crate) fn has_undelivered_plaintext(&self, conn_index: u32) -> bool {
        #[cfg(not(feature = "tls-buffered"))]
        {
            matches!(
                self.conns[conn_index as usize].as_ref().map(|c| &c.conn),
                Some(TlsConnKind::Unbuffered(u)) if u.has_stashed_plaintext()
            )
        }
        // The buffered engine's plaintext is drained into the accumulator
        // on every feed.
        #[cfg(feature = "tls-buffered")]
        {
            let _ = conn_index;
            false
        }
    }

    /// Whether this side's close_notify has been generated on a connection.
    pub fn close_notify_sent(&self, conn_index: u32) -> bool {
        self.conns[conn_index as usize]
            .as_ref()
            .is_some_and(|c| c.close_notify_sent)
    }

    /// Send a TLS close_notify alert, encrypting the ciphertext into
    /// `BuiltSend`s for the caller to route through the per-connection send
    /// queue. Serializing through the queue (rather than pushing linked
    /// SQEs directly) keeps the alert ordered behind any in-flight send and
    /// lets the deferred Close fire only after it completes.
    ///
    /// Generating the alert is engine-specific. `send_close_notify` is
    /// buffered-only (see `buffered::BufferedKind::send_close_notify`), so that
    /// arm goes through `as_buffered_mut()` and then drains rustls' output. The
    /// unbuffered engine has no such call at all -- rustls expresses the
    /// operation as `WriteTraffic::queue_close_notify`, which encrypts the
    /// alert into a caller buffer -- so that arm copies the result into pool
    /// slots itself, per `docs/tls-unbuffered-design.md` ("### close_notify").
    ///
    /// A connection that never reached traffic state has no alert to queue;
    /// records rustls had queued, or generates from input it already holds,
    /// are placed in `out` all the same. That is not an error: the caller is
    /// tearing the connection down either way. A connection marked failed
    /// places nothing: an alert the drive's error path encoded has already
    /// left, and a failure found on the send path leaves its alert in
    /// rustls.
    ///
    /// The output goes to `out`: as sends when the pool takes it and the
    /// connection has no sealed output waiting, and otherwise into
    /// `out.held`, for the caller to append to the connection's sealed
    /// output, behind the records already waiting there.
    pub fn send_close_notify_queued(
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
            // `queue_close_notify` appends anything rustls had already queued
            // ahead of the alert, and the alert when the connection can send
            // one; its count is non-zero only when an alert is in `scratch`.
            // `scratch` is transmitted as-is, and the machine is not driven
            // afterwards looking for leftovers -- that would put them after
            // the alert on the wire.
            let mut scratch = Vec::new();
            if unbuffered::queue_close_notify(tls_conn, &mut scratch).is_err() {
                return;
            }
            out.place(send_copy_pool, conn_index, generation, &scratch);
        }
        // Bound as `b`, not `buffered`: the module of that name is used on the
        // next line, and a value/module name collision here reads as a bug.
        #[cfg(feature = "tls-buffered")]
        {
            let Some(b) = tls_conn.conn.as_buffered_mut() else {
                return;
            };
            b.send_close_notify();
            tls_conn.close_notify_sent = true;
            // The alert leaves rustls when it is drained, so output the pool
            // has no slot for is kept in `out.held`, as on the unbuffered
            // engine.
            let Ok(scratch) = buffered_engine::drain_tls_output(tls_conn) else {
                return;
            };
            out.place(send_copy_pool, conn_index, generation, &scratch);
        }
    }

    /// Place a connection's sealed output (`ConnSendState::sealed`):
    /// appends the sends to `out` and returns `true`, or appends nothing and
    /// returns `false` if the pool has no slots for all of it or the
    /// connection has no TLS state.
    pub fn place_sealed(
        &mut self,
        conn_index: u32,
        generation: u32,
        send_copy_pool: &mut SendCopyPool,
        sealed: &[u8],
        out: &mut Vec<crate::handler::BuiltSend>,
    ) -> bool {
        if !self.has(conn_index) {
            return false;
        }
        ciphertext_to_sends(send_copy_pool, conn_index, generation, sealed, out)
    }

    /// Record that a connection's close_notify was dropped: the peer will
    /// read a bare FIN, so the connection must not say the alert went out.
    pub fn close_notify_dropped(&mut self, conn_index: u32) {
        if let Some(c) = self.get_mut(conn_index) {
            c.close_notify_sent = false;
        }
    }
}

/// Build a pool-backed send SQE entry without submitting it. The caller
/// routes it through the per-connection send queue (`submit_or_queue`) so
/// TLS ciphertext is serialized with every other send on the connection:
/// io_uring does not order independent SQEs, and a partial-send resubmit of
/// chunk A after chunk B already transmitted interleaves ciphertext on the
/// wire (bad_record_mac at the peer).
pub(super) fn build_pool_send(
    conn_index: u32,
    generation: u32,
    ptr: *const u8,
    len: u32,
    pool_slot: u16,
    tag: crate::completion::OpTag,
) -> crate::handler::BuiltSend {
    let user_data = crate::completion::UserData::encode(
        tag,
        conn_index,
        crate::completion::UserData::send_payload(pool_slot, generation),
    );
    let entry = crate::backend::uring::sqe::Sqe::stream_send(conn_index, ptr, len, user_data.raw());
    crate::handler::BuiltSend {
        entry,
        pool_slot,
        slab_idx: u16::MAX,
    }
}

#[cfg(all(test, not(feature = "tls-buffered")))]
mod tests {
    use super::*;

    // A blob the pool cannot cover must append nothing and leak nothing. A
    // prefix reaching the wire is a truncated TLS record at the peer, and
    // staged slots have no CQE coming to release them.
    #[test]
    fn ciphertext_to_sends_is_all_or_nothing_on_exhaustion() {
        let mut pool = SendCopyPool::new(2, 64);
        let mut out = Vec::new();
        // Three slots' worth of output into a two-slot pool.
        let ciphertext = vec![0xA5u8; 3 * 64];

        assert!(
            !ciphertext_to_sends(&mut pool, 0, 0, &ciphertext, &mut out),
            "exhaustion must be reported to the caller"
        );
        assert!(
            out.is_empty(),
            "a partial blob must not reach the send queue"
        );
        assert_eq!(
            pool.free_count(),
            2,
            "every slot this call took must be released"
        );
    }

    // Output already in `out` from an earlier call is the caller's, and a
    // later failure must not disturb it.
    #[test]
    fn ciphertext_to_sends_leaves_earlier_sends_alone() {
        let mut pool = SendCopyPool::new(3, 64);
        let mut out = Vec::new();

        assert!(ciphertext_to_sends(&mut pool, 0, 0, &[7u8; 16], &mut out));
        assert_eq!(out.len(), 1);

        // Two slots left, three needed.
        assert!(!ciphertext_to_sends(
            &mut pool,
            0,
            0,
            &[9u8; 3 * 64],
            &mut out
        ));
        assert_eq!(out.len(), 1, "the earlier call's send must survive");
        assert_eq!(pool.free_count(), 2, "only the first call still holds one");
    }

    // The success path splits across slots in order and appends one send each.
    #[test]
    fn ciphertext_to_sends_chunks_across_slots() {
        let mut pool = SendCopyPool::new(4, 64);
        let mut out = Vec::new();
        let ciphertext = vec![0x5Au8; 130];

        assert!(ciphertext_to_sends(&mut pool, 0, 0, &ciphertext, &mut out));
        assert_eq!(out.len(), 3, "130 bytes over 64-byte slots is 64 + 64 + 2");
        let lens: Vec<u32> = out
            .iter()
            .map(|b| match b.entry.op {
                crate::backend::uring::sqe::Op::Send { len, .. } => len,
                op => panic!("expected a send, got {op:?}"),
            })
            .collect();
        assert_eq!(
            lens.iter().sum::<u32>(),
            130,
            "every byte must be accounted for exactly once"
        );
        assert_eq!(lens[2], 2, "the tail slot carries the remainder");
        assert_eq!(pool.free_count(), 1);
    }

    // An empty blob is a no-op, not a failure: `feed`/`flush` call this
    // unconditionally and the steady state has no handshake output at all.
    #[test]
    fn ciphertext_to_sends_accepts_an_empty_blob() {
        let mut pool = SendCopyPool::new(2, 64);
        let mut out = Vec::new();
        assert!(ciphertext_to_sends(&mut pool, 0, 0, &[], &mut out));
        assert!(out.is_empty());
        assert_eq!(pool.free_count(), 2);
    }
}
