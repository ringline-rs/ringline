//! The io_uring driver's half of the buffered TLS engine: feed received
//! ciphertext and write TLS output into send-pool slots. The engine itself,
//! and what both drivers share, is in `tls/buffered.rs`.
// Without the `tls-buffered` feature, `TlsTable::create`/`create_client`
// select the unbuffered engine and the dispatchers in `tls/backend_uring.rs`
// never route here, so every item in this file is compiled-but-unselected, as
// in `tls/buffered.rs`.
#![cfg_attr(not(feature = "tls-buffered"), allow(dead_code))]

use std::io;

use crate::accumulator::AccumulatorTable;
use crate::buffer::send_copy::{SendCopyPool, SlotOwner, SlotReservation};
use crate::tls::buffered::buffered_mut;
use crate::tls::*;

use super::build_pool_send;

/// Feed received ciphertext into the TLS connection, decrypt plaintext into
/// the accumulator, and place any TLS output (handshake responses, alerts)
/// in `out`; the caller must route its sends through the per-connection send
/// queue whatever the return value (dropping them leaks their pool slots).
pub(super) fn feed_tls_recv_buffered(
    tls_table: &mut TlsTable,
    accumulators: &mut AccumulatorTable,
    send_copy_pool: &mut SendCopyPool,
    conn_index: u32,
    generation: u32,
    ciphertext: &[u8],
    out: &mut super::TlsOutput<'_>,
) -> TlsRecvResult {
    let tls_conn = match tls_table.conns[conn_index as usize].as_mut() {
        Some(tc) => tc,
        None => return TlsRecvResult::Closed,
    };

    let was_handshaking = !tls_conn.handshake_complete;

    // Feed ciphertext into rustls. Loop until rustls has consumed the
    // entire ciphertext slice, OR a single `read_tls` call returned
    // 0 (meaning rustls's internal buffer is full and refuses more
    // bytes until we drain plaintext). rustls's `read_tls` reads in
    // chunks bounded by its internal buffer size (4 KiB at the time
    // of writing); a single ciphertext slice that crosses that
    // boundary — common for any TLS record carrying ≥ ~4 KiB of
    // plaintext, since rustls hasn't decrypted enough yet to free
    // buffer space — would otherwise leave the tail unfed,
    // permanently desynchronising the application from the wire.
    let mut cursor = io::Cursor::new(ciphertext);
    while cursor.position() < ciphertext.len() as u64 {
        match buffered_mut(tls_conn).read_tls(&mut cursor) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                return TlsRecvResult::Error(e);
            }
        }
        // Drive the state machine after each chunk so rustls can
        // free buffer space (by decrypting+queueing plaintext) and
        // accept the next chunk on the following iteration.
        let state = match buffered_mut(tls_conn).process_new_packets() {
            Ok(state) => state,
            Err(e) => {
                if tls_conn.conn.wants_write() {
                    let _ = take_tls_output_sends(
                        tls_conn,
                        send_copy_pool,
                        conn_index,
                        generation,
                        out,
                    );
                }
                return TlsRecvResult::Error(record_layer_error(e));
            }
        };

        // Drain plaintext after each call so rustls's internal
        // buffer has room for the next `read_tls`.
        if state.plaintext_bytes_to_read() > 0
            && !drain_tls_plaintext(tls_conn, accumulators, conn_index)
        {
            return TlsRecvResult::Error(crate::accumulator::recv_cap_exceeded());
        }
    }

    // Final state read for the wants_write / handshake / closed
    // checks below.
    let state = match buffered_mut(tls_conn).process_new_packets() {
        Ok(state) => state,
        Err(e) => {
            if tls_conn.conn.wants_write() {
                let _ =
                    take_tls_output_sends(tls_conn, send_copy_pool, conn_index, generation, out);
            }
            return TlsRecvResult::Error(record_layer_error(e));
        }
    };

    // Drain any remaining plaintext that the final state machine
    // tick produced (e.g. from a record whose ciphertext was
    // entirely buffered earlier in the loop).
    if state.plaintext_bytes_to_read() > 0
        && !drain_tls_plaintext(tls_conn, accumulators, conn_index)
    {
        return TlsRecvResult::Error(crate::accumulator::recv_cap_exceeded());
    }

    // Collect any TLS output (handshake messages, alerts, etc.). The count
    // from the last `process_new_packets` is exact here because nothing
    // since has queued TLS output: draining plaintext only reads. Output the
    // pool has no slots for, or that queues behind sealed output already
    // waiting, is drained into `out.held`.
    if tls_conn.conn.wants_write() {
        let placed = if out.holding() {
            None
        } else {
            take_counted_tls_output_sends(
                tls_conn,
                send_copy_pool,
                conn_index,
                generation,
                state.tls_bytes_to_write(),
                out.sends,
            )
        };
        let placed = match placed {
            Some(placed) => placed,
            None => take_tls_output_sends(tls_conn, send_copy_pool, conn_index, generation, out),
        };
        if !placed {
            return TlsRecvResult::Error(io::Error::other("TLS output could not be written"));
        }
    }

    let peer_closed = state.peer_has_closed();
    if peer_closed {
        tls_conn.peer_sent_close_notify = true;
    }

    // Check if handshake just completed.
    if was_handshaking && !tls_conn.conn.is_handshaking() {
        tls_conn.handshake_complete = true;
        return TlsRecvResult::HandshakeJustCompleted { peer_closed };
    }

    // Check for clean close.
    if peer_closed {
        return TlsRecvResult::Closed;
    }

    TlsRecvResult::Ok
}

/// Place pending TLS output in `out`. Public entry point takes
/// `&mut TlsTable`. Returns `false` on a `write_tls` error; sends already in
/// `out` must still be queued by the caller.
pub(super) fn flush_tls_output_buffered(
    tls_table: &mut TlsTable,
    send_copy_pool: &mut SendCopyPool,
    conn_index: u32,
    generation: u32,
    out: &mut super::TlsOutput<'_>,
) -> bool {
    if let Some(tls_conn) = tls_table.get_mut(conn_index) {
        take_tls_output_sends(tls_conn, send_copy_pool, conn_index, generation, out)
    } else {
        true
    }
}

/// `io::Write` adapter that lands `write_tls` output (application data, and
/// receive-path output whose size `IoState` reported) directly in
/// `SendCopyPool` slots, eliminating the ciphertext bounce through a scratch
/// `Vec` (rustls buffer → scratch → pool becomes rustls buffer → pool).
///
/// Slots come from a reservation the caller took against the output's size
/// or bound, and are filled front-to-back and sealed when full; the partially
/// filled tail slot is sealed by [`into_filled`](Self::into_filled). When the
/// reservation runs out (the bound or the reported count was short) `write` reports whatever it
/// copied (rustls keeps the rest buffered) and errors on the next call; the
/// caller treats that as a broken connection, and
/// [`release_all`](Self::release_all) returns every slot on the error path.
struct PoolWriter<'a> {
    pool: &'a mut SendCopyPool,
    /// The reservation the slots are taken from.
    permit: &'a mut SlotReservation,
    /// Slot currently being filled: (slot, base, capacity, used).
    current: Option<(u16, *mut u8, usize, usize)>,
    /// Sealed slots in fill order: (slot, len).
    filled: Vec<(u16, u32)>,
    exhausted: bool,
}

impl<'a> PoolWriter<'a> {
    fn new(pool: &'a mut SendCopyPool, permit: &'a mut SlotReservation) -> Self {
        PoolWriter {
            pool,
            permit,
            current: None,
            filled: Vec::new(),
            exhausted: false,
        }
    }

    /// Seal the partially-filled tail slot (if any) into `filled`.
    fn seal_current(&mut self) {
        if let Some((slot, _, _, used)) = self.current.take() {
            if used > 0 {
                self.pool.set_filled(slot, used as u32);
                self.filled.push((slot, used as u32));
            } else {
                self.pool.release(slot);
            }
        }
    }

    /// Finish writing: seal the tail and return the filled slots in order.
    fn into_filled(mut self) -> Vec<(u16, u32)> {
        self.seal_current();
        std::mem::take(&mut self.filled)
    }

    /// Error path: return every allocated slot to the pool.
    fn release_all(mut self) {
        if let Some((slot, _, _, _)) = self.current.take() {
            self.pool.release(slot);
        }
        for (slot, _) in self.filled.drain(..) {
            self.pool.release(slot);
        }
    }
}

impl io::Write for PoolWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.exhausted {
            return Err(io::Error::other("TLS ciphertext bound beaten"));
        }
        let mut copied = 0;
        while copied < buf.len() {
            if self.current.is_none() {
                match self.pool.alloc_raw_reserved(self.permit) {
                    Some((slot, ptr, cap)) => {
                        self.current = Some((slot, ptr, cap as usize, 0));
                    }
                    None => {
                        debug_assert!(false, "TLS ciphertext bound beaten");
                        self.exhausted = true;
                        if copied > 0 {
                            // Short write: rustls keeps the remainder
                            // buffered; the next call errors.
                            return Ok(copied);
                        }
                        return Err(io::Error::other("TLS ciphertext bound beaten"));
                    }
                }
            }
            let (_, ptr, cap, used) = self.current.as_mut().expect("just ensured");
            let n = (buf.len() - copied).min(*cap - *used);
            // Safety: `ptr` is the base of an in_use pool slot of size `cap`;
            // `used + n <= cap` by construction, and `buf` is a live slice.
            unsafe {
                std::ptr::copy_nonoverlapping(buf.as_ptr().add(copied), ptr.add(*used), n);
            }
            *used += n;
            copied += n;
            if *used == *cap {
                self.seal_current();
            }
        }
        Ok(copied)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Drain rustls' pending TLS output (handshake messages, session tickets,
/// alerts) into a `Vec`, for the paths that hold no `IoState` to size it
/// from: a close_notify, a `process_new_packets` error, and the client's
/// first flight. Their slots are then reserved from the `Vec`'s length
/// ([`super::ciphertext_to_sends`]). Writing into a `Vec`
/// cannot fall short, so an error here is rustls'.
pub(super) fn drain_tls_output(tls_conn: &mut TlsConn) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    while tls_conn.conn.wants_write() {
        if buffered_mut(tls_conn).write_tls(&mut out)? == 0 {
            break;
        }
    }
    Ok(out)
}

/// Drain rustls' pending TLS output through a `Vec` ([`drain_tls_output`])
/// and place it in `out`: as pool-backed sends tagged `TlsSend`, all of it
/// or none, or in `out.held`. The receive path, which has the byte count,
/// tries [`take_counted_tls_output_sends`] first.
///
/// Returns `false` on a `write_tls` error — the connection should be
/// considered broken. Sends already in `out` by earlier calls must still be
/// queued by the caller (their pool slots are otherwise leaked).
pub(super) fn take_tls_output_sends(
    tls_conn: &mut TlsConn,
    send_copy_pool: &mut SendCopyPool,
    conn_index: u32,
    generation: u32,
    out: &mut super::TlsOutput<'_>,
) -> bool {
    match drain_tls_output(tls_conn) {
        Ok(bytes) => {
            out.place(send_copy_pool, conn_index, generation, &bytes);
            true
        }
        Err(_) => false,
    }
}

/// Drain `pending` bytes of rustls' TLS output, the count
/// `IoState::tls_bytes_to_write` reported, into pool-backed sends appended
/// to `out`, tagged `TlsSend`, all of it or none. The slots are reserved from
/// `pending` before `write_tls` runs, and `PoolWriter` writes into them
/// directly. `PoolWriter` packs slots back to back, so `ceil(pending /
/// slot_size)` slots hold the output exactly.
///
/// Returns `None`, having written nothing, when the pool cannot cover
/// `pending`. Returns `Some(false)` on a `write_tls` error and when rustls
/// produced more than `pending` (a debug build panics); the connection
/// should be considered broken. Sends appended to `out` by earlier calls are
/// untouched.
fn take_counted_tls_output_sends(
    tls_conn: &mut TlsConn,
    send_copy_pool: &mut SendCopyPool,
    conn_index: u32,
    generation: u32,
    pending: usize,
    out: &mut Vec<crate::handler::BuiltSend>,
) -> Option<bool> {
    let slots = pending.div_ceil(send_copy_pool.slot_size() as usize);
    let owner = SlotOwner::conn(conn_index, generation);
    let Ok(mut permit) = send_copy_pool.reserve_slots(owner, slots) else {
        return None;
    };
    let mut writer = PoolWriter::new(send_copy_pool, &mut permit);
    while tls_conn.conn.wants_write() {
        match buffered_mut(tls_conn).write_tls(&mut writer) {
            Ok(0) | Err(_) => {
                writer.release_all();
                send_copy_pool.release_reservation(permit);
                return Some(false);
            }
            Ok(_) => {}
        }
    }
    let filled = writer.into_filled();
    send_copy_pool.release_reservation(permit);
    for (slot, len) in filled {
        let (ptr, _) = send_copy_pool.current_ptr_remaining(slot);
        out.push(build_pool_send(
            conn_index,
            generation,
            ptr,
            len,
            slot,
            crate::completion::OpTag::TlsSend,
        ));
    }
    Some(true)
}

pub(super) fn encrypt_to_sends_buffered(
    tls_table: &mut TlsTable,
    send_copy_pool: &mut SendCopyPool,
    conn_index: u32,
    generation: u32,
    plaintext: &[u8],
    permit: &mut SlotReservation,
) -> io::Result<Vec<crate::handler::BuiltSend>> {
    let tls_conn = tls_table.get_mut(conn_index).ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotConnected, "no TLS state for connection")
    })?;
    let buffered = tls_conn
        .conn
        .as_buffered_mut()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;

    let mut writer = PoolWriter::new(send_copy_pool, permit);
    let mut offset = 0;
    while offset < plaintext.len() {
        let n = match buffered.writer().write(&plaintext[offset..]) {
            Ok(n) => n,
            Err(e) => {
                writer.release_all();
                return Err(io::Error::other(e));
            }
        };
        offset += n;

        // Drain whatever ciphertext this write produced.
        let mut drained = 0usize;
        while buffered.wants_write() {
            match buffered.write_tls(&mut writer) {
                Ok(0) => break,
                Ok(w) => drained += w,
                Err(e) => {
                    writer.release_all();
                    return Err(io::Error::other(e));
                }
            }
        }
        if n == 0 && drained == 0 {
            // rustls accepted nothing and produced nothing — no progress
            // (includes writer exhaustion with nothing drained).
            writer.release_all();
            return Err(io::Error::other("TLS encryption made no progress"));
        }
    }

    let filled = writer.into_filled();
    let mut built = Vec::with_capacity(filled.len());
    for (i, &(slot, len)) in filled.iter().enumerate() {
        let (ptr, _) = send_copy_pool.current_ptr_remaining(slot);
        // Final chunk completes the logical send (settles its id, drives
        // the queue via handle_send); intermediates are TLS-internal.
        let tag = if i + 1 == filled.len() {
            crate::completion::OpTag::Send
        } else {
            crate::completion::OpTag::TlsSend
        };
        built.push(build_pool_send(conn_index, generation, ptr, len, slot, tag));
    }
    Ok(built)
}
