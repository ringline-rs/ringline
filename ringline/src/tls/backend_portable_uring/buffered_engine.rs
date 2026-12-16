//! The portable io_uring driver's half of the buffered TLS engine: feed
//! received ciphertext and write TLS output into send-pool slots. The engine
//! itself, and what both drivers share, is in `tls/buffered.rs`.
#![cfg_attr(not(feature = "tls-buffered"), allow(dead_code))]

use std::io;

use crate::accumulator::AccumulatorTable;
use crate::buffer::send_copy::{SendCopyPool, SlotOwner, SlotReservation};
use crate::tls::buffered::buffered_mut;
use crate::tls::*;

use super::PoolChunk;

/// Feed received ciphertext into the TLS connection, decrypt plaintext into
/// the accumulator, and place any TLS output (handshake responses, alerts)
/// in `out`.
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

    let mut cursor = io::Cursor::new(ciphertext);
    while cursor.position() < ciphertext.len() as u64 {
        match buffered_mut(tls_conn).read_tls(&mut cursor) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                return TlsRecvResult::Error(e);
            }
        }
        let state = match buffered_mut(tls_conn).process_new_packets() {
            Ok(state) => state,
            Err(e) => {
                if tls_conn.conn.wants_write() {
                    let _ = take_tls_output_chunks(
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

        if state.plaintext_bytes_to_read() > 0
            && !drain_tls_plaintext(tls_conn, accumulators, conn_index)
        {
            return TlsRecvResult::Error(crate::accumulator::recv_cap_exceeded());
        }
    }

    let state = match buffered_mut(tls_conn).process_new_packets() {
        Ok(state) => state,
        Err(e) => {
            if tls_conn.conn.wants_write() {
                let _ =
                    take_tls_output_chunks(tls_conn, send_copy_pool, conn_index, generation, out);
            }
            return TlsRecvResult::Error(record_layer_error(e));
        }
    };

    if state.plaintext_bytes_to_read() > 0
        && !drain_tls_plaintext(tls_conn, accumulators, conn_index)
    {
        return TlsRecvResult::Error(crate::accumulator::recv_cap_exceeded());
    }

    if tls_conn.conn.wants_write() {
        let placed = if out.holding() {
            None
        } else {
            take_counted_tls_output_chunks(
                tls_conn,
                send_copy_pool,
                conn_index,
                generation,
                state.tls_bytes_to_write(),
                out.chunks,
            )
        };
        let placed = match placed {
            Some(placed) => placed,
            None => take_tls_output_chunks(tls_conn, send_copy_pool, conn_index, generation, out),
        };
        if !placed {
            return TlsRecvResult::Error(io::Error::other("TLS output could not be written"));
        }
    }

    let peer_closed = state.peer_has_closed();
    if peer_closed {
        tls_conn.peer_sent_close_notify = true;
    }

    if was_handshaking && !tls_conn.conn.is_handshaking() {
        tls_conn.handshake_complete = true;
        return TlsRecvResult::HandshakeJustCompleted { peer_closed };
    }

    if peer_closed {
        return TlsRecvResult::Closed;
    }

    TlsRecvResult::Ok
}

/// Place pending TLS output in `out`. Returns `false` on a `write_tls` error.
pub(super) fn flush_tls_output_buffered(
    tls_table: &mut TlsTable,
    send_copy_pool: &mut SendCopyPool,
    conn_index: u32,
    generation: u32,
    out: &mut super::TlsOutput<'_>,
) -> bool {
    if let Some(tls_conn) = tls_table.get_mut(conn_index) {
        take_tls_output_chunks(tls_conn, send_copy_pool, conn_index, generation, out)
    } else {
        true
    }
}

/// `io::Write` adapter landing `write_tls` output directly into `SendCopyPool`
/// slots reserved under `permit`.
struct PoolWriter<'a> {
    pool: &'a mut SendCopyPool,
    permit: &'a mut SlotReservation,
    current: Option<(u16, *mut u8, usize, usize)>,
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

    fn into_filled(mut self) -> Vec<(u16, u32)> {
        self.seal_current();
        std::mem::take(&mut self.filled)
    }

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
                            return Ok(copied);
                        }
                        return Err(io::Error::other("TLS ciphertext bound beaten"));
                    }
                }
            }
            let (_, ptr, cap, used) = self.current.as_mut().expect("just ensured");
            let n = (buf.len() - copied).min(*cap - *used);
            // SAFETY: `ptr` is the base of an in-use pool slot of size `cap`;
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

pub(super) fn drain_tls_output(tls_conn: &mut TlsConn) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    while tls_conn.conn.wants_write() {
        if buffered_mut(tls_conn).write_tls(&mut out)? == 0 {
            break;
        }
    }
    Ok(out)
}

pub(super) fn take_tls_output_chunks(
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

fn take_counted_tls_output_chunks(
    tls_conn: &mut TlsConn,
    send_copy_pool: &mut SendCopyPool,
    conn_index: u32,
    generation: u32,
    pending: usize,
    out: &mut Vec<PoolChunk>,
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
        out.push(PoolChunk { slot, ptr, len });
    }
    Some(true)
}

pub(super) fn encrypt_to_chunks_buffered(
    tls_table: &mut TlsTable,
    send_copy_pool: &mut SendCopyPool,
    conn_index: u32,
    plaintext: &[u8],
    permit: &mut SlotReservation,
) -> io::Result<Vec<PoolChunk>> {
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
            writer.release_all();
            return Err(io::Error::other("TLS encryption made no progress"));
        }
    }

    let filled = writer.into_filled();
    let mut chunks = Vec::with_capacity(filled.len());
    for (slot, len) in filled {
        let (ptr, _) = send_copy_pool.current_ptr_remaining(slot);
        chunks.push(PoolChunk { slot, ptr, len });
    }
    Ok(chunks)
}
