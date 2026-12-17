//! The portable driver's half of the buffered TLS engine: feed received
//! ciphertext and encrypt TLS output into `Vec<u8>` buffers for the
//! connection's send queue. The engine itself, and what both drivers share,
//! is in `tls/buffered.rs`.
// Without the `tls-buffered` feature, `TlsTable::create`/`create_client`
// select the unbuffered engine and the dispatchers in `tls/backend_mio.rs`
// never route here, so every item in this file is compiled-but-unselected, as
// in `tls/buffered.rs`.
#![cfg_attr(not(feature = "tls-buffered"), allow(dead_code))]

use std::io;

use crate::accumulator::AccumulatorTable;
use crate::tls::buffered::{BufferedKind, buffered_mut};
use crate::tls::*;

use super::borrow_conn_and_buf;

/// Buffered-engine half of [`super::feed_tls_received_mio`]:
/// feed received ciphertext into the TLS connection, decrypt plaintext into the
/// accumulator, and append any TLS output (handshake responses, alerts) to
/// `out`, for the caller to queue as sends.
pub(super) fn feed_tls_recv_mio_buffered(
    tls_table: &mut TlsTable,
    accumulators: &mut AccumulatorTable,
    out: &mut Vec<Vec<u8>>,
    conn_index: u32,
    ciphertext: &[u8],
) -> TlsRecvResult {
    let tls_conn = match tls_table.conns[conn_index as usize].as_mut() {
        Some(tc) => tc,
        None => return TlsRecvResult::Closed,
    };

    let was_handshaking = !tls_conn.handshake_complete;
    let mut peer_closed = false;
    let mut remaining = ciphertext;

    // Feed ciphertext into rustls in a loop. `read_tls` may not consume all
    // input at once (rustls has an internal buffer limit, typically 4KB).
    // After each `read_tls` + `process_new_packets`, drain decrypted plaintext
    // and retry with remaining ciphertext.
    while !remaining.is_empty() {
        let mut cursor = io::Cursor::new(remaining);
        if let Err(e) = buffered_mut(tls_conn).read_tls(&mut cursor) {
            return TlsRecvResult::Error(e);
        }
        let consumed = cursor.position() as usize;
        if consumed == 0 {
            // read_tls consumed nothing — shouldn't happen with a non-empty
            // cursor, but guard against infinite loops.
            break;
        }
        remaining = &remaining[consumed..];

        // Drive the TLS state machine.
        let state = match buffered_mut(tls_conn).process_new_packets() {
            Ok(state) => state,
            Err(e) => {
                // Try to flush alert before returning error.
                if tls_conn.conn.wants_write() {
                    flush_tls_output_mio_inner(tls_conn, &mut tls_table.write_buf, out);
                }
                return TlsRecvResult::Error(record_layer_error(e));
            }
        };

        // Read decrypted plaintext into accumulator.
        if state.plaintext_bytes_to_read() > 0
            && !drain_tls_plaintext(tls_conn, accumulators, conn_index)
        {
            return TlsRecvResult::Error(crate::accumulator::recv_cap_exceeded());
        }

        // Queue any TLS output (handshake messages, alerts, etc.).
        if tls_conn.conn.wants_write() {
            flush_tls_output_mio_inner(tls_conn, &mut tls_table.write_buf, out);
        }

        if state.peer_has_closed() {
            peer_closed = true;
            tls_conn.peer_sent_close_notify = true;
        }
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

/// Buffered-engine half of [`super::flush_tls_output_mio_queued`]:
/// append rustls' pending TLS output to `out`.
pub(super) fn flush_tls_output_mio_queued_buffered(
    tls_table: &mut TlsTable,
    out: &mut Vec<Vec<u8>>,
    conn_index: u32,
) {
    let (conn_slot, write_buf) = borrow_conn_and_buf(tls_table, conn_index);
    if let Some(tls_conn) = conn_slot {
        flush_tls_output_mio_inner(tls_conn, write_buf, out);
    }
}

/// Inner flush for mio: append rustls' output to `out`, which the driver
/// queues on the connection behind the ciphertext already queued there, so
/// records keep their order.
fn flush_tls_output_mio_inner(
    tls_conn: &mut TlsConn,
    write_buf: &mut Vec<u8>,
    out: &mut Vec<Vec<u8>>,
) {
    write_buf.clear();
    if drain_tls_output(tls_conn, write_buf).is_err() {
        return;
    }

    if write_buf.is_empty() {
        return;
    }

    out.push(std::mem::take(write_buf));
}

/// Append all of rustls' pending TLS output to `buf`. One `write_tls` call
/// writes at most 64 of rustls' buffered chunks, so a flight of more records
/// than that takes several calls. The rest would stay in rustls until the
/// next receive or send, which a peer waiting for the rest of the flight
/// does not cause.
fn drain_tls_output(tls_conn: &mut TlsConn, buf: &mut Vec<u8>) -> io::Result<()> {
    while tls_conn.conn.wants_write() {
        if buffered_mut(tls_conn).write_tls(buf)? == 0 {
            break;
        }
    }
    Ok(())
}

/// Buffered-engine half of [`super::close_notify_mio`]: queue
/// the alert on the rustls connection and return what rustls holds, the
/// alert last.
pub(super) fn close_notify_mio_buffered(
    tls_table: &mut TlsTable,
    conn_index: u32,
) -> Option<Vec<u8>> {
    let (conn_slot, write_buf) = borrow_conn_and_buf(tls_table, conn_index);
    let tls_conn = conn_slot.as_mut()?;
    buffered_mut(tls_conn).send_close_notify();
    write_buf.clear();
    if drain_tls_output(tls_conn, write_buf).is_err() || write_buf.is_empty() {
        return None;
    }
    tls_conn.close_notify_sent = true;
    Some(std::mem::take(write_buf))
}

/// Buffered-engine half of [`super::encrypt_for_send_mio`]:
/// encrypt plaintext and return the ciphertext bytes, which the caller
/// queues on the connection.
pub(super) fn encrypt_for_send_mio_buffered(
    tls_table: &mut TlsTable,
    conn_index: u32,
    plaintext: &[u8],
) -> io::Result<Vec<u8>> {
    let (conn_slot, _write_buf) = borrow_conn_and_buf(tls_table, conn_index);
    let tls_conn = conn_slot.as_mut().ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotConnected, "no TLS state for connection")
    })?;
    let buffered = tls_conn
        .conn
        .as_buffered_mut()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    encrypt_buffered(buffered, plaintext)
}

/// Encrypt `plaintext` on `buffered` and return all of the ciphertext.
fn encrypt_buffered(buffered: &mut BufferedKind, plaintext: &[u8]) -> io::Result<Vec<u8>> {
    // Interleave writer().write with write_tls draining: rustls caps its
    // ciphertext buffer at 64 KiB, so a single write_all of a larger
    // plaintext fails with WriteZero after the first 64 KiB was already
    // encrypted (same fix as the io_uring path's encrypt_to_sends).
    let mut ciphertext = Vec::with_capacity(plaintext.len() + 128);
    let mut offset = 0;
    while offset < plaintext.len() {
        let n = buffered
            .writer()
            .write(&plaintext[offset..])
            .map_err(io::Error::other)?;
        offset += n;
        let before = ciphertext.len();
        // One `write_tls` call writes at most 64 records, and one `write`
        // makes more than that when the records are small
        // (`max_fragment_size`).
        while buffered.wants_write() {
            if buffered
                .write_tls(&mut ciphertext)
                .map_err(io::Error::other)?
                == 0
            {
                break;
            }
        }
        if n == 0 && ciphertext.len() == before {
            return Err(io::Error::other("TLS encryption made no progress"));
        }
    }

    Ok(ciphertext)
}

#[cfg(test)]
mod mio_flush_tests {
    use super::*;
    use crate::tls::buffered::test_support::*;
    use std::io::{Cursor, Read};

    /// As [`handshaked`], with the server's records limited to
    /// `max_fragment_size` bytes.
    fn handshaked_with_max_fragment(max_fragment_size: usize) -> (BufferedKind, BufferedKind) {
        handshaked_with(ringline_tls::DEFAULT_VERSIONS, Some(max_fragment_size))
    }

    /// Decrypt `ciphertext` at `to`, draining plaintext after each record so
    /// rustls' received-plaintext limit does not stop it, and return how many
    /// plaintext bytes it carried.
    fn decrypted_len(to: &mut BufferedKind, ciphertext: &[u8]) -> usize {
        let mut cursor = Cursor::new(ciphertext);
        let mut total = 0;
        let mut buf = vec![0u8; 64 * 1024];
        while (cursor.position() as usize) < ciphertext.len() {
            if to.read_tls(&mut cursor).unwrap() == 0 {
                break;
            }
            to.process_new_packets().unwrap();
            loop {
                match to.reader().read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("{e}"),
                }
            }
        }
        total
    }

    /// A flush queues every record rustls holds, not only the first 64.
    #[test]
    fn a_flush_queues_more_than_64_records() {
        let (server, mut client) = handshaked();
        let mut tls_conn = wrap_server(server);
        for _ in 0..100 {
            buffered_mut(&mut tls_conn)
                .writer()
                .write_all(&[0x5A; 10])
                .unwrap();
        }
        let mut out = Vec::new();
        let mut buf = Vec::new();
        flush_tls_output_mio_inner(&mut tls_conn, &mut buf, &mut out);
        assert!(!tls_conn.conn.wants_write(), "output left in rustls");
        let cipher: Vec<u8> = out.concat();
        assert_eq!(decrypted_len(&mut client, &cipher), 1000);
    }

    /// A send whose records are small enough that one rustls write makes more
    /// than 64 of them returns all of its ciphertext.
    #[test]
    fn a_send_of_more_than_64_records_is_encrypted_in_full() {
        let (mut server, mut client) = handshaked_with_max_fragment(512);
        let plaintext = vec![0x5A; 64 * 1024];
        let cipher = encrypt_buffered(&mut server, &plaintext).unwrap();
        assert!(!server.wants_write(), "output left in rustls");
        assert_eq!(decrypted_len(&mut client, &cipher), plaintext.len());
    }
}
