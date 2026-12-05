//! Unbuffered TLS record layer, built on rustls' `UnbufferedConnectionCommon`.
//!
//! Encrypts via `WriteTraffic::encrypt` rather than
//! `writer()`/`write_tls()`. With ringline-tls's ring provider, a TLS 1.3
//! application-data record costs one copy: `CommonState::write_fragments`
//! hands the destination to `MessageEncrypter::encrypt_into`, which copies the
//! plaintext into it and seals it there. With aws-lc-rs on an AES-GCM suite
//! outside FIPS mode, `encrypt_into` seals from the plaintext into the
//! destination (`seal_out_of_place_scatter`) and copies nothing; aws-lc-rs
//! ChaCha20-Poly1305, or aws-lc-rs in FIPS mode, copies once. TLS 1.2 records go through a per-record `PrefixedPayload`
//! and are copied into the destination, 2 copies. The buffered engine pays 2
//! copies on both versions. On receive, on TLS 1.2 and 1.3,
//! `ReadTraffic::next_record` lends each record from the
//! [`super::ciphertext::CiphertextBuf`] it was decrypted in, and [`drive`]
//! copies it into the recv accumulator (or, with no accumulator, a pending
//! `Vec`).
//!
//! The engine is also the prerequisite for kTLS. rustls'
//! `dangerous_into_kernel_connection` — which yields both the extracted
//! secrets and a `KernelConnection` that can still rekey and absorb session
//! tickets — is public only on `UnbufferedClientConnection` and
//! `UnbufferedServerConnection`. (The older `dangerous_extract_secrets`, which
//! earlier revisions of this comment cited, is `#[deprecated]` and exists on
//! the buffered types too, so it never justified this engine.) With rustls
//! 0.23.41 the engine measured ~4-8% faster than the buffered engine on the
//! recv path (`docs/journal/2026-09-unbuffered-tls.md`). ringline-tls 0.1.1
//! lends each decrypted record from `incoming_tls` instead of copying it into
//! `received_plaintext`, on this engine only; the gap has not been measured
//! since.
//!
//! The default engine, selected per connection in `TlsTable::create` unless the
//! `tls-buffered` feature is on, and driven end-to-end on both backends through
//! their dispatcher modules (`super::backend_mio`, `super::backend_uring`). The
//! backends differ only in where the ciphertext lands: a `Vec` on the
//! connection's pending-send FIFO for mio, `SendCopyPool` slots for io_uring
//! (see `docs/journal/2026-09-unbuffered-tls.md`).
//!
//! [`feed`] ingests received ciphertext through
//! [`super::ciphertext::CiphertextBuf`] and runs [`drive`], the
//! `ConnectionState` loop, until it blocks; handshake records and alerts land
//! in the caller's `out` buffer, decrypted plaintext in the recv accumulator.
//! [`encrypt_to_vec`]/[`encrypt_chunk`] are the send path, and
//! [`queue_close_notify`] the shutdown one.

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;

use ringline_tls::client::{ClientConnectionData, UnbufferedClientConnection};
use ringline_tls::pki_types::ServerName;
use ringline_tls::server::{ServerConnectionData, UnbufferedServerConnection};
use ringline_tls::unbuffered::{
    ConnectionState, EncodeError, EncodeTlsData, EncryptError, UnbufferedStatus,
};

use super::TlsConn;
use super::ciphertext::{CiphertextBuf, INITIAL_SHRINK_TO, MAX_SINGLE_APPEND, MIN_CIPHERTEXT_CAP};
use crate::accumulator::AccumulatorTable;

/// A rustls connection driven through the *unbuffered* API
/// (`process_tls_records` + `WriteTraffic::encrypt`).
pub enum UnbufferedKind {
    Server(UnbufferedServerConnection),
    Client(UnbufferedClientConnection),
}

impl UnbufferedKind {
    pub fn wants_write(&self) -> bool {
        match self {
            UnbufferedKind::Server(c) => c.wants_write(),
            UnbufferedKind::Client(c) => c.wants_write(),
        }
    }

    pub fn is_handshaking(&self) -> bool {
        match self {
            UnbufferedKind::Server(c) => c.is_handshaking(),
            UnbufferedKind::Client(c) => c.is_handshaking(),
        }
    }

    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            UnbufferedKind::Server(c) => c.alpn_protocol(),
            UnbufferedKind::Client(c) => c.alpn_protocol(),
        }
    }

    pub fn negotiated_cipher_suite(&self) -> Option<ringline_tls::SupportedCipherSuite> {
        match self {
            UnbufferedKind::Server(c) => c.negotiated_cipher_suite(),
            UnbufferedKind::Client(c) => c.negotiated_cipher_suite(),
        }
    }

    pub fn protocol_version(&self) -> Option<ringline_tls::ProtocolVersion> {
        match self {
            UnbufferedKind::Server(c) => c.protocol_version(),
            UnbufferedKind::Client(c) => c.protocol_version(),
        }
    }

    // No `send_close_notify` here: it's buffered-only, not just
    // differently-shaped for this engine. `CommonState::send_close_notify(&mut
    // self)` is unreachable from here at all --
    // `UnbufferedServerConnection`/`UnbufferedClientConnection` `DerefMut`
    // down to `UnbufferedConnectionCommon<Data>`, but
    // `UnbufferedConnectionCommon` implements only `Deref` (not `DerefMut`)
    // to `CommonState` (verified against rustls 0.23.41's `src/conn.rs`),
    // and Rust's deref coercion requires `DerefMut` at every step. This
    // isn't a gap: rustls's unbuffered API expresses close_notify
    // differently on purpose -- `docs/tls-unbuffered-design.md` ("###
    // close_notify") already designs the real mechanism,
    // `WriteTraffic::queue_close_notify(&mut self, outgoing_tls: &mut
    // [u8])`, reachable only from inside the `process_tls_records` state
    // machine. That is what [`queue_close_notify`] below does, and both
    // backends' close paths go through it. `TlsConnKind::send_close_notify`
    // doesn't exist either, for the same reason -- see
    // `buffered::BufferedKind::send_close_notify` and
    // `TlsTable::send_close_notify_queued`, its one caller.
}

/// A TLS connection driven by the unbuffered engine, alongside the state the
/// buffered engine instead keeps inside rustls: the incoming-ciphertext
/// buffer, a stash for plaintext that surfaced on a path with nowhere to put
/// it, and the chunk-sizing cache [`encrypt_chunk`] reads on every send.
pub struct UnbufferedConn {
    kind: UnbufferedKind,
    /// Received ciphertext awaiting `process_tls_records`. Deliberately sized
    /// from the module constants rather than a `Config` knob: the cap only has
    /// to clear `MIN_CIPHERTEXT_CAP`'s no-deadlock floor, and adding public
    /// surface for it would be hard to walk back. Revisit if a rig sweep shows
    /// the cap binding — see `docs/journal/2026-09-unbuffered-tls.md`.
    incoming: CiphertextBuf,
    /// Plaintext popped from `ReadTraffic` while no accumulator was
    /// available (i.e. the send path drove the state machine and found
    /// application data pending). The recv path drains this into the accumulator
    /// before touching rustls again, so the byte stream keeps its order.
    ///
    /// Expected to stay empty: the recv path always drives until no plaintext
    /// remains. It exists so that a state machine that surprises us loses
    /// throughput, not bytes.
    pending_plaintext: VecDeque<Vec<u8>>,
    /// Set once a call into rustls' state machine (`process`) returned an
    /// error, left it in a state the drive does not service, or handed back
    /// a record that could not be encoded. No later call may enter the state
    /// machine: for an error rustls reported, the
    /// record that failed is still at the front of `incoming` (rustls
    /// advances past a record only on success) and rustls may hold an offset
    /// into it for a partial handshake message, so the close path would
    /// deframe the record again and queue a second fatal alert, which rustls
    /// debug-asserts against, and emptying the buffer instead makes rustls
    /// index past its end. An accumulator overflow does not set it: rustls
    /// consumed that record, and the close that follows queues a
    /// close_notify as it does for any open connection.
    failed: bool,
    /// Largest plaintext slice known to encrypt into one output buffer of
    /// `chunk_basis` bytes. Learned from rustls' `required_size` and reused
    /// only when the output buffer cannot hold one whole record, which only
    /// TLS state installed without `Config::validate` reaches. `0` means "not
    /// learned".
    max_plaintext_per_chunk: usize,
    /// Output buffer size `max_plaintext_per_chunk` was learned against. A
    /// different size invalidates it.
    ///
    /// One entry, keyed on that size: a connection alternating between two
    /// destination sizes never hits, and pays an `InsufficientSize` round-trip
    /// on every send. Correct, just worthless. It cannot happen today —
    /// `SendCopyPool::alloc_raw_reserved` hands back the uniform `slot_size`
    /// for every slot — but `docs/tls-unbuffered-design.md`'s chunk-size open question
    /// floats giving TLS its own slot class, which would introduce exactly
    /// that. Widen the cache then, against the real io_uring shape, not
    /// speculatively now.
    chunk_basis: usize,
    /// The SNI hostname from the ClientHello (a server connection), set
    /// during the handshake.
    sni: Option<String>,
}

impl UnbufferedConn {
    pub fn new_server(
        config: Arc<ringline_tls::ServerConfig>,
    ) -> Result<Self, ringline_tls::Error> {
        Ok(Self::wrap(UnbufferedKind::Server(
            UnbufferedServerConnection::new(config)?,
        )))
    }

    pub fn new_client(
        config: Arc<ringline_tls::ClientConfig>,
        server_name: ServerName<'static>,
    ) -> Result<Self, ringline_tls::Error> {
        Ok(Self::wrap(UnbufferedKind::Client(
            UnbufferedClientConnection::new(config, server_name)?,
        )))
    }

    fn wrap(kind: UnbufferedKind) -> Self {
        Self {
            kind,
            incoming: CiphertextBuf::new(INITIAL_SHRINK_TO, MIN_CIPHERTEXT_CAP),
            pending_plaintext: VecDeque::new(),
            max_plaintext_per_chunk: 0,
            chunk_basis: 0,
            sni: None,
            failed: false,
        }
    }

    /// The SNI hostname the client sent, captured from the ClientHello by
    /// [`sni::capture_server_names`]'s certificate resolver.
    pub fn sni_hostname(&self) -> Option<&str> {
        self.sni.as_deref()
    }

    /// Test-only: rebuild the incoming-ciphertext buffer with a `cap` below
    /// [`MIN_CIPHERTEXT_CAP`], via [`CiphertextBuf::with_cap_unchecked`], so
    /// [`feed`]'s `WouldBlock` backpressure path becomes reachable. A
    /// conforming peer cannot reach it on a real connection — the floor is
    /// sized to prevent exactly that — which would otherwise leave both the
    /// retry and the anti-spin guard untested.
    ///
    /// Panics if ciphertext is pending: the replacement would silently drop
    /// it, and a test that re-caps mid-stream is measuring nothing.
    #[cfg(test)]
    pub(crate) fn set_ciphertext_cap_for_test(&mut self, initial: usize, cap: usize) {
        assert!(
            self.incoming.is_empty(),
            "re-capping would drop pending ciphertext"
        );
        self.incoming = CiphertextBuf::with_cap_unchecked(initial, cap);
    }

    pub fn kind(&self) -> &UnbufferedKind {
        &self.kind
    }

    /// Whether plaintext found on the send path is waiting in
    /// [`Self::pending_plaintext`] for the receive path.
    #[cfg(has_io_uring)]
    pub(crate) fn has_stashed_plaintext(&self) -> bool {
        !self.pending_plaintext.is_empty()
    }

    /// See [`CiphertextBuf::arm_recv`].
    pub(crate) fn arm_recv(&mut self, want: usize) -> Option<(*mut u8, usize)> {
        self.incoming.arm_recv(want)
    }

    /// See [`CiphertextBuf::recv_done`].
    ///
    /// # Safety
    ///
    /// As for [`CiphertextBuf::recv_done`].
    pub(crate) unsafe fn recv_done(&mut self, received: usize) {
        // SAFETY: forwarded to the caller.
        unsafe { self.incoming.recv_done(received) }
    }

    /// See [`CiphertextBuf::take_in_flight`].
    pub(crate) fn take_in_flight(&mut self) -> Option<Vec<u8>> {
        self.incoming.take_in_flight()
    }

    /// Borrow the rustls connection, the ciphertext buffer and the deferred
    /// plaintext stash at once. `process_tls_records` borrows the connection
    /// *and* the slice handed to it, so the state machine cannot reach these
    /// through `&mut self` while a `ConnectionState` is alive.
    pub fn split_mut(
        &mut self,
    ) -> (
        &mut UnbufferedKind,
        &mut CiphertextBuf,
        &mut VecDeque<Vec<u8>>,
        &mut bool,
    ) {
        (
            &mut self.kind,
            &mut self.incoming,
            &mut self.pending_plaintext,
            &mut self.failed,
        )
    }
}

/// `process_tls_records` is implemented separately on
/// `UnbufferedConnectionCommon<ClientConnectionData>` and
/// `<ServerConnectionData>` (the shared body is private), and
/// `ConnectionState<'_, '_, Data>` differs between them — so one non-generic
/// function cannot match on both. This trait dispatches once, at the top of
/// [`drive`], and the state machine below monomorphizes over `Data`.
trait UnbufferedEngine {
    type Data;
    fn process<'c, 'i>(
        &'c mut self,
        incoming: &'i mut [u8],
    ) -> UnbufferedStatus<'c, 'i, Self::Data>;
}

impl UnbufferedEngine for UnbufferedClientConnection {
    type Data = ClientConnectionData;
    fn process<'c, 'i>(
        &'c mut self,
        incoming: &'i mut [u8],
    ) -> UnbufferedStatus<'c, 'i, Self::Data> {
        self.process_tls_records(incoming)
    }
}

impl UnbufferedEngine for UnbufferedServerConnection {
    type Data = ServerConnectionData;
    fn process<'c, 'i>(
        &'c mut self,
        incoming: &'i mut [u8],
    ) -> UnbufferedStatus<'c, 'i, Self::Data> {
        self.process_tls_records(incoming)
    }
}

/// What [`drive`] observed. Mapped to `TlsRecvResult` by the backend wiring.
#[derive(Debug)]
pub(crate) enum DriveOutcome {
    /// The machine ran to a blocking state with nothing else to report.
    Ok,
    /// The handshake completed on this call (edge-triggered, once).
    HandshakeJustCompleted,
    /// The peer sent close_notify, or the connection is fully closed.
    Closed,
    /// Fatal: the connection must be torn down.
    Error(ringline_tls::Error),
    /// A decrypted record ran past `recv_accumulator_max`. The connection
    /// must be torn down; the reader is told `QuotaExceeded`.
    Overflow,
}

/// Drive the unbuffered state machine until it blocks.
///
/// Handshake ciphertext (`EncodeTlsData`) is appended to `out`; the caller
/// transmits it in order. Decrypted plaintext goes to `sink` — `None` on the
/// send path, where any plaintext found is stashed on the connection instead
/// (see [`UnbufferedConn::pending_plaintext`]).
///
/// Application data is *not* encrypted here: that is the send path's
/// `WriteTraffic::encrypt`, which writes straight into a pool slot. `out` only
/// ever carries handshake records and alerts, including the fatal alert
/// rustls queues while reporting the error an `Error` outcome carries.
///
/// When a handshake completion and a close land on the same call, this returns
/// `HandshakeJustCompleted`. That is the same precedence [`fold_outcome`]
/// applies across the chunks of a [`feed`]; its doc comment carries the
/// reasoning, and the rule is stated there alone so the two cannot drift.
pub(crate) fn drive(
    tls_conn: &mut TlsConn,
    sink: Option<&mut AccumulatorTable>,
    out: &mut Vec<u8>,
    conn_index: u32,
) -> DriveOutcome {
    let handshaking = !tls_conn.handshake_complete;
    if handshaking {
        sni::clear();
    }
    let outcome = drive_records(tls_conn, sink, out, conn_index);
    if handshaking
        && let Some(name) = sni::take()
        && let Some(conn) = tls_conn.conn.as_unbuffered_mut()
        && conn.sni.is_none()
    {
        conn.sni = Some(name);
    }
    outcome
}

fn drive_records(
    tls_conn: &mut TlsConn,
    mut sink: Option<&mut AccumulatorTable>,
    out: &mut Vec<u8>,
    conn_index: u32,
) -> DriveOutcome {
    let was_handshaking = !tls_conn.handshake_complete;

    // Anything stashed by an earlier sink-less drive comes out first, so the
    // application sees one ordered byte stream.
    if let Some(s) = sink.as_deref_mut()
        && !drain_pending_plaintext(tls_conn, s, conn_index)
    {
        return DriveOutcome::Overflow;
    }

    let Some(conn) = tls_conn.conn.as_unbuffered_mut() else {
        return DriveOutcome::Error(ringline_tls::Error::General(
            "connection not driven by the unbuffered TLS engine".into(),
        ));
    };
    if conn.failed {
        // See `UnbufferedConn::failed`. No backend drives a connection after
        // its Error arm ran; this keeps the invariant where the field states
        // it.
        return DriveOutcome::Error(ringline_tls::Error::General(
            "TLS connection failed on an earlier receive".into(),
        ));
    }
    let (kind, incoming, pending, failed) = conn.split_mut();

    // `sink` moves into whichever arm runs — the arms are exclusive, so no
    // reborrow is needed here.
    let (outcome, peer_closed) = match kind {
        UnbufferedKind::Server(c) => {
            drive_inner(c, incoming, pending, failed, sink, out, conn_index)
        }
        UnbufferedKind::Client(c) => {
            drive_inner(c, incoming, pending, failed, sink, out, conn_index)
        }
    };

    if peer_closed {
        tls_conn.peer_sent_close_notify = true;
    }
    if matches!(outcome, DriveOutcome::Error(_) | DriveOutcome::Overflow) {
        return outcome;
    }
    if was_handshaking && !tls_conn.conn.is_handshaking() {
        tls_conn.handshake_complete = true;
        return DriveOutcome::HandshakeJustCompleted;
    }
    outcome
}

/// Encode the record `enc` holds into `out`, growing `out` to the size rustls
/// asks for. On an encode error `out` is left as it was.
fn encode_record<D>(
    mut enc: EncodeTlsData<'_, D>,
    out: &mut Vec<u8>,
) -> Result<(), ringline_tls::Error> {
    let start = out.len();
    let mut room = out.capacity().saturating_sub(start).max(1024);
    loop {
        out.resize(start + room, 0);
        match enc.encode(&mut out[start..]) {
            Ok(n) => {
                out.truncate(start + n);
                return Ok(());
            }
            Err(EncodeError::InsufficientSize(need)) => {
                room = need.required_size;
            }
            Err(e) => {
                out.truncate(start);
                return Err(ringline_tls::Error::General(e.to_string()));
            }
        }
    }
}

/// The state machine proper, monomorphized per connection role.
///
/// Returns the outcome plus whether the peer's close_notify was observed (the
/// caller owns `TlsConn`'s flags; this function only sees the rustls half).
fn drive_inner<C: UnbufferedEngine>(
    conn: &mut C,
    incoming: &mut CiphertextBuf,
    pending: &mut VecDeque<Vec<u8>>,
    failed: &mut bool,
    mut sink: Option<&mut AccumulatorTable>,
    out: &mut Vec<u8>,
    conn_index: u32,
) -> (DriveOutcome, bool) {
    let mut peer_closed = false;
    let mut closed = false;
    let mut sink_overflow = false;

    loop {
        let status = conn.process(incoming.pending());
        let mut discard = status.discard;
        // `blocked` means the machine cannot progress without more input from
        // the peer or another call from us; that is the loop's exit condition.
        let mut blocked = false;
        let mut error: Option<ringline_tls::Error> = None;

        match status.state {
            Err(e) => {
                error = Some(e);
            }
            Ok(ConnectionState::ReadTraffic(mut rt)) => {
                while let Some(record) = rt.next_record() {
                    match record {
                        Ok(r) => {
                            // The record's own bytes in `incoming`: ringline-tls
                            // lends the record from where it was decrypted, so
                            // they are counted here, on top of
                            // `UnbufferedStatus::discard`. Leaving them out
                            // fails the next `process` with `DecryptError`.
                            discard += r.discard;
                            // Overflow drops this record where the `None` arm
                            // below would stash it: its `r.discard` is already
                            // counted above, so its bytes leave `incoming`
                            // either way, and overflow returns `Error` —
                            // teardown, no retry. Stashing would only defer
                            // bytes nobody will read.
                            match sink.as_deref_mut() {
                                Some(accs) => {
                                    if !accs.append(conn_index, r.payload) {
                                        sink_overflow = true;
                                        break;
                                    }
                                }
                                None => {
                                    crate::accumulator::note_copied(r.payload.len());
                                    pending.push_back(r.payload.to_vec());
                                }
                            }
                        }
                        Err(e) => {
                            error = Some(e);
                            break;
                        }
                    }
                }
            }
            Ok(ConnectionState::EncodeTlsData(enc)) => {
                // `encode` is all-or-nothing on one contiguous buffer. The
                // record goes into `out`, which io_uring copies into pool
                // slots and mio queues as it is. Handshake-only; the data path
                // never comes through here.
                if let Err(e) = encode_record(enc, out) {
                    error = Some(e);
                }
            }
            Ok(ConnectionState::TransmitTlsData(mut transmit)) => {
                // Everything encoded so far is in `out`, and the caller queues
                // `out` through the per-connection send queue before any later
                // record — so from rustls' point of view it is transmitted.
                // `may_encrypt_app_data` is deliberately not consulted:
                // ringline exposes no early-data API, so there is never app
                // data waiting at this point.
                let _ = transmit.may_encrypt_app_data();
                transmit.done();
            }
            Ok(ConnectionState::BlockedHandshake) => blocked = true,
            Ok(ConnectionState::WriteTraffic(_)) => blocked = true,
            Ok(ConnectionState::PeerClosed) => {
                peer_closed = true;
            }
            Ok(ConnectionState::Closed) => {
                closed = true;
                blocked = true;
            }
            Ok(ConnectionState::ReadEarlyData(_)) => {
                // Ringline exposes no 0-RTT API. Treated as a protocol error
                // rather than silently dropped, per the design doc.
                error = Some(ringline_tls::Error::General(
                    "TLS early data received but not supported".into(),
                ));
            }
            // `ConnectionState` is `#[non_exhaustive]`: a rustls upgrade can
            // introduce a state this loop does not know how to service.
            // Failing the connection beats spinning on it forever.
            Ok(_) => {
                error = Some(ringline_tls::Error::General(
                    "unhandled rustls unbuffered connection state".into(),
                ));
            }
        }

        // `status` is dead here, so the ciphertext buffer is free again.
        incoming.discard(discard);

        if let Some(e) = error {
            // For an error rustls reported, it appends the fatal alert to its
            // output while reporting it, and the state machine hands a queued
            // record back only on the next call: make that call, so the alert
            // leaves with the error and the peer does not read a bare FIN.
            // For an error of this loop's own (an unserviced state, a failed
            // encode) the call encodes whatever record rustls had queued
            // next, or nothing. Both backends queue `out` whatever the
            // outcome.
            let status = conn.process(incoming.pending());
            let discard = status.discard;
            if let Ok(ConnectionState::EncodeTlsData(enc)) = status.state {
                let _ = encode_record(enc, out);
            }
            incoming.discard(discard);
            // No further call enters the machine for this connection:
            // `drive`, `queue_close_notify` and `encrypt_chunk` return
            // without processing once the flag is set.
            *failed = true;
            return (DriveOutcome::Error(e), peer_closed);
        }
        if sink_overflow {
            return (DriveOutcome::Overflow, peer_closed);
        }
        if blocked {
            break;
        }
    }

    if closed || peer_closed {
        (DriveOutcome::Closed, peer_closed)
    } else {
        (DriveOutcome::Ok, peer_closed)
    }
}

/// Fold a chunk's outcome into the running one. Edge-triggered signals must
/// survive later chunks of the same feed, so this is a rank, not "last wins":
///
///   Error > HandshakeJustCompleted > Closed > Ok
///
/// `HandshakeJustCompleted` outranks `Closed` because the backends act on it
/// to wake a connect waiter (`wake_connect`) or spawn the accept task, while
/// the `Closed` arm does neither and `close_connection` does not wake connect
/// waiters either — so dropping the completion edge hangs an outbound TLS
/// connect until its timeout. A peer can produce both in one feed by putting
/// its last handshake flight and a close_notify in the same segment. The close
/// is not lost: `peer_sent_close_notify` is set, and the backend wiring reports
/// it as `TlsRecvResult::HandshakeJustCompleted { peer_closed: true }`, which
/// the backends handle as a close after the completion.
///
/// `Error` outranks everything, though `feed` returns early on it today.
fn fold_outcome(last: DriveOutcome, next: DriveOutcome) -> DriveOutcome {
    fn rank(o: &DriveOutcome) -> u8 {
        match o {
            DriveOutcome::Ok => 0,
            DriveOutcome::Closed => 1,
            DriveOutcome::HandshakeJustCompleted => 2,
            DriveOutcome::Error(_) | DriveOutcome::Overflow => 3,
        }
    }
    if rank(&next) >= rank(&last) {
        next
    } else {
        last
    }
}

/// Append received ciphertext and drive the state machine over it.
///
/// `ciphertext` is chunked at [`MAX_SINGLE_APPEND`]: `CiphertextBuf::append`
/// `debug_assert`s that bound (silent in release). Neither driver's receive
/// path comes here with ciphertext: each receives into the buffer
/// ([`UnbufferedConn::arm_recv`]) and calls [`drive`]. The drivers call this
/// with empty `ciphertext` to flush; tests pass ciphertext.
///
/// `append` is all-or-nothing and returns `WouldBlock` when the buffer holds
/// only live data. That is backpressure, not an error: drive first (which
/// discards what rustls consumed), then retry. If a drive frees nothing and
/// the append still refuses, the connection is unrecoverable — `append` would
/// otherwise be retried forever. `MIN_CIPHERTEXT_CAP` is sized so this cannot
/// happen for a conforming peer; the check is what stops a non-conforming one
/// from spinning the worker.
pub(crate) fn feed(
    tls_conn: &mut TlsConn,
    mut sink: Option<&mut AccumulatorTable>,
    out: &mut Vec<u8>,
    ciphertext: &[u8],
    conn_index: u32,
) -> DriveOutcome {
    let mut last = DriveOutcome::Ok;
    for chunk in ciphertext.chunks(MAX_SINGLE_APPEND) {
        loop {
            let Some(conn) = tls_conn.conn.as_unbuffered_mut() else {
                return DriveOutcome::Error(ringline_tls::Error::General(
                    "connection not driven by the unbuffered TLS engine".into(),
                ));
            };
            let (_, incoming, _, _) = conn.split_mut();
            let before = incoming.len();
            match incoming.append(chunk) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    // Drain, then retry. Each retry requires the drive to have
                    // strictly shrunk the live set, so the loop terminates; a
                    // drive that frees nothing means the buffer is full of data
                    // rustls will not consume.
                    let outcome = drive(tls_conn, sink.as_deref_mut(), out, conn_index);
                    if matches!(outcome, DriveOutcome::Error(_) | DriveOutcome::Overflow) {
                        return outcome;
                    }
                    let (_, incoming, _, _) = tls_conn
                        .conn
                        .as_unbuffered_mut()
                        .expect("engine checked above")
                        .split_mut();
                    if incoming.len() >= before {
                        return DriveOutcome::Error(ringline_tls::Error::General(
                            "TLS ciphertext buffer full and undrainable".into(),
                        ));
                    }
                    last = fold_outcome(last, outcome);
                }
                Err(e) => {
                    return DriveOutcome::Error(ringline_tls::Error::General(e.to_string()));
                }
            }
        }
        let outcome = drive(tls_conn, sink.as_deref_mut(), out, conn_index);
        if matches!(outcome, DriveOutcome::Error(_) | DriveOutcome::Overflow) {
            return outcome;
        }
        last = fold_outcome(last, outcome);
    }
    // An empty feed is a deliberate flush, not a no-op: `chunks()` yields
    // nothing for an empty slice, so without this the loop body never runs and
    // the machine is never driven. Callers rely on it to make an idle
    // connection emit — a fresh client has a ClientHello waiting with no input
    // to deframe, which is exactly how the backends kick off an outbound
    // handshake once the TCP connect completes.
    if ciphertext.is_empty() {
        return drive(tls_conn, sink, out, conn_index);
    }
    last
}

/// Smallest destination buffer worth attempting. Below roughly this size the
/// per-record overhead (5-byte header plus the AEAD tag, and on TLS 1.2 an
/// explicit nonce) leaves too little room for the shrink loop to converge on:
/// it would walk the chunk down to zero and fail anyway, so the caller is told
/// straight away instead.
pub(crate) const MIN_ENCRYPT_DST: usize = 64;

/// Encrypt as much of `plaintext` as fits in `dst`, in one or more TLS
/// records. Returns `(plaintext_consumed, ciphertext_written)`.
///
/// With the ring provider, a TLS 1.3 record is sealed in `dst`: the plaintext
/// is copied once, into `dst`, and encrypted there
/// (`MessageEncrypter::encrypt_into`). With aws-lc-rs on AES-GCM outside FIPS
/// mode it is sealed from `plaintext` into `dst`, with no copy. A TLS 1.2
/// record is sealed in a per-record buffer and then copied into `dst`.
///
/// `encrypt` is all-or-nothing on its output: too small a buffer writes
/// nothing and reports `required_size` for the payload it was handed. The
/// chunk size is therefore shrunk from that report — never from a hardcoded
/// record overhead, which differs between TLS 1.2 (explicit nonce) and TLS 1.3
/// (content-type byte). When `dst` cannot hold one whole record the
/// converged size is cached on the connection so later sends do not pay the
/// retry.
///
/// `dst` also carries any TLS records rustls had queued for sending — a
/// TLS 1.3 `key_update`, most notably: `write_plaintext` drains `sendable_tls`
/// into the front of `outgoing_tls` ahead of the application-data fragments,
/// and sizes `required_size` to include them (verified against ringline-tls
/// 0.1.1's `CommonState::{check_required_size, write_fragments}`). So the
/// caller need only transmit `dst` in order; there is no second stream to
/// interleave, and `ciphertext_written` can exceed what this chunk's own
/// records account for.
pub(crate) fn encrypt_chunk(
    tls_conn: &mut TlsConn,
    plaintext: &[u8],
    dst: &mut [u8],
) -> io::Result<(usize, usize)> {
    if plaintext.is_empty() {
        return Ok((0, 0));
    }
    if dst.len() < MIN_ENCRYPT_DST {
        return Err(io::Error::other(
            "TLS destination buffer too small to hold one record",
        ));
    }
    // Read before the borrow below: the hint has to be denominated in *this*
    // connection's records, not the default ones.
    let fragment_len = tls_conn.max_plaintext_per_record;
    let record_overhead = crate::tls::negotiated_record_overhead(&tls_conn.conn);
    let conn = tls_conn
        .conn
        .as_unbuffered_mut()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    if conn.failed {
        // See `UnbufferedConn::failed`; the connection is closing.
        return Err(io::Error::other(
            "TLS connection failed on receive; connection closing",
        ));
    }

    let record_wire_len = fragment_len + record_overhead;
    let whole = dst.len() / record_wire_len;
    let hint = if conn.chunk_basis == dst.len() && conn.max_plaintext_per_chunk > 0 {
        conn.max_plaintext_per_chunk
    } else {
        // Start from the largest whole number of maximum-size records `dst`
        // can hold, not from `dst.len()`.
        //
        // Asking for `dst.len()` bytes of plaintext always overshoots, because
        // the ciphertext is larger than the plaintext: rustls fragments the
        // request, reports `required_size`, and the retry loop scales the chunk
        // down *proportionally* — which lands just under a fragment boundary
        // rather than on it. At a 16384-byte slot, the default fragment size
        // and TLS 1.3, that caches 16362, so a 256 KiB send is split into 17
        // records where the buffered engine emits 16. Worse, for any `dst` in
        // (16428, 2 * MAX_RECORD_WIRE_LEN) the loop converges on a chunk
        // spanning a full record *plus a sliver*, doubling the record count
        // outright (31 records for 256 KiB at a 16512-byte slot).
        //
        // Whole records avoid both: `whole * MAX_FRAGMENT_LEN` of plaintext
        // encrypts to exactly `whole * MAX_RECORD_WIRE_LEN` of ciphertext,
        // which fits by construction, so the common case needs no retry at all
        // and each call fills `dst` with none of it wasted on a sliver record.
        //
        // `whole == 0` means `dst` cannot hold even one full record; at the
        // default fragment size on TLS 1.3 a 16384-byte slot misses it by 22
        // bytes. There is no whole-record answer, so fall back to the previous
        // behaviour and let the retry loop find the largest chunk that fits.
        //
        // Both terms are the *connection's* record size, not
        // `MAX_FRAGMENT_LEN`/`MAX_RECORD_WIRE_LEN`. Those constants describe a
        // default-configured TLS 1.3 connection, and using them for a
        // connection with an overridden `max_fragment_size` is not a
        // pessimisation but a correctness bug: any `F` below ~16382 makes
        // `whole == 0` for every slot the caller can reasonably size, the retry
        // loop then converges *below* `F`, and that converged value is cached
        // for the rest of the connection. Series PR 8's unbuffered slot bound
        // (`slots = records`) is an upper bound only while a slot carries at
        // least one whole record, so caching less than `F` turns admission
        // into an under-estimate — and by departure 1 an under-estimate closes
        // the connection rather than applying backpressure. The wire term is
        // the connection's negotiated record overhead
        // (`negotiated_record_overhead`), so the hint is sized for the version
        // this connection uses.
        if whole == 0 {
            dst.len()
        } else {
            whole * fragment_len
        }
    };
    let mut chunk = plaintext.len().min(hint.max(1));

    // Set only when rustls actually made us shrink. A short final send would
    // otherwise cache its own tiny size as the connection's ceiling and every
    // later send would start from there.
    //
    // Cached only when `dst` cannot hold one whole record (`whole == 0`),
    // where the retry loop is the only way to find a chunk that fits. With
    // `whole >= 1` the whole-record hint fits by construction, so a shrink
    // there comes from records rustls had queued (a key_update reply, the
    // key_update rustls sends when its traffic keys near their limit, or both)
    // riding in the same `dst`, and applies to this call only. Caching it
    // would leave every later chunk under one record for this `dst` size, and
    // `CiphertextCapacity::slots_unbuffered` (one record per slot) would then
    // under-count.
    let mut learned: Option<usize> = None;

    let (kind, incoming, _, failed) = conn.split_mut();
    let (result, peer_closed) = match kind {
        UnbufferedKind::Server(c) => encrypt_with(
            c,
            incoming,
            failed,
            plaintext,
            dst,
            &mut chunk,
            &mut learned,
        ),
        UnbufferedKind::Client(c) => encrypt_with(
            c,
            incoming,
            failed,
            plaintext,
            dst,
            &mut chunk,
            &mut learned,
        ),
    };
    // Recorded before the `?`: the edge is consumed either way, and an
    // encrypt that fails on a closed connection still owes the flag.
    if peer_closed {
        tls_conn.peer_sent_close_notify = true;
    }
    let written = result?;

    if let Some(learned) = learned
        && whole == 0
    {
        let conn = tls_conn
            .conn
            .as_unbuffered_mut()
            .expect("engine checked above");
        conn.chunk_basis = dst.len();
        conn.max_plaintext_per_chunk = learned;
    }
    Ok((chunk, written))
}

/// Obtain `WriteTraffic` and encrypt, shrinking `chunk` until the ciphertext
/// fits `dst`. Returns bytes written into `dst`.
///
/// The state machine is entered exactly once and the retries reuse the same
/// `WriteTraffic`. Re-entering `process_tls_records` between attempts would be
/// wrong, not just wasteful: a failed `encrypt` has already moved a queued
/// `key_update` reply into `sendable_tls` (`write_plaintext` calls
/// `perhaps_write_key_update` before `check_required_size`), so the next
/// `process_tls_records` would hand back `EncodeTlsData` instead of
/// `WriteTraffic` and the retry would fail the send. Holding the state means
/// the successful attempt flushes that record into `dst` itself.
fn encrypt_with<C: UnbufferedEngine>(
    conn: &mut C,
    incoming: &mut CiphertextBuf,
    failed: &mut bool,
    plaintext: &[u8],
    dst: &mut [u8],
    chunk: &mut usize,
    learned: &mut Option<usize>,
) -> (io::Result<usize>, bool) {
    let mut peer_closed = false;
    let result = loop {
        let status = conn.process(incoming.pending());
        let discard = status.discard;
        let mut again = false;
        let result = match status.state {
            Ok(ConnectionState::WriteTraffic(mut wt)) => loop {
                match wt.encrypt(&plaintext[..*chunk], dst) {
                    Ok(n) => break Ok(n),
                    Err(EncryptError::InsufficientSize(need)) => {
                        // Scale down proportionally, and always shrink by at least
                        // one byte so the loop cannot stall.
                        let scaled = chunk
                            .saturating_mul(dst.len())
                            .checked_div(need.required_size.max(1))
                            .unwrap_or(0);
                        let next = scaled.min(chunk.saturating_sub(1));
                        if next == 0 {
                            break Err(io::Error::other(
                                "TLS destination buffer too small to hold one record",
                            ));
                        }
                        *chunk = next;
                        *learned = Some(next);
                    }
                    // Narrower than it looks: TLS 1.3 key exhaustion queues a
                    // `key_update` and keeps going, so this is only reached when
                    // the record layer refuses outright (or on TLS 1.2, which
                    // cannot rekey). Either way the connection is finished — there
                    // is no smaller payload that would succeed.
                    Err(EncryptError::EncryptExhausted) => {
                        break Err(io::Error::other(
                            "TLS traffic keys exhausted; connection must close",
                        ));
                    }
                }
            },
            // `EncodeTlsData` is destructive to *construct*: `process_tls_records`
            // pops the record out of `sendable_tls` and moves it into this value
            // (rustls 0.23.41 `conn/unbuffered.rs`), and never puts it back. So
            // letting it fall into the catch-all below would drop a queued TLS
            // record permanently while reporting a bland `WouldBlock`. Encoding it
            // into `dst` is not the alternative: `dst` is an application-data pool
            // slot mid-stream, and a handshake record written there reorders the
            // wire. ringline's own call sites cannot reach this — a `Connection` is
            // only handed out once the handshake completes, and any successful
            // `drive` leaves `sendable_tls` empty — but the engine is one direct
            // call away from it, so the arm is explicit rather than
            // assumed-unreachable. The catch-all is what made the hazard invisible.
            Ok(ConnectionState::EncodeTlsData(_)) => Err(io::Error::other(
                "a queued TLS record was dropped by the encrypt path",
            )),
            // `PeerClosed` is edge-triggered (`emitted_peer_closed_state`): if this
            // `process` is the call that deframes the peer's close_notify, nothing
            // else will ever report it. It is recorded here so the caller can set
            // `peer_sent_close_notify`; losing it would make the following FIN a
            // spurious truncation report. The machine is then asked again: until
            // this side sends its own close_notify it answers `WriteTraffic`,
            // and the send goes out after the peer's close, as TLS 1.3 allows.
            // Once per call: a second `PeerClosed` is not reported.
            Ok(ConnectionState::PeerClosed) => {
                again = !peer_closed;
                peer_closed = true;
                Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "TLS connection not ready to encrypt application data",
                ))
            }
            // Genuinely benign for this path: `BlockedHandshake`,
            // `TransmitTlsData`, `ReadTraffic`, `Closed`, `ReadEarlyData`, and
            // whatever `#[non_exhaustive]` adds next. The send path never sees
            // these for a handshaked connection (ringline only hands out a `Connection`
            // after the handshake completes), so this is a guard, not a workflow.
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "TLS connection not ready to encrypt application data",
            )),
            // `process` deframed a record the drive that received it did not
            // reach: an accumulator overflow returns before the records behind
            // the overflowing one. A failure on one of them leaves the same
            // state as a failed drive (`UnbufferedConn::failed`). The alert
            // rustls queues for it is not encoded here (`dst` is an
            // application-data slot, discarded on `Err`) and the close path does
            // not enter the machine, so the peer reads a FIN, as it does after
            // an overflow that leaves records unread.
            Err(e) => {
                *failed = true;
                Err(io::Error::other(e))
            }
        };
        incoming.discard(discard);
        if again {
            continue;
        }
        break result;
    };
    (result, peer_closed)
}

/// Room [`encrypt_to_vec`] leaves in each destination beyond the ciphertext of
/// the plaintext it hands rustls, for records rustls has queued and writes in
/// front of that plaintext: a TLS 1.3 `key_update` record is 27 bytes and an
/// alert record 24. If more is queued, `encrypt_chunk` takes less plaintext and
/// the loop makes another call.
pub(crate) const QUEUED_RECORD_ROOM: usize = 64;

/// Encrypt all of `plaintext`, appending ciphertext to `out`. The mio backend
/// and the unit tests use this; io_uring drives [`encrypt_chunk`] directly
/// against a pool slot instead (`super::backend_uring::encrypt_to_sends`), so
/// an io_uring lib build has no non-test caller for this and the allow is
/// scoped to exactly that.
///
/// `out` is reserved once, for the ciphertext of `plaintext` in records of the
/// connection's size plus twice [`QUEUED_RECORD_ROOM`]. Each call's destination
/// is the ciphertext of the remaining plaintext plus [`QUEUED_RECORD_ROOM`], so
/// the zero-fill covers about one pass over the ciphertext. When the remaining
/// plaintext ends in a partial record more than [`QUEUED_RECORD_ROOM`] short
/// of a full one, `encrypt_chunk` takes the whole records first and the
/// partial record on a second call; the reservation covers both calls and up
/// to [`QUEUED_RECORD_ROOM`] of queued records, so `out` does not grow
/// part-way through the send.
#[cfg_attr(has_io_uring, allow(dead_code))]
pub(crate) fn encrypt_to_vec(
    tls_conn: &mut TlsConn,
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let fragment_len = tls_conn.max_plaintext_per_record.max(1);
    let record_overhead = crate::tls::negotiated_record_overhead(&tls_conn.conn);
    let ciphertext_len = |len: usize| len + len.div_ceil(fragment_len) * record_overhead;
    out.reserve(ciphertext_len(plaintext.len()) + 2 * QUEUED_RECORD_ROOM);
    let mut offset = 0;
    while offset < plaintext.len() {
        let rest = plaintext.len() - offset;
        let dst_len = ciphertext_len(rest) + QUEUED_RECORD_ROOM;
        let start = out.len();
        // rustls writes the whole `used_ct` prefix before anything reads it,
        // and the tail is truncated away, so the zero-fill is not needed for
        // correctness. It costs one pass over the ciphertext, on mio only;
        // removing it needs `reserve` + `set_len` and a safety argument.
        out.resize(start + dst_len, 0);
        // Every exit below trims `out` back: on failure the caller must not be
        // handed the zeroed scratch this resize appended.
        let (used_pt, used_ct) =
            match encrypt_chunk(tls_conn, &plaintext[offset..], &mut out[start..]) {
                Ok(used) => used,
                Err(e) => {
                    out.truncate(start);
                    return Err(e);
                }
            };
        if used_pt == 0 {
            out.truncate(start);
            return Err(io::Error::other("TLS encryption made no progress"));
        }
        out.truncate(start + used_ct);
        offset += used_pt;
    }
    Ok(())
}

/// Encrypt a close_notify alert, appending it to `out`.
///
/// The caller routes `out` through the per-connection send queue, so the alert
/// serializes behind any in-flight send and the deferred Close fires only once
/// it completes — identical to the buffered path's contract, and to the
/// deadline `DriverCtx::close` arms alongside it.
///
/// The unbuffered engine has no `send_close_notify`: `CommonState`'s is
/// unreachable from `UnbufferedConnectionCommon` (`Deref` but no `DerefMut`),
/// and rustls expresses the operation as `WriteTraffic::queue_close_notify`
/// instead — reachable only from inside the `process_tls_records` state
/// machine. See `UnbufferedKind`'s note and `docs/tls-unbuffered-design.md`
/// ("### close_notify").
///
/// A connection that never reached traffic state, or that is already closed,
/// has no alert to queue, and `close_notify_sent` stays false. Records rustls
/// had queued, or generates while processing input it already holds, are
/// still appended to `out`. That is not an error: the caller is tearing the
/// connection down either way, and arming the close-notify deadline for an
/// alert that was never sent would only invent a stall to time out on.
pub(crate) fn queue_close_notify(tls_conn: &mut TlsConn, out: &mut Vec<u8>) -> io::Result<()> {
    let conn = tls_conn
        .conn
        .as_unbuffered_mut()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    if conn.failed {
        // An alert rustls queued for a failure the drive reported left with
        // that drive; one queued for a failure the send path or the close
        // path reported stays in rustls. See `UnbufferedConn::failed`.
        return Ok(());
    }
    let (kind, incoming, _, failed) = conn.split_mut();
    let (result, peer_closed) = match kind {
        UnbufferedKind::Server(c) => close_notify_with(c, incoming, failed, out),
        UnbufferedKind::Client(c) => close_notify_with(c, incoming, failed, out),
    };
    // Recorded before the `?`, as in `encrypt_chunk`: the edge is consumed
    // whatever the result, and a teardown that loses it makes the FIN it is
    // about to send look like a truncation to nobody's benefit.
    if peer_closed {
        tls_conn.peer_sent_close_notify = true;
    }
    let written = result?;
    if written > 0 {
        tls_conn.close_notify_sent = true;
    }
    Ok(())
}

/// Obtain `WriteTraffic` and queue a close_notify into `out`. Returns a
/// non-zero count when a close_notify is in `out` and 0 when none is; the
/// count is not an exact byte count of the alert (a queued `key_update`
/// rides along, and a record encoded ahead of a `WriteTraffic` that then has
/// nothing more to write is counted whole). Records rustls had queued, or
/// generates from input it already holds, are appended to `out` either way.
///
/// Like `encrypt`, `queue_close_notify` is all-or-nothing on its output: too
/// small a buffer writes nothing and reports the exact `required_size`. So the
/// first attempt deliberately offers *no* room and takes rustls' answer, rather
/// than guessing a size that would be either wrong or needlessly padded — the
/// alert's wire length depends on the negotiated cipher suite and TLS version.
/// `required_size` is strictly greater than the buffer that was refused, so the
/// retry loop cannot fail to make progress.
///
/// The state machine is entered exactly once and the retry reuses the same
/// `WriteTraffic`, for the same reason [`encrypt_with`] does — more sharply
/// here: `eager_send_close_notify` queues the alert into `sendable_tls` *before*
/// it checks the size, so a re-entered `process_tls_records` would find that
/// queue non-empty and hand back `EncodeTlsData` instead of `WriteTraffic`,
/// and the retry would silently report "nothing to queue" with the alert
/// stranded inside rustls (verified against rustls 0.23.41's
/// `CommonState::eager_send_close_notify` and `process_tls_records_common`).
///
/// Anything rustls had already queued for sending rides out in `out` ahead of
/// the alert: a record the state machine hands back as `EncodeTlsData` before
/// it reaches `WriteTraffic` is encoded first, and once in `WriteTraffic`
/// `write_fragments` drains `sendable_tls` into the front of the destination
/// and `check_required_size` reserves the room for it. So `out` is
/// transmitted as-is; there is nothing to flush afterwards, and driving the
/// machine again to look would emit those records *after* the alert on the
/// wire.
///
/// On TLS 1.2 traffic-key exhaustion `write_plaintext` calls
/// `send_close_notify()` itself before returning `EncryptExhausted`
/// (ringline-tls `common_state.rs`), so the alert this function exists to
/// send is already queued when the close reaches here: it comes back as
/// `EncodeTlsData` and is encoded; the machine then reaches `WriteTraffic`,
/// where `queue_close_notify` writes nothing because `send_close_notify`
/// returns early once `sent_fatal_alert` is set, so the encoded record is
/// counted as the alert. `Closed` is reached instead only when the peer's
/// close_notify has also been processed, and counts the encoded record the
/// same way. `PeerClosed`, reported when that processing happens in this
/// call, sets no count when a record was encoded: the loop calls `process`
/// again and the next state, `Closed` or `WriteTraffic`, sets it. A
/// server closed before its handshake finished encodes the flight it had
/// queued, reaches `BlockedHandshake`, and has no alert to queue.
fn close_notify_with<C: UnbufferedEngine>(
    conn: &mut C,
    incoming: &mut CiphertextBuf,
    failed: &mut bool,
    out: &mut Vec<u8>,
) -> (io::Result<usize>, bool) {
    let mut peer_closed = false;
    let start = out.len();
    // Bytes of the close_notify alert in `out`. Other records rustls had
    // queued are appended to `out` as well, but only the alert counts
    // toward `close_notify_sent`.
    let mut alert_bytes = 0;
    let mut encoded_queued = false;
    let result = loop {
        let status = conn.process(incoming.pending());
        let discard = status.discard;
        let step = match status.state {
            Ok(ConnectionState::WriteTraffic(mut wt)) => {
                let alert_start = out.len();
                let mut room = 0;
                Some(loop {
                    out.resize(alert_start + room, 0);
                    match wt.queue_close_notify(&mut out[alert_start..]) {
                        Ok(n) => {
                            out.truncate(alert_start + n);
                            // `queue_close_notify` writes nothing once rustls
                            // has already queued the alert itself, so a
                            // record encoded on the way here was that alert.
                            alert_bytes = if n == 0 && encoded_queued {
                                out.len() - start
                            } else {
                                n
                            };
                            break Ok(());
                        }
                        Err(EncryptError::InsufficientSize(need)) => room = need.required_size,
                        Err(e) => break Err(io::Error::other(e.to_string())),
                    }
                })
            }
            // A record rustls queued before this call. Destructive to
            // construct (see the matching arm in [`encrypt_with`]), so it is
            // encoded here rather than dropped; the loop then asks the
            // machine for its next state.
            Ok(ConnectionState::EncodeTlsData(enc)) => match encode_record(enc, out) {
                Ok(()) => {
                    encoded_queued = true;
                    None
                }
                Err(e) => {
                    *failed = true;
                    Some(Err(io::Error::other(e)))
                }
            },
            // Closed needs a close_notify sent as well as received, so a
            // record encoded on the way here was rustls' own alert
            // (traffic-key exhaustion queues it before reporting the error).
            Ok(ConnectionState::Closed) => {
                if encoded_queued {
                    alert_bytes = out.len() - start;
                }
                Some(Ok(()))
            }
            Ok(ConnectionState::TransmitTlsData(mut transmit)) => {
                let _ = transmit.may_encrypt_app_data();
                transmit.done();
                None
            }
            // Edge-triggered; see [`encrypt_with`]. Selected ahead of
            // `Closed` and `WriteTraffic`. The loop asks the machine again:
            // `Closed` counts a record encoded on the way here (rustls' own
            // close_notify) as the alert, and `WriteTraffic` queues this
            // side's alert in reply, behind any record encoded on the way
            // here (a key_update), as it does when the receive path deframed
            // the peer's alert. A second `PeerClosed` is not reported; the
            // guard keeps a machine that did report one from looping.
            Ok(ConnectionState::PeerClosed) => {
                if peer_closed {
                    Some(Ok(()))
                } else {
                    peer_closed = true;
                    None
                }
            }
            // Already closed, never reached traffic state, or `ReadTraffic`
            // for an application-data record left undeframed behind an
            // accumulator overflow: nothing is queued, and after the
            // overflow the peer reads a FIN.
            Ok(_) => Some(Ok(())),
            // The record at the front failed to deframe: the state a failed
            // drive leaves (`UnbufferedConn::failed`).
            Err(e) => {
                *failed = true;
                Some(Err(io::Error::other(e)))
            }
        };
        // `status` is dead here, so the ciphertext buffer is free again.
        incoming.discard(discard);
        if let Some(step) = step {
            break step;
        }
    };
    let result = match result {
        Ok(()) => Ok(alert_bytes),
        Err(e) => {
            out.truncate(start);
            Err(e)
        }
    };
    (result, peer_closed)
}

/// Move any stashed plaintext into `accumulators`, oldest first. Returns
/// `false` if the accumulator hit its bound — the chunk is left in the stash and the caller must
/// kill the connection, matching `drain_tls_plaintext`'s contract.
fn drain_pending_plaintext(
    tls_conn: &mut TlsConn,
    accumulators: &mut AccumulatorTable,
    conn_index: u32,
) -> bool {
    let Some(conn) = tls_conn.conn.as_unbuffered_mut() else {
        return true;
    };
    let (_, _, pending, _) = conn.split_mut();
    while let Some(chunk) = pending.front() {
        if !accumulators.append(conn_index, chunk) {
            return false;
        }
        pending.pop_front();
    }
    true
}

#[cfg(test)]
pub(crate) mod tests;

/// SNI capture for the unbuffered engine. `UnbufferedServerConnection` does not
/// expose the server name rustls parsed from the ClientHello (the buffered
/// `ServerConnection::server_name()` has no unbuffered equivalent), but every
/// handshake passes the ClientHello to the config's certificate resolver
/// before it decides on resumption. The server configs are cloned with a
/// resolver that records the name in a worker-thread slot and delegates to
/// the caller's resolver; [`drive`] moves it onto the connection.
pub(crate) mod sni {
    use std::cell::RefCell;
    use std::sync::Arc;

    thread_local! {
        static CAPTURED: RefCell<Option<String>> = const { RefCell::new(None) };
    }

    pub(super) fn clear() {
        CAPTURED.with(|c| c.borrow_mut().take());
    }

    pub(super) fn take() -> Option<String> {
        CAPTURED.with(|c| c.borrow_mut().take())
    }

    /// Wraps the caller's resolver and records the ClientHello's server name.
    /// Forwards both `ResolvesServerCert` methods rustls 0.23.46 has
    /// (`resolve`, `only_raw_public_keys`); a method a later release adds
    /// with a default would get the default here, not the caller's.
    #[derive(Debug)]
    struct CaptureServerName {
        inner: Arc<dyn ringline_tls::server::ResolvesServerCert>,
    }

    impl ringline_tls::server::ResolvesServerCert for CaptureServerName {
        fn resolve(
            &self,
            client_hello: ringline_tls::server::ClientHello<'_>,
        ) -> Option<Arc<ringline_tls::sign::CertifiedKey>> {
            let name = client_hello.server_name().map(str::to_owned);
            CAPTURED.with(|c| *c.borrow_mut() = name);
            self.inner.resolve(client_hello)
        }

        fn only_raw_public_keys(&self) -> bool {
            self.inner.only_raw_public_keys()
        }
    }

    /// A copy of `config` whose certificate resolver records the server name.
    pub(crate) fn capture_server_names(
        config: &Arc<ringline_tls::ServerConfig>,
    ) -> Arc<ringline_tls::ServerConfig> {
        let mut config = (**config).clone();
        config.cert_resolver = Arc::new(CaptureServerName {
            inner: config.cert_resolver.clone(),
        });
        Arc::new(config)
    }
}
