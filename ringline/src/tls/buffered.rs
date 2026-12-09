// The buffered engine, shared by both drivers. Each driver's half (feeding
// received ciphertext, writing TLS output in the form its send path takes) is
// in `backend_uring/buffered_engine.rs` or `backend_mio/buffered_engine.rs`.
//
// Without the `tls-buffered` feature, `TlsTable::create`/`create_client` select
// the unbuffered engine and the dispatchers in `backend_mio`/`backend_uring`
// never route here, so every item in this file is compiled-but-unselected.
// That is not dead code to delete: enabling `tls-buffered` brings the whole
// engine back, and an item-by-item allow would just spell the same statement
// out on every item. On mio this is invisible (`lib.rs` masks the whole `tls`
// module); a Linux io_uring build without `tls-buffered` fails `-D warnings`
// without this allow.
#![cfg_attr(not(feature = "tls-buffered"), allow(dead_code))]

#[allow(unused_imports)]
use std::io::{self, Read as _, Write as _};
#[allow(unused_imports)]
use std::sync::Arc;

#[allow(unused_imports)]
use ringline_tls::pki_types::ServerName;
#[allow(unused_imports)]
use ringline_tls::{ClientConnection, ServerConnection};

#[allow(unused_imports)]
use crate::accumulator::AccumulatorTable;

use super::*;

/// A rustls connection driven through the *buffered* API
/// (`read_tls` / `process_new_packets` / `write_tls` / `send_close_notify`).
///
/// Without the `tls-buffered` feature, `TlsTable::create`/`create_client`
/// build the unbuffered engine, so nothing constructs these variants — the
/// buffered engine is compiled but unselected. That is not dead code to
/// delete: enabling `tls-buffered` brings the whole engine back.
/// Subsumed by the module-level allow at the top of this file, and kept
/// anyway: these two constructors are the root of why the rest of the module
/// is unselected, so the statement belongs on them even if the file-level
/// attribute is what silences the lint.
#[cfg_attr(not(feature = "tls-buffered"), allow(dead_code))]
pub enum BufferedKind {
    Server(ServerConnection),
    Client(ClientConnection),
}

impl BufferedKind {
    pub fn read_tls(&mut self, rd: &mut dyn io::Read) -> io::Result<usize> {
        match self {
            BufferedKind::Server(c) => c.read_tls(rd),
            BufferedKind::Client(c) => c.read_tls(rd),
        }
    }

    pub fn write_tls(&mut self, wr: &mut dyn io::Write) -> io::Result<usize> {
        match self {
            BufferedKind::Server(c) => c.write_tls(wr),
            BufferedKind::Client(c) => c.write_tls(wr),
        }
    }

    pub fn process_new_packets(&mut self) -> Result<ringline_tls::IoState, ringline_tls::Error> {
        match self {
            BufferedKind::Server(c) => c.process_new_packets(),
            BufferedKind::Client(c) => c.process_new_packets(),
        }
    }

    pub fn reader(&mut self) -> ringline_tls::Reader<'_> {
        match self {
            BufferedKind::Server(c) => c.reader(),
            BufferedKind::Client(c) => c.reader(),
        }
    }

    pub fn writer(&mut self) -> ringline_tls::Writer<'_> {
        match self {
            BufferedKind::Server(c) => c.writer(),
            BufferedKind::Client(c) => c.writer(),
        }
    }

    pub fn wants_write(&self) -> bool {
        match self {
            BufferedKind::Server(c) => c.wants_write(),
            BufferedKind::Client(c) => c.wants_write(),
        }
    }

    pub fn is_handshaking(&self) -> bool {
        match self {
            BufferedKind::Server(c) => c.is_handshaking(),
            BufferedKind::Client(c) => c.is_handshaking(),
        }
    }

    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            BufferedKind::Server(c) => c.alpn_protocol(),
            BufferedKind::Client(c) => c.alpn_protocol(),
        }
    }

    pub fn negotiated_cipher_suite(&self) -> Option<ringline_tls::SupportedCipherSuite> {
        match self {
            BufferedKind::Server(c) => c.negotiated_cipher_suite(),
            BufferedKind::Client(c) => c.negotiated_cipher_suite(),
        }
    }

    pub fn protocol_version(&self) -> Option<ringline_tls::ProtocolVersion> {
        match self {
            BufferedKind::Server(c) => c.protocol_version(),
            BufferedKind::Client(c) => c.protocol_version(),
        }
    }

    pub fn sni_hostname(&self) -> Option<&str> {
        match self {
            BufferedKind::Server(c) => c.server_name(),
            BufferedKind::Client(_) => None,
        }
    }

    /// Buffered-only, like `read_tls` et al. above -- not because rustls
    /// scopes `CommonState::send_close_notify` to the buffered API (it
    /// doesn't; `CommonState` is shared by both engines), but because it
    /// isn't reachable through the unbuffered connection types regardless:
    /// `UnbufferedConnectionCommon` implements `Deref` to `CommonState` but
    /// not `DerefMut`, so a `&mut self` call can't reach it through
    /// `UnbufferedServerConnection`/`UnbufferedClientConnection` (verified
    /// against rustls 0.23.41's `src/conn.rs`). The unbuffered engine's
    /// close_notify goes through `WriteTraffic::queue_close_notify` instead
    /// -- see `docs/tls-unbuffered-design.md` ("### close_notify").
    pub fn send_close_notify(&mut self) {
        match self {
            BufferedKind::Server(c) => c.send_close_notify(),
            BufferedKind::Client(c) => c.send_close_notify(),
        }
    }
}

/// Unwrap the buffered engine out of a `TlsConn`. Every `TlsConn` reaching
/// this module is driven by the buffered engine: the dispatchers in
/// `backend_mio`/`backend_uring` only route here in a build where
/// `TlsTable::create` selects it, so `None` is a routing bug, not a runtime
/// condition. This panics rather than threading an `Option` through call sites
/// that don't return `io::Result` (those that do get a fallible version
/// inline instead — see e.g. `encrypt_to_sends_buffered`).
pub(super) fn buffered_mut(tls_conn: &mut TlsConn) -> &mut BufferedKind {
    tls_conn
        .conn
        .as_buffered_mut()
        .expect("TLS connection not driven by the buffered engine")
}

/// In-memory rustls handshake harness shared by the TLS tests.
///
/// Portable on purpose: it builds real rustls records with no sockets and no
/// backend, so the drain test below and the admission tests elsewhere use
/// the same records.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::io::Cursor;

    pub(crate) fn test_certs() -> (
        Vec<ringline_tls::pki_types::CertificateDer<'static>>,
        ringline_tls::pki_types::PrivateKeyDer<'static>,
    ) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let key = ringline_tls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
        let cert_der = ringline_tls::pki_types::CertificateDer::from(cert.cert);
        (vec![cert_der], key.into())
    }

    /// Move all of `from`'s pending TLS output into `to`, driving `to`'s state
    /// machine. Used to pump a handshake to completion.
    pub(crate) fn pump(from: &mut BufferedKind, to: &mut BufferedKind) {
        let mut buf = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut buf).unwrap();
        }
        if buf.is_empty() {
            return;
        }
        let mut cursor = Cursor::new(&buf[..]);
        while (cursor.position() as usize) < buf.len() {
            let n = to.read_tls(&mut cursor).unwrap();
            if n == 0 {
                break;
            }
            to.process_new_packets().unwrap();
        }
    }

    /// A completed in-memory TLS session: (server, client), both past handshake.
    pub(crate) fn handshaked() -> (BufferedKind, BufferedKind) {
        handshaked_with_versions(ringline_tls::DEFAULT_VERSIONS)
    }

    /// As [`handshaked`], pinned to the given protocol versions.
    ///
    /// `&[&ringline_tls::version::TLS12]` is the reason this exists: the ciphertext
    /// bound budgets 29 bytes of per-record overhead for TLS 1.2 GCM's
    /// explicit nonce plus tag, against TLS 1.3's 22, and a worst case that is
    /// only ever asserted against the cheaper version is not a worst case.
    /// The builders enable TLS 1.2 by default, so connections reach it.
    pub(crate) fn handshaked_with_versions(
        versions: &[&'static ringline_tls::SupportedProtocolVersion],
    ) -> (BufferedKind, BufferedKind) {
        handshaked_with(versions, None)
    }

    pub(crate) fn handshaked_with(
        versions: &[&'static ringline_tls::SupportedProtocolVersion],
        max_fragment_size: Option<usize>,
    ) -> (BufferedKind, BufferedKind) {
        let (certs, key) = test_certs();
        let mut server_config =
            ringline_tls::ServerConfig::builder_with_protocol_versions(versions)
                .with_no_client_auth()
                .with_single_cert(certs.clone(), key)
                .unwrap();
        server_config.max_fragment_size = max_fragment_size;
        let server_config = Arc::new(server_config);
        let mut roots = ringline_tls::RootCertStore::empty();
        for c in &certs {
            roots.add(c.clone()).unwrap();
        }
        let client_config: Arc<ringline_tls::ClientConfig> =
            ringline_tls::ClientConfig::builder_with_protocol_versions(versions)
                .with_root_certificates(roots)
                .with_no_client_auth()
                .into();
        let server_name: ringline_tls::pki_types::ServerName<'_> = "localhost".try_into().unwrap();

        let mut server = BufferedKind::Server(ServerConnection::new(server_config).unwrap());
        let mut client =
            BufferedKind::Client(ClientConnection::new(client_config, server_name).unwrap());

        for _ in 0..30 {
            pump(&mut client, &mut server);
            pump(&mut server, &mut client);
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(
            !client.is_handshaking() && !server.is_handshaking(),
            "in-memory TLS handshake did not complete"
        );
        (server, client)
    }

    /// Decrypt `ciphertext` at `to` and return the plaintext, or the error
    /// rustls reported (a sequence gap is `bad_record_mac`).
    pub(crate) fn decrypt_at(to: &mut BufferedKind, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        use std::io::Read;
        let mut cursor = Cursor::new(ciphertext);
        let mut out = Vec::new();
        // Plaintext is read after each batch: rustls stops taking ciphertext
        // once its received-plaintext buffer is full.
        let drain = |to: &mut BufferedKind, out: &mut Vec<u8>| match to.reader().read_to_end(out) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(e) => Err(e.to_string()),
        };
        while (cursor.position() as usize) < ciphertext.len() {
            if to.read_tls(&mut cursor).map_err(|e| e.to_string())? == 0 {
                break;
            }
            to.process_new_packets().map_err(|e| e.to_string())?;
            drain(to, &mut out)?;
        }
        drain(to, &mut out)?;
        Ok(out)
    }

    pub(crate) fn wrap_server(server: BufferedKind) -> TlsConn {
        TlsConn {
            conn: TlsConnKind::Buffered(server),
            handshake_complete: true,
            peer_sent_close_notify: false,
            close_notify_sent: false,
            max_plaintext_per_record: crate::tls::DEFAULT_MAX_PLAINTEXT_PER_RECORD,
        }
    }
}

#[cfg(test)]
mod drain_tests {
    use super::test_support::*;
    use super::*;
    use std::io::Cursor;

    // The accumulator bound is enforced: a chunk that would take the
    // accumulator past its `max_size` is NOT consumed and the drain returns false (the
    // caller's connection-kill signal), mirroring the accumulator `append`
    // contract.
    #[test]
    fn plaintext_over_bound_returns_false() {
        let (server, mut client) = handshaked();
        let mut tls_conn = wrap_server(server);

        // One small record of plaintext (single chunk).
        let plaintext = vec![0x5Au8; 2048];
        client.writer().write_all(&plaintext).unwrap();
        let mut cipher = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut cipher).unwrap();
        }
        let mut cursor = Cursor::new(&cipher[..]);
        while (cursor.position() as usize) < cipher.len() {
            let n = buffered_mut(&mut tls_conn).read_tls(&mut cursor).unwrap();
            if n == 0 {
                break;
            }
            buffered_mut(&mut tls_conn).process_new_packets().unwrap();
        }

        // max below the chunk size: the first chunk breaches the bound, is left
        // unconsumed in rustls, and drain reports the flood.
        let mut accs = AccumulatorTable::new_with_max(1, 1024, 1024);
        assert!(
            !drain_tls_plaintext(&mut tls_conn, &mut accs, 0),
            "over-limit plaintext must return false (connection-kill signal)"
        );
        assert!(
            accs.is_empty(0),
            "nothing is appended once the bound is breached"
        );
    }
}
