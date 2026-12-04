//! The HTTP/2 test client shared by `public_servers.rs` and `nginx_servers.rs`.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use ringline_h2::{H2Connection, H2Event, HeaderField, Settings};

/// The trust roots the public-server tests use.
pub fn public_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

/// The self-hosted nginx the per-PR job starts: where it listens, the name in
/// its certificate, and the roots that trust that certificate.
pub struct Nginx {
    pub addr: SocketAddr,
    pub host: String,
    pub roots: rustls::RootCertStore,
}

impl Nginx {
    /// Read the target from `RINGLINE_TEST_NGINX_ADDR` (`ip:port`),
    /// `RINGLINE_TEST_NGINX_HOST` (certificate name) and
    /// `RINGLINE_TEST_NGINX_CA` (PEM file holding the certificate to trust).
    /// Panics when one is unset: these tests are `#[ignore]` and run only
    /// where the server is up.
    pub fn from_env() -> Self {
        use rustls_pki_types::{CertificateDer, pem::PemObject};
        let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"));
        let addr = var("RINGLINE_TEST_NGINX_ADDR")
            .parse()
            .expect("RINGLINE_TEST_NGINX_ADDR must be ip:port");
        let host = var("RINGLINE_TEST_NGINX_HOST");
        let ca = var("RINGLINE_TEST_NGINX_CA");
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(&ca).expect("cannot read the CA file") {
            roots
                .add(cert.expect("bad certificate in the CA file"))
                .expect("CA certificate rejected");
        }
        assert!(!roots.is_empty(), "no certificate in {ca}");
        Nginx { addr, host, roots }
    }
}

fn h2_client_config(roots: rustls::RootCertStore) -> Arc<rustls::ClientConfig> {
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}

pub struct H2Client {
    tls_conn: rustls::ClientConnection,
    tcp: TcpStream,
    h2: H2Connection,
}

impl H2Client {
    pub fn connect(addr: SocketAddr, server_name: &str, roots: rustls::RootCertStore) -> Self {
        let tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        tcp.set_nodelay(true).unwrap();

        let tls_config = h2_client_config(roots);
        let server_name = server_name.to_string().try_into().unwrap();
        let tls_conn = rustls::ClientConnection::new(tls_config, server_name).unwrap();
        let h2 = H2Connection::new(Settings::client_default());

        let mut client = H2Client { tls_conn, tcp, h2 };

        // TLS handshake.
        client.drive_tls();

        // Send HTTP/2 preface.
        let preface = client.h2.take_pending_send();
        client.tls_write(&preface);
        client.flush_tls();

        // Wait for server SETTINGS.
        client.drive_until_ready();

        client
    }

    fn tls_write(&mut self, data: &[u8]) {
        self.tls_conn.writer().write_all(data).unwrap();
    }

    fn flush_tls(&mut self) {
        while self.tls_conn.wants_write() {
            self.tls_conn.write_tls(&mut self.tcp).unwrap();
        }
    }

    fn read_tls(&mut self) -> bool {
        match self.tls_conn.read_tls(&mut self.tcp) {
            Ok(0) => return false,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return false,
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => return false,
            Err(e) => panic!("tcp read error: {e}"),
        }
        self.tls_conn.process_new_packets().unwrap();
        self.flush_tls();
        true
    }

    fn drive_tls(&mut self) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            assert!(
                std::time::Instant::now() < deadline,
                "TLS handshake timed out"
            );
            self.flush_tls();
            if !self.tls_conn.is_handshaking() {
                break;
            }
            self.read_tls();
        }
    }

    fn drive_until_ready(&mut self) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            assert!(
                std::time::Instant::now() < deadline,
                "waiting for server SETTINGS timed out"
            );
            self.read_tls();
            let mut plaintext = vec![0u8; 65536];
            match self.tls_conn.reader().read(&mut plaintext) {
                Ok(n) if n > 0 => {
                    self.h2.recv(&plaintext[..n]).unwrap();
                }
                _ => {}
            }
            if self.h2.has_pending_send() {
                let data = self.h2.take_pending_send();
                self.tls_write(&data);
                self.flush_tls();
            }
            while let Some(event) = self.h2.poll_event() {
                if matches!(event, H2Event::SettingsAcknowledged) {
                    return;
                }
            }
        }
    }

    pub fn send_get(&mut self, authority: &str, path: &str) -> u32 {
        let headers = vec![
            HeaderField::new(b":method", b"GET"),
            HeaderField::new(":path", path),
            HeaderField::new(b":scheme", b"https"),
            HeaderField::new(":authority", authority),
            HeaderField::new(b"user-agent", b"ringline-h2/0.1"),
            HeaderField::new(b"accept", b"*/*"),
        ];
        let stream_id = self.h2.send_request(&headers, true).unwrap();
        let data = self.h2.take_pending_send();
        self.tls_write(&data);
        self.flush_tls();
        stream_id
    }

    pub fn recv_response(&mut self, stream_id: u32) -> (u16, Vec<HeaderField>, Vec<u8>) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut resp_headers = Vec::new();
        let mut resp_body = Vec::new();
        let mut got_end = false;

        loop {
            assert!(
                std::time::Instant::now() < deadline,
                "recv response timed out"
            );
            self.read_tls();
            let mut plaintext = vec![0u8; 65536];
            match self.tls_conn.reader().read(&mut plaintext) {
                Ok(n) if n > 0 => {
                    self.h2.recv(&plaintext[..n]).unwrap();
                }
                _ => {}
            }
            if self.h2.has_pending_send() {
                let data = self.h2.take_pending_send();
                self.tls_write(&data);
                self.flush_tls();
            }
            while let Some(event) = self.h2.poll_event() {
                match event {
                    H2Event::Response {
                        stream_id: sid,
                        headers,
                        end_stream,
                    } if sid == stream_id => {
                        resp_headers = headers;
                        if end_stream {
                            got_end = true;
                        }
                    }
                    H2Event::Data {
                        stream_id: sid,
                        data,
                        end_stream,
                    } if sid == stream_id => {
                        resp_body.extend_from_slice(&data);
                        if end_stream {
                            got_end = true;
                        }
                    }
                    _ => {}
                }
            }
            if got_end {
                break;
            }
        }

        let status = resp_headers
            .iter()
            .find(|h| h.name == b":status")
            .map(|h| {
                std::str::from_utf8(&h.value)
                    .unwrap()
                    .parse::<u16>()
                    .unwrap()
            })
            .unwrap_or(0);

        (status, resp_headers, resp_body)
    }
}
