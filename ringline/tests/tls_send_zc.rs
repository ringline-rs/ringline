//! End-to-end TLS zero-copy sends on `io_uring` (both the io_uring driver and
//! the portable driver on `--cfg ringline_uring_backend`): unregistered
//! coalesced ciphertext runs, registered send-pool runs (including a per-listener
//! `bind_tls` server without a top-level `ConfigBuilder::tls`), and slot
//! reclamation after `F_NOTIF`.

#![cfg(all(target_os = "linux", any(has_io_uring, uring_engine_only)))]
#![allow(clippy::manual_async_fn)]

mod common;

use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ringline::{
    AsyncEventHandler, ConfigBuilder, Connection, FixedBufferSends, MemoryRegion, ParseResult,
    RinglineBuilder,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

const REPLY_LEN: usize = 64 * 1024;
const REPLIES: usize = 4;

fn pattern(reply: usize, i: usize) -> u8 {
    (i.wrapping_mul(11)
        .wrapping_add(reply.wrapping_mul(37))
        .wrapping_add(17)
        % 251) as u8
}

fn generate_self_signed() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    (vec![CertificateDer::from(cert.cert)], key.into())
}

fn make_client(certs: &[CertificateDer<'static>]) -> rustls::ClientConnection {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certs[0].clone()).unwrap();
    let config = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let server_name: ServerName<'_> = "localhost".try_into().unwrap();
    rustls::ClientConnection::new(config, server_name).unwrap()
}

struct TlsZcServer;

impl AsyncEventHandler for TlsZcServer {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            // Wait for a 1-byte trigger from the client.
            if conn.with_data(|d| ParseResult::Consumed(d.len())).await == 0 {
                return;
            }
            for r in 0..REPLIES {
                let payload: Vec<u8> = (0..REPLY_LEN).map(|i| pattern(r, i)).collect();
                conn.send_admitted(&payload)
                    .await
                    .expect("admitted")
                    .await
                    .expect("sent");
            }
            // Wait for the client's ack after reading every reply, then verify
            // every send-pool slot returns once `F_NOTIF` lands.
            if conn.with_data(|d| ParseResult::Consumed(d.len())).await == 0 {
                return;
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while conn.send_pool_held() != 0 {
                assert!(
                    Instant::now() < deadline,
                    "send_pool_held stayed at {} after peer read all replies",
                    conn.send_pool_held()
                );
                ringline::sleep(Duration::from_millis(10)).await;
            }
            conn.send_admitted(b"ok")
                .await
                .expect("admitted ok")
                .await
                .expect("sent ok");
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        TlsZcServer
    }
}

fn run_tls_zc_exchange(addr: std::net::SocketAddr, certs: &[CertificateDer<'static>]) {
    let mut tls = make_client(certs);
    let mut tcp = TcpStream::connect(addr).expect("connect");
    tcp.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut stream = rustls::Stream::new(&mut tls, &mut tcp);
    stream.write_all(b"g").expect("write trigger");
    stream.flush().expect("flush trigger");

    let mut got = vec![0u8; REPLY_LEN];
    for r in 0..REPLIES {
        stream
            .read_exact(&mut got)
            .unwrap_or_else(|e| panic!("reply {r}: short read: {e}"));
        if let Some(i) = (0..REPLY_LEN).find(|&i| got[i] != pattern(r, i)) {
            panic!("reply {r}: byte {i} mismatch");
        }
    }
    stream.write_all(b"a").expect("write ack");
    stream.flush().expect("flush ack");
    let mut ok = [0u8; 2];
    stream.read_exact(&mut ok).expect("read ok");
    assert_eq!(&ok, b"ok");
}

#[test]
fn tls_send_zc_unregistered_delivers_in_order_and_returns_slots() {
    let (certs, key) = generate_self_signed();
    let server_tls = ringline::TlsConfig::builder()
        .cert(certs.clone(), key)
        .build()
        .unwrap();
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(256)
        .max_connections(16)
        .send_pool(64, 16448)
        .tls_send_zc_threshold(16384)
        .tls(server_tls)
        .build()
        .expect("valid config");

    let zc_before = ringline::metrics::RING
        .value(ringline::metrics::ring::TLS_SEND_ZC)
        .unwrap_or(0);
    let checked_before = ringline::metrics::TLS_ZC_POOL
        .value(ringline::metrics::tls_zc_pool::CHECKED)
        .unwrap_or(0);
    let released_before = ringline::metrics::TLS_ZC_POOL
        .value(ringline::metrics::tls_zc_pool::ZC_RELEASED)
        .unwrap_or(0);

    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<TlsZcServer>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound_addr");

    run_tls_zc_exchange(addr, &certs);

    runtime.shutdown();
    common::join_workers(&runtime, handles);

    assert!(
        ringline::metrics::RING
            .value(ringline::metrics::ring::TLS_SEND_ZC)
            .unwrap_or(0)
            > zc_before,
        "expected TLS_SEND_ZC to increment"
    );
    assert!(
        ringline::metrics::TLS_ZC_POOL
            .value(ringline::metrics::tls_zc_pool::CHECKED)
            .unwrap_or(0)
            > checked_before,
        "expected TLS_ZC_POOL::CHECKED to increment"
    );
    assert!(
        ringline::metrics::TLS_ZC_POOL
            .value(ringline::metrics::tls_zc_pool::ZC_RELEASED)
            .unwrap_or(0)
            > released_before,
        "expected TLS_ZC_POOL::ZC_RELEASED to increment"
    );
}

#[test]
fn tls_send_zc_registered_on_bind_tls_listener_delivers_in_order() {
    let (certs, key) = generate_self_signed();
    let server_tls = ringline::TlsConfig::builder()
        .cert(certs.clone(), key)
        .build()
        .unwrap();
    // No top-level `.tls(...)`: TLS comes only from `bind_tls`, exercising
    // per-listener TLS send-pool registration and memlock accounting.
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(256)
        .max_connections(16)
        .send_pool(64, 16448)
        .max_registered_regions(4)
        .tls_send_zc_threshold(16384)
        .tls_send_zc_registered(true)
        .build()
        .expect("valid config");

    let zc_before = ringline::metrics::RING
        .value(ringline::metrics::ring::TLS_SEND_ZC)
        .unwrap_or(0);
    let fixed_before = ringline::metrics::RING
        .value(ringline::metrics::ring::TLS_SEND_ZC_FIXED)
        .unwrap_or(0);

    let (runtime, handles) = RinglineBuilder::new(config)
        .bind_tls("127.0.0.1:0".parse().unwrap(), server_tls)
        .launch::<TlsZcServer>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound_addr");

    // Register a small base-page mapping so the test can query the kernel's
    // fixed-buffer probe verdict for base pages (the send pool's page kind).
    const PROBE_LEN: usize = 64 << 10;
    // SAFETY: anonymous private mapping advised MADV_NOHUGEPAGE before touch,
    // kept alive until after all workers have exited and unregistered below.
    let probe_ptr = unsafe {
        let ptr = libc::mmap(
            std::ptr::null_mut(),
            PROBE_LEN,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(ptr, libc::MAP_FAILED, "mmap");
        libc::madvise(ptr, PROBE_LEN, libc::MADV_NOHUGEPAGE);
        std::ptr::write_bytes(ptr.cast::<u8>(), 0, PROBE_LEN);
        ptr
    };
    // SAFETY: valid mapping owned by this test until after `join_workers`.
    let region = unsafe { MemoryRegion::new(probe_ptr.cast(), PROBE_LEN) };
    let deadline = Instant::now() + Duration::from_secs(5);
    let base_id = loop {
        match runtime.register_region(region.clone()) {
            Ok(id) => break id,
            Err(e) => {
                let msg = e.to_string();
                let transient = msg.contains("(ENOMEM)") || msg.contains("(EFAULT)");
                assert!(
                    transient && Instant::now() < deadline,
                    "register_region: {e}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    };
    let base_status = runtime.region_fixed_buffer_sends(base_id);

    run_tls_zc_exchange(addr, &certs);

    let _ = runtime.unregister_region(base_id);
    runtime.shutdown();
    common::join_workers(&runtime, handles);
    // SAFETY: every worker has exited and unregistered the region.
    unsafe {
        libc::munmap(probe_ptr, PROBE_LEN);
    }

    assert!(
        ringline::metrics::RING
            .value(ringline::metrics::ring::TLS_SEND_ZC)
            .unwrap_or(0)
            > zc_before,
        "expected TLS_SEND_ZC to increment"
    );
    if matches!(
        base_status,
        Some(FixedBufferSends::Enabled { multi_guard: true })
    ) {
        assert!(
            ringline::metrics::RING
                .value(ringline::metrics::ring::TLS_SEND_ZC_FIXED)
                .unwrap_or(0)
                > fixed_before,
            "expected TLS_SEND_ZC_FIXED to increment on bind_tls listener when base-page multi_guard is enabled"
        );
    }
}
