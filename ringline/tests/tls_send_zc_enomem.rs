//! A zero-copy TLS ciphertext run whose pages do not fit under
//! `RLIMIT_MEMLOCK` gets `-ENOMEM` from `SendMsgZc`. The runtime must send the
//! records via copying fallback and deliver every record intact and in order.
//!
//! The test lowers the soft limit to 0 after launch. From Linux 6.15 a
//! zero-copy send is charged to the limit, so every such send is over it. On
//! an earlier kernel, or in a process with `CAP_IPC_LOCK` in the initial user
//! namespace, the sends are not charged and go out zero-copy, and only
//! delivery is checked.
//!
//! One test: the limit is process-wide.

#![cfg(all(target_os = "linux", any(has_io_uring, uring_engine_only)))]
#![allow(clippy::manual_async_fn)]

mod common;

use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use metriken::CounterGroupMetric;
use ringline::{AsyncEventHandler, ConfigBuilder, Connection, ParseResult, RinglineBuilder};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

const REPLY_LEN: usize = 64 * 1024;
const SENDS: usize = 3;

fn pattern(send: usize, i: usize) -> u8 {
    (i.wrapping_mul(13)
        .wrapping_add(send.wrapping_mul(29))
        .wrapping_add(7)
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

struct TlsSender;

impl AsyncEventHandler for TlsSender {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            if conn.with_data(|d| ParseResult::Consumed(d.len())).await == 0 {
                return;
            }
            for s in 0..SENDS {
                let payload: Vec<u8> = (0..REPLY_LEN).map(|i| pattern(s, i)).collect();
                conn.send_admitted(&payload)
                    .await
                    .expect("admitted")
                    .await
                    .expect("sent");
            }
            while conn.with_data(|d| ParseResult::Consumed(d.len())).await > 0 {}
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        TlsSender
    }
}

/// Whether a zero-copy send is charged to `RLIMIT_MEMLOCK` here: Linux 6.15
/// or later, and no `CAP_IPC_LOCK` in the initial user namespace.
fn zero_copy_sends_are_charged() -> bool {
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::uname(&mut uts) }, 0);
    let release = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let mut parts = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|p| p.parse::<u32>().unwrap_or(0));
    let version = (parts.next().unwrap_or(0), parts.next().unwrap_or(0));
    if version < (6, 15) {
        return false;
    }
    let initial_ns = std::fs::read_to_string("/proc/self/uid_map")
        .map(|m| m.split_whitespace().collect::<Vec<_>>() == ["0", "0", "4294967295"])
        .unwrap_or(false);
    let cap_ipc_lock = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("CapEff:"))
                .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        })
        .is_some_and(|caps| caps & (1 << 14) != 0);
    !(initial_ns && cap_ipc_lock)
}

fn send_zc_enomem() -> u64 {
    ringline::metrics::POOL
        .counter_value(ringline::metrics::pool::SEND_ZC_ENOMEM)
        .unwrap_or(0)
}

#[test]
fn a_tls_zero_copy_send_over_the_memlock_limit_falls_back_cleanly() {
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
        .tls_send_zc_threshold(1)
        .tls(server_tls)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<TlsSender>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound_addr");

    // The rings are charged at launch. Lower the soft limit now, so that
    // every page an unregistered zero-copy TLS run pins is over it.
    let mut r: libc::rlimit = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut r) }, 0);
    r.rlim_cur = 0;
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &r) }, 0);

    let enomem_before = send_zc_enomem();
    let zc_before = ringline::metrics::RING
        .value(ringline::metrics::ring::TLS_SEND_ZC)
        .unwrap_or(0);

    let mut tls = make_client(&certs);
    let mut tcp = TcpStream::connect(addr).expect("connect");
    tcp.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut stream = rustls::Stream::new(&mut tls, &mut tcp);
    stream.write_all(b"x").expect("write trigger");
    stream.flush().expect("flush trigger");

    let mut got = vec![0u8; REPLY_LEN];
    for s in 0..SENDS {
        stream
            .read_exact(&mut got)
            .unwrap_or_else(|e| panic!("send {s}: short read: {e}"));
        if let Some(i) = (0..REPLY_LEN).find(|&i| got[i] != pattern(s, i)) {
            panic!("send {s}: byte {i} mismatch");
        }
    }

    assert!(
        ringline::metrics::RING
            .value(ringline::metrics::ring::TLS_SEND_ZC)
            .unwrap_or(0)
            > zc_before,
        "expected TLS_SEND_ZC to attempt zero-copy sends"
    );
    if zero_copy_sends_are_charged() {
        assert!(
            send_zc_enomem() > enomem_before,
            "expected SEND_ZC_ENOMEM to increment under RLIMIT_MEMLOCK=0"
        );
    }

    drop(tcp);
    runtime.shutdown();
    common::join_workers(&runtime, handles);
}
