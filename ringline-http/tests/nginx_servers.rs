//! HTTP/1.1 and HTTP/2 tests against the self-hosted nginx the per-PR CI job
//! starts (`.github/nginx/`).
//!
//! These tests are `#[ignore]` because they need that server. Start it with
//! `.github/nginx/run.sh`, then run:
//!
//!   set -a; eval "$(.github/nginx/run.sh)"; set +a
//!   cargo test -p ringline-http --test nginx_servers -- --ignored --nocapture

mod common;

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Mutex;

use ringline::{AsyncEventHandler, Config, ConfigBuilder, Connection, TlsClientConfig};
use rustls_pki_types::{CertificateDer, pem::PemObject};

const BODY: &[u8] = b"ringline nginx test body\n";

struct Target {
    addr: SocketAddr,
    host: String,
    ca: Vec<CertificateDer<'static>>,
}

impl Target {
    fn from_env() -> Self {
        let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"));
        let ca_path = var("RINGLINE_TEST_NGINX_CA");
        let ca: Vec<_> = CertificateDer::pem_file_iter(&ca_path)
            .expect("cannot read the CA file")
            .map(|c| c.expect("bad certificate in the CA file"))
            .collect();
        assert!(!ca.is_empty(), "no certificate in {ca_path}");
        Target {
            addr: var("RINGLINE_TEST_NGINX_ADDR")
                .parse()
                .expect("RINGLINE_TEST_NGINX_ADDR must be ip:port"),
            host: var("RINGLINE_TEST_NGINX_HOST"),
            ca,
        }
    }

    fn config(&self, alpn: &[&[u8]], trust_ca: bool) -> Config {
        let mut tls = TlsClientConfig::builder().alpn(alpn);
        if trust_ca {
            tls = tls.root_certificates(self.ca.clone());
        } else {
            tls = tls.trust_anchors(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .sq_entries(64)
            .max_connections(64)
            .send_pool(64, 16448)
            .tls_client(tls.build().expect("valid TLS config"))
            .build()
            .expect("valid config")
    }
}

type Job = Pin<Box<dyn Future<Output = Result<(), String>> + 'static>>;

/// What the one worker runs, and its outcome. Tests hold `SERIAL`, so one set
/// of statics is enough.
static SERIAL: Mutex<()> = Mutex::new(());
static JOB: Mutex<Option<SendJob>> = Mutex::new(None);
static OUTCOME: Mutex<Option<Result<(), String>>> = Mutex::new(None);

struct SendJob(Box<dyn FnOnce() -> Job + Send>);

struct Handler;

impl AsyncEventHandler for Handler {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let job = JOB.lock().unwrap().take()?.0;
        Some(Box::pin(async move {
            let r = job().await;
            *OUTCOME.lock().unwrap() = Some(r);
            ringline::request_shutdown().ok();
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

/// Run `f` on a ringline worker configured for `alpn` and return its result.
fn run(config: Config, f: impl FnOnce() -> Job + Send + 'static) -> Result<(), String> {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    *JOB.lock().unwrap() = Some(SendJob(Box::new(f)));
    *OUTCOME.lock().unwrap() = None;
    let (shutdown, handles) = ringline::RinglineBuilder::new(config)
        .launch::<Handler>()
        .expect("launch failed");
    common::join_workers(&shutdown, handles);
    OUTCOME.lock().unwrap().take().expect("job did not finish")
}

fn check(
    what: &str,
    status: u16,
    body: &[u8],
    want_status: u16,
    want_len: usize,
) -> Result<(), String> {
    if status != want_status || body.len() != want_len {
        return Err(format!(
            "{what}: status {status} body {} bytes, want {want_status} and {want_len} bytes",
            body.len()
        ));
    }
    Ok(())
}

#[test]
#[ignore]
fn h1_nginx_get() {
    let t = Target::from_env();
    let (addr, host) = (t.addr, t.host.clone());
    let r = run(t.config(&[], true), move || {
        Box::pin(async move {
            let mut client = ringline_http::HttpClient::connect_h1(addr, &host)
                .await
                .map_err(|e| format!("connect: {e}"))?;
            for _ in 0..2 {
                let resp = client
                    .get("/")
                    .send()
                    .await
                    .map_err(|e| format!("get: {e}"))?;
                let (status, body) = (resp.status(), resp.bytes());
                check("h1 /", status, &body, 200, BODY.len())?;
                if body.as_ref() != BODY {
                    return Err(format!("h1 /: wrong body {body:?}"));
                }
            }
            Ok(())
        })
    });
    r.unwrap();
}

#[test]
#[ignore]
fn h2_nginx_get() {
    let t = Target::from_env();
    let (addr, host) = (t.addr, t.host.clone());
    let r = run(t.config(&[b"h2"], true), move || {
        Box::pin(async move {
            let mut client = ringline_http::HttpClient::connect_h2(addr, &host)
                .await
                .map_err(|e| format!("connect: {e}"))?;
            let resp = client
                .get("/")
                .send()
                .await
                .map_err(|e| format!("get: {e}"))?;
            let (status, body) = (resp.status(), resp.bytes());
            check("h2 /", status, &body, 200, BODY.len())?;
            if body.as_ref() != BODY {
                return Err(format!("h2 /: wrong body {body:?}"));
            }
            let resp = client
                .get("/missing")
                .send()
                .await
                .map_err(|e| format!("get: {e}"))?;
            if resp.status() != 404 {
                return Err(format!("h2 /missing: status {}", resp.status()));
            }
            Ok(())
        })
    });
    r.unwrap();
}

#[test]
#[ignore]
fn h2_nginx_streaming_large_body() {
    let t = Target::from_env();
    let (addr, host) = (t.addr, t.host.clone());
    let r = run(t.config(&[b"h2"], true), move || {
        Box::pin(async move {
            let mut client = ringline_http::HttpClient::connect_h2(addr, &host)
                .await
                .map_err(|e| format!("connect: {e}"))?;
            let mut stream = client
                .get("/large")
                .send_streaming()
                .await
                .map_err(|e| format!("get: {e}"))?;
            let status = stream.status();
            let mut total = 0usize;
            while let Some(chunk) = stream
                .next_chunk()
                .await
                .map_err(|e| format!("chunk: {e}"))?
            {
                total += chunk.len();
            }
            if status != 200 || total != 1 << 20 {
                return Err(format!("status {status}, {total} bytes"));
            }
            Ok(())
        })
    });
    r.unwrap();
}

#[test]
#[ignore]
fn h2_nginx_multiplexed() {
    let t = Target::from_env();
    let (addr, host) = (t.addr, t.host.clone());
    let r = run(t.config(&[b"h2"], true), move || {
        Box::pin(async move {
            let mut h2 = ringline_http::H2AsyncConn::connect(addr, &host)
                .await
                .map_err(|e| format!("connect: {e}"))?;
            let s1 = h2
                .fire_request("GET", "/", &host, &[], None)
                .map_err(|e| format!("fire: {e}"))?;
            let s2 = h2
                .fire_request("GET", "/large", &host, &[], None)
                .map_err(|e| format!("fire: {e}"))?;
            let mut got = Vec::new();
            for _ in 0..2 {
                let (id, resp) = h2.recv().await.map_err(|e| format!("recv: {e}"))?;
                got.push((id, resp.status(), resp.bytes().len()));
            }
            got.sort();
            let mut want = vec![(s1, 200u16, BODY.len()), (s2, 200, 1 << 20)];
            want.sort();
            if got != want {
                return Err(format!("got {got:?}, want {want:?}"));
            }
            Ok(())
        })
    });
    r.unwrap();
}

/// A client that trusts only the public roots must reject the certificate, so
/// the passes above mean the CA was used.
#[test]
#[ignore]
fn h2_nginx_rejects_untrusted_certificate() {
    let t = Target::from_env();
    let (addr, host) = (t.addr, t.host.clone());
    let r = run(t.config(&[b"h2"], false), move || {
        Box::pin(async move {
            match ringline_http::HttpClient::connect_h2(addr, &host).await {
                Ok(_) => Ok(()),
                Err(e) => Err(format!("connect: {e}")),
            }
        })
    });
    let e = r.expect_err("connected without trusting the CA");
    assert!(
        e.contains("UnknownIssuer") || e.to_lowercase().contains("certificate"),
        "the connect failed for another reason: {e}"
    );
}
