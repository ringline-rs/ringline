use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::stats::{BenchResult, LatencyHistogram, process_cpu_time_ns};

/// Open-loop load configuration.
///
/// `rate` is the aggregate offered requests/sec across all connections (split
/// evenly per connection). `max_inflight` bounds outstanding requests per
/// connection: when it is reached the sender stalls and falls behind its fixed
/// schedule, so overload manifests as climbing latency — measured from the
/// *scheduled* send time (coordinated-omission-free) — rather than a hang.
#[derive(Clone, Copy)]
pub struct OpenLoop {
    pub rate: u64,
    pub max_inflight: usize,
}

// ── Async (tokio) client — closed loop ──────────────────────────────

async fn run_tokio_client(
    addr: String,
    msg_size: usize,
    depth: usize,
    stop: Arc<AtomicBool>,
    ops_counter: Arc<AtomicU64>,
) -> LatencyHistogram {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let depth = depth.max(1);
    let batch = vec![0xABu8; msg_size * depth];
    let mut recv_buf = vec![0u8; msg_size * depth];
    let mut histogram = LatencyHistogram::new();

    let mut stream = match TcpStream::connect(&addr).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("  client connect failed: {e}");
            return histogram;
        }
    };
    stream.set_nodelay(true).ok();

    let mut local_ops: u64 = 0;

    while !stop.load(Ordering::Relaxed) {
        let t0 = Instant::now();

        if stream.write_all(&batch).await.is_err() {
            break;
        }

        // Responses arrive in order, so response `i` is complete once
        // `(i+1) * msg_size` bytes have been read. Each is recorded against the
        // single send time, because all `depth` requests were in flight from
        // that moment.
        let mut total_read = 0;
        let mut recorded = 0usize;
        while total_read < batch.len() {
            match stream.read(&mut recv_buf[total_read..]).await {
                Ok(0) => return histogram,
                Ok(n) => total_read += n,
                Err(_) => return histogram,
            }
            while recorded < depth && (recorded + 1) * msg_size <= total_read {
                histogram.record(t0.elapsed().as_nanos() as u64);
                recorded += 1;
            }
        }

        local_ops += depth as u64;
        if local_ops >= 256 {
            ops_counter.fetch_add(local_ops & !0xFF, Ordering::Relaxed);
            local_ops &= 0xFF;
        }
    }

    ops_counter.fetch_add(local_ops & 0xFF, Ordering::Relaxed);
    histogram
}

// ── Async (tokio) client — open loop ────────────────────────────────

#[allow(clippy::too_many_arguments)]
async fn run_tokio_open_client(
    addr: String,
    msg_size: usize,
    per_conn_rate: f64,
    max_inflight: usize,
    measure: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    ops_counter: Arc<AtomicU64>,
    svc_out: Arc<Mutex<Vec<Vec<u64>>>>,
    lag_out: Arc<Mutex<Vec<Vec<u64>>>>,
) -> LatencyHistogram {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let stream = match TcpStream::connect(&addr).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("  client connect failed: {e}");
            return LatencyHistogram::new();
        }
    };
    stream.set_nodelay(true).ok();
    let (mut rd, mut wr) = stream.into_split();

    let interval = 1.0 / per_conn_rate; // seconds between sends on this connection
    // Each in-flight request carries (scheduled time, actual send time) so the
    // reader can decompose the response time into offer-lag (send − scheduled,
    // the coordinated-omission/back-pressure component) and service time
    // (recv − actual send, the true wire+server latency).
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(Instant, Instant)>();
    let received = Arc::new(AtomicU64::new(0));

    // Reader task: drains responses, matches each to its scheduled send time
    // (FIFO), and records coordinated-omission-free latency while measuring.
    let reader = {
        let measure = measure.clone();
        let ops_counter = ops_counter.clone();
        let received = received.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            let mut histogram = LatencyHistogram::new();
            let mut svc_local: Vec<u64> = Vec::new();
            let mut lag_local: Vec<u64> = Vec::new();
            let mut buf = vec![0u8; msg_size];
            let mut local_ops: u64 = 0;
            loop {
                // Read one full response, but bail promptly once stop is set
                // (the measurement window has ended; no need to drain in-flight).
                let read_one = async {
                    let mut total_read = 0;
                    while total_read < msg_size {
                        match rd.read(&mut buf[total_read..]).await {
                            Ok(0) => return false,
                            Ok(n) => total_read += n,
                            Err(_) => return false,
                        }
                    }
                    true
                };
                tokio::select! {
                    biased;
                    ok = read_one => { if !ok { break; } }
                    _ = async {
                        while !stop.load(Ordering::Relaxed) {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    } => { break; }
                }
                let (sched, sent_at) = match rx.recv().await {
                    Some(s) => s,
                    None => break,
                };
                received.fetch_add(1, Ordering::Relaxed);
                if measure.load(Ordering::Relaxed) {
                    let now = Instant::now();
                    // CO-corrected response time (recv − scheduled).
                    histogram.record(now.saturating_duration_since(sched).as_nanos() as u64);
                    // True service time (recv − actual send).
                    svc_local.push(now.saturating_duration_since(sent_at).as_nanos() as u64);
                    // Offer lag (actual send − scheduled): the CO/back-pressure part.
                    lag_local.push(sent_at.saturating_duration_since(sched).as_nanos() as u64);
                    local_ops += 1;
                    if local_ops & 0xFF == 0 {
                        ops_counter.fetch_add(256, Ordering::Relaxed);
                    }
                }
            }
            svc_out.lock().unwrap().push(svc_local);
            lag_out.lock().unwrap().push(lag_local);
            histogram
        })
    };

    // Sender: pace to each request's scheduled time, coalescing all currently-due
    // requests into ONE write to match ringline's send coalescing (so the two
    // clients are syscall-for-syscall comparable). When keeping up we sleep until
    // the next request is due; when behind we send a full batch to catch up,
    // bounded by in-flight (overload → fall behind → climbing
    // coordinated-omission-free latency). Messages are a constant byte, so one
    // preallocated buffer serves any batch.
    const TOKIO_SEND_BATCH: usize = 32;
    let src_msg = vec![0xABu8; msg_size];
    let mut batch_buf = vec![0u8; msg_size * TOKIO_SEND_BATCH];
    let start = Instant::now();
    let mut sent: u64 = 0;
    while !stop.load(Ordering::Relaxed) {
        let elapsed = start.elapsed().as_secs_f64();
        // +1 so the first request is due immediately at T=0 (sent=0 → target=start),
        // matching the ringline client which also fires the first request at T=0.
        // Without this, due=0 at T=0 so the first send is delayed one full interval,
        // inflating all latency measurements by exactly 1/per_conn_rate seconds.
        let due = (elapsed / interval) as u64 + 1;
        let inflight = sent.saturating_sub(received.load(Ordering::Relaxed));
        let room = max_inflight.saturating_sub(inflight as usize) as u64;
        let want = due
            .saturating_sub(sent)
            .min(room)
            .min(TOKIO_SEND_BATCH as u64) as usize;
        if want == 0 {
            if (inflight as usize) >= max_inflight {
                tokio::time::sleep(Duration::from_micros(50)).await; // in-flight full
            } else {
                let target = start + Duration::from_secs_f64(interval * sent as f64);
                let now = Instant::now();
                if now < target {
                    tokio::time::sleep(target - now).await;
                } else {
                    tokio::time::sleep(Duration::from_micros(10)).await; // spin guard
                }
            }
            continue;
        }
        // Copy each message into the send buffer before writing — fair vs the
        // ringline client, whose send copies each message into the send
        // pool. (Measured: this does not move throughput at any payload size, so
        // the copy is not what differentiates the runtimes — but it removes the
        // confound so the comparison is defensible.)
        for k in 0..want {
            batch_buf[k * msg_size..(k + 1) * msg_size].copy_from_slice(&src_msg);
        }
        if wr.write_all(&batch_buf[..want * msg_size]).await.is_err() {
            stop.store(true, Ordering::Relaxed);
            break;
        }
        // Timestamp the actual completion of the write — shared by the whole
        // batch. This is the "send" point for service-time accounting; the gap
        // from each request's scheduled time is its offer lag.
        let sent_at = Instant::now();
        let mut failed = false;
        for k in 0..want as u64 {
            let sched = start + Duration::from_secs_f64(interval * (sent + k) as f64);
            if tx.send((sched, sent_at)).is_err() {
                stop.store(true, Ordering::Relaxed);
                failed = true;
                break;
            }
        }
        if failed {
            break;
        }
        sent += want as u64;
    }
    drop(tx);
    reader.await.unwrap_or_else(|_| LatencyHistogram::new())
}

// ── Async (ringline) client ─────────────────────────────────────────

mod ringline_client {
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use ringline::{
        AsyncEventHandler, ConfigBuilder, Connection, ParseResult, RinglineBuilder, Runtime,
        connect, sleep, spawn,
    };

    use super::OpenLoop;
    // ringline's fork of rustls, which `TlsClientConfig::from_rustls` takes;
    // this crate's own `rustls` dependency is upstream rustls.
    use ringline::tls_config::rustls;

    /// Shared state passed into ringline worker tasks.
    pub struct ClientState {
        pub target: std::net::SocketAddr,
        pub msg_size: usize,
        /// Total client connections (used to split the aggregate open-loop rate).
        pub num_clients: usize,
        /// Closed-loop pipeline depth: requests sent per batch, each recorded
        /// against the batch's send time. 1 is send-one-wait-one.
        pub depth: usize,
        /// Number of ringline worker threads. Used by each worker's `on_start`
        /// to compute its chunk-based slice of connections.
        pub num_workers: usize,
        /// Connections assigned to each worker before moving to the next.
        /// Mirrors `Config::conn_chunk_size` on the server side.
        pub conn_chunk_size: usize,
        pub stop: Arc<AtomicBool>,
        /// Set true once warmup ends; open-loop latency/ops are only recorded
        /// while this is true.
        pub measure: Arc<AtomicBool>,
        pub ops: Arc<AtomicU64>,
        pub histograms: Arc<Mutex<Vec<Vec<u64>>>>,
        /// `Some` => open-loop (rate-controlled); `None` => closed-loop.
        pub open: Option<OpenLoop>,
        /// Open-loop decomposition (per-connection sample vecs, ns). `svc` =
        /// service time (recv - actual send); `lag` = offer lag
        /// (actual send - scheduled), the coordinated-omission/back-pressure
        /// component. Empty for closed-loop. The existing `histograms` keeps the
        /// CO-corrected response time (recv - scheduled).
        pub svc: Arc<Mutex<Vec<Vec<u64>>>>,
        pub lag: Arc<Mutex<Vec<Vec<u64>>>>,
        /// Connect with TLS, accepting any server certificate (bench-server
        /// generates a self-signed one at startup).
        pub tls: bool,
        /// The client runtime's `tls_handshake_timeout`; `None` keeps
        /// ringline's default.
        pub tls_handshake_timeout: Option<std::time::Duration>,
        /// Connections whose task did not start or that failed to connect,
        /// including a failed TLS handshake.
        pub connect_failures: Arc<AtomicU64>,
    }

    struct ClientHandler {
        state: Arc<ClientState>,
        /// Index of the worker thread owning this handler.
        /// Used to compute this worker's slice of connections in `on_start`.
        worker_id: usize,
    }

    #[allow(clippy::manual_async_fn)]
    impl AsyncEventHandler for ClientHandler {
        fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
            async {}
        }

        fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
            let state = self.state.clone();
            let worker_id = self.worker_id;
            Some(Box::pin(async move {
                // Chunk-based assignment: this worker owns connections in slices
                // of `conn_chunk_size` starting at `worker_id * chunk_size`,
                // then wrapping every `num_workers * chunk_size` indices.
                //
                // With chunk_size=1 this is identical to the previous round-robin
                // (worker_id, worker_id+N, worker_id+2N, ...). With chunk_size=32
                // and 8 workers: worker 0 owns 0–31, worker 1 owns 32–63, etc.,
                // keeping each active worker's connection density high enough for
                // io_uring CQE batching to pay off at low total connection counts.
                let num_workers = state.num_workers;
                let num_clients = state.num_clients;
                let chunk = state.conn_chunk_size.max(1);
                let mut chunk_start = worker_id * chunk;
                while chunk_start < num_clients {
                    for k in 0..chunk {
                        let idx = chunk_start + k;
                        if idx >= num_clients {
                            break;
                        }
                        let s = state.clone();
                        let spawned = match s.open {
                            Some(ol) => spawn(async move {
                                run_ringline_open_client(s, ol).await;
                            }),
                            None => spawn(async move {
                                run_ringline_client(s).await;
                            }),
                        };
                        if spawned.is_err() {
                            eprintln!("  ringline client task for connection {idx} not spawned");
                            state.connect_failures.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    chunk_start += num_workers * chunk;
                }
            }))
        }

        fn create_for_worker(worker_id: usize) -> Self {
            let state = GLOBAL_STATE
                .lock()
                .unwrap()
                .as_ref()
                .expect("client state not set")
                .clone();
            ClientHandler { state, worker_id }
        }
    }

    static GLOBAL_STATE: Mutex<Option<Arc<ClientState>>> = Mutex::new(None);

    /// Connect to the target, with TLS when `state.tls` is set.
    async fn connect_to(state: &ClientState) -> std::io::Result<Connection> {
        let f = connect(state.target);
        if state.tls {
            f.tls("localhost").await
        } else {
            f.await
        }
    }

    /// Accepts any certificate. Only used against bench-server's self-signed
    /// certificate.
    #[derive(Debug)]
    struct NoVerify;

    impl rustls::client::danger::ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// A client TLS config that accepts any server certificate, on the
    /// aws-lc-rs provider.
    fn no_verify_tls_config() -> ringline::TlsClientConfig {
        let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(NoVerify))
        .with_no_client_auth();
        ringline::TlsClientConfig::from_rustls(std::sync::Arc::new(config))
    }

    async fn run_ringline_client(state: Arc<ClientState>) {
        let msg_size = state.msg_size;

        let conn = match connect_to(&state).await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("  ringline client connect failed: {e}");
                state.connect_failures.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        // Reading an outbound connection goes through its read half.
        let (mut conn_tx, mut conn_rx) = conn.split();

        let mut local_ops: u64 = 0;
        let mut samples: Vec<u64> = Vec::with_capacity(1_000_000);

        // Pipeline depth: `depth` requests go out in one send, then their
        // responses are matched in order. At depth 1 this is byte-identical to
        // the previous send-one-wait-one loop. Above 1 it is what makes the
        // syscall-amortization claim measurable in closed loop — `--open`'s
        // `max_inflight` only covers the rate-controlled mode.
        let depth = state.depth.max(1);
        let batch = vec![0xABu8; msg_size * depth];

        while !state.stop.load(Ordering::Relaxed) {
            let t0 = Instant::now();

            if conn_tx.send(&batch).is_err() {
                break;
            }

            // Responses come back in order, so response `i` is complete once
            // `(i+1) * msg_size` bytes have arrived. Each is recorded against
            // the single send time — all `depth` requests genuinely were in
            // flight from that moment.
            let mut got = 0usize;
            let mut recorded = 0usize;
            while got < batch.len() {
                let remaining = batch.len() - got;
                let consumed = conn_rx
                    .with_data(|data| {
                        let take = data.len().min(remaining);
                        ParseResult::Consumed(take)
                    })
                    .await;
                if consumed == 0 {
                    state
                        .histograms
                        .lock()
                        .unwrap()
                        .push(std::mem::take(&mut samples));
                    state.ops.fetch_add(local_ops, Ordering::Relaxed);
                    return;
                }
                got += consumed;
                while recorded < depth && (recorded + 1) * msg_size <= got {
                    samples.push(t0.elapsed().as_nanos() as u64);
                    recorded += 1;
                }
            }

            // Every response was recorded above as it completed; `depth`
            // operations finished in this pass, not one.
            debug_assert_eq!(recorded, depth);
            local_ops += depth as u64;
            if local_ops >= 256 {
                state.ops.fetch_add(local_ops & !0xFF, Ordering::Relaxed);
                local_ops &= 0xFF;
            }
        }

        state.ops.fetch_add(local_ops, Ordering::Relaxed);
        state
            .histograms
            .lock()
            .unwrap()
            .push(std::mem::take(&mut samples));
    }

    /// Open-loop ringline client. The connecting task is the *reader* (recv
    /// wake targets the owning task), and a separate spawned task is the
    /// *sender* (`send` with the completion dropped, never awaits recv).
    async fn run_ringline_open_client(state: Arc<ClientState>, ol: OpenLoop) {
        let conn = match connect_to(&state).await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("  ringline client connect failed: {e}");
                state.connect_failures.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        // Reading an outbound connection goes through its read half.
        let (mut conn_tx, mut conn_rx) = conn.split();

        let msg_size = state.msg_size;
        let msg = vec![0xABu8; msg_size];
        let per_conn_rate = (ol.rate as f64 / state.num_clients.max(1) as f64).max(1.0);
        let interval = 1.0 / per_conn_rate;

        // Single interleaved task: send a bounded burst of due requests, then do
        // one recv (the await is the yield point that lets other connections on
        // this single-threaded worker run). A separate sender task would starve
        // the reader on the same worker, so we keep both in one task. `fifo`
        // holds scheduled send-instants for in-flight requests (FIFO = echo
        // response order).
        const SEND_BURST: usize = 256;
        let start = Instant::now();
        let mut sent: u64 = 0;
        let mut fifo: VecDeque<(Instant, Instant)> = VecDeque::new();
        let mut samples: Vec<u64> = Vec::with_capacity(1_000_000);
        let mut svc: Vec<u64> = Vec::with_capacity(1_000_000);
        let mut lag: Vec<u64> = Vec::with_capacity(1_000_000);
        let mut local_ops: u64 = 0;
        // Bytes received toward the next not-yet-complete response, carried
        // across recv wakes (responses are a fixed msg_size byte stream).
        let mut partial: usize = 0;

        'outer: loop {
            // Exit promptly once stopped — the measurement window is over, so
            // there's no value in draining in-flight responses, and waiting to
            // drain risks the task being force-dropped at shutdown before it can
            // flush its recorded samples.
            if state.stop.load(Ordering::Relaxed) {
                break;
            }

            // Send all currently-due requests, bounded by in-flight and a burst
            // cap so we return to recv frequently.
            let mut burst = 0;
            let mut pool_full = false;
            while fifo.len() < ol.max_inflight && burst < SEND_BURST {
                let target = start + Duration::from_secs_f64(interval * sent as f64);
                if Instant::now() < target {
                    break; // next request not due yet
                }
                if conn_tx.send(&msg).is_err() {
                    pool_full = true;
                    break; // send pool full; drain responses first
                }
                fifo.push_back((target, Instant::now()));
                sent += 1;
                burst += 1;
            }

            if fifo.is_empty() {
                if pool_full {
                    // Behind but the send pool is exhausted with nothing of ours
                    // in flight to recv. Yield so in-flight sends (other conns)
                    // complete and free the pool — without this the loop
                    // busy-spins on failed sends and starves completion
                    // processing, so the pool never drains (overload collapse).
                    sleep(Duration::from_micros(50)).await;
                } else {
                    // Caught up: sleep until the next request is due.
                    let target = start + Duration::from_secs_f64(interval * sent as f64);
                    let now = Instant::now();
                    if now < target {
                        sleep(target - now).await;
                    } else {
                        sleep(Duration::from_micros(10)).await; // spin guard
                    }
                }
                continue;
            }

            // Drain every complete response available in one wake (blocks for at
            // least one byte; the await is this task's yield point). Consuming
            // the whole accumulator per wake — instead of one response per loop
            // iteration — is what lets the generator keep up at high rates. With
            // a fixed msg_size, the number of newly-complete responses is
            // (partial + consumed) / msg_size; the leftover is carried in
            // `partial`.
            let consumed = conn_rx
                .with_data(|data| ParseResult::Consumed(data.len()))
                .await;
            if consumed == 0 {
                break 'outer; // EOF
            }
            partial += consumed;
            let completed = partial / msg_size;
            partial -= completed * msg_size;
            let measuring = state.measure.load(Ordering::Relaxed);
            for _ in 0..completed {
                if let Some((sched, sent_at)) = fifo.pop_front()
                    && measuring
                {
                    let now = Instant::now();
                    samples.push(now.saturating_duration_since(sched).as_nanos() as u64);
                    svc.push(now.saturating_duration_since(sent_at).as_nanos() as u64);
                    lag.push(sent_at.saturating_duration_since(sched).as_nanos() as u64);
                    local_ops += 1;
                    if local_ops & 0xFF == 0 {
                        state.ops.fetch_add(256, Ordering::Relaxed);
                    }
                }
            }
        }
        state.ops.fetch_add(local_ops & 0xFF, Ordering::Relaxed);
        state.histograms.lock().unwrap().push(samples);
        state.svc.lock().unwrap().push(svc);
        state.lag.lock().unwrap().push(lag);
    }

    pub struct RinglineClientRuntime {
        pub shutdown: Runtime,
        pub handles: Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>,
    }

    impl RinglineClientRuntime {
        pub fn start(state: Arc<ClientState>, workers: usize) -> Result<Self, ringline::Error> {
            let msg_size = state.msg_size;
            // Read before `state` is moved into GLOBAL_STATE below.
            let clients = state.num_clients;
            let inflight = state.open.as_ref().map_or(1, |o| o.max_inflight.max(1));
            // Closed loop sends `depth` messages in one `send`.
            let send_len = if state.open.is_some() {
                msg_size
            } else {
                msg_size.saturating_mul(state.depth.max(1))
            };
            let tls = state.tls;
            let tls_handshake_timeout = state.tls_handshake_timeout;
            // The most connections one worker owns: `on_start` hands
            // workers chunks of `conn_chunk_size` in turn, so none gets more
            // than ceil(clients / (workers x chunk)) chunks.
            let chunk = state.conn_chunk_size.max(1);
            let per_worker = clients
                .div_ceil(workers.max(1).saturating_mul(chunk))
                .saturating_mul(chunk)
                .min(clients);

            *GLOBAL_STATE.lock().unwrap() = Some(state);

            // Both of these used to be fixed (`max_connections(4096)` and
            // `send_pool(32768, ..)`), which silently made the *client* the
            // thing under test at high connection counts: 32768 slots across
            // 4096 connections is 8 per connection, and the client collapsed
            // from ~187k to ~33k ops/s there. An arm that measures the load
            // generator is worse than no arm, so both now scale with the load
            // actually requested.
            let max_conns = (clients as u32).next_power_of_two().max(4096);

            // Without TLS a slot is the message size rounded up to a power
            // of two, and a send takes one slot per message in it. With TLS
            // the slot holds one whole record (16448 is ringline's default
            // `send_copy_slot_size`; the unbuffered engine needs 16413 for a
            // 16 KiB fragment). On both io_uring builds a send copies into
            // the pool, and a TLS send takes one slot per 16 KiB of
            // plaintext, and admission needs one slot more. mio's `send`
            // does not use the pool.
            let (slot, per_msg) = if tls {
                (16448u32, send_len.div_ceil(16384) + 1)
            } else {
                let slot = msg_size.next_power_of_two().max(256);
                (slot as u32, send_len.div_ceil(slot))
            };
            // Each worker has its own pool: the slots of each in-flight send
            // on the worker's connections, doubled for headroom, floored at
            // the old value so small runs are unchanged.
            let want_slots = per_worker
                .saturating_mul(inflight)
                .saturating_mul(per_msg)
                .saturating_mul(2)
                .max(32768);
            // `send_copy_count` is a u16, so the pool cannot exceed 65535 slots
            // however much we ask for. Say so rather than silently clamping:
            // a clamped pool is exactly the condition that produced the
            // collapse above, and it must not look like a server result.
            let slots = want_slots.min(u16::MAX as usize);
            if cfg!(any(has_io_uring, uring_engine_only)) && slots < want_slots {
                eprintln!(
                    "bench-client: WARNING send-copy pool clamped to {slots} slots per worker \
                     (wanted {want_slots}: {per_worker} conns x {inflight} in-flight x \
                     {per_msg} slots/send x 2) — the client may bound this measurement."
                );
            }

            let mut builder = ConfigBuilder::new()
                .workers(workers)
                .pin_to_core(false)
                .sq_entries(4096)
                .max_connections(max_conns)
                .send_pool(slots as u16, slot)
                // One task per connection plus `on_start`'s; at the default
                // of 256, `spawn` fails for every connection past it.
                .standalone_task_capacity((per_worker + 1).max(256) as u32);
            if tls {
                builder = builder.tls_client(no_verify_tls_config());
            }
            if let Some(timeout) = tls_handshake_timeout {
                builder = builder.tls_handshake_timeout(timeout);
            }
            let config = builder.build().expect("valid config");

            // Client-only mode: no bind address.
            let (shutdown, handles) = RinglineBuilder::new(config).launch::<ClientHandler>()?;

            Ok(RinglineClientRuntime { shutdown, handles })
        }

        pub fn stop(self) {
            self.shutdown.shutdown();
            for h in self.handles {
                h.join().ok();
            }
        }
    }
}

// ── Shared ─────────────────────────────────────────────────────────

fn wait_for_server(addr: &str) {
    for _ in 0..100 {
        if std::net::TcpStream::connect(addr).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("server did not start on {addr}");
}

/// Run a benchmark against a server already listening on `addr`.
///
/// `open` selects open-loop (rate-controlled) mode; `None` is the closed-loop
/// request/response loop. `conn_chunk_size` controls how many connections are
/// assigned to each ringline worker before moving to the next (1 = round-robin).
/// `tls` connects with TLS and accepts any server certificate; ringline client
/// only (panics with the tokio client).
#[allow(clippy::too_many_arguments)]
pub fn run_bench(
    addr: &str,
    num_clients: usize,
    msg_size: usize,
    depth: usize,
    warmup: Duration,
    duration: Duration,
    ringline_client: bool,
    workers: usize,
    open: Option<OpenLoop>,
    conn_chunk_size: usize,
    tls: bool,
    tls_handshake_timeout: Option<Duration>,
) -> BenchResult {
    assert!(
        ringline_client || !tls,
        "TLS is implemented for the ringline client only"
    );
    let stop = Arc::new(AtomicBool::new(false));
    let ops = Arc::new(AtomicU64::new(0));

    wait_for_server(addr);

    if ringline_client {
        run_bench_ringline(
            addr,
            num_clients,
            msg_size,
            depth,
            warmup,
            duration,
            stop,
            ops,
            workers,
            open,
            conn_chunk_size,
            tls,
            tls_handshake_timeout,
        )
    } else {
        run_bench_tokio(
            addr,
            num_clients,
            msg_size,
            depth,
            warmup,
            duration,
            stop,
            ops,
            workers,
            open,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn run_bench_tokio(
    addr: &str,
    num_clients: usize,
    msg_size: usize,
    depth: usize,
    warmup: Duration,
    duration: Duration,
    stop: Arc<AtomicBool>,
    ops: Arc<AtomicU64>,
    workers: usize,
    open: Option<OpenLoop>,
) -> BenchResult {
    let client_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers.max(1))
        .enable_all()
        .build()
        .expect("failed to build client runtime");

    let measure = Arc::new(AtomicBool::new(false));
    let per_conn_rate = open.map(|o| o.rate as f64 / num_clients.max(1) as f64);

    // Open-loop decomposition accumulators (per-connection ns sample vecs).
    let svc = Arc::new(Mutex::new(Vec::new()));
    let lag = Arc::new(Mutex::new(Vec::new()));

    let mut task_handles = Vec::with_capacity(num_clients);
    for _ in 0..num_clients {
        let addr = addr.to_string();
        let stop = stop.clone();
        let ops = ops.clone();
        if let Some(o) = open {
            let measure = measure.clone();
            let rate = per_conn_rate.unwrap().max(1.0);
            task_handles.push(client_rt.spawn(run_tokio_open_client(
                addr,
                msg_size,
                rate,
                o.max_inflight,
                measure,
                stop,
                ops,
                svc.clone(),
                lag.clone(),
            )));
        } else {
            task_handles.push(client_rt.spawn(run_tokio_client(addr, msg_size, depth, stop, ops)));
        }
    }

    std::thread::sleep(warmup);
    ops.store(0, Ordering::Relaxed);
    measure.store(true, Ordering::Relaxed);

    let cpu_before = process_cpu_time_ns();
    let start = Instant::now();
    std::thread::sleep(duration);
    let elapsed = start.elapsed();
    let cpu_after = process_cpu_time_ns();
    stop.store(true, Ordering::Relaxed);

    let mut merged = LatencyHistogram::new();
    client_rt.block_on(async {
        for handle in task_handles {
            match tokio::time::timeout(Duration::from_secs(2), handle).await {
                Ok(Ok(histogram)) => {
                    for &sample in histogram.samples() {
                        merged.record(sample);
                    }
                }
                Ok(Err(_join_err)) => {}
                Err(_timeout) => {}
            }
        }
    });

    client_rt.shutdown_timeout(Duration::from_secs(1));

    if open.is_some() {
        summarize_decomp("service recv-send", &svc.lock().unwrap());
        summarize_decomp("offer_lag send-sched", &lag.lock().unwrap());
    }

    // For open-loop, achieved throughput = measured responses; derive it from
    // the sample count so it stays consistent with the latency histogram.
    let total_ops = if open.is_some() {
        merged.samples().len() as u64
    } else {
        ops.load(Ordering::Relaxed)
    };
    let ops_per_sec = total_ops as f64 / elapsed.as_secs_f64();

    BenchResult {
        ops_per_sec,
        total_ops,
        latency: merged.finalize(),
        cpu_ns: cpu_after.saturating_sub(cpu_before),
        connect_failures: 0,
    }
}

/// Print a percentile summary (µs) of flattened per-connection ns samples to
/// stderr — used for the open-loop service-time / offer-lag decomposition.
fn summarize_decomp(label: &str, per_conn: &[Vec<u64>]) {
    let mut all: Vec<u64> = per_conn.iter().flatten().copied().collect();
    if all.is_empty() {
        return;
    }
    all.sort_unstable();
    let n = all.len();
    let q = |num: usize, den: usize| all[(n * num / den).min(n - 1)] / 1000;
    eprintln!(
        "[openloop-decomp] {label}: n={n} p50={}us p90={}us p99={}us p999={}us max={}us",
        q(50, 100),
        q(90, 100),
        q(99, 100),
        q(999, 1000),
        all[n - 1] / 1000,
    );
}

#[allow(clippy::too_many_arguments)]
fn run_bench_ringline(
    addr: &str,
    num_clients: usize,
    msg_size: usize,
    depth: usize,
    warmup: Duration,
    duration: Duration,
    stop: Arc<AtomicBool>,
    ops: Arc<AtomicU64>,
    workers: usize,
    open: Option<OpenLoop>,
    conn_chunk_size: usize,
    tls: bool,
    tls_handshake_timeout: Option<Duration>,
) -> BenchResult {
    let histograms = Arc::new(Mutex::new(Vec::new()));
    let svc = Arc::new(Mutex::new(Vec::new()));
    let lag = Arc::new(Mutex::new(Vec::new()));
    let measure = Arc::new(AtomicBool::new(false));
    let connect_failures = Arc::new(AtomicU64::new(0));

    let state = Arc::new(ringline_client::ClientState {
        target: addr.parse().expect("invalid addr for ringline client"),
        msg_size,
        num_clients,
        depth,
        num_workers: workers.max(1),
        conn_chunk_size,
        stop: stop.clone(),
        measure: measure.clone(),
        ops: ops.clone(),
        histograms: histograms.clone(),
        open,
        svc: svc.clone(),
        lag: lag.clone(),
        tls,
        tls_handshake_timeout,
        connect_failures: connect_failures.clone(),
    });

    let client_rt = match ringline_client::RinglineClientRuntime::start(state, workers.max(1)) {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("  ringline client failed to start: {e}");
            return BenchResult {
                ops_per_sec: 0.0,
                total_ops: 0,
                latency: LatencyHistogram::new().finalize(),
                cpu_ns: 0,
                connect_failures: connect_failures.load(Ordering::Relaxed),
            };
        }
    };

    std::thread::sleep(warmup);
    ops.store(0, Ordering::Relaxed);
    measure.store(true, Ordering::Relaxed);

    let cpu_before = process_cpu_time_ns();
    let start = Instant::now();
    std::thread::sleep(duration);
    let elapsed = start.elapsed();
    let cpu_after = process_cpu_time_ns();
    stop.store(true, Ordering::Relaxed);

    // Give tasks a moment to finish and push their histograms.
    std::thread::sleep(Duration::from_millis(200));
    client_rt.stop();

    let mut merged = LatencyHistogram::new();
    {
        let collected = histograms.lock().unwrap();
        for samples in collected.iter() {
            for &sample in samples {
                merged.record(sample);
            }
        }
    }

    // Open-loop decomposition: corrected response time (above) = service time
    // (recv-actual_send) + offer lag (actual_send-scheduled). offer_lag ~ 0 ==
    // clean open-loop; growing offer_lag == back-pressure/coordinated-omission
    // contamination (past capacity).
    if open.is_some() {
        summarize_decomp("service recv-send", &svc.lock().unwrap());
        summarize_decomp("offer_lag send-sched", &lag.lock().unwrap());
    }

    // For open-loop, achieved throughput = measured responses; derive it from
    // the sample count so it stays consistent with the latency histogram.
    let total_ops = if open.is_some() {
        merged.samples().len() as u64
    } else {
        ops.load(Ordering::Relaxed)
    };
    let ops_per_sec = total_ops as f64 / elapsed.as_secs_f64();

    BenchResult {
        ops_per_sec,
        total_ops,
        latency: merged.finalize(),
        cpu_ns: cpu_after.saturating_sub(cpu_before),
        connect_failures: connect_failures.load(Ordering::Relaxed),
    }
}
