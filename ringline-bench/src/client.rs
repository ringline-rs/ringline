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
        /// True for the measured window only: set when warmup ends, cleared
        /// when the window ends. An operation, and its latency sample, is
        /// recorded only when it completes while this is true.
        pub measure: Arc<AtomicBool>,
        /// Operations completed in the measured window, added by each
        /// connection task's [`Tally`] when the task ends.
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

    /// One connection task's operations and latency samples from the
    /// measured window, kept in the task so that the hot path writes no
    /// shared memory, and added to the shared state when it is dropped.
    /// It is dropped when the task returns, and also when the runtime drops
    /// the task at worker exit (`Runtime::shutdown`), so a task still waiting
    /// for a response when the run ends loses nothing it recorded
    /// (RINGLINE-158).
    struct Tally {
        state: Arc<ClientState>,
        ops: u64,
        samples: Vec<u64>,
        /// Open loop only: service time and offer lag, per sample.
        svc: Vec<u64>,
        lag: Vec<u64>,
    }

    impl Tally {
        fn new(state: &Arc<ClientState>) -> Self {
            let open = state.open.is_some();
            let cap = |on: bool| if on { 1_000_000 } else { 0 };
            Tally {
                state: state.clone(),
                ops: 0,
                samples: Vec::with_capacity(1_000_000),
                svc: Vec::with_capacity(cap(open)),
                lag: Vec::with_capacity(cap(open)),
            }
        }
    }

    impl Drop for Tally {
        fn drop(&mut self) {
            self.state.ops.fetch_add(self.ops, Ordering::Relaxed);
            // A poisoned lock means another task panicked; drop the samples
            // rather than panic inside a `Drop`.
            let push = |m: &Mutex<Vec<Vec<u64>>>, v: &mut Vec<u64>| {
                if let Ok(mut all) = m.lock() {
                    all.push(std::mem::take(v));
                }
            };
            push(&self.state.histograms, &mut self.samples);
            if self.state.open.is_some() {
                push(&self.state.svc, &mut self.svc);
                push(&self.state.lag, &mut self.lag);
            }
        }
    }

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

        let mut tally = Tally::new(&state);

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
                    return; // EOF; `tally` hands over what it recorded
                }
                got += consumed;
                while recorded < depth && (recorded + 1) * msg_size <= got {
                    // Counted, with its sample, only if it completed in the
                    // measured window.
                    if state.measure.load(Ordering::Relaxed) {
                        tally.samples.push(t0.elapsed().as_nanos() as u64);
                        tally.ops += 1;
                    }
                    recorded += 1;
                }
            }

            // Every response was seen above as it completed; `depth`
            // operations finished in this pass, not one.
            debug_assert_eq!(recorded, depth);
        }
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
        let mut tally = Tally::new(&state);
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
                    tally
                        .samples
                        .push(now.saturating_duration_since(sched).as_nanos() as u64);
                    tally
                        .svc
                        .push(now.saturating_duration_since(sent_at).as_nanos() as u64);
                    tally
                        .lag
                        .push(sent_at.saturating_duration_since(sched).as_nanos() as u64);
                    tally.ops += 1;
                }
            }
        }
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
                .sq_entries(1024)
                .cq_entries(4096)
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
/// `tls` connects with TLS and accepts any server certificate.
#[allow(clippy::too_many_arguments)]
pub fn run_bench(
    addr: &str,
    num_clients: usize,
    msg_size: usize,
    depth: usize,
    warmup: Duration,
    duration: Duration,
    workers: usize,
    open: Option<OpenLoop>,
    conn_chunk_size: usize,
    tls: bool,
    tls_handshake_timeout: Option<Duration>,
) -> BenchResult {
    run_bench_with_hooks(
        addr,
        num_clients,
        msg_size,
        depth,
        warmup,
        duration,
        workers,
        open,
        conn_chunk_size,
        tls,
        tls_handshake_timeout,
        WindowHooks::NONE,
    )
}

/// Calls made around the opening and closing of the measured window, so that
/// a test's server can order its answers against them instead of against
/// the clock.
#[derive(Clone, Copy)]
pub struct WindowHooks<'a> {
    /// Called when the warmup has elapsed. The window opens when it returns,
    /// so it can hold the window shut until the warmup's operations have
    /// completed.
    pub before_open: &'a dyn Fn(),
    /// Called once the window is open: an operation completed after this
    /// call starts is counted.
    pub opened: &'a dyn Fn(),
    /// Called when the window's duration has elapsed. The window closes
    /// when it returns, so it can hold the window open until operations
    /// the window started have completed.
    pub before_close: &'a dyn Fn(),
}

impl WindowHooks<'static> {
    /// No calls: the window opens when the warmup has elapsed and closes
    /// when the duration has.
    pub const NONE: Self = WindowHooks {
        before_open: &|| {},
        opened: &|| {},
        before_close: &|| {},
    };
}

/// [`run_bench`] with [`WindowHooks`] called around the opening and closing
/// of the measured window. A client runtime that fails to start calls none
/// of them.
#[allow(clippy::too_many_arguments)]
pub fn run_bench_with_hooks(
    addr: &str,
    num_clients: usize,
    msg_size: usize,
    depth: usize,
    warmup: Duration,
    duration: Duration,
    workers: usize,
    open: Option<OpenLoop>,
    conn_chunk_size: usize,
    tls: bool,
    tls_handshake_timeout: Option<Duration>,
    hooks: WindowHooks<'_>,
) -> BenchResult {
    let stop = Arc::new(AtomicBool::new(false));
    let ops = Arc::new(AtomicU64::new(0));

    wait_for_server(addr);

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
        hooks,
    )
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
    hooks: WindowHooks<'_>,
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

    // The measured window is the time `measure` is true. Each task counts
    // what completes in it and hands the counts over when it ends; stopping
    // the runtime drops every task still waiting, so the counts are complete
    // once `stop` has joined the workers.
    std::thread::sleep(warmup);
    (hooks.before_open)();
    measure.store(true, Ordering::Relaxed);
    (hooks.opened)();

    let cpu_before = process_cpu_time_ns();
    let start = Instant::now();
    std::thread::sleep(duration);
    (hooks.before_close)();
    measure.store(false, Ordering::Relaxed);
    let elapsed = start.elapsed();
    let cpu_after = process_cpu_time_ns();
    stop.store(true, Ordering::Relaxed);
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

    // One latency sample per measured operation, in both modes.
    let total_ops = ops.load(Ordering::Relaxed);
    debug_assert_eq!(total_ops, merged.samples().len() as u64);
    let ops_per_sec = total_ops as f64 / elapsed.as_secs_f64();

    BenchResult {
        ops_per_sec,
        total_ops,
        latency: merged.finalize(),
        cpu_ns: cpu_after.saturating_sub(cpu_before),
        connect_failures: connect_failures.load(Ordering::Relaxed),
    }
}
