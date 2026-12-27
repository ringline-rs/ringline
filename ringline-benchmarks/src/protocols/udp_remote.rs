//! UDP echo across two hosts.
//!
//! The server and the client are separate processes, normally on separate
//! hosts (an in-process loopback form of this comparison lives in the bakeoff
//! repository):
//!
//! - [`serve`] runs the ringline UDP echo server on a given address, with a
//!   TCP control listener beside it, until `SIGINT` or `SIGTERM`.
//! - [`run_client`] runs the ringline UDP client against it. Before and after
//!   the steady window it asks the control listener for the server process's
//!   CPU time (user plus system, from `getrusage(RUSAGE_SELF)`), so the result
//!   carries the server's CPU over exactly that window.
//!
//! The control protocol is one line each way: the client sends `cpu\n`, the
//! server answers `<cpu_ns> <monotonic_ns>\n`.
//!
//! Each request carries a sequence number in its first 8 bytes. A client that
//! has no matching reply within the timeout counts the request lost and sends
//! the next one; a reply to an earlier request is discarded.

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ringline::ConfigBuilder;
use serde::Serialize;

use crate::stats::{LatencyHistogram, LatencyStats};

/// The smallest message: the sequence number.
pub const MIN_MSG_SIZE: usize = 8;

/// Loss above this fraction makes a cell invalid.
pub const MAX_LOSS: f64 = 0.001;

pub(crate) struct RinglineUdpEchoHandler;

impl ringline::AsyncEventHandler for RinglineUdpEchoHandler {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(
        &self,
        _conn: ringline::Connection,
    ) -> impl std::future::Future<Output = ()> + 'static {
        async {}
    }

    fn create_for_worker(_id: usize) -> Self {
        RinglineUdpEchoHandler
    }

    fn on_udp_bind(
        &self,
        udp: ringline::UdpSocket,
    ) -> Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + 'static>>> {
        // Echo each datagram with the minimum number of userspace
        // memcpys.
        //
        // The fast path: `with_datagram` exposes the kernel-provided
        // recv buffer directly, and `send_to` synchronously copies it
        // into a send-pool slot. The kernel buffer is released as
        // soon as the closure returns, so there's no recv-side
        // userspace copy on this path — just the single send-pool
        // copy that ringline's UDP send architecture requires.
        //
        // The slow path: if the send pool / SQ is full, we can't
        // retry inside the synchronous closure because the kernel
        // buffer would be released first. Save the payload into a
        // reusable scratch `Vec` and retry-loop outside the closure.
        // Pre-sized to the max UDP datagram so the scratch path
        // never reallocates.
        //
        // The previous version of this bench used
        // `udp.recv_from().await` (which allocates a fresh `Vec<u8>`
        // per datagram inside the runtime) on every iteration,
        // contributing ~10-15% server-side throughput loss vs the
        // tokio reference at 32 KiB messages.
        Some(Box::pin(async move {
            let mut scratch: Vec<u8> = Vec::with_capacity(65535);
            let (mut tx, mut rx) = udp.split();
            loop {
                let retry_target = rx
                    .with_datagram(|data, peer| match tx.send_to(peer, data) {
                        Ok(()) => None,
                        Err(ringline::UdpSendError::PoolExhausted)
                        | Err(ringline::UdpSendError::SubmissionQueueFull) => {
                            scratch.clear();
                            scratch.extend_from_slice(data);
                            Some(peer)
                        }
                        Err(_) => None,
                    })
                    .await;
                if let Some(peer) = retry_target {
                    loop {
                        match tx.send_to(peer, &scratch) {
                            Ok(()) => break,
                            Err(ringline::UdpSendError::PoolExhausted)
                            | Err(ringline::UdpSendError::SubmissionQueueFull) => {
                                tx.send_ready().await;
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        }))
    }
}

/// Run the UDP echo server on `bind` with `workers` workers, and the control
/// listener on `control`, until `SIGINT` or `SIGTERM`. `max_msg_size` sizes
/// the receive buffers and send slots and must be at least the largest
/// message a client sends.
pub fn serve(
    bind: SocketAddr,
    control: SocketAddr,
    workers: usize,
    max_msg_size: usize,
) -> Result<(), String> {
    let listener =
        TcpListener::bind(control).map_err(|e| format!("control bind {control}: {e}"))?;
    let control_addr = listener.local_addr().map_err(|e| e.to_string())?;
    let epoch = Instant::now();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || answer_control(stream, epoch));
        }
    });

    let config = ConfigBuilder::new()
        .workers(workers)
        .pin_to_core(false)
        .sq_entries(1024)
        // Each buffer holds the recvmsg header (~160 bytes) plus the payload.
        .udp_recv_buffer(256, (max_msg_size + 4096).min(65535) as u32)
        .udp_send_slots(256)
        .udp_recv_queue_capacity(4096)
        .send_pool(1024, max_msg_size.next_power_of_two().max(16384) as u32)
        .standalone_task_capacity(64)
        .build()
        .map_err(|e| format!("config: {e}"))?;
    let (runtime, handles) = ringline::RinglineBuilder::new(config)
        .bind_udp(bind)
        .launch::<RinglineUdpEchoHandler>()
        .map_err(|e| format!("launch: {e}"))?;
    let udp_addr = runtime
        .bound_udp_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|| bind.to_string());
    let backend = ringline::backend();
    eprintln!(
        "udp-server: ready (backend={backend}, workers={workers}, udp={udp_addr}, control={control_addr})"
    );
    runtime.wait_on_signal();
    for h in handles {
        h.join().ok();
    }
    Ok(())
}

/// The runtime's backend, from `ringline::backend`. This crate has no build
/// script, so `cfg!(has_io_uring)` is never set here.
fn backend_name() -> String {
    ringline::backend().to_string()
}

/// This process's CPU time, user plus system, in nanoseconds, from
/// `getrusage(RUSAGE_SELF)`, which counts every thread and resolves to a
/// microsecond.
pub fn process_cpu_time_ns() -> u64 {
    // SAFETY: `getrusage` writes the zeroed struct it is given.
    let usage = unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut usage) != 0 {
            return 0;
        }
        usage
    };
    let ns = |tv: libc::timeval| tv.tv_sec as u64 * 1_000_000_000 + tv.tv_usec as u64 * 1_000;
    ns(usage.ru_utime) + ns(usage.ru_stime)
}

/// Answer `cpu` lines on one control connection until it closes.
fn answer_control(stream: TcpStream, epoch: Instant) {
    let mut out = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    for line in BufReader::new(stream).lines() {
        let Ok(line) = line else { return };
        let reply = match line.trim() {
            "cpu" => format!(
                "{} {}\n",
                process_cpu_time_ns(),
                epoch.elapsed().as_nanos() as u64
            ),
            other => format!("error unknown command {other:?}\n"),
        };
        if out.write_all(reply.as_bytes()).is_err() {
            return;
        }
    }
}

/// A connection to the server's control listener.
pub struct Control {
    out: TcpStream,
    lines: BufReader<TcpStream>,
}

impl Control {
    /// Connect to the control listener, retrying a refused connection for up
    /// to 30 s so the client may start before the server is ready.
    pub fn connect(addr: SocketAddr) -> Result<Self, String> {
        let deadline = Instant::now() + Duration::from_secs(30);
        let out = loop {
            match TcpStream::connect(addr) {
                Ok(s) => break s,
                Err(e)
                    if e.kind() == std::io::ErrorKind::ConnectionRefused
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(200));
                }
                Err(e) => return Err(format!("control connect {addr}: {e}")),
            }
        };
        out.set_nodelay(true).ok();
        let lines = BufReader::new(out.try_clone().map_err(|e| e.to_string())?);
        Ok(Control { out, lines })
    }

    /// The server process's CPU time and its monotonic clock, nanoseconds.
    pub fn sample(&mut self) -> Result<(u64, u64), String> {
        self.out
            .write_all(b"cpu\n")
            .map_err(|e| format!("control write: {e}"))?;
        let mut line = String::new();
        self.lines
            .read_line(&mut line)
            .map_err(|e| format!("control read: {e}"))?;
        let mut it = line.split_whitespace().map(str::parse::<u64>);
        match (it.next(), it.next()) {
            (Some(Ok(cpu)), Some(Ok(clock))) => Ok((cpu, clock)),
            _ => Err(format!("control: unexpected reply {line:?}")),
        }
    }
}

/// One cell's result.
#[derive(Clone, Serialize)]
pub struct RemoteUdpResult {
    pub server: String,
    pub clients: usize,
    pub msg_size: usize,
    pub client_backend: String,
    /// The measured window, by the client's clock.
    pub window_ns: u64,
    pub ops_per_sec: f64,
    /// Requests sent in the window.
    pub sent: u64,
    /// Requests sent in the window and answered within the timeout.
    pub received: u64,
    /// Requests with no reply within the timeout, or none by shutdown.
    pub lost: u64,
    pub loss_fraction: f64,
    pub latency: LatencyStats,
    /// The server process's CPU time over the window.
    pub server_cpu_ns: u64,
    /// The window by the server's clock, between the two control samples.
    pub server_window_ns: u64,
    pub server_cpu_ns_per_op: f64,
    /// Server cores busy over the window: `server_cpu_ns / server_window_ns`.
    pub server_cpu_utilization: f64,
    /// The client process's CPU time over the window.
    pub client_cpu_ns: u64,
    /// Client tasks that stopped on an error before the run ended. Each one
    /// leaves the cell with fewer sockets sending than `clients`.
    pub exited: u64,
    /// False when loss exceeds [`MAX_LOSS`] or a client task exited early.
    pub valid: bool,
}

struct ClientState {
    server: SocketAddr,
    msg_size: usize,
    timeout: Duration,
    /// Set for the measured window. A request sent while it is set is
    /// counted, with its reply (and latency) or its loss.
    measuring: AtomicBool,
    stop: AtomicBool,
    sent: AtomicU64,
    received: AtomicU64,
    /// Client tasks that returned on an error.
    exited: AtomicU64,
    /// Latency of each answered request in the window. A task records into
    /// it as each reply arrives, since `Runtime::shutdown` drops the tasks
    /// without letting them finish their loops. All tasks run on one worker,
    /// so the lock is never contended.
    hist: Mutex<LatencyHistogram>,
}

static CLIENT: Mutex<Option<Arc<ClientState>>> = Mutex::new(None);

struct RemoteClient;

impl ringline::AsyncEventHandler for RemoteClient {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(
        &self,
        _conn: ringline::Connection,
    ) -> impl std::future::Future<Output = ()> + 'static {
        async {}
    }

    fn create_for_worker(_id: usize) -> Self {
        RemoteClient
    }

    fn on_udp_bind(
        &self,
        udp: ringline::UdpSocket,
    ) -> Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + 'static>>> {
        let state = CLIENT.lock().ok()?.as_ref()?.clone();
        Some(Box::pin(client_loop(udp, state)))
    }
}

async fn client_loop(mut udp: ringline::UdpSocket, state: Arc<ClientState>) {
    let mut msg = vec![0xABu8; state.msg_size];
    let mut seq: u64 = 0;
    while !state.stop.load(Ordering::Relaxed) {
        seq += 1;
        msg[..8].copy_from_slice(&seq.to_le_bytes());
        loop {
            match udp.send_to(state.server, &msg) {
                Ok(()) => break,
                Err(ringline::UdpSendError::PoolExhausted)
                | Err(ringline::UdpSendError::SubmissionQueueFull) => {
                    udp.send_ready().await;
                }
                Err(e) => {
                    eprintln!("udp client: send failed: {e:?}");
                    state.exited.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            }
        }
        let t0 = Instant::now();
        let measuring = state.measuring.load(Ordering::Relaxed);
        if measuring {
            state.sent.fetch_add(1, Ordering::Relaxed);
        }
        let deadline = t0 + state.timeout;
        let answered = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break false;
            }
            let got = ringline::try_timeout(
                left,
                udp.with_datagram(|data, _peer| {
                    (data.len() == state.msg_size && data.len() >= 8)
                        .then(|| u64::from_le_bytes(data[..8].try_into().expect("8 bytes")))
                }),
            );
            let got = match got {
                Ok(fut) => fut.await,
                Err(_) => {
                    eprintln!("udp client: timer pool exhausted");
                    state.exited.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            };
            match got {
                Ok(Some(s)) if s == seq => break true,
                // A late reply to an earlier request, or a datagram of the
                // wrong length: keep waiting for this one.
                Ok(_) => continue,
                Err(_elapsed) => break false,
            }
        };
        // A request sent in the window and not answered is counted lost by
        // `run_client`, as `sent - received`.
        if measuring && answered {
            state
                .hist
                .lock()
                .unwrap()
                .record(t0.elapsed().as_nanos() as u64);
            state.received.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Options for [`run_client`] that hold for every cell.
pub struct ClientOpts {
    pub server: SocketAddr,
    pub control: SocketAddr,
    pub warmup: Duration,
    pub duration: Duration,
    pub timeout: Duration,
}

/// Run one cell: `num_clients` connected sockets on one worker, each with one
/// request outstanding, against the server at `opts.server`.
pub fn run_client(
    opts: &ClientOpts,
    control: &mut Control,
    num_clients: usize,
    msg_size: usize,
) -> Result<RemoteUdpResult, String> {
    if msg_size < MIN_MSG_SIZE {
        return Err(format!("message size {msg_size} is below {MIN_MSG_SIZE}"));
    }
    let state = Arc::new(ClientState {
        server: opts.server,
        msg_size,
        timeout: opts.timeout,
        measuring: AtomicBool::new(false),
        stop: AtomicBool::new(false),
        sent: AtomicU64::new(0),
        received: AtomicU64::new(0),
        exited: AtomicU64::new(0),
        hist: Mutex::new(LatencyHistogram::new()),
    });
    *CLIENT.lock().unwrap() = Some(state.clone());

    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        // The client opens no TCP connections. When the soft RLIMIT_NOFILE
        // is below what launch asks for, launch raises it to
        // `max_connections` + 72 (one worker), while the io_uring fixed file
        // table holds `max_connections` + one slot per UDP socket + 64 fs
        // files. At the default `max_connections` a launch with more than 8
        // sockets then fails with EMFILE; at 64 the table fits under a 1024
        // soft limit.
        .max_connections(64)
        .sq_entries((num_clients * 4).next_power_of_two().max(256) as u32)
        .udp_recv_buffer(8, (msg_size + 4096).min(65535) as u32)
        .udp_send_slots((num_clients * 2).next_power_of_two().max(64) as u16)
        .udp_recv_queue_capacity(4096)
        .send_pool(1024, msg_size.next_power_of_two().max(16384) as u32)
        .standalone_task_capacity((num_clients + 4).next_power_of_two().max(64) as u32)
        .build()
        .map_err(|e| format!("client config: {e}"))?;
    let local: SocketAddr = if opts.server.is_ipv4() {
        "0.0.0.0:0".parse().expect("valid")
    } else {
        "[::]:0".parse().expect("valid")
    };
    let mut builder = ringline::RinglineBuilder::new(config);
    for _ in 0..num_clients {
        builder = builder.bind_udp_connected(local, opts.server);
    }
    let (runtime, handles) = match builder.launch::<RemoteClient>() {
        Ok(r) => r,
        Err(e) => {
            CLIENT.lock().unwrap().take();
            return Err(format!("client launch: {e}"));
        }
    };

    std::thread::sleep(opts.warmup);
    let measured = (|| {
        let (cpu0, clock0) = control.sample()?;
        let client_cpu0 = process_cpu_time_ns();
        state.measuring.store(true, Ordering::Relaxed);
        let start = Instant::now();
        std::thread::sleep(opts.duration);
        state.measuring.store(false, Ordering::Relaxed);
        let window = start.elapsed();
        let client_cpu1 = process_cpu_time_ns();
        let (cpu1, clock1) = control.sample()?;
        Ok::<_, String>((
            window,
            cpu1.saturating_sub(cpu0),
            clock1.saturating_sub(clock0),
            client_cpu1.saturating_sub(client_cpu0),
        ))
    })();
    // A request sent near the end of the window resolves, answered or lost,
    // up to one timeout later.
    std::thread::sleep(opts.timeout);
    state.stop.store(true, Ordering::Relaxed);
    runtime.shutdown();
    for h in handles {
        h.join().ok();
    }
    CLIENT.lock().unwrap().take();
    let (window, server_cpu_ns, server_window_ns, client_cpu_ns) = measured?;

    let latency = state.hist.lock().unwrap().finalize();
    let sent = state.sent.load(Ordering::Relaxed);
    let received = state.received.load(Ordering::Relaxed);
    let exited = state.exited.load(Ordering::Relaxed);
    // Every request sent in the window is answered or lost; one still
    // unresolved at shutdown counts as lost.
    let lost = sent - received;
    let loss_fraction = if sent == 0 {
        0.0
    } else {
        lost as f64 / sent as f64
    };
    let window_s = window.as_secs_f64();
    Ok(RemoteUdpResult {
        server: opts.server.to_string(),
        clients: num_clients,
        msg_size,
        client_backend: backend_name(),
        window_ns: window.as_nanos() as u64,
        ops_per_sec: received as f64 / window_s,
        sent,
        received,
        lost,
        loss_fraction,
        latency,
        server_cpu_ns,
        server_window_ns,
        server_cpu_ns_per_op: if received == 0 {
            0.0
        } else {
            server_cpu_ns as f64 / received as f64
        },
        server_cpu_utilization: if server_window_ns == 0 {
            0.0
        } else {
            server_cpu_ns as f64 / server_window_ns as f64
        },
        client_cpu_ns,
        exited,
        valid: sent > 0 && loss_fraction <= MAX_LOSS && exited == 0,
    })
}
