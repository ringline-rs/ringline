//! Standalone echo client for distributed benchmarking.
//!
//! Drives load against a server, measures latency and throughput,
//! and outputs JSON results to stdout. The `--runtime` flag selects the
//! load-generator runtime (ringline or tokio), mirroring `bench-server`.
//!
//! Usage:
//!   bench-client --runtime tokio    --addr 10.0.1.5:7878 --clients 100  --msg-size 64   --duration 10
//!   bench-client --runtime ringline --addr 10.0.1.5:7878 --clients 1000 --msg-size 4096 --duration 30 --warmup 5

use std::time::Duration;

use clap::Parser;
use serde::Serialize;

use ringline_bench::client::{OpenLoop, run_bench};

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Runtime {
    Ringline,
    Tokio,
}

#[derive(Parser)]
#[command(
    name = "bench-client",
    about = "Echo client for distributed benchmarking"
)]
struct Args {
    /// Load-generator runtime
    #[arg(long)]
    runtime: Runtime,

    /// Server address
    #[arg(long)]
    addr: String,

    /// Number of concurrent client connections
    #[arg(long, default_value_t = 1)]
    clients: usize,

    /// Message size in bytes
    #[arg(long, default_value_t = 64)]
    msg_size: usize,

    /// Test duration in seconds
    #[arg(long, default_value_t = 10)]
    duration: u64,

    /// Warmup duration in seconds
    #[arg(long, default_value_t = 3)]
    warmup: u64,

    /// Number of load-generation worker threads (applies to both runtimes;
    /// connections are distributed across them). 0 = physical core count.
    #[arg(long, default_value_t = 0)]
    threads: usize,

    /// Closed-loop pipeline depth: requests sent per batch on each connection,
    /// with each response's latency recorded against the batch's send time.
    /// 1 (the default) is send-one-wait-one. Higher values amortize the send
    /// and recv syscalls across `depth` requests, which is what makes the
    /// syscall-per-op claim measurable in closed loop — `--max-inflight`
    /// only applies to `--open`.
    #[arg(long, default_value_t = 1)]
    depth: usize,

    /// Open-loop mode: offer requests at a fixed rate instead of one in-flight
    /// per connection (closed loop). Requires --rate.
    #[arg(long)]
    open: bool,

    /// Aggregate offered requests/sec (open-loop only), split across connections.
    #[arg(long, default_value_t = 0)]
    rate: u64,

    /// Max outstanding requests per connection in open-loop mode. When reached
    /// the sender stalls and falls behind schedule (coordinated-omission-free).
    /// Kept modest so the per-connection send queue (each entry holds a
    /// send-copy-pool slot) can't exhaust the pool under overload.
    #[arg(long, default_value_t = 64)]
    max_inflight: usize,

    /// Connections assigned to each ringline worker before moving to the next.
    /// 1 = classic round-robin. Higher values pack connections onto fewer workers
    /// at low connection counts, keeping per-worker CQE density high enough for
    /// io_uring batching to pay off. Has no effect once connections exceed
    /// chunk_size * threads. (ringline client only)
    #[arg(long, default_value_t = 1)]
    conn_chunk_size: usize,

    /// Connect with TLS (offers 1.3 and 1.2; bench-server negotiates 1.3) on
    /// the aws-lc-rs provider, accepting any server certificate
    /// (`bench-server --tls` generates a self-signed one). (ringline client
    /// only)
    #[arg(long, default_value_t = false)]
    tls: bool,

    /// The ringline client's TLS handshake timeout in seconds (at most 60);
    /// unset keeps ringline's default of 10. A connect whose handshake has
    /// not completed by then fails. (ringline client only)
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=60))]
    tls_handshake_timeout: Option<u64>,
}

#[derive(Serialize)]
struct ClientReport {
    addr: String,
    runtime: String,
    mode: String,
    offered_rate: u64,
    clients: usize,
    msg_size: usize,
    duration_secs: u64,
    ops_per_sec: f64,
    total_ops: u64,
    /// Arithmetic mean, for the closed-loop Little's law gate. Reported here
    /// and not only in `LatencyStats`, because this flat struct -- not
    /// `BenchResult` -- is what the client actually serializes. #404 added the
    /// field to `LatencyStats` alone, so it never reached a results file and
    /// the gate silently passed every arm.
    mean_ns: u64,
    p50_ns: u64,
    p90_ns: u64,
    p99_ns: u64,
    p999_ns: u64,
    p9999_ns: u64,
    max_ns: u64,
    sample_count: u64,
    /// Whether `--tls` was set.
    tls: bool,
    /// Connections whose task did not start or that failed to connect,
    /// including a failed TLS handshake. Any makes the client exit with
    /// status 1, as does a run that completed no operations.
    connect_failures: u64,
}

fn main() {
    let args = Args::parse();

    let threads = if args.threads == 0 {
        ringline::physical_core_count()
    } else {
        args.threads
    };

    let runtime_name = match args.runtime {
        Runtime::Ringline => "ringline",
        Runtime::Tokio => "tokio",
    };

    if args.tls && args.runtime != Runtime::Ringline {
        eprintln!("error: --tls requires --runtime ringline");
        std::process::exit(2);
    }
    if args.open && args.rate == 0 {
        eprintln!("error: --open requires --rate > 0");
        std::process::exit(2);
    }
    let open = if args.open {
        Some(OpenLoop {
            rate: args.rate,
            max_inflight: args.max_inflight,
        })
    } else {
        None
    };
    let mode = if args.open { "open" } else { "closed" };

    eprintln!(
        "bench-client: {} runtime, {} mode{}, {} clients, {}B messages, {}s warmup + {}s test -> {}",
        runtime_name,
        mode,
        if args.open {
            format!(" @ {} rps", args.rate)
        } else {
            String::new()
        },
        args.clients,
        args.msg_size,
        args.warmup,
        args.duration,
        args.addr,
    );

    let result = run_bench(
        &args.addr,
        args.clients,
        args.msg_size,
        args.depth,
        Duration::from_secs(args.warmup),
        Duration::from_secs(args.duration),
        args.runtime == Runtime::Ringline,
        threads,
        open,
        args.conn_chunk_size,
        args.tls,
        args.tls_handshake_timeout.map(Duration::from_secs),
    );

    let report = ClientReport {
        addr: args.addr,
        runtime: runtime_name.to_string(),
        mode: mode.to_string(),
        offered_rate: args.rate,
        clients: args.clients,
        msg_size: args.msg_size,
        duration_secs: args.duration,
        ops_per_sec: result.ops_per_sec,
        total_ops: result.total_ops,
        mean_ns: result.latency.mean_ns,
        p50_ns: result.latency.p50_ns,
        p90_ns: result.latency.p90_ns,
        p99_ns: result.latency.p99_ns,
        p999_ns: result.latency.p999_ns,
        p9999_ns: result.latency.p9999_ns,
        max_ns: result.latency.max_ns,
        sample_count: result.latency.count,
        tls: args.tls,
        connect_failures: result.connect_failures,
    };

    // JSON to stdout for machine consumption.
    println!("{}", serde_json::to_string_pretty(&report).unwrap());

    // Human-readable summary to stderr.
    eprintln!(
        "bench-client: {:.0} ops/s, mean={:.1}us p50={:.1}us p99={:.1}us p999={:.1}us ({} samples)",
        report.ops_per_sec,
        report.mean_ns as f64 / 1000.0,
        report.p50_ns as f64 / 1000.0,
        report.p99_ns as f64 / 1000.0,
        report.p999_ns as f64 / 1000.0,
        report.sample_count,
    );

    if report.connect_failures > 0 {
        eprintln!(
            "bench-client: {} of {} connections did not start or failed to connect",
            report.connect_failures, report.clients
        );
        std::process::exit(1);
    }
    if report.total_ops == 0 {
        eprintln!("bench-client: no operations completed");
        std::process::exit(1);
    }
}
