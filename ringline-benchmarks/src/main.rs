//! Two-host UDP echo load test on ringline.
//!
//! The ringline-vs-tokio protocol client comparison that used to live in this
//! binary moved to the bakeoff repository. What stays is the ringline-only
//! two-host UDP echo: `--udp-server` on one host, `--udp-target` on another,
//! with a TCP control connection carrying the server's CPU time so the client
//! can report server CPU per operation over exactly its steady window.

use clap::Parser;
use std::time::Duration;

use ringline_benchmarks::protocols::udp_remote;
use ringline_benchmarks::stats::{format_ns, format_size};

#[derive(clap::Parser)]
#[command(
    name = "ringline-benchmarks",
    about = "Two-host UDP echo load test on ringline"
)]
struct Args {
    /// Test duration per configuration (seconds)
    #[arg(long, default_value_t = 5)]
    duration: u64,

    /// Warmup duration (seconds)
    #[arg(long, default_value_t = 2)]
    warmup: u64,

    /// Number of server worker threads (0 = one worker)
    #[arg(long, default_value_t = 0)]
    workers: usize,

    /// Comma-separated client counts (client role)
    #[arg(long, default_value = "1,10,50,200", value_delimiter = ',')]
    clients: Vec<usize>,

    /// Comma-separated message sizes in bytes (each at least 8)
    #[arg(long, default_value = "64,512,4096,32768", value_delimiter = ',')]
    sizes: Vec<usize>,

    /// Write JSON results to file (client role)
    #[arg(long)]
    json: Option<String>,

    /// Two-host UDP echo, server role: run the ringline UDP echo server on
    /// this address until SIGINT or SIGTERM, with `--workers` workers (where
    /// 0 means one worker) and buffers sized for the largest of `--sizes`.
    /// Needs `--udp-control`.
    #[arg(long, requires = "udp_control", conflicts_with = "udp_target")]
    udp_server: Option<std::net::SocketAddr>,

    /// Two-host UDP echo, client role: run the ringline UDP client against
    /// the server at this address for each of `--clients` and `--sizes`
    /// (each at least 8 bytes), and report the server process's CPU over
    /// each steady window. Needs `--udp-control`. `--json` writes the
    /// results as an array.
    #[arg(long, requires = "udp_control")]
    udp_target: Option<std::net::SocketAddr>,

    /// Two-host UDP echo: the server's TCP control address, which the server
    /// listens on and the client connects to.
    #[arg(long)]
    udp_control: Option<std::net::SocketAddr>,

    /// Two-host UDP echo, client role: milliseconds a request waits for its
    /// reply before it is counted lost.
    #[arg(long, default_value_t = 100)]
    udp_timeout_ms: u64,
}

/// `--udp-server`: serve until a signal.
fn run_udp_server(args: &Args, bind: std::net::SocketAddr) {
    let control = args.udp_control.expect("clap requires it");
    let max_size = args.sizes.iter().copied().max().unwrap_or(64);
    if let Err(e) = udp_remote::serve(bind, control, args.workers.max(1), max_size) {
        eprintln!("udp-server: {e}");
        std::process::exit(1);
    }
}

/// `--udp-target`: one cell per client count and size against a remote
/// server. Exits 1 if a cell failed or exceeded the loss bound.
fn run_udp_client(args: &Args, server: std::net::SocketAddr) {
    let opts = udp_remote::ClientOpts {
        server,
        control: args.udp_control.expect("clap requires it"),
        warmup: Duration::from_secs(args.warmup),
        duration: Duration::from_secs(args.duration),
        timeout: Duration::from_millis(args.udp_timeout_ms),
    };
    let mut control = match udp_remote::Control::connect(opts.control) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("udp-client: {e}");
            std::process::exit(1);
        }
    };
    let mut results = Vec::new();
    let mut ok = true;
    for &num_clients in &args.clients {
        for &msg_size in &args.sizes {
            match udp_remote::run_client(&opts, &mut control, num_clients, msg_size) {
                Ok(r) => {
                    eprintln!(
                        "  udp {:>4}c x {:>5}: {:>9.0} ops/s  p50: {}  p99: {}  \
                         server cpu/op: {:.0} ns  server util: {:.2}  loss: {:.4}%{}",
                        num_clients,
                        format_size(msg_size),
                        r.ops_per_sec,
                        format_ns(r.latency.p50_ns),
                        format_ns(r.latency.p99_ns),
                        r.server_cpu_ns_per_op,
                        r.server_cpu_utilization,
                        r.loss_fraction * 100.0,
                        if r.valid { "" } else { "  INVALID" },
                    );
                    ok &= r.valid;
                    results.push(r);
                }
                Err(e) => {
                    eprintln!("  udp {num_clients}c x {msg_size}: {e}");
                    ok = false;
                }
            }
        }
    }
    if let Some(path) = &args.json {
        let json = serde_json::to_string_pretty(&results).expect("results serialize");
        if let Err(e) = std::fs::write(path, json) {
            eprintln!("udp-client: write {path}: {e}");
            ok = false;
        }
    } else {
        println!(
            "{}",
            serde_json::to_string(&results).expect("results serialize")
        );
    }
    if !ok {
        std::process::exit(1);
    }
}

fn main() {
    let args = Args::parse();

    if let Some(bind) = args.udp_server {
        return run_udp_server(&args, bind);
    }
    if let Some(server) = args.udp_target {
        return run_udp_client(&args, server);
    }
    eprintln!("ringline-benchmarks: pass --udp-server or --udp-target (with --udp-control)");
    std::process::exit(2);
}
