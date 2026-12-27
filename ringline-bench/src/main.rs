use std::time::Duration;

use clap::Parser;

use ringline_bench::output::{BenchReport, ConfigResult};
use ringline_bench::stats::format_size;
use ringline_bench::{client, output, servers, stats};

#[derive(Parser)]
#[command(
    name = "ringline-bench",
    about = "In-process loopback echo benchmark (ringline client x ringline server)"
)]
struct Args {
    /// Test duration per configuration (seconds)
    #[arg(long, default_value_t = 5)]
    duration: u64,

    /// Warmup duration (seconds)
    #[arg(long, default_value_t = 2)]
    warmup: u64,

    /// Number of server worker threads (0 = available parallelism)
    #[arg(long, default_value_t = 0)]
    workers: usize,

    /// Comma-separated client counts
    #[arg(long, default_value = "1,10,50,200,1000", value_delimiter = ',')]
    clients: Vec<usize>,

    /// Comma-separated message sizes in bytes
    #[arg(long, default_value = "64,512,4096,32768", value_delimiter = ',')]
    sizes: Vec<usize>,

    /// Write JSON results to file
    #[arg(long)]
    json: Option<String>,

    /// Run a single quick config (4 clients, 64B)
    #[arg(long)]
    quick: bool,
}

fn run_server_bench(
    addr: &str,
    num_clients: usize,
    msg_size: usize,
    warmup: Duration,
    duration: Duration,
    workers: usize,
) -> stats::BenchResult {
    eprint!(
        "  ringline -> ringline  {:>4}c x {:>5}: ",
        num_clients,
        format_size(msg_size),
    );

    let r = client::run_bench(
        addr,
        num_clients,
        msg_size,
        1, // depth: send-one-wait-one
        warmup,
        duration,
        workers,
        None,  // closed loop
        1,     // conn_chunk_size: round-robin
        false, // tls
        None,  // tls_handshake_timeout
    );

    eprintln!(
        "{:>9.0} ops/s  p50: {}  p99: {}  p999: {}",
        r.ops_per_sec,
        stats::format_ns(r.latency.p50_ns),
        stats::format_ns(r.latency.p99_ns),
        stats::format_ns(r.latency.p999_ns),
    );

    r
}

fn main() {
    let mut args = Args::parse();

    if args.quick {
        args.clients = vec![4];
        args.sizes = vec![64];
    }

    let workers = if args.workers == 0 {
        ringline_bench::physical_core_count()
    } else {
        args.workers
    };

    let duration = Duration::from_secs(args.duration);
    let warmup = Duration::from_secs(args.warmup);

    let worker_counts: Vec<usize> = if args.workers != 0 {
        vec![workers]
    } else {
        let mut v = vec![1];
        if workers > 1 {
            v.push(workers);
        }
        v
    };

    eprintln!(
        "Echo benchmark: worker counts {:?}, {}s warmup + {}s per config",
        worker_counts, args.warmup, args.duration,
    );
    eprintln!("  clients: {:?}", args.clients);
    eprintln!(
        "  sizes:   {:?}",
        args.sizes
            .iter()
            .map(|s| format_size(*s))
            .collect::<Vec<_>>()
    );
    eprintln!();

    let mut results: Vec<ConfigResult> = Vec::new();
    let mut port: u16 = 19400;

    for &w in &worker_counts {
        for &num_clients in &args.clients {
            for &msg_size in &args.sizes {
                let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
                port += 1;

                match servers::ringline_echo::RinglineServer::start(addr, w, msg_size) {
                    Ok(server) => {
                        let result = run_server_bench(
                            &addr.to_string(),
                            num_clients,
                            msg_size,
                            warmup,
                            duration,
                            w,
                        );

                        server.stop();
                        std::thread::sleep(Duration::from_millis(100));

                        results.push(ConfigResult {
                            workers: w,
                            clients: num_clients,
                            msg_size,
                            result,
                        });
                    }
                    Err(e) => {
                        eprintln!("  ringline server: failed to start ({e})");
                        std::process::exit(1);
                    }
                }

                eprintln!();
            }
        }
    }

    // ── Summary tables ─────────────────────────────────────────────
    for &w in &worker_counts {
        output::print_table(w, &results);
    }

    // ── JSON output ────────────────────────────────────────────────
    if let Some(ref path) = args.json {
        let report = BenchReport {
            timestamp: output::timestamp(),
            git_commit: output::git_commit(),
            configs: results,
        };
        output::write_json(path, &report);
    }
}
