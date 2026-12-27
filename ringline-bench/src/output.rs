use serde::Serialize;

use crate::stats::{BenchResult, format_ns, format_size};

#[derive(Serialize)]
pub struct BenchReport {
    pub timestamp: String,
    pub git_commit: String,
    pub configs: Vec<ConfigResult>,
}

#[derive(Serialize)]
pub struct ConfigResult {
    pub workers: usize,
    pub clients: usize,
    pub msg_size: usize,
    /// ringline client → ringline server
    pub result: BenchResult,
}

pub fn git_commit() -> String {
    std::process::Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub fn timestamp() -> String {
    std::process::Command::new("date")
        .arg("--iso-8601=seconds")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// Print a results table for a given worker count.
pub fn print_table(workers: usize, rows: &[ConfigResult]) {
    eprintln!();
    eprintln!("## Echo Benchmark — {} worker(s)", workers);
    eprintln!();
    eprintln!(
        "| Clients | MsgSize | ops/s      | p50        | p90        | p99        | p999       | p9999      | max        |"
    );
    eprintln!(
        "|---------|---------|------------|------------|------------|------------|------------|------------|------------|"
    );

    for row in rows {
        if row.workers != workers {
            continue;
        }
        let r = &row.result;
        eprintln!(
            "| {:>7} | {:>7} | {:>10.0} | {:>10} | {:>10} | {:>10} | {:>10} | {:>10} | {:>10} |",
            row.clients,
            format_size(row.msg_size),
            r.ops_per_sec,
            format_ns(r.latency.p50_ns),
            format_ns(r.latency.p90_ns),
            format_ns(r.latency.p99_ns),
            format_ns(r.latency.p999_ns),
            format_ns(r.latency.p9999_ns),
            format_ns(r.latency.max_ns),
        );
    }
}

pub fn write_json(path: &str, report: &BenchReport) {
    let json = serde_json::to_string_pretty(report).expect("failed to serialize");
    std::fs::write(path, json).expect("failed to write JSON");
    eprintln!();
    eprintln!("JSON results written to {path}");
}
