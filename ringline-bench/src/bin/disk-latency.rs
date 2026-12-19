//! Disk and NVMe latency and IOPS through ringline's disk I/O.
//!
//! One worker runs `--qd` tasks, each with one operation in flight at a time,
//! for `--warmup` and then `--duration` seconds. On mio the worker's disk-I/O
//! pool gets `--qd` threads, so that all `--qd` operations run at once (a
//! `ringline_uring_backend` build runs them on the ring and has no pool). Each
//! operation transfers `--block-size` bytes at an offset chosen uniformly at
//! random among the block-aligned offsets in `--span` bytes from `--offset`.
//! Operations that start during the warmup are completed but not counted.
//!
//! Operations (`--op`):
//!
//! - `direct-read`, `direct-write`: `ringline::direct_io::read_into` and
//!   `write_from` on a file or block device opened with `direct_io::open`
//!   (`O_DIRECT` on Linux, `F_NOCACHE` on macOS).
//! - `nvme-read`, `nvme-write`: `ringline::nvme_read` and `nvme_write` on an
//!   NVMe generic character device (`/dev/ngXnY`) through
//!   `IORING_OP_URING_CMD`. They need the io_uring backend or a
//!   `ringline_uring_backend` build.
//!
//! Writes overwrite the target's contents and need `--allow-write`.
//!
//! Prints one JSON object on stdout: the counts, the measured window, IOPS and
//! latency percentiles in nanoseconds. `submitted` counts measured operations
//! and `completed` those that completed without error; a run is valid when the
//! two are equal and `errors` is 0. The process exits 1 when they differ.
//!
//! QD1 latency on the first 1 GiB of a block device:
//!
//! ```text
//! disk-latency --op direct-read --path /dev/nvme1n1 --qd 1
//! ```
//!
//! QD32 IOPS through passthrough:
//!
//! ```text
//! disk-latency --op nvme-read --path /dev/ng1n1 --qd 32
//! ```

#![allow(clippy::manual_async_fn)]

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use clap::Parser;
use ringline::buf::AlignedBuf;
use ringline::{AsyncEventHandler, ConfigBuilder, Connection, RinglineBuilder};
use ringline_bench::stats::{LatencyHistogram, LatencyStats};
use serde::Serialize;

#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Op {
    DirectRead,
    DirectWrite,
    NvmeRead,
    NvmeWrite,
}

impl Op {
    fn writes(self) -> bool {
        matches!(self, Op::DirectWrite | Op::NvmeWrite)
    }
    fn nvme(self) -> bool {
        matches!(self, Op::NvmeRead | Op::NvmeWrite)
    }
}

#[derive(Parser, Clone, Debug)]
#[command(
    name = "disk-latency",
    about = "Disk and NVMe latency and IOPS through ringline"
)]
struct Args {
    /// Which operation to measure.
    #[arg(long, value_enum)]
    op: Op,

    /// The file or block device (`direct-*`), or the NVMe generic character
    /// device (`nvme-*`, `/dev/ngXnY`).
    #[arg(long)]
    path: String,

    /// Operations in flight at once, one per task.
    #[arg(long, default_value_t = 1)]
    qd: usize,

    /// Bytes per operation. A multiple of the device's logical block size.
    #[arg(long, default_value_t = 4096)]
    block_size: usize,

    /// Byte offset of the addressed range. A multiple of `--block-size`.
    #[arg(long, default_value_t = 0)]
    offset: u64,

    /// Bytes in the addressed range, from `--offset`. Rounded down to a
    /// multiple of `--block-size`.
    #[arg(long, default_value_t = 1 << 30)]
    span: u64,

    /// Seconds before the measured window.
    #[arg(long, default_value_t = 2)]
    warmup: u64,

    /// Seconds in the measured window.
    #[arg(long, default_value_t = 10)]
    duration: u64,

    /// NVMe namespace id (`nvme-*`).
    #[arg(long, default_value_t = 1)]
    nsid: u32,

    /// Open with `O_DSYNC` (`direct-*`): each write completes once its data
    /// has reached the device.
    #[arg(long, default_value_t = false)]
    dsync: bool,

    /// Permit `direct-write` and `nvme-write`, which overwrite the addressed
    /// range.
    #[arg(long, default_value_t = false)]
    allow_write: bool,

    /// Seed for the offset generator; task `i` uses `seed + i`.
    #[arg(long, default_value_t = 1)]
    seed: u64,
}

#[derive(Serialize)]
struct Report {
    op: Op,
    path: String,
    backend: String,
    qd: usize,
    block_size: usize,
    offset: u64,
    span: u64,
    /// The device's logical block size (`nvme-*` only).
    lba_size: Option<u32>,
    warmup_s: u64,
    window_s: f64,
    submitted: u64,
    completed: u64,
    errors: u64,
    /// The first error's text, if any.
    first_error: Option<String>,
    iops: f64,
    mb_per_s: f64,
    latency_ns: LatencyStats,
}

static ARGS: OnceLock<Args> = OnceLock::new();
static REPORT: OnceLock<Report> = OnceLock::new();

/// What one task's operations need: the opened target and the offsets.
#[derive(Clone, Copy)]
enum Target {
    Direct(ringline::direct_io::DirectIoFile),
    Nvme {
        device: ringline::nvme::NvmeDevice,
        lba_size: u32,
    },
}

/// Counts shared by the tasks of the one worker.
#[derive(Default)]
struct Tally {
    submitted: u64,
    completed: u64,
    errors: u64,
    first_error: Option<String>,
    hist: LatencyHistogram,
}

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            let args = ARGS.get().expect("set before launch").clone();
            let code = match run(&args).await {
                Ok(report) => {
                    let valid = report.submitted == report.completed && report.errors == 0;
                    let _ = REPORT.set(report);
                    if valid { 0 } else { 1 }
                }
                Err(e) => {
                    eprintln!("disk-latency: {e}");
                    2
                }
            };
            EXIT.set(code).ok();
            ringline::request_shutdown().ok();
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

static EXIT: OnceLock<i32> = OnceLock::new();

async fn open(args: &Args) -> std::io::Result<(Target, Option<u32>)> {
    if args.op.nvme() {
        let device = ringline::open_nvme_device(&args.path, args.nsid)?;
        let lba_size = ringline::nvme_lba_size(device)?;
        if !args.block_size.is_multiple_of(lba_size as usize) {
            return Err(std::io::Error::other(format!(
                "--block-size {} is not a multiple of the LBA size {lba_size}",
                args.block_size
            )));
        }
        if args.block_size / lba_size as usize > u16::MAX as usize {
            return Err(std::io::Error::other("--block-size exceeds 65535 blocks"));
        }
        Ok((Target::Nvme { device, lba_size }, Some(lba_size)))
    } else {
        let opts = ringline::direct_io::DirectIoOpenOptions::new().dsync(args.dsync);
        let file = ringline::direct_io::open_with(&args.path, opts)?.await?;
        Ok((Target::Direct(file), None))
    }
}

async fn run(args: &Args) -> std::io::Result<Report> {
    let bs = args.block_size as u64;
    let blocks = args.span / bs;
    let (target, lba_size) = open(args).await?;

    let tally = Rc::new(RefCell::new(Tally::default()));
    let start = Instant::now();
    let measure_from = start + Duration::from_secs(args.warmup);
    let end = measure_from + Duration::from_secs(args.duration);
    let done = Rc::new(RefCell::new(0usize));

    for i in 0..args.qd {
        let tally = Rc::clone(&tally);
        let done = Rc::clone(&done);
        let op = args.op;
        let base = args.offset;
        let len = args.block_size;
        let mut rng = Rng::new(args.seed.wrapping_add(i as u64));
        ringline::spawn(async move {
            // Writes send the same block each time; reads reuse one buffer.
            let mut read_buf = Some(AlignedBuf::with_capacity(len, 4096));
            let write_buf = {
                let mut b = AlignedBuf::with_capacity(len, 4096);
                let fill: Vec<u8> = (0..len).map(|j| (j % 251) as u8).collect();
                b.extend_from_slice(&fill);
                b.freeze()
            };
            loop {
                let t0 = Instant::now();
                if t0 >= end {
                    break;
                }
                let offset = base + rng.below(blocks) * len as u64;
                let result = match (op, target) {
                    (Op::DirectRead, Target::Direct(f)) => {
                        let mut buf = read_buf.take().expect("returned by the last read");
                        buf.clear();
                        let (r, buf) = ringline::direct_io::read_into(f, offset, buf).await;
                        read_buf = Some(buf);
                        r
                    }
                    (Op::DirectWrite, Target::Direct(f)) => {
                        ringline::direct_io::write_from(f, offset, write_buf.clone())
                            .await
                            .0
                    }
                    (Op::NvmeRead, Target::Nvme { device, lba_size }) => {
                        let mut buf = read_buf.take().expect("returned by the last read");
                        buf.clear();
                        let lba = offset / lba_size as u64;
                        let n = (len / lba_size as usize) as u16;
                        let (r, buf) = ringline::nvme_read(device, lba, n, buf).await;
                        read_buf = Some(buf);
                        r
                    }
                    (Op::NvmeWrite, Target::Nvme { device, lba_size }) => {
                        let lba = offset / lba_size as u64;
                        let n = (len / lba_size as usize) as u16;
                        ringline::nvme_write(device, lba, n, write_buf.clone())
                            .await
                            .0
                    }
                    _ => unreachable!("the target matches the op"),
                };
                let elapsed = t0.elapsed().as_nanos() as u64;
                if t0 < measure_from {
                    continue;
                }
                let mut t = tally.borrow_mut();
                t.submitted += 1;
                match result {
                    Ok(n) if n == len => {
                        t.completed += 1;
                        t.hist.record(elapsed);
                    }
                    Ok(n) => {
                        t.errors += 1;
                        t.first_error
                            .get_or_insert_with(|| format!("short transfer: {n} of {len} bytes"));
                    }
                    Err(e) => {
                        t.errors += 1;
                        t.first_error.get_or_insert_with(|| e.to_string());
                    }
                }
            }
            *done.borrow_mut() += 1;
        })?;
    }

    while *done.borrow() < args.qd {
        ringline::sleep(Duration::from_millis(10)).await;
    }
    // The window is the planned one: the last operations started before `end`
    // and may finish after it, so the window slightly undercounts the time
    // they took, by at most one operation's latency.
    let window = end - measure_from;

    if let Target::Direct(f) = target {
        let _ = ringline::direct_io::close(f);
    }

    let mut t = tally.borrow_mut();
    let window_s = window.as_secs_f64();
    let latency_ns = t.hist.finalize();
    Ok(Report {
        op: args.op,
        path: args.path.clone(),
        backend: ringline::backend().to_string(),
        qd: args.qd,
        block_size: args.block_size,
        offset: args.offset,
        span: blocks * bs,
        lba_size,
        warmup_s: args.warmup,
        window_s,
        submitted: t.submitted,
        completed: t.completed,
        errors: t.errors,
        first_error: t.first_error.take(),
        iops: t.completed as f64 / window_s,
        mb_per_s: t.completed as f64 * args.block_size as f64 / window_s / 1e6,
        latency_ns,
    })
}

/// xorshift64*: uniform enough for picking offsets, and free of a dependency.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        // Zero is xorshift's fixed point.
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// A value in `0..n`; `n` must be nonzero.
    fn below(&mut self, n: u64) -> u64 {
        ((self.next() as u128 * n as u128) >> 64) as u64
    }
}

/// Whether `nvme-*` operations run on this build: both io_uring builds (the
/// io_uring driver, and the portable driver on io_uring) issue NVMe
/// passthrough commands; mio refuses them.
const NVME_BACKEND: bool = cfg!(any(has_io_uring, uring_engine_only));

/// The checks on `args` that need no device: the reason for the first one
/// that fails.
fn check_args(args: &Args) -> Result<(), String> {
    if args.op.writes() && !args.allow_write {
        return Err(format!(
            "--op {} overwrites {}; pass --allow-write",
            clap::ValueEnum::to_possible_value(&args.op)
                .expect("no skipped variants")
                .get_name(),
            args.path
        ));
    }
    if args.qd == 0 || args.qd > 256 {
        return Err("--qd must be between 1 and 256".into());
    }
    if args.block_size == 0 || !args.block_size.is_multiple_of(512) {
        return Err("--block-size must be a nonzero multiple of 512".into());
    }
    if !args.offset.is_multiple_of(args.block_size as u64) {
        return Err("--offset must be a multiple of --block-size".into());
    }
    if args.span < args.block_size as u64 {
        return Err("--span must hold at least one block".into());
    }
    if args.op.nvme() && !NVME_BACKEND {
        return Err(
            "nvme-* operations need the io_uring backend or a ringline_uring_backend build".into(),
        );
    }
    Ok(())
}

fn main() {
    let args = Args::parse();
    let fail = |why: String| -> ! {
        eprintln!("disk-latency: {why}");
        std::process::exit(2);
    };
    if let Err(why) = check_args(&args) {
        fail(why);
    }

    let mut builder = ConfigBuilder::new().workers(1).pin_to_core(false);
    let qd = args.qd as u16;
    builder = if args.op.nvme() {
        builder.nvme(ringline::NvmeConfig::default().max_commands_in_flight(qd.max(1)))
    } else {
        builder.direct_io(
            ringline::direct_io::DirectIoConfig::default()
                .max_files(1)
                // The open and the close count too.
                .max_commands_in_flight(qd + 1),
        )
    };
    // On mio direct I/O runs on the worker's disk-I/O pool, one operation per
    // thread; on io_uring the value is unused.
    builder = builder.disk_io_threads(args.qd);
    let config = builder
        // The tasks plus `on_start`'s.
        .standalone_task_capacity((args.qd as u32 + 1).next_power_of_two().max(16))
        .build()
        .unwrap_or_else(|e| fail(format!("config: {e}")));
    ARGS.set(args).expect("set once");

    let (_runtime, handles) = RinglineBuilder::new(config)
        .launch::<Handler>()
        .unwrap_or_else(|e| fail(format!("launch: {e}")));
    for h in handles {
        if let Ok(Err(e)) = h.join() {
            fail(format!("worker: {e}"));
        }
    }

    let code = EXIT.get().copied().unwrap_or(2);
    if let Some(report) = REPORT.get() {
        println!(
            "{}",
            serde_json::to_string(report).expect("the report serializes")
        );
        if report.submitted != report.completed || report.errors != 0 {
            eprintln!(
                "disk-latency: INVALID: submitted={} completed={} errors={}",
                report.submitted, report.completed, report.errors
            );
        }
    }
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::{Args, check_args};
    use clap::Parser;

    fn parse(op: &str, extra: &[&str]) -> Args {
        let mut argv = vec!["disk-latency", "--op", op, "--path", "/dev/ng0n1"];
        argv.extend_from_slice(extra);
        Args::try_parse_from(argv).expect("the arguments parse")
    }

    /// Both io_uring builds pass `nvme-*` through the argument check. The
    /// check opens no device, so no NVMe device is needed.
    #[cfg(any(has_io_uring, uring_engine_only))]
    #[test]
    fn nvme_ops_pass_the_argument_check_on_io_uring_builds() {
        assert_eq!(check_args(&parse("nvme-read", &[])), Ok(()));
        assert_eq!(check_args(&parse("nvme-write", &["--allow-write"])), Ok(()));
    }

    /// A mio build refuses `nvme-*` in the argument check.
    #[cfg(not(any(has_io_uring, uring_engine_only)))]
    #[test]
    fn nvme_ops_are_refused_on_mio() {
        let refusal = Err(
            "nvme-* operations need the io_uring backend or a ringline_uring_backend build"
                .to_string(),
        );
        assert_eq!(check_args(&parse("nvme-read", &[])), refusal);
        assert_eq!(
            check_args(&parse("nvme-write", &["--allow-write"])),
            refusal
        );
    }

    /// `direct-*` passes the argument check on every build.
    #[test]
    fn direct_read_passes_the_argument_check() {
        assert_eq!(check_args(&parse("direct-read", &[])), Ok(()));
    }
}
