//! Sets up and drops io_uring rings in a loop from several threads, with the
//! flags ringline's `UringEngine::setup` uses, and splits the io-uring
//! crate's `IoUring::build` into its three system calls (io_uring_setup, the
//! SQE mmap, the ring mmap) so a failure names the call that made it. On
//! ENODEV it retries after 10, 20, 40 and 80 ms and prints every attempt.
//!
//! Usage: ring-setup-probe <label> <sq_entries> <cq_entries> <threads> <seconds>
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[repr(C)]
#[derive(Default)]
struct SqOff { head: u32, tail: u32, ring_mask: u32, ring_entries: u32, flags: u32, dropped: u32, array: u32, resv1: u32, user_addr: u64 }
#[repr(C)]
#[derive(Default)]
struct CqOff { head: u32, tail: u32, ring_mask: u32, ring_entries: u32, overflow: u32, cqes: u32, flags: u32, resv1: u32, user_addr: u64 }
#[repr(C)]
#[derive(Default)]
struct Params { sq_entries: u32, cq_entries: u32, flags: u32, sq_thread_cpu: u32, sq_thread_idle: u32, features: u32, wq_fd: u32, resv: [u32; 3], sq_off: SqOff, cq_off: CqOff }

const SETUP_CQSIZE: u32 = 1 << 3;
const SETUP_SUBMIT_ALL: u32 = 1 << 7;
const SETUP_COOP_TASKRUN: u32 = 1 << 8;
const SETUP_SQE128: u32 = 1 << 10;
const SETUP_CQE32: u32 = 1 << 11;
const SETUP_SINGLE_ISSUER: u32 = 1 << 12;
const SETUP_DEFER_TASKRUN: u32 = 1 << 13;
const FEAT_SINGLE_MMAP: u32 = 1;
const OFF_SQ_RING: i64 = 0;
const OFF_CQ_RING: i64 = 0x8000000;
const OFF_SQES: i64 = 0x10000000;

static LIVE: AtomicI64 = AtomicI64::new(0);
static OK: AtomicU64 = AtomicU64::new(0);
static ERRS: Mutex<Vec<(String, i32, u64)>> = Mutex::new(Vec::new());

struct Ring { fd: i32, maps: Vec<(*mut libc::c_void, usize)> }
impl Drop for Ring {
    fn drop(&mut self) {
        for (p, l) in &self.maps { unsafe { libc::munmap(*p, *l); } }
        unsafe { libc::close(self.fd); }
        LIVE.fetch_sub(1, Ordering::SeqCst);
    }
}

fn map(fd: i32, off: i64, len: usize) -> Result<(*mut libc::c_void, usize), i32> {
    let p = unsafe { libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED | libc::MAP_POPULATE, fd, off) };
    if p == libc::MAP_FAILED { Err(errno()) } else { Ok((p, len)) }
}
fn errno() -> i32 { std::io::Error::last_os_error().raw_os_error().unwrap_or(0) }

/// One ring, or the step that failed and its errno.
fn setup(sq: u32, cq: u32) -> Result<Ring, (&'static str, i32)> {
    let mut p = Params { cq_entries: cq, flags: SETUP_CQSIZE | SETUP_SUBMIT_ALL | SETUP_COOP_TASKRUN | SETUP_SQE128 | SETUP_CQE32 | SETUP_SINGLE_ISSUER | SETUP_DEFER_TASKRUN, ..Default::default() };
    let fd = unsafe { libc::syscall(libc::SYS_io_uring_setup, sq, &mut p as *mut Params) } as i32;
    if fd < 0 { return Err(("io_uring_setup", errno())); }
    LIVE.fetch_add(1, Ordering::SeqCst);
    let mut ring = Ring { fd, maps: Vec::new() };
    let sq_len = p.sq_off.array as usize + p.sq_entries as usize * 4;
    let cq_len = p.cq_off.cqes as usize + p.cq_entries as usize * 32;
    let sqe_len = p.sq_entries as usize * 128;
    ring.maps.push(map(fd, OFF_SQES, sqe_len).map_err(|e| ("mmap_sqes", e))?);
    if p.features & FEAT_SINGLE_MMAP != 0 {
        ring.maps.push(map(fd, OFF_SQ_RING, sq_len.max(cq_len)).map_err(|e| ("mmap_rings", e))?);
    } else {
        ring.maps.push(map(fd, OFF_SQ_RING, sq_len).map_err(|e| ("mmap_sq_ring", e))?);
        ring.maps.push(map(fd, OFF_CQ_RING, cq_len).map_err(|e| ("mmap_cq_ring", e))?);
    }
    Ok(ring)
}

fn record(step: &str, e: i32) {
    let mut v = ERRS.lock().unwrap();
    if let Some(x) = v.iter_mut().find(|x| x.0 == step && x.1 == e) { x.2 += 1 } else { v.push((step.to_string(), e, 1)) }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let label = a[1].clone();
    let (sq, cq, threads, secs): (u32, u32, usize, u64) = (a[2].parse().unwrap(), a[3].parse().unwrap(), a[4].parse().unwrap(), a[5].parse().unwrap());
    let end = Instant::now() + Duration::from_secs(secs);
    let start = Instant::now();
    std::thread::scope(|s| {
        for t in 0..threads {
            let label = &label;
            s.spawn(move || {
                let mut seed = 0x9e3779b97f4a7c15u64 ^ (t as u64 + 1);
                let mut rnd = move || { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed };
                while Instant::now() < end {
                    // A test holds one to three rings at once for a moment.
                    let mut held = Vec::new();
                    for _ in 0..(1 + rnd() % 3) {
                        match setup(sq, cq) {
                            Ok(r) => { OK.fetch_add(1, Ordering::Relaxed); held.push(r) }
                            Err((step, e)) => {
                                record(step, e);
                                if e == libc::ENODEV {
                                    let live = LIVE.load(Ordering::SeqCst);
                                    println!("ENODEV label={label} t_ms={} step={step} live_rings={live}", start.elapsed().as_millis());
                                    for d in [10u64, 20, 40, 80] {
                                        std::thread::sleep(Duration::from_millis(d));
                                        let live = LIVE.load(Ordering::SeqCst);
                                        match setup(sq, cq) {
                                            Ok(r) => { println!("  retry after {d} ms: ok live_rings={live}"); held.push(r); break }
                                            Err((st, e2)) => println!("  retry after {d} ms: {st} errno={e2} live_rings={live}"),
                                        }
                                    }
                                }
                            }
                        }
                    }
                    let hold = rnd() % 4;
                    if hold > 0 { std::thread::sleep(Duration::from_millis(hold)); }
                    drop(held);
                }
            });
        }
    });
    let errs = ERRS.lock().unwrap();
    println!("SUMMARY label={label} sq={sq} cq={cq} threads={threads} secs={secs} ok_setups={} errors={:?}", OK.load(Ordering::Relaxed), *errs);
}
