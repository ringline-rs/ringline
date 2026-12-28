//! RINGLINE-151: UDP provided-ring memory, empty-ring re-arms and buffer fill.
//!
//! One process on loopback. A ringline runtime (one worker) binds SOCKETS UDP
//! sockets on 127.0.0.1 and echoes every datagram it receives through
//! `with_datagram` (which hands the callback each GRO segment in turn). Sender
//! threads (plain `std` sockets) send to those sockets at an aggregate RATE of
//! datagrams per second (0: as fast as they can), SEGS datagrams per
//! `sendmsg`: SEGS > 1 sends with `UDP_SEGMENT`, which on loopback reaches a
//! `UDP_GRO` socket as one coalesced buffer, so the receive selects one
//! provided buffer per `sendmsg`.
//!
//! Over a steady window (after WARMUP seconds) it reads:
//!   completions  ringline::metrics::UDP udp::DATAGRAMS_RECEIVED, incremented
//!                once per recvmsg completion that selected a buffer and parsed
//!                (one per provided buffer handed out with a datagram)
//!   ring_empty   ringline::metrics::POOL pool::BUFFER_RING_EMPTY, incremented
//!                each time a socket's multishot recvmsg ended with ENOBUFS and
//!                the socket went to `udp_awaiting_buffers`
//!   segs, bytes  datagrams and payload bytes the handler saw
//!   sent         datagrams the senders' sendmsg calls accepted
//! and the process's RssAnon before the senders start and after they stop.
//!
//! Env: SOCKETS (1), GRO (0/1), RING (128, ringline's default), BUF (buffer
//! size; 66048 with GRO, 2048 without, ringline's minimum and default), SIZE
//! (payload bytes per datagram, 256), SEGS (1), RATE (100000), SENDERS (2),
//! WARMUP (2), SECS (10), LABEL.
//!
//! Prints one `RESULT key=value ...` line.
#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, RinglineBuilder};

static SEGS_SEEN: AtomicU64 = AtomicU64::new(0);
static BYTES_SEEN: AtomicU64 = AtomicU64::new(0);
static ECHO_FAILED: AtomicU64 = AtomicU64::new(0);
static SENT: AtomicU64 = AtomicU64::new(0);
static SEND_ERRORS: AtomicU64 = AtomicU64::new(0);

struct Echo;

impl AsyncEventHandler for Echo {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn create_for_worker(_id: usize) -> Self {
        Echo
    }

    fn on_udp_bind(
        &self,
        udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async move {
            let (tx, mut rx) = udp.split();
            loop {
                rx.with_datagram(|data, peer| {
                    SEGS_SEEN.fetch_add(1, Ordering::Relaxed);
                    BYTES_SEEN.fetch_add(data.len() as u64, Ordering::Relaxed);
                    if tx.send_to(peer, data).is_err() {
                        ECHO_FAILED.fetch_add(1, Ordering::Relaxed);
                    }
                })
                .await;
            }
        }))
    }
}

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// One `sendmsg` of `data` to `to`, with `UDP_SEGMENT` = `seg` when `seg` is
/// nonzero. Returns whether the kernel took it.
fn send(sock: &UdpSocket, to: SocketAddr, data: &[u8], seg: u16) -> bool {
    let SocketAddr::V4(to) = to else {
        panic!("IPv4 only");
    };
    // SAFETY: plain data.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_port = to.port().to_be();
    addr.sin_addr.s_addr = u32::from_ne_bytes(to.ip().octets());
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    // SAFETY: CMSG_SPACE is a pure computation.
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as u32) } as usize;
    let mut control = [0u8; 64];
    // SAFETY: plain data, filled below.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&raw mut addr).cast();
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if seg != 0 {
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: `msg` names `control`, which has room for one u16 cmsg.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_UDP;
            (*cmsg).cmsg_type = libc::UDP_SEGMENT;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>(), seg);
        }
    }
    // SAFETY: every pointer in `msg` is valid for the call.
    let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, 0) };
    n == data.len() as isize
}

/// The process's `RssAnon` and `AnonHugePages`-free view from
/// /proc/self/status, in KiB. The ring buffers are a lazily faulted anonymous
/// mapping, so the growth over the traffic window bounds the pages the
/// receives touched (it also counts send-pool pages the echo touched).
fn rss_anon_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find(|l| l.starts_with("RssAnon:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

#[derive(Clone, Copy)]
struct Snap {
    completions: u64,
    ring_empty: u64,
    dropped: u64,
    delayed: u64,
    segs: u64,
    bytes: u64,
    echo_failed: u64,
    sent: u64,
    send_errors: u64,
}

fn snap() -> Snap {
    use ringline::metrics::{POOL, UDP, pool, udp};
    Snap {
        completions: UDP.value(udp::DATAGRAMS_RECEIVED).unwrap_or(0),
        ring_empty: POOL.value(pool::BUFFER_RING_EMPTY).unwrap_or(0),
        dropped: UDP.value(udp::DATAGRAMS_DROPPED).unwrap_or(0),
        delayed: UDP.value(udp::RECV_DELAYED).unwrap_or(0),
        segs: SEGS_SEEN.load(Ordering::Relaxed),
        bytes: BYTES_SEEN.load(Ordering::Relaxed),
        echo_failed: ECHO_FAILED.load(Ordering::Relaxed),
        sent: SENT.load(Ordering::Relaxed),
        send_errors: SEND_ERRORS.load(Ordering::Relaxed),
    }
}

fn main() {
    let sockets = env("SOCKETS", 1).max(1) as usize;
    let gro = env("GRO", 0) == 1;
    let ring = env("RING", 128) as u16;
    let buf = env("BUF", if gro { 66_048 } else { 2048 }) as u32;
    let size = env("SIZE", 256).max(8) as usize;
    let segs = env("SEGS", 1).max(1) as usize;
    let rate = env("RATE", 100_000);
    let senders = env("SENDERS", 2).max(1) as usize;
    let warmup = env("WARMUP", 2);
    let secs = env("SECS", 10).max(1);
    let label = std::env::var("LABEL").unwrap_or_default();

    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(1024)
        .udp_gro(gro)
        .udp_recv_buffer(ring, buf)
        .udp_recv_queue_capacity(ring as usize)
        .udp_send_slots(256)
        .send_pool(1024, 16384)
        .standalone_task_capacity(sockets as u32 + 16)
        .build()
        .expect("config");
    let mut builder = RinglineBuilder::new(config);
    for _ in 0..sockets {
        builder = builder.bind_udp("127.0.0.1:0".parse().unwrap());
    }
    let (runtime, handles) = builder.launch::<Echo>().expect("launch");
    let targets: Vec<SocketAddr> = runtime
        .bound_udp_addrs()
        .into_iter()
        .map(|a| a.expect("bound udp addr"))
        .collect();
    assert_eq!(targets.len(), sockets);

    let map_len = (ring as u64 * buf as u64).div_ceil(4096) * 4096;
    let rss0 = rss_anon_kib();

    let stop = Arc::new(AtomicBool::new(false));
    let mut threads = Vec::new();
    for t in 0..senders {
        let mine: Vec<SocketAddr> = if sockets >= senders {
            targets.iter().copied().skip(t).step_by(senders).collect()
        } else {
            vec![targets[t % sockets]]
        };
        let stop = Arc::clone(&stop);
        threads.push(std::thread::spawn(move || {
            let sock = UdpSocket::bind("127.0.0.1:0").expect("sender bind");
            let data = vec![0xa5u8; size * segs];
            let seg = if segs > 1 { size as u16 } else { 0 };
            let per_thread = rate as f64 / senders as f64;
            let start = Instant::now();
            let mut sent = 0u64;
            let mut i = 0usize;
            while !stop.load(Ordering::Relaxed) {
                if rate > 0 {
                    let due = start.elapsed().as_secs_f64() * per_thread;
                    if (sent as f64) >= due {
                        std::thread::sleep(Duration::from_micros(50));
                        continue;
                    }
                }
                let to = mine[i % mine.len()];
                i += 1;
                if send(&sock, to, &data, seg) {
                    sent += segs as u64;
                    SENT.fetch_add(segs as u64, Ordering::Relaxed);
                } else {
                    // Counted as sent for pacing, so a refusal does not
                    // turn into a burst later.
                    sent += segs as u64;
                    SEND_ERRORS.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }

    std::thread::sleep(Duration::from_secs(warmup));
    let a = snap();
    let t0 = Instant::now();
    std::thread::sleep(Duration::from_secs(secs));
    let b = snap();
    let elapsed = t0.elapsed().as_secs_f64();
    stop.store(true, Ordering::Relaxed);
    for t in threads {
        t.join().ok();
    }
    std::thread::sleep(Duration::from_millis(200));
    let rss1 = rss_anon_kib();

    let d = |f: fn(&Snap) -> u64| f(&b) - f(&a);
    let completions = d(|s| s.completions);
    let ring_empty = d(|s| s.ring_empty);
    let segs_seen = d(|s| s.segs);
    let bytes = d(|s| s.bytes);
    let sent = d(|s| s.sent);
    let per_completion = if completions > 0 {
        bytes as f64 / completions as f64
    } else {
        0.0
    };
    println!(
        "RESULT label={label} sockets={sockets} gro={} ring={ring} buf={buf} size={size} segs={segs} \
         rate={rate} senders={senders} secs={elapsed:.3} \
         ring_bytes_config={} map_len={map_len} \
         rss_anon_kib_before={rss0} rss_anon_kib_after={rss1} \
         sent={sent} send_errors={} segs_seen={segs_seen} completions={completions} bytes={bytes} \
         payload_per_completion={per_completion:.1} fill={:.5} waste_multiple={:.2} \
         segs_per_completion={:.2} ring_empty={ring_empty} ring_empty_per_s={:.2} \
         ring_empty_per_1m_completions={:.2} dropped={} recv_delayed={} echo_failed={} \
         loss_frac={:.5} completions_per_s={:.0}",
        gro as u8,
        sockets as u64 * ring as u64 * buf as u64,
        d(|s| s.send_errors),
        per_completion / buf as f64,
        if per_completion > 0.0 {
            buf as f64 / per_completion
        } else {
            0.0
        },
        if completions > 0 {
            segs_seen as f64 / completions as f64
        } else {
            0.0
        },
        ring_empty as f64 / elapsed,
        if completions > 0 {
            ring_empty as f64 * 1e6 / completions as f64
        } else {
            0.0
        },
        d(|s| s.dropped),
        d(|s| s.delayed),
        d(|s| s.echo_failed),
        if sent > 0 {
            sent.saturating_sub(segs_seen) as f64 / sent as f64
        } else {
            0.0
        },
        completions as f64 / elapsed,
    );

    runtime.shutdown();
    for h in handles {
        h.join().ok();
    }
}
