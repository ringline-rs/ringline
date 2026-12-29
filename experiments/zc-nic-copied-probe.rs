//! Which zero-copy submission on a NIC TCP connection that sends as
//! ringline does is the first to report `IORING_NOTIF_USAGE_ZC_COPIED` with
//! no capture running: one whose main CQE result is short, a resubmit after
//! `-EAGAIN`, or a full-result submission on a connection that has had
//! neither (RINGLINE-156)?
//!
//! Usage:
//!   zc_nic_copied_probe sink ADDR
//!   zc_nic_copied_probe ring TARGET TOTAL CONC MSGS SECS SIZE MAXOUT OP SNDBUF SAMPLE
//!
//! `sink`: accepts TCP connections on ADDR and reads and discards
//! everything, one thread per connection, until killed.
//!
//! `ring`: no ringline. One io_uring set up as a ringline worker's ring is
//! (`SINGLE_ISSUER | COOP_TASKRUN | DEFER_TASKRUN`, 128-byte SQEs, 32-byte
//! CQEs, CQ 65536, halved on a setup ENOMEM) carries CONC TCP connections
//! at a time to TARGET, each with `TCP_NODELAY` (ringline's default) and
//! held only through the ring's fixed file table for its sends and polls.
//! TOTAL connections are opened in all: when one has sent MSGS messages of
//! SIZE bytes and every notification of it has arrived, it is closed and a
//! new one takes its slot. MSGS = 0 sends until SECS. SECS caps the run in
//! every case.
//!
//! As ringline's per-connection send queue does, a connection has one main
//! send in flight at a time, and its next submission goes out when the main
//! CQE arrives, not the notification. MAXOUT caps a connection's
//! submissions whose notification has not arrived (0: no cap, as ringline).
//! OP is `sendmsg` (`IORING_OP_SENDMSG_ZC`, ringline's op for an
//! unregistered guard) or `send` (`IORING_OP_SEND_ZC`). Msg flags are
//! `MSG_DONTWAIT` (ringline's `STREAM_SEND_FLAGS`) and every submission
//! sets `IORING_SEND_ZC_REPORT_USAGE`. A main CQE short of the requested
//! length, or `-EAGAIN`, arms a one-shot `POLL_ADD(POLLOUT)` on the fixed
//! file and then resubmits the rest of the message (ringline's
//! `wait_for_room`). `-ENOMEM` is resubmitted at once. SNDBUF, when
//! non-zero, sets `SO_SNDBUF`. The send buffer is one read-only SIZE-byte
//! buffer shared by every submission.
//!
//! Each submission is matched to its notification by `user_data` (conn
//! slot, conn id, per-connection sequence) and `IORING_CQE_F_MORE`, and is
//! put in one category:
//!   - `resub_eagain`: sent bytes, and the previous submission on the
//!     connection returned `-EAGAIN` (candidate a);
//!   - `short`: sent fewer bytes than requested (candidate a);
//!   - `rest_after_short`: the rest of a message after a short result, sent
//!     in full;
//!   - `full_none`: a new message sent in full on a connection that has had
//!     no short result and no `-EAGAIN` before it (candidate b's
//!     population);
//!   - `full_after_short`: as `full_none`, after an earlier short result
//!     and no earlier `-EAGAIN`;
//!   - `full_after_eagain`: as `full_none`, after an earlier `-EAGAIN`.
//! Submissions that sent nothing (`-EAGAIN`, `-ENOMEM`, 0) are counted
//! apart; ringline's `take_unsent_notif` discounts their notifications.
//!
//! Output: per connection a CONN line (first copied submission's sequence
//! and category, first short and first `-EAGAIN`); SUB lines with the first
//! 64 submissions of the first SAMPLE connections; CAT lines (n, copied per
//! category); CATDIST lines by submissions since the connection's last short
//! or `-EAGAIN` result (since its start when it had none); CATOUT lines by
//! the connection's notifications outstanding at submit; FIRSTCAT lines
//! (connections whose first copied report was in each category); SUMMARY.
use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

/// `IORING_SEND_ZC_REPORT_USAGE` and `IORING_NOTIF_USAGE_ZC_COPIED`.
const REPORT_USAGE: u16 = 1 << 3;
const ZC_COPIED: u32 = 1 << 31;
const KIND_POLL: u64 = 1 << 63;
const SUB_PRINT: u64 = 64;

const CATS: [&str; 6] = [
    "full_none",
    "full_after_short",
    "full_after_eagain",
    "rest_after_short",
    "short",
    "resub_eagain",
];
const NBUCKET: usize = 8;
const BUCKETS: [&str; NBUCKET] = ["0", "1", "2-3", "4-7", "8-15", "16-31", "32-63", "64+"];

fn bucket(v: u64) -> usize {
    match v {
        0 => 0,
        1 => 1,
        2..=3 => 2,
        4..=7 => 3,
        8..=15 => 4,
        16..=31 => 5,
        32..=63 => 6,
        _ => 7,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Prev {
    Fresh,
    AfterShort,
    AfterEagain,
}

impl Prev {
    fn name(self) -> &'static str {
        match self {
            Prev::Fresh => "fresh",
            Prev::AfterShort => "after_short",
            Prev::AfterEagain => "after_eagain",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Rec {
    seq: u64,
    t_us: u64,
    req: u32,
    prev: Prev,
    short_before: bool,
    eagain_before: bool,
    /// Submissions since the last short or `-EAGAIN` result on the
    /// connection, or since its start.
    dist: u64,
    conn_out: u32,
    ring_out: u32,
    result: Option<i32>,
    copied: Option<bool>,
    notif_due: bool,
}

impl Rec {
    /// Category index into `CATS`; None for a submission that sent nothing.
    fn cat(&self) -> Option<usize> {
        let res = self.result?;
        if res <= 0 {
            return None;
        }
        Some(if self.prev == Prev::AfterEagain {
            5
        } else if (res as u32) < self.req {
            4
        } else if self.prev == Prev::AfterShort {
            3
        } else if self.eagain_before {
            2
        } else if self.short_before {
            1
        } else {
            0
        })
    }
}

fn fmt_rec(r: &Rec) -> String {
    format!(
        "seq={} t_us={} req={} res={} prev={} short_before={} eagain_before={} dist={} conn_out={} ring_out={} copied={} cat={}",
        r.seq,
        r.t_us,
        r.req,
        r.result.map_or("none".into(), |v| v.to_string()),
        r.prev.name(),
        r.short_before as u8,
        r.eagain_before as u8,
        r.dist,
        r.conn_out,
        r.ring_out,
        r.copied.map_or("none".into(), |v| (v as u8).to_string()),
        r.cat().map_or("unsent", |c| CATS[c]),
    )
}

fn sink(addr: SocketAddr) {
    let l = TcpListener::bind(addr).expect("bind");
    println!("SINK listening {}", l.local_addr().unwrap());
    for s in l.incoming() {
        let Ok(mut s) = s else { continue };
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 1 << 18];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
            }
        });
    }
}

#[derive(Default, Clone, Copy)]
struct Cell {
    n: u64,
    copied: u64,
}

impl Cell {
    fn add(&mut self, copied: bool) {
        self.n += 1;
        self.copied += copied as u64;
    }
}

#[derive(Default)]
struct Stats {
    cat: [Cell; 6],
    dist: [[Cell; NBUCKET]; 6],
    out: [[Cell; NBUCKET]; 6],
    /// Connections whose first copied report was in each category; [6] none.
    first: [u64; 7],
    conns: u64,
    subs: u64,
    notifs: u64,
    copied: u64,
    unsent: u64,
    unsent_copied: u64,
    eagain: u64,
    short: u64,
    enomem: u64,
    zero: u64,
    no_notif: u64,
    bytes: u64,
    max_conn_out: u32,
    max_ring_out: u32,
}

struct Conn {
    id: u64,
    _stream: TcpStream,
    recs: Vec<Rec>,
    msgs_done: u64,
    off: usize,
    next_prev: Prev,
    short_seen: bool,
    eagain_seen: bool,
    /// Sequence after the last short or `-EAGAIN` result.
    dist_base: u64,
    main_busy: bool,
    poll_busy: bool,
    out: u32,
    iov: Box<libc::iovec>,
    msg: Box<libc::msghdr>,
}

fn finish_conn(st: &mut Stats, c: &Conn, sample: u64) {
    st.conns += 1;
    let mut first: Option<&Rec> = None;
    let mut first_short = None;
    let mut first_eagain = None;
    let (mut notifs, mut copied) = (0u64, 0u64);
    for r in &c.recs {
        let res = r.result.expect("main CQE missing");
        if res > 0 && (res as u32) < r.req && first_short.is_none() {
            first_short = Some(r.seq);
        }
        if res == -libc::EAGAIN && first_eagain.is_none() {
            first_eagain = Some(r.seq);
        }
        let cp = r.copied.unwrap_or(false);
        match r.cat() {
            None => {
                st.unsent += 1;
                st.unsent_copied += cp as u64;
            }
            Some(_) if r.copied.is_none() => st.no_notif += 1,
            Some(k) => {
                notifs += 1;
                copied += cp as u64;
                st.cat[k].add(cp);
                st.dist[k][bucket(r.dist)].add(cp);
                st.out[k][bucket(r.conn_out as u64)].add(cp);
                if cp && first.is_none() {
                    first = Some(r);
                }
            }
        }
        if c.id < sample && r.seq < SUB_PRINT {
            println!("SUB conn={} {}", c.id, fmt_rec(r));
        }
    }
    st.notifs += notifs;
    st.copied += copied;
    st.first[first.and_then(|r| r.cat()).unwrap_or(6)] += 1;
    let max_out = c.recs.iter().map(|r| r.conn_out).max().unwrap_or(0);
    let o = |v: Option<u64>| v.map_or("none".to_string(), |v| v.to_string());
    println!(
        "CONN id={} subs={} msgs={} notifs={notifs} copied={copied} first_copied_seq={} first_copied_cat={} first_copied_dist={} first_copied_out={} first_short_seq={} first_eagain_seq={} max_conn_out={max_out}",
        c.id,
        c.recs.len(),
        c.msgs_done,
        o(first.map(|r| r.seq)),
        first.and_then(|r| r.cat()).map_or("none", |k| CATS[k]),
        o(first.map(|r| r.dist)),
        o(first.map(|r| r.conn_out as u64)),
        o(first_short),
        o(first_eagain),
    );
}

#[allow(clippy::too_many_arguments)]
fn ring(
    target: SocketAddr,
    total: u64,
    conc: usize,
    msgs: u64,
    secs: u64,
    size: usize,
    maxout: u32,
    op: &str,
    sndbuf: i32,
    sample: u64,
) {
    use io_uring::{IoUring, cqueue, opcode, squeue, types};
    assert!(conc >= 1 && conc < 1 << 15);
    let use_msg = match op {
        "sendmsg" => true,
        "send" => false,
        o => panic!("unknown op {o}"),
    };
    let buf: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    // An ENOMEM from setup is retried after 10, 20, 40 and 80 ms, as
    // ringline's `UringEngine::setup` does (#1091); after that the CQ is
    // halved, down to 8192, and START reports the size used.
    let mut cq = 65536u32;
    let mut delays = [10u64, 20, 40, 80].into_iter();
    let mut ring: IoUring<squeue::Entry128, cqueue::Entry32> = loop {
        match IoUring::builder()
            .setup_cqsize(cq)
            .setup_single_issuer()
            .setup_coop_taskrun()
            .setup_defer_taskrun()
            .build(256)
        {
            Ok(r) => break r,
            Err(e) if e.raw_os_error() == Some(libc::ENOMEM) => match delays.next() {
                Some(ms) => std::thread::sleep(Duration::from_millis(ms)),
                None if cq > 8192 => {
                    cq /= 2;
                    delays = [10u64, 20, 40, 80].into_iter();
                }
                None => panic!("ring setup: {e}"),
            },
            Err(e) => panic!("ring setup: {e}"),
        }
    };
    ring.submitter()
        .register_files_sparse(conc as u32)
        .expect("register_files_sparse");
    println!(
        "START epoch_ms={} ring target={target} total={total} conc={conc} msgs={msgs} secs={secs} size={size} maxout={maxout} op={op} sndbuf={sndbuf} msg_flags=MSG_DONTWAIT nodelay=1 setup=SINGLE_ISSUER|COOP_TASKRUN|DEFER_TASKRUN cq={cq} fixed_files=1",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    );
    let start = Instant::now();
    let dur = Duration::from_secs(secs);
    let mut st = Stats::default();
    let mut conns: Vec<Option<Conn>> = (0..conc).map(|_| None).collect();
    let mut opened = 0u64;
    let mut ring_out = 0u32;
    let mut inflight = 0u64; // main ops + polls + outstanding notifications
    loop {
        let running = start.elapsed() < dur;
        // Close finished connections, open new ones.
        for slot in 0..conc {
            if let Some(c) = &conns[slot] {
                let more = running && (msgs == 0 || c.msgs_done < msgs);
                if !more && !c.main_busy && !c.poll_busy && c.out == 0 {
                    let c = conns[slot].take().unwrap();
                    ring.submitter()
                        .register_files_update(slot as u32, &[-1])
                        .expect("unregister fd");
                    finish_conn(&mut st, &c, sample);
                    drop(c);
                }
            }
            if conns[slot].is_none() && running && opened < total {
                let s = TcpStream::connect(target).expect("connect");
                s.set_nodelay(true).expect("nodelay");
                if sndbuf > 0 {
                    let rc = unsafe {
                        libc::setsockopt(
                            s.as_raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_SNDBUF,
                            &sndbuf as *const i32 as *const libc::c_void,
                            4,
                        )
                    };
                    assert_eq!(rc, 0, "SO_SNDBUF");
                }
                ring.submitter()
                    .register_files_update(slot as u32, &[s.as_raw_fd()])
                    .expect("register fd");
                let mut iov = Box::new(libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0,
                });
                let mut msg: Box<libc::msghdr> = Box::new(unsafe { std::mem::zeroed() });
                msg.msg_iov = &mut *iov;
                msg.msg_iovlen = 1;
                conns[slot] = Some(Conn {
                    id: opened,
                    _stream: s,
                    recs: Vec::new(),
                    msgs_done: 0,
                    off: 0,
                    next_prev: Prev::Fresh,
                    short_seen: false,
                    eagain_seen: false,
                    dist_base: 0,
                    main_busy: false,
                    poll_busy: false,
                    out: 0,
                    iov,
                    msg,
                });
                opened += 1;
            }
        }
        // Submit the next send of every connection that may send.
        for (slot, c) in conns.iter_mut().enumerate() {
            let Some(c) = c else { continue };
            let more = running && (msgs == 0 || c.msgs_done < msgs);
            if !more || c.main_busy || c.poll_busy || (maxout > 0 && c.out >= maxout) {
                continue;
            }
            let seq = c.recs.len() as u64;
            let req = (size - c.off) as u32;
            c.recs.push(Rec {
                seq,
                t_us: start.elapsed().as_micros() as u64,
                req,
                prev: c.next_prev,
                short_before: c.short_seen,
                eagain_before: c.eagain_seen,
                dist: seq - c.dist_base,
                conn_out: c.out,
                ring_out,
                result: None,
                copied: None,
                notif_due: false,
            });
            let ud = ((slot as u64) << 48) | ((c.id & 0xffff) << 32) | seq;
            let ptr = unsafe { buf.as_ptr().add(c.off) };
            let fx = types::Fixed(slot as u32);
            let sqe = if use_msg {
                c.iov.iov_base = ptr as *mut libc::c_void;
                c.iov.iov_len = req as usize;
                opcode::SendMsgZc::new(fx, &*c.msg)
                    .flags(libc::MSG_DONTWAIT as u32)
                    .ioprio(REPORT_USAGE)
                    .build()
            } else {
                opcode::SendZc::new(fx, ptr, req)
                    .flags(libc::MSG_DONTWAIT)
                    .zc_flags(REPORT_USAGE)
                    .build()
            };
            unsafe {
                ring.submission()
                    .push(&sqe.user_data(ud).into())
                    .expect("sq full")
            };
            st.subs += 1;
            st.max_conn_out = st.max_conn_out.max(c.out);
            st.max_ring_out = st.max_ring_out.max(ring_out);
            c.main_busy = true;
            c.out += 1;
            ring_out += 1;
            inflight += 2; // main + notification (undone if no F_MORE)
        }
        if inflight == 0 {
            if conns.iter().all(|c| c.is_none()) && (!running || opened >= total) {
                break;
            }
            // Connections that finished are closed at the top of the loop.
            continue;
        }
        ring.submit_and_wait(1).expect("submit_and_wait");
        let cqes: Vec<(u64, i32, u32)> = ring
            .completion()
            .map(|e| (e.user_data(), e.result(), e.flags()))
            .collect();
        for (ud, res, flags) in cqes {
            inflight -= 1;
            let slot = ((ud >> 48) & 0x7fff) as usize;
            let c = conns[slot].as_mut().expect("CQE for an empty slot");
            assert_eq!(c.id & 0xffff, (ud >> 32) & 0xffff, "stale CQE");
            if ud & KIND_POLL != 0 {
                c.poll_busy = false;
                continue;
            }
            let seq = (ud & 0xffff_ffff) as usize;
            let r = &mut c.recs[seq];
            if cqueue::notif(flags) {
                assert!(r.copied.is_none(), "second notification");
                r.copied = Some((res as u32) & ZC_COPIED != 0);
                c.out -= 1;
                ring_out -= 1;
                continue;
            }
            assert!(r.result.is_none(), "second main CQE");
            r.result = Some(res);
            r.notif_due = cqueue::more(flags);
            c.main_busy = false;
            if !r.notif_due {
                c.out -= 1;
                ring_out -= 1;
                inflight -= 1;
            }
            let req = r.req as i32;
            let mut wait = false;
            if res == req {
                st.bytes += res as u64;
                c.off = 0;
                c.msgs_done += 1;
                c.next_prev = Prev::Fresh;
            } else if res > 0 {
                st.bytes += res as u64;
                st.short += 1;
                c.off += res as usize;
                c.next_prev = Prev::AfterShort;
                c.short_seen = true;
                c.dist_base = seq as u64 + 1;
                wait = true;
            } else if res == -libc::EAGAIN {
                st.eagain += 1;
                c.next_prev = Prev::AfterEagain;
                c.eagain_seen = true;
                c.dist_base = seq as u64 + 1;
                wait = true;
            } else if res == -libc::ENOMEM {
                st.enomem += 1;
                assert!(st.enomem <= 1000, "send_zc: ENOMEM 1000 times");
                // Resubmitted at once, keeping its predecessor kind.
            } else if res == 0 {
                st.zero += 1;
                wait = true;
            } else {
                panic!("send_zc: {}", std::io::Error::from_raw_os_error(-res));
            }
            if wait {
                let p = opcode::PollAdd::new(types::Fixed(slot as u32), libc::POLLOUT as u32)
                    .build()
                    .user_data(KIND_POLL | ((slot as u64) << 48) | ((c.id & 0xffff) << 32));
                unsafe { ring.submission().push(&p.into()).expect("sq full") };
                c.poll_busy = true;
                inflight += 1;
            }
        }
    }
    let overflow = ring.completion().overflow();
    for (k, name) in CATS.iter().enumerate() {
        println!(
            "CAT cat={name} n={} copied={}",
            st.cat[k].n, st.cat[k].copied
        );
        for (b, bn) in BUCKETS.iter().enumerate() {
            let d = st.dist[k][b];
            if d.n > 0 {
                println!("CATDIST cat={name} dist={bn} n={} copied={}", d.n, d.copied);
            }
            let o = st.out[k][b];
            if o.n > 0 {
                println!("CATOUT cat={name} out={bn} n={} copied={}", o.n, o.copied);
            }
        }
    }
    for (k, n) in st.first.iter().enumerate() {
        println!(
            "FIRSTCAT cat={} conns={n}",
            if k < 6 { CATS[k] } else { "none" }
        );
    }
    println!(
        "SUMMARY conns={} subs={} notifs={} copied={} unsent={} unsent_copied={} eagain={} short={} enomem={} zero={} no_notif={} bytes={} max_conn_out={} max_ring_out={} cq_overflow={overflow} secs={:.3}",
        st.conns,
        st.subs,
        st.notifs,
        st.copied,
        st.unsent,
        st.unsent_copied,
        st.eagain,
        st.short,
        st.enomem,
        st.zero,
        st.no_notif,
        st.bytes,
        st.max_conn_out,
        st.max_ring_out,
        start.elapsed().as_secs_f64()
    );
    assert_eq!(overflow, 0, "CQ overflow");
    assert_eq!(
        st.no_notif, 0,
        "submissions that sent bytes without a notification"
    );
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a[1].as_str() {
        "sink" => sink(a[2].parse().unwrap()),
        "ring" => ring(
            a[2].parse().unwrap(),
            a[3].parse().unwrap(),
            a[4].parse().unwrap(),
            a[5].parse().unwrap(),
            a[6].parse().unwrap(),
            a[7].parse().unwrap(),
            a[8].parse().unwrap(),
            &a[9],
            a[10].parse().unwrap(),
            a[11].parse().unwrap(),
        ),
        m => panic!("unknown command {m}"),
    }
}
