//! Which `SEND_ZC` submissions on a NIC TCP connection report
//! `IORING_NOTIF_USAGE_ZC_COPIED` with no capture running: those whose main
//! CQE result is short (or that follow an `-EAGAIN`), or also full-result
//! ones sent while earlier submissions' notifications are outstanding
//! (RINGLINE-156)?
//!
//! Usage:
//!   zc_nic_copied_probe sink ADDR
//!   zc_nic_copied_probe deep TARGET SECS SIZE DEPTH [SNDBUF]
//!
//! `sink`: accepts TCP connections on ADDR and reads and discards
//! everything, one thread per connection, until killed.
//!
//! `deep`: no ringline. One TCP connection to TARGET with `TCP_NODELAY` set
//! (ringline's default). Sends SIZE-byte messages with `IORING_OP_SEND_ZC`,
//! msg flags `MSG_DONTWAIT` (ringline's `STREAM_SEND_FLAGS`) and
//! `IORING_SEND_ZC_REPORT_USAGE`, for SECS seconds. As in ringline's
//! per-connection send queue, one submission's main operation is in flight
//! at a time: the next is submitted after the previous main CQE. DEPTH caps
//! the submissions whose notification has not yet arrived (counting the one
//! being submitted): DEPTH=1 waits for each notification before the next
//! submission, as RINGLINE-146's `raw` mode did. A main CQE short of the
//! requested length, or `-EAGAIN`, arms a one-shot `POLL_ADD(POLLOUT)` and
//! then resubmits the rest of the message (ringline's `wait_for_room`).
//!
//! SNDBUF, when given and non-zero, sets `SO_SNDBUF` (used only to
//! exercise the short and `-EAGAIN` paths when testing the probe).
//!
//! Each submission is recorded: requested length, main CQE result, what
//! preceded it (`fresh`: the previous submission completed its message;
//! `after_short`: the rest of a message after a short result;
//! `after_eagain`: a resubmit after `-EAGAIN`), whether any `-EAGAIN` came
//! earlier on the connection, the notifications outstanding when it was
//! submitted, and its notification's copied flag. Submissions that sent 0
//! bytes (`-EAGAIN`, `-ENOMEM`, 0) are counted apart and their notifications
//! are not (ringline's `take_unsent_notif` discounts them).
//!
//! Output: a TICK line per second; at the end CELL lines (prev kind x result
//! class: n, copied), OUTST lines (full-result fresh submissions with no
//! earlier `-EAGAIN`, by notifications outstanding at submit), FIRSTCOPIED
//! with the first copied submission and the 8 before it, and a SUMMARY line.
use std::collections::HashMap;
use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

/// `IORING_SEND_ZC_REPORT_USAGE` and `IORING_NOTIF_USAGE_ZC_COPIED`.
const REPORT_USAGE: u16 = 1 << 3;
const ZC_COPIED: u32 = 1 << 31;
const POLL_UD: u64 = u64::MAX;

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
    fn idx(self) -> usize {
        self as usize
    }
}

#[derive(Clone, Copy, Debug)]
struct Rec {
    seq: u64,
    t_us: u64,
    req: u32,
    prev: Prev,
    eagain_before: bool,
    outstanding: u32,
    result: Option<i32>,
    copied: Option<bool>,
    /// Set from the main CQE's `F_MORE`: a notification will follow.
    notif_due: bool,
}

impl Rec {
    fn finished(&self) -> bool {
        self.result.is_some() && (!self.notif_due || self.copied.is_some())
    }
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

/// Counts of one category: submissions with a notification that was
/// accounted, and how many of those reported copied.
#[derive(Default, Clone, Copy)]
struct Cell {
    n: u64,
    copied: u64,
}

struct Stats {
    // [prev][class]: class 0 = full, 1 = short (sent >0 but < req).
    cells: [[Cell; 2]; 3],
    // Full-result fresh submissions with no earlier -EAGAIN, by outstanding.
    outst: Vec<Cell>,
    unsent: u64,
    unsent_copied: u64,
    eagain: u64,
    enomem: u64,
    zero: u64,
    bytes: u64,
    notifs: u64,
    copied: u64,
    no_notif: u64,
}

fn account(st: &mut Stats, r: &Rec, depth: usize) {
    let res = r.result.unwrap();
    let copied = r.copied.unwrap_or(false);
    if res <= 0 {
        st.unsent += 1;
        st.unsent_copied += copied as u64;
        return;
    }
    if r.copied.is_none() {
        st.no_notif += 1;
        return;
    }
    st.notifs += 1;
    st.copied += copied as u64;
    let class = if res as u32 == r.req { 0 } else { 1 };
    let c = &mut st.cells[r.prev.idx()][class];
    c.n += 1;
    c.copied += copied as u64;
    if class == 0 && r.prev == Prev::Fresh && !r.eagain_before {
        let o = (r.outstanding as usize).min(depth);
        let c = &mut st.outst[o];
        c.n += 1;
        c.copied += copied as u64;
    }
}

fn fmt_rec(r: &Rec) -> String {
    format!(
        "seq={} t_us={} req={} res={} prev={} eagain_before={} outstanding={} copied={}",
        r.seq,
        r.t_us,
        r.req,
        r.result.map_or("none".into(), |v| v.to_string()),
        r.prev.name(),
        r.eagain_before as u8,
        r.outstanding,
        r.copied.map_or("none".into(), |v| (v as u8).to_string()),
    )
}

fn deep(target: SocketAddr, secs: u64, size: usize, depth: usize, sndbuf: i32) {
    use io_uring::{IoUring, opcode, types};
    use std::os::fd::AsRawFd;
    assert!(depth >= 1);
    let c = TcpStream::connect(target).expect("connect");
    c.set_nodelay(true).expect("nodelay");
    if sndbuf > 0 {
        let rc = unsafe {
            libc::setsockopt(
                c.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                &sndbuf as *const i32 as *const libc::c_void,
                4,
            )
        };
        assert_eq!(rc, 0, "SO_SNDBUF");
    }
    let fd = types::Fd(c.as_raw_fd());
    let buf: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let mut ring = IoUring::new(256).unwrap();
    let start = Instant::now();
    let dur = Duration::from_secs(secs);
    println!(
        "START epoch_ms={} deep secs={secs} size={size} depth={depth} sndbuf={sndbuf} target={target} msg_flags=MSG_DONTWAIT nodelay=1",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    );
    let mut st = Stats {
        cells: [[Cell::default(); 2]; 3],
        outst: vec![Cell::default(); depth + 1],
        unsent: 0,
        unsent_copied: 0,
        eagain: 0,
        enomem: 0,
        zero: 0,
        bytes: 0,
        notifs: 0,
        copied: 0,
        no_notif: 0,
    };
    // Submissions whose notification has not arrived (or main CQE pending).
    let mut live: HashMap<u64, Rec> = HashMap::new();
    let mut outstanding_notifs: usize = 0;
    let mut main_busy = false;
    let mut poll_busy = false;
    let mut seq = 0u64;
    let mut off = 0usize;
    let mut next_prev = Prev::Fresh;
    let mut eagain_seen = false;
    let mut history: Vec<Rec> = Vec::new(); // last 9 accounted, in order
    let mut first_copied: Option<(Rec, Vec<Rec>)> = None;
    let mut first_eagain_us: Option<u64> = None;
    let mut first_short_us: Option<u64> = None;
    let mut next_tick = 1u64;
    let mut last_tick_snapshot = (0u64, 0u64);
    // Accounting in submission order so the history is ordered.
    let mut done: std::collections::BTreeMap<u64, Rec> = Default::default();
    let mut next_account = 0u64;

    loop {
        let running = start.elapsed() < dur;
        if !running && !main_busy && !poll_busy && outstanding_notifs == 0 {
            break;
        }
        if running && !main_busy && !poll_busy && outstanding_notifs < depth {
            let req = (size - off) as u32;
            let rec = Rec {
                seq,
                t_us: start.elapsed().as_micros() as u64,
                req,
                prev: next_prev,
                eagain_before: eagain_seen,
                outstanding: outstanding_notifs as u32,
                result: None,
                copied: None,
                notif_due: false,
            };
            let sqe = opcode::SendZc::new(fd, unsafe { buf.as_ptr().add(off) }, req)
                .flags(libc::MSG_DONTWAIT)
                .zc_flags(REPORT_USAGE)
                .build()
                .user_data(seq);
            unsafe { ring.submission().push(&sqe).unwrap() };
            live.insert(seq, rec);
            seq += 1;
            main_busy = true;
            outstanding_notifs += 1;
        }
        ring.submit_and_wait(1).unwrap();
        let cqes: Vec<_> = ring.completion().collect();
        for cqe in cqes {
            let ud = cqe.user_data();
            if ud == POLL_UD {
                poll_busy = false;
                continue;
            }
            let r = live.get_mut(&ud).expect("unknown user_data");
            if io_uring::cqueue::notif(cqe.flags()) {
                r.copied = Some((cqe.result() as u32) & ZC_COPIED != 0);
                outstanding_notifs -= 1;
            } else {
                let res = cqe.result();
                r.result = Some(res);
                r.notif_due = io_uring::cqueue::more(cqe.flags());
                main_busy = false;
                if !r.notif_due {
                    outstanding_notifs -= 1;
                }
                let t_us = start.elapsed().as_micros() as u64;
                let req = r.req as i32;
                if res == req {
                    st.bytes += res as u64;
                    off = 0;
                    next_prev = Prev::Fresh;
                } else if res > 0 {
                    st.bytes += res as u64;
                    off += res as usize;
                    next_prev = Prev::AfterShort;
                    first_short_us.get_or_insert(t_us);
                } else if res == -libc::EAGAIN {
                    st.eagain += 1;
                    eagain_seen = true;
                    next_prev = Prev::AfterEagain;
                    first_eagain_us.get_or_insert(t_us);
                } else if res == -libc::ENOMEM {
                    st.enomem += 1;
                    if st.enomem > 1000 {
                        panic!("send_zc: ENOMEM 1000 times");
                    }
                    // Retried at once, keeping its predecessor kind.
                    next_prev = r.prev;
                } else if res == 0 {
                    st.zero += 1;
                } else {
                    panic!("send_zc: {}", std::io::Error::from_raw_os_error(-res));
                }
                if res != req && res != -libc::ENOMEM && res != 0 {
                    let p = opcode::PollAdd::new(fd, libc::POLLOUT as u32)
                        .build()
                        .user_data(POLL_UD);
                    unsafe { ring.submission().push(&p).unwrap() };
                    poll_busy = true;
                }
            }
        }
        // Move finished records into `done`, accounted in submission order.
        let ready: Vec<u64> = live
            .iter()
            .filter(|(_, r)| r.finished())
            .map(|(k, _)| *k)
            .collect();
        for k in ready {
            done.insert(k, live.remove(&k).unwrap());
        }
        while let Some(r) = done.remove(&next_account) {
            account(&mut st, &r, depth);
            if r.result.unwrap() > 0 && r.copied == Some(true) && first_copied.is_none() {
                first_copied = Some((r, history.clone()));
            }
            history.push(r);
            if history.len() > 8 {
                history.remove(0);
            }
            next_account += 1;
        }
        if start.elapsed() >= Duration::from_secs(next_tick) && running {
            println!(
                "TICK t={next_tick} subs={seq} accounted={} notifs={} copied={} d_notifs={} d_copied={} eagain={} enomem={} bytes={}",
                next_account,
                st.notifs,
                st.copied,
                st.notifs - last_tick_snapshot.0,
                st.copied - last_tick_snapshot.1,
                st.eagain,
                st.enomem,
                st.bytes
            );
            last_tick_snapshot = (st.notifs, st.copied);
            next_tick += 1;
        }
    }
    // Anything left is unfinished (none expected after the drain).
    let mut rest: Vec<Rec> = live.into_values().chain(done.into_values()).collect();
    rest.sort_by_key(|r| r.seq);
    for r in &rest {
        account(&mut st, r, depth);
    }
    for p in [Prev::Fresh, Prev::AfterShort, Prev::AfterEagain] {
        for (class, name) in [(0, "full"), (1, "short")] {
            let c = st.cells[p.idx()][class];
            println!(
                "CELL depth={depth} prev={} result={name} n={} copied={}",
                p.name(),
                c.n,
                c.copied
            );
        }
    }
    for (o, c) in st.outst.iter().enumerate() {
        println!(
            "OUTST depth={depth} outstanding={o} n={} copied={}",
            c.n, c.copied
        );
    }
    match &first_copied {
        Some((r, h)) => {
            for x in h {
                println!("BEFORECOPIED {}", fmt_rec(x));
            }
            println!("FIRSTCOPIED {}", fmt_rec(r));
        }
        None => println!("FIRSTCOPIED none"),
    }
    println!(
        "SUMMARY depth={depth} subs={seq} notifs={} copied={} unsent={} unsent_copied={} eagain={} enomem={} zero={} no_notif={} bytes={} first_eagain_us={} first_short_us={} secs={:.3}",
        st.notifs,
        st.copied,
        st.unsent,
        st.unsent_copied,
        st.eagain,
        st.enomem,
        st.zero,
        st.no_notif,
        st.bytes,
        first_eagain_us.map_or("none".into(), |v| v.to_string()),
        first_short_us.map_or("none".into(), |v| v.to_string()),
        start.elapsed().as_secs_f64()
    );
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a[1].as_str() {
        "sink" => sink(a[2].parse().unwrap()),
        "deep" => deep(
            a[2].parse().unwrap(),
            a[3].parse().unwrap(),
            a[4].parse().unwrap(),
            a[5].parse().unwrap(),
            a.get(6).map_or(0, |v| v.parse().unwrap()),
        ),
        m => panic!("unknown command {m}"),
    }
}
