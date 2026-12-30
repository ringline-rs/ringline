//! TEMPORARY stall instrumentation for RINGLINE-198. Not for commit.
#![allow(dead_code, clippy::all)]
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

const NCONN: usize = 128;

pub(crate) struct W {
    pub label: String,
    pub client_tid: i64,
    pub tid: i64,
    pub passes: AtomicU64,
    pub last_pass: AtomicU64,
    pub in_wait: AtomicBool,
    pub wait_start: AtomicU64,
    pub wait_end: AtomicU64,
    pub done: AtomicBool,
    pub lport: [AtomicU64; NCONN],
    pub pport: [AtomicU64; NCONN],
    pub last_rx: [AtomicU64; NCONN],
    pub ev: Mutex<VecDeque<String>>,
    pub sched: Mutex<VecDeque<String>>,
}

fn epoch() -> &'static Instant {
    static E: OnceLock<Instant> = OnceLock::new();
    E.get_or_init(Instant::now)
}
pub(crate) fn now() -> u64 {
    epoch().elapsed().as_micros() as u64
}
pub(crate) fn enabled() -> bool {
    static EN: OnceLock<bool> = OnceLock::new();
    *EN.get_or_init(|| std::env::var_os("RINGLINE_STALLDIAG").is_some())
}
fn reg() -> &'static Mutex<Vec<Arc<W>>> {
    static R: OnceLock<Mutex<Vec<Arc<W>>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(Vec::new()))
}
thread_local! {
    static CUR: std::cell::RefCell<Option<Arc<W>>> = const { std::cell::RefCell::new(None) };
}
pub(crate) fn gettid() -> i64 {
    unsafe { libc::syscall(libc::SYS_gettid) as i64 }
}

pub(crate) fn register(label: &str, client_tid: i64) {
    if !enabled() {
        return;
    }
    let w = Arc::new(W {
        label: label.to_string(),
        client_tid,
        tid: gettid(),
        passes: AtomicU64::new(0),
        last_pass: AtomicU64::new(now()),
        in_wait: AtomicBool::new(false),
        wait_start: AtomicU64::new(0),
        wait_end: AtomicU64::new(0),
        done: AtomicBool::new(false),
        lport: std::array::from_fn(|_| AtomicU64::new(0)),
        pport: std::array::from_fn(|_| AtomicU64::new(0)),
        last_rx: std::array::from_fn(|_| AtomicU64::new(0)),
        ev: Mutex::new(VecDeque::new()),
        sched: Mutex::new(VecDeque::new()),
    });
    reg().lock().unwrap().push(w.clone());
    CUR.with(|c| *c.borrow_mut() = Some(w));
    static MON: OnceLock<()> = OnceLock::new();
    MON.get_or_init(|| {
        std::thread::Builder::new()
            .name("stalldiag".into())
            .spawn(monitor)
            .unwrap();
    });
}
pub(crate) fn unregister() {
    if !enabled() {
        return;
    }
    CUR.with(|c| {
        if let Some(w) = c.borrow_mut().take() {
            w.done.store(true, Relaxed);
            reg().lock().unwrap().retain(|x| !Arc::ptr_eq(x, &w));
        }
    });
}
pub(crate) fn with<F: FnOnce(&W)>(f: F) {
    if !enabled() {
        return;
    }
    CUR.with(|c| {
        if let Some(w) = c.borrow().as_ref() {
            f(w)
        }
    });
}
pub(crate) fn ev(conn: u32, what: &str) {
    with(|w| {
        let mut q = w.ev.lock().unwrap();
        q.push_back(format!("{} c{} {}", now(), conn, what));
        if q.len() > 1500 {
            q.pop_front();
        }
    });
}
pub(crate) fn wait_begin() {
    with(|w| {
        let t = now();
        let prev = w.last_pass.swap(t, Relaxed);
        w.passes.fetch_add(1, Relaxed);
        if t - prev > 50_000 {
            drop(w);
            ev(u32::MAX, &format!("PASS_GAP {}us", t - prev));
        }
        w.wait_start.store(t, Relaxed);
        w.in_wait.store(true, Relaxed);
    });
}
pub(crate) fn wait_end() {
    with(|w| {
        let t = now();
        w.in_wait.store(false, Relaxed);
        w.wait_end.store(t, Relaxed);
        let s = w.wait_start.load(Relaxed);
        if t - s > 50_000 {
            ev(u32::MAX, &format!("LONG_WAIT {}us", t - s));
        }
    });
}
pub(crate) fn accepted(conn: u32, fd: i32, peer: u16) {
    with(|w| {
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut l = std::mem::size_of::<libc::sockaddr_in>() as u32;
        unsafe { libc::getsockname(fd, &mut sa as *mut _ as *mut _, &mut l) };
        let lp = u16::from_be(sa.sin_port);
        if (conn as usize) < NCONN {
            w.lport[conn as usize].store(lp as u64, Relaxed);
            w.pport[conn as usize].store(peer as u64, Relaxed);
            w.last_rx[conn as usize].store(now(), Relaxed);
        }
        drop(w);
        ev(conn, &format!("ACCEPT lport={} pport={}", lp, peer));
    });
}
/// A recv CQE (or FIN). Dump if this connection was quiet > 2 s.
pub(crate) fn rx(conn: u32, what: &str) {
    if !enabled() {
        return;
    }
    let mut dump = false;
    with(|w| {
        if (conn as usize) < NCONN {
            let t = now();
            let prev = w.last_rx[conn as usize].swap(t, Relaxed);
            if prev != 0 && t - prev > 2_000_000 {
                dump = true;
            }
        }
    });
    ev(conn, what);
    if dump {
        with(|w| dump_w(w, &format!("QUIET>2s then {what} on c{conn}")));
    }
}
pub(crate) fn closed(conn: u32) {
    with(|w| {
        if (conn as usize) < NCONN {
            w.pport[conn as usize].store(0, Relaxed);
            w.last_rx[conn as usize].store(0, Relaxed);
        }
    });
}

fn dump_w(w: &W, why: &str) {
    let mut out = String::new();
    out.push_str(&format!(
        "[stalldiag] ===== DUMP {} t={} label={} tid={} passes={} in_wait={} wait_start={} wait_end={} last_pass={}\n",
        why,
        now(),
        w.label,
        w.tid,
        w.passes.load(Relaxed),
        w.in_wait.load(Relaxed),
        w.wait_start.load(Relaxed),
        w.wait_end.load(Relaxed),
        w.last_pass.load(Relaxed)
    ));
    for e in w.ev.lock().unwrap().iter() {
        out.push_str(&format!("[stalldiag] ev {e}\n"));
    }
    for s in w.sched.lock().unwrap().iter() {
        out.push_str(&format!("[stalldiag] mon {s}\n"));
    }
    out.push_str("[stalldiag] ===== END\n");
    eprint!("{out}");
}

fn read_sched(tid: i64) -> String {
    let ss = std::fs::read_to_string(format!("/proc/self/task/{tid}/schedstat")).unwrap_or_default();
    let st = std::fs::read_to_string(format!("/proc/self/task/{tid}/stat")).unwrap_or_default();
    let state = st
        .rsplit_once(')')
        .map(|(_, r)| r.trim().chars().next().unwrap_or('?'))
        .unwrap_or('?');
    let wchan = std::fs::read_to_string(format!("/proc/self/task/{tid}/wchan")).unwrap_or_default();
    format!("{} st={} wchan={}", ss.trim(), state, wchan.trim())
}

fn tcp_queues() -> Vec<(u16, u16, u64, u64)> {
    // (local port, remote port, tx_queue, rx_queue)
    let s = std::fs::read_to_string("/proc/net/tcp").unwrap_or_default();
    let mut v = Vec::new();
    for line in s.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 5 {
            continue;
        }
        let lp = f[1].rsplit(':').next().and_then(|p| u16::from_str_radix(p, 16).ok());
        let rp = f[2].rsplit(':').next().and_then(|p| u16::from_str_radix(p, 16).ok());
        let (tx, rx) = f[4].split_once(':').unwrap_or(("0", "0"));
        if let (Some(lp), Some(rp)) = (lp, rp) {
            v.push((
                lp,
                rp,
                u64::from_str_radix(tx, 16).unwrap_or(0),
                u64::from_str_radix(rx, 16).unwrap_or(0),
            ));
        }
    }
    v
}

fn monitor() {
    loop {
        std::thread::sleep(std::time::Duration::from_millis(100));
        let ws: Vec<Arc<W>> = reg().lock().unwrap().clone();
        let t = now();
        // Only look closely at workers with a connection quiet > 300 ms.
        let mut tcp: Option<Vec<(u16, u16, u64, u64)>> = None;
        for w in &ws {
            let mut quiet = Vec::new();
            for i in 0..NCONN {
                let p = w.pport[i].load(Relaxed);
                let lr = w.last_rx[i].load(Relaxed);
                if p != 0 && lr != 0 && t.saturating_sub(lr) > 300_000 {
                    quiet.push((i, p as u16, w.lport[i].load(Relaxed) as u16, t - lr));
                }
            }
            let gap = t.saturating_sub(w.last_pass.load(Relaxed));
            if quiet.is_empty() && gap < 300_000 {
                continue;
            }
            let tcp = tcp.get_or_insert_with(tcp_queues);
            let mut s = format!(
                "{} passes={} pass_age={}us in_wait={} wk[{}] cl[{}]",
                t,
                w.passes.load(Relaxed),
                gap,
                w.in_wait.load(Relaxed),
                read_sched(w.tid),
                read_sched(w.client_tid)
            );
            for (i, p, lp, age) in quiet {
                // server side socket: local = lp, remote = p
                let srv = tcp.iter().find(|e| e.0 == lp && e.1 == p);
                let cli = tcp.iter().find(|e| e.0 == p && e.1 == lp);
                s.push_str(&format!(
                    " | c{i} quiet={age}us srv(tx,rx)={:?} cli(tx,rx)={:?}",
                    srv.map(|e| (e.2, e.3)),
                    cli.map(|e| (e.2, e.3))
                ));
            }
            let mut q = w.sched.lock().unwrap();
            q.push_back(s);
            if q.len() > 80 {
                q.pop_front();
            }
        }
    }
}
