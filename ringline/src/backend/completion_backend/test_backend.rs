//! A scripted backend that meets the contract, for the contract suite and
//! for driver tests that need completions on demand.
//!
//! Nothing here touches the descriptors it is given: the peer end of each
//! descriptor is simulated in memory and driven by the inherent methods
//! (`peer_write`, `peer_close`, `peer_reset`, `take_sent`, `peer_state`,
//! `peer_send_datagram`, `fail_next`). Options reorder each batch of
//! completions, hold `Close` completions back for some polls, set the
//! receive hints, and split sends into chunks internally. A stream holds at
//! most `TestOptions::send_buffer` bytes the peer has not taken; a send
//! that finds it full waits. It reports each stop for room with a progress
//! completion carrying `F_WAITED`, and the final completion carries
//! `F_WAITED` too. It reports `Caps::SEND_WAITED`.
//!
//! It also checks the caller: `register`, `submit`, `wait` or `poll` after
//! `drain`, and a drop with operations in flight and no `drain`, panic.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use super::contract::PeerState;
use super::{
    Caps, Completion, CompletionBackend, F_EOF, F_MORE, F_PROGRESS, F_WAITED, FdKind, Limits, Op,
    Wake,
};
use crate::RegionId;

/// Which of contract 3's slots an operation occupies. `submit` uses it to
/// check that an operation suits its descriptor's [`FdKind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpSide {
    /// `Recv`, `Hangup`.
    Receive,
    /// `Send`, `SendV`, `Writable`, `ShutdownWrite`, `Connect`.
    Send,
    /// `Close`.
    Close,
    /// `RecvFrom`.
    Datagram,
    /// `SockOpt`, `SetSockOpt` and `ReadClosed`, on any socket.
    Option,
    /// `Read`, `Write`, `Fsync`.
    File,
}

impl<F> Op<F> {
    fn side(&self) -> OpSide {
        match self {
            Op::Recv { .. } | Op::RecvDontWait { .. } | Op::Hangup { .. } => OpSide::Receive,
            Op::Send { .. }
            | Op::SendV { .. }
            | Op::SendZc { .. }
            | Op::Writable { .. }
            | Op::ShutdownWrite { .. }
            | Op::Connect { .. } => OpSide::Send,
            Op::Close { .. } => OpSide::Close,
            Op::RecvFrom { .. }
            | Op::RecvMsgMulti { .. }
            | Op::SendDatagram { .. }
            | Op::SendMsgDatagram { .. } => OpSide::Datagram,
            Op::SockOpt { .. }
            | Op::SetSockOpt { .. }
            | Op::Cancel { .. }
            | Op::ReadClosed { .. }
            | Op::OpenAt { .. }
            | Op::Statx { .. }
            | Op::RenameAt { .. }
            | Op::UnlinkAt { .. }
            | Op::MkDirAt { .. }
            | Op::PidfdPoll { .. }
            | Op::CancelPidfd { .. } => OpSide::Option,
            Op::Read { .. } | Op::Write { .. } | Op::Fsync { .. } | Op::UringCmd80 { .. } => {
                OpSide::File
            }
        }
    }
}

/// The order in which one batch of completions is returned.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Order {
    /// The order the operations were submitted.
    Fifo,
    /// The reverse of that.
    Reverse,
    /// A pseudo-random permutation from this seed.
    Shuffle(u64),
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct TestOptions {
    pub order: Order,
    /// Polls (including waits) a `Close` stays pending after cancelling the
    /// descriptor's other operations.
    pub close_delay: u32,
    /// Set `F_MORE` and `F_EOF`, and report `Caps::RECV_HINTS`.
    pub hints: bool,
    /// Accept at most this many bytes of a send per poll.
    pub send_chunk: Option<usize>,
    /// The most bytes accepted from sends that the peer has not taken
    /// (`take_sent`): a stream's send buffer.
    pub send_buffer: usize,
}

/// [`TestOptions::send_buffer`]'s default.
pub(crate) const SEND_BUFFER: usize = 64 * 1024;

impl Default for TestOptions {
    fn default() -> Self {
        TestOptions {
            order: Order::Fifo,
            close_delay: 0,
            hints: false,
            send_chunk: None,
            send_buffer: SEND_BUFFER,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TestFd(usize);

struct FdState {
    _fd: OwnedFd,
    kind: FdKind,
    /// Stream bytes or file contents waiting to be read.
    inbound: VecDeque<u8>,
    datagrams: VecDeque<Vec<u8>>,
    /// The peer has sent its FIN.
    eof: bool,
    /// The peer has reset the connection.
    reset: bool,
    /// Datagrams sent with `try_send_to`.
    sent_datagrams: Vec<Vec<u8>>,
    shut_write: bool,
    /// The next operation on this descriptor fails with this negated errno.
    fail_next: Option<i32>,
    /// The region named by the last file operation.
    last_region: Option<RegionId>,
}

struct Pending {
    user_data: u64,
    op: Op<TestFd>,
    /// Bytes of a send accepted so far.
    progress: usize,
    /// The `progress` of the last `F_PROGRESS` completion, 0 before one.
    reported: usize,
    /// The last `F_PROGRESS` completion reported a stop for room.
    reported_stop: bool,
    /// A send found the send buffer full.
    waited: bool,
    /// The send's last step stopped for room.
    stopped: bool,
    /// Polls left before a `Close` that has cancelled its peers completes.
    close_wait: Option<u32>,
}

#[derive(Default)]
struct WakeState {
    woken: Mutex<bool>,
    cond: Condvar,
}

#[derive(Clone)]
pub(crate) struct TestWaker(Arc<WakeState>);

impl Wake for TestWaker {
    fn wake(&self) {
        *self.0.woken.lock().unwrap() = true;
        self.0.cond.notify_all();
    }
}

pub(crate) struct TestBackend {
    limits: Limits,
    opts: TestOptions,
    fds: Vec<Option<FdState>>,
    pending: Vec<Pending>,
    ready: Vec<Completion>,
    wake: Arc<WakeState>,
    rng: u64,
    /// The descriptor and `reset` of the last `Close` to complete.
    last_close: Option<(TestFd, bool)>,
    /// Per descriptor: bytes accepted from sends that the peer has not
    /// taken. Kept after `Close`, as a socket's sent bytes reach the peer.
    peer_rx: Vec<Vec<u8>>,
    /// Per descriptor: `Some(reset)` once a `Close` has completed.
    closed: Vec<Option<bool>>,
    drained: bool,
}

impl TestBackend {
    pub(crate) fn new(limits: Limits, opts: TestOptions) -> TestBackend {
        let rng = match opts.order {
            Order::Shuffle(seed) => seed | 1,
            _ => 1,
        };
        TestBackend {
            limits,
            opts,
            fds: Vec::new(),
            pending: Vec::new(),
            ready: Vec::new(),
            wake: Arc::default(),
            rng,
            last_close: None,
            peer_rx: Vec::new(),
            closed: Vec::new(),
            drained: false,
        }
    }

    fn state(&mut self, fd: TestFd) -> &mut FdState {
        self.fds[fd.0].as_mut().expect("descriptor is registered")
    }

    /// The peer sends `data` (on a file: appends to its contents).
    pub(crate) fn peer_write(&mut self, fd: TestFd, data: &[u8]) {
        self.state(fd).inbound.extend(data);
    }

    /// The peer sends its FIN.
    pub(crate) fn peer_close(&mut self, fd: TestFd) {
        self.state(fd).eof = true;
    }

    /// The peer resets the connection.
    pub(crate) fn peer_reset(&mut self, fd: TestFd) {
        self.state(fd).reset = true;
    }

    /// What the peer sees after taking every byte sent to it.
    pub(crate) fn peer_state(&self, fd: TestFd) -> PeerState {
        match &self.fds[fd.0] {
            Some(s) if s.shut_write => PeerState::Eof,
            Some(_) => PeerState::Open,
            None if self.closed[fd.0] == Some(true) => PeerState::Reset,
            None => PeerState::Eof,
        }
    }

    pub(crate) fn peer_send_datagram(&mut self, fd: TestFd, data: &[u8]) {
        self.state(fd).datagrams.push_back(data.to_vec());
    }

    /// Bytes accepted from sends since the last call, also after `Close`.
    pub(crate) fn take_sent(&mut self, fd: TestFd) -> Vec<u8> {
        std::mem::take(&mut self.peer_rx[fd.0])
    }

    pub(crate) fn take_sent_datagram(&mut self, fd: TestFd) -> Option<Vec<u8>> {
        let s = self.state(fd);
        (!s.sent_datagrams.is_empty()).then(|| s.sent_datagrams.remove(0))
    }

    /// The next operation on `fd` fails with `-errno`.
    pub(crate) fn fail_next(&mut self, fd: TestFd, errno: i32) {
        self.state(fd).fail_next = Some(-errno);
    }

    pub(crate) fn is_open(&self, fd: TestFd) -> bool {
        self.fds[fd.0].is_some()
    }

    pub(crate) fn last_close(&self) -> Option<(TestFd, bool)> {
        self.last_close
    }

    pub(crate) fn last_region(&mut self, fd: TestFd) -> Option<RegionId> {
        self.state(fd).last_region
    }

    fn next_random(&mut self) -> u64 {
        // xorshift64
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng
    }

    /// Try to complete one pending operation. `Some((result, flags))` when
    /// it completes now.
    fn step(&mut self, p: &mut Pending) -> Option<(i32, u32)> {
        let hints = self.opts.hints;
        let chunk = self.opts.send_chunk.unwrap_or(usize::MAX);
        let send_buffer = self.opts.send_buffer;
        let Some(fd) = p.op.fd() else {
            return Some((-libc::EINVAL, 0));
        };
        let Some(s) = self.fds[fd.0].as_mut() else {
            return Some((-libc::EBADF, 0));
        };
        let sent = &mut self.peer_rx[fd.0];
        if !matches!(p.op, Op::Close { .. })
            && let Some(err) = s.fail_next.take()
        {
            return Some((err, 0));
        }
        match p.op {
            Op::Recv { buf, len, .. } => {
                if s.reset {
                    return Some((-libc::ECONNRESET, 0));
                }
                if s.inbound.is_empty() {
                    return s.eof.then_some((0, 0));
                }
                let n = s.inbound.len().min(len as usize);
                for (i, b) in s.inbound.drain(..n).enumerate() {
                    // SAFETY: `submit`'s caller keeps `buf..buf+len` valid
                    // and unaliased until this completion is returned.
                    unsafe { *buf.add(i) = b };
                }
                let mut flags = 0;
                if hints && !s.inbound.is_empty() {
                    flags |= F_MORE;
                }
                if hints && s.eof {
                    flags |= F_EOF;
                }
                Some((n as i32, flags))
            }
            Op::Send { buf, len, .. } => {
                if s.shut_write {
                    return Some((-libc::EPIPE, 0));
                }
                let want = (len as usize - p.progress).min(chunk);
                let n = want.min(send_buffer.saturating_sub(sent.len()));
                p.stopped = n < want;
                p.waited |= p.stopped;
                // SAFETY: as for `Recv`; the send only reads.
                let src = unsafe { std::slice::from_raw_parts(buf.add(p.progress), n) };
                sent.extend_from_slice(src);
                p.progress += n;
                let flags = if p.waited { F_WAITED } else { 0 };
                (p.progress == len as usize).then_some((len as i32, flags))
            }
            Op::SendV { iov, iovcnt, .. } => {
                if s.shut_write {
                    return Some((-libc::EPIPE, 0));
                }
                // SAFETY: as for `Send`, for the iovec array and each slice.
                let iovs = unsafe { std::slice::from_raw_parts(iov, iovcnt as usize) };
                let total: usize = iovs.iter().map(|v| v.iov_len).sum();
                // Accept the next `chunk` bytes after `progress`, across
                // slices, as many as the send buffer has room for.
                let want = (total - p.progress).min(chunk);
                let room_left = send_buffer.saturating_sub(sent.len());
                p.stopped = room_left < want;
                p.waited |= p.stopped;
                let mut skip = p.progress;
                let mut room = want.min(room_left);
                for v in iovs {
                    if room == 0 {
                        break;
                    }
                    if skip >= v.iov_len {
                        skip -= v.iov_len;
                        continue;
                    }
                    let n = (v.iov_len - skip).min(room);
                    // SAFETY: as above; `skip + n <= iov_len`.
                    let part = unsafe {
                        std::slice::from_raw_parts((v.iov_base as *const u8).add(skip), n)
                    };
                    sent.extend_from_slice(part);
                    p.progress += n;
                    room -= n;
                    skip = 0;
                }
                let flags = if p.waited { F_WAITED } else { 0 };
                (p.progress == total).then_some((total as i32, flags))
            }
            Op::Writable { .. } => Some((0, 0)),
            Op::Connect { addr, addr_len, .. } => {
                let max = std::mem::size_of::<libc::sockaddr_storage>();
                if addr.is_null() || addr_len as usize > max {
                    Some((-libc::EINVAL, 0))
                } else {
                    Some((0, 0))
                }
            }
            Op::Hangup { .. } => {
                if s.eof || s.reset {
                    Some((0, 0))
                } else if !s.inbound.is_empty() {
                    // This backend sees a FIN without reading, and reports
                    // bytes as well, which the contract allows.
                    Some((1, 0))
                } else {
                    None
                }
            }
            Op::ReadClosed { .. } => (s.eof || s.reset).then_some((0, 0)),
            Op::ShutdownWrite { .. } => {
                s.shut_write = true;
                Some((0, 0))
            }
            Op::RecvFrom {
                buf,
                len,
                addr,
                segment,
                ..
            } => {
                let d = s.datagrams.pop_front()?;
                let n = d.len().min(len as usize);
                // SAFETY: as for `Recv`, for `buf`, `addr` and `segment`.
                unsafe {
                    if !segment.is_null() {
                        *segment = 0;
                    }
                    std::ptr::copy_nonoverlapping(d.as_ptr(), buf, n);
                    let sin = addr as *mut libc::sockaddr_in;
                    std::ptr::write_bytes(addr, 0, 1);
                    (*sin).sin_family = libc::AF_INET as libc::sa_family_t;
                    (*sin).sin_port = 9u16.to_be();
                    (*sin).sin_addr.s_addr = u32::from_be_bytes([127, 0, 0, 1]).to_be();
                }
                Some((n as i32, 0))
            }
            Op::Read {
                offset,
                buf,
                len,
                region,
                ..
            } => {
                s.last_region = Some(region);
                let start = (offset as usize).min(s.inbound.len());
                let n = (s.inbound.len() - start).min(len as usize);
                for i in 0..n {
                    // SAFETY: as for `Recv`.
                    unsafe { *buf.add(i) = s.inbound[start + i] };
                }
                Some((n as i32, 0))
            }
            Op::Write {
                offset,
                buf,
                len,
                region,
                ..
            } => {
                s.last_region = Some(region);
                // SAFETY: as for `Send`.
                let src = unsafe { std::slice::from_raw_parts(buf, len as usize) };
                let end = offset as usize + src.len();
                if s.inbound.len() < end {
                    s.inbound.resize(end, 0);
                }
                for (i, b) in src.iter().enumerate() {
                    s.inbound[offset as usize + i] = *b;
                }
                Some((len as i32, 0))
            }
            Op::Fsync { .. } => Some((0, 0)),
            // Without `Caps::RECV_DONTWAIT`, `Caps::CANCEL`,
            // `Caps::ZERO_COPY_SENDS`, `Caps::FS_META`, `Caps::PIDFD_POLL`,
            // `Caps::UDP_OPS`, or `Caps::NVME` the driver submits none of
            // these.
            Op::RecvDontWait { .. }
            | Op::Cancel { .. }
            | Op::SendZc { .. }
            | Op::OpenAt { .. }
            | Op::Statx { .. }
            | Op::RenameAt { .. }
            | Op::UnlinkAt { .. }
            | Op::MkDirAt { .. }
            | Op::PidfdPoll { .. }
            | Op::CancelPidfd { .. }
            | Op::RecvMsgMulti { .. }
            | Op::SendDatagram { .. }
            | Op::SendMsgDatagram { .. }
            | Op::UringCmd80 { .. } => Some((-libc::EINVAL, 0)),
            // `SO_SNDBUF` reads as the scripted send buffer; the driver
            // reads no other option.
            Op::SockOpt { level, name, .. } => {
                if level == libc::SOL_SOCKET && name == libc::SO_SNDBUF {
                    Some((send_buffer as i32, 0))
                } else {
                    Some((-libc::ENOPROTOOPT, 0))
                }
            }
            // The script holds no options to set.
            Op::SetSockOpt { .. } => Some((-libc::ENOPROTOOPT, 0)),
            Op::Close { .. } => unreachable!("Close is handled in advance"),
        }
    }

    /// Move every operation that can complete now to `ready`.
    fn advance(&mut self) {
        let mut batch = Vec::new();
        let mut closes = Vec::new();
        // Kept out of the shuffled batch, which can hold a later completion
        // of the same send: its cancellation by a `Close` (contract 5).
        let mut progress = Vec::new();
        let mut pending = std::mem::take(&mut self.pending);
        let mut i = 0;
        while i < pending.len() {
            if let Op::Close { fd, reset } = pending[i].op {
                if pending[i].close_wait.is_none() {
                    // Cancel the descriptor's other operations first.
                    let mut j = 0;
                    while j < pending.len() {
                        if j != i && pending[j].op.fd() == Some(fd) {
                            let p = pending.remove(j);
                            batch.push(Completion {
                                user_data: p.user_data,
                                result: -libc::ECANCELED,
                                flags: 0,
                            });
                            if j < i {
                                i -= 1;
                            }
                        } else {
                            j += 1;
                        }
                    }
                    pending[i].close_wait = Some(self.opts.close_delay);
                }
                let wait = pending[i].close_wait.as_mut().unwrap();
                if *wait == 0 {
                    let p = pending.remove(i);
                    self.fds[fd.0] = None;
                    self.closed[fd.0] = Some(reset);
                    self.last_close = Some((fd, reset));
                    closes.push(Completion {
                        user_data: p.user_data,
                        result: 0,
                        flags: 0,
                    });
                } else {
                    *wait -= 1;
                    i += 1;
                }
                continue;
            }
            match self.step(&mut pending[i]) {
                Some((result, flags)) => {
                    let p = pending.remove(i);
                    batch.push(Completion {
                        user_data: p.user_data,
                        result,
                        flags,
                    });
                }
                None => {
                    // A send that stopped short reports what it has
                    // written, and every stop for room, with `F_WAITED`, at
                    // the count where it stopped (contract 4).
                    let p = &mut pending[i];
                    let stopped = std::mem::take(&mut p.stopped);
                    if p.progress > p.reported || (stopped && !p.reported_stop) {
                        p.reported = p.progress;
                        p.reported_stop = stopped;
                        progress.push(Completion {
                            user_data: p.user_data,
                            result: p.progress as i32,
                            flags: F_PROGRESS | if stopped { F_WAITED } else { 0 },
                        });
                    }
                    i += 1;
                }
            }
        }
        self.pending = pending;
        match self.opts.order {
            Order::Fifo => {}
            Order::Reverse => batch.reverse(),
            Order::Shuffle(_) => {
                for k in (1..batch.len()).rev() {
                    let r = (self.next_random() % (k as u64 + 1)) as usize;
                    batch.swap(k, r);
                }
            }
        }
        // A Close completes after the cancellations of its descriptor's
        // operations, which may be in this batch (contract 2).
        self.ready.extend(progress);
        self.ready.extend(batch);
        self.ready.extend(closes);
    }
}

impl Drop for TestBackend {
    fn drop(&mut self) {
        if !self.drained && !self.pending.is_empty() && !std::thread::panicking() {
            panic!("dropped with operations in flight and no drain (contract 8)");
        }
    }
}

impl CompletionBackend for TestBackend {
    type Fd = TestFd;
    type Waker = TestWaker;

    fn setup(limits: &Limits) -> io::Result<Self> {
        Ok(TestBackend::new(*limits, TestOptions::default()))
    }

    fn register(&mut self, fd: OwnedFd, kind: FdKind) -> io::Result<TestFd> {
        assert!(!self.drained, "register after drain (contract 8)");
        let open = self.fds.iter().filter(|s| s.is_some()).count();
        if open >= self.limits.max_fds {
            return Err(io::Error::from_raw_os_error(libc::EMFILE));
        }
        self.fds.push(Some(FdState {
            _fd: fd,
            kind,
            inbound: VecDeque::new(),
            datagrams: VecDeque::new(),
            eof: false,
            reset: false,
            sent_datagrams: Vec::new(),
            shut_write: false,
            fail_next: None,
            last_region: None,
        }));
        self.peer_rx.push(Vec::new());
        self.closed.push(None);
        Ok(TestFd(self.fds.len() - 1))
    }

    fn file_ops(&mut self, fd: TestFd) -> bool {
        self.state(fd).kind == FdKind::File
    }

    /// Reports [`Caps::SEND_WAITED`]: a send that found the send buffer full
    /// carries `F_WAITED`, and with `send_chunk` a send stays in flight
    /// across polls although nothing is full.
    fn caps(&self) -> Caps {
        let caps = Caps::NONE.union(Caps::SEND_WAITED).union(Caps::READ_CLOSED);
        if self.opts.hints {
            caps.union(Caps::RECV_HINTS)
        } else {
            caps
        }
    }

    unsafe fn submit(&mut self, op: Op<TestFd>, user_data: u64) -> io::Result<()> {
        assert!(!self.drained, "submit after drain (contract 8)");
        // `ready` is emptied in the same call that fills it, so `pending`
        // holds every operation whose completion has not been returned.
        if self.pending.len() >= self.limits.max_in_flight {
            return Err(io::Error::other("in-flight operation limit exceeded"));
        }
        let kind = op
            .fd()
            .and_then(|fd| self.fds[fd.0].as_ref().map(|s| s.kind));
        let fits = match (op.side(), kind) {
            (_, None) | (OpSide::Close, _) => true,
            (OpSide::Receive | OpSide::Send, Some(k)) => k == FdKind::Stream,
            (OpSide::Datagram, Some(k)) => k == FdKind::Datagram,
            (OpSide::File, Some(k)) => k == FdKind::File,
            (OpSide::Option, Some(k)) => k != FdKind::File,
        };
        assert!(fits, "{op:?} submitted on a {kind:?} descriptor");
        self.pending.push(Pending {
            user_data,
            op,
            progress: 0,
            reported: 0,
            reported_stop: false,
            waited: false,
            stopped: false,
            close_wait: None,
        });
        Ok(())
    }

    fn try_send_to(
        &mut self,
        fd: TestFd,
        data: &[u8],
        _peer: &SocketAddr,
        _connected: bool,
    ) -> io::Result<usize> {
        self.state(fd).sent_datagrams.push(data.to_vec());
        Ok(data.len())
    }

    fn wait(&mut self, out: &mut Vec<Completion>, timeout: Option<Duration>) -> io::Result<()> {
        assert!(!self.drained, "wait after drain (contract 8)");
        self.advance();
        if self.ready.is_empty() {
            let deadline = timeout.map(|t| Instant::now() + t);
            let mut woken = self.wake.woken.lock().unwrap();
            while !*woken {
                match deadline {
                    None => woken = self.wake.cond.wait(woken).unwrap(),
                    Some(d) => {
                        let now = Instant::now();
                        if now >= d {
                            break;
                        }
                        woken = self.wake.cond.wait_timeout(woken, d - now).unwrap().0;
                    }
                }
            }
            *woken = false;
            drop(woken);
            self.advance();
        } else {
            *self.wake.woken.lock().unwrap() = false;
        }
        out.append(&mut self.ready);
        Ok(())
    }

    fn poll(&mut self, out: &mut Vec<Completion>) -> io::Result<()> {
        assert!(!self.drained, "poll after drain (contract 8)");
        self.advance();
        out.append(&mut self.ready);
        Ok(())
    }

    fn waker(&self) -> TestWaker {
        TestWaker(self.wake.clone())
    }

    fn drain(&mut self, out: &mut Vec<Completion>, _deadline: Instant) -> io::Result<usize> {
        self.drained = true;
        out.append(&mut self.ready);
        let (closes, others): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending)
            .into_iter()
            .partition(|p| matches!(p.op, Op::Close { .. }));
        for p in others.into_iter().chain(closes) {
            out.push(Completion {
                user_data: p.user_data,
                result: -libc::ECANCELED,
                flags: 0,
            });
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::completion_backend::contract::{self, TestHarness, any_fd};

    contract_tests!(fifo, TestHarness::new(TestOptions::default()));
    contract_tests!(
        reversed_with_hints,
        TestHarness::new(TestOptions {
            order: Order::Reverse,
            hints: true,
            ..TestOptions::default()
        })
    );
    contract_tests!(
        shuffled_with_delayed_close_and_chunked_sends,
        TestHarness::new(TestOptions {
            order: Order::Shuffle(0x5eed),
            close_delay: 3,
            send_chunk: Some(4096),
            hints: false,
            send_buffer: SEND_BUFFER,
        })
    );

    /// `contract::all` and `contract_tests!` expand the same name list, in
    /// the same order, so a name added to it is in both.
    #[test]
    fn all_lists_the_contract_tests() {
        let all: Vec<&str> = contract::all::<TestHarness>()
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(all, fifo::NAMES);
        assert_eq!(all, reversed_with_hints::NAMES);
        for name in contract::DATAGRAM_TESTS {
            assert!(all.contains(name), "{name} is not a contract test");
        }
    }

    /// Each entry of `contract::all` runs its function on a new harness:
    /// every one passes on the default `TestBackend`, and the ones that call
    /// `Harness::datagram` are exactly `contract::DATAGRAM_TESTS`, which a
    /// harness without datagram sockets skips.
    #[test]
    fn all_runs_each_contract_test() {
        let mut datagram = Vec::new();
        for (name, run) in contract::all::<TestHarness>() {
            eprintln!("contract: {name}");
            contract::DATAGRAM_CALLED.set(false);
            run();
            if contract::DATAGRAM_CALLED.get() {
                datagram.push(name);
            }
        }
        let mut listed = contract::DATAGRAM_TESTS.to_vec();
        datagram.sort_unstable();
        listed.sort_unstable();
        assert_eq!(datagram, listed);
    }

    fn limits() -> Limits {
        Limits {
            max_fds: 4,
            max_in_flight: 4,
            max_file_ops: 4,
        }
    }

    #[test]
    fn file_operations_record_their_region_and_round_trip() {
        let mut b = TestBackend::setup(&limits()).unwrap();
        let fd = b.register(any_fd(), FdKind::File).unwrap();
        assert!(b.file_ops(fd));
        let data = *b"0123456789";
        let mut back = [0u8; 4];
        let mut out = Vec::new();
        // SAFETY: `data` and `back` outlive the completions collected below.
        unsafe {
            b.submit(
                Op::Write {
                    fd,
                    offset: 2,
                    buf: data.as_ptr(),
                    len: data.len() as u32,
                    region: RegionId(3),
                },
                1,
            )
            .unwrap();
            b.submit(Op::Fsync { fd }, 2).unwrap();
            b.poll(&mut out).unwrap();
            b.submit(
                Op::Read {
                    fd,
                    offset: 4,
                    buf: back.as_mut_ptr(),
                    len: back.len() as u32,
                    region: RegionId::UNREGISTERED,
                },
                3,
            )
            .unwrap();
        }
        b.poll(&mut out).unwrap();
        let results: Vec<_> = out.iter().map(|c| (c.user_data, c.result)).collect();
        assert_eq!(results, [(1, 10), (2, 0), (3, 4)]);
        assert_eq!(&back, b"2345");
        assert_eq!(b.last_region(fd), Some(RegionId::UNREGISTERED));
    }

    #[test]
    #[should_panic(expected = "submit after drain")]
    fn submit_after_drain_panics() {
        let mut b = TestBackend::setup(&limits()).unwrap();
        let fd = b.register(any_fd(), FdKind::Stream).unwrap();
        let mut out = Vec::new();
        b.drain(&mut out, Instant::now()).unwrap();
        // SAFETY: the operation names no memory.
        let _ = unsafe { b.submit(Op::Writable { fd }, 1) };
    }

    #[test]
    fn scripted_failure_completes_the_next_operation_with_it() {
        let mut b = TestBackend::setup(&limits()).unwrap();
        let fd = b.register(any_fd(), FdKind::Stream).unwrap();
        assert!(!b.file_ops(fd));
        let addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        b.fail_next(fd, libc::ECONNREFUSED);
        let mut out = Vec::new();
        // SAFETY: `addr` outlives the completion.
        unsafe {
            b.submit(
                Op::Connect {
                    fd,
                    addr: &addr,
                    addr_len: std::mem::size_of::<libc::sockaddr_in>() as u32,
                },
                7,
            )
            .unwrap();
        }
        b.poll(&mut out).unwrap();
        assert_eq!(out[0].result, -libc::ECONNREFUSED);
        // SAFETY: as above.
        unsafe { b.submit(Op::Close { fd, reset: true }, 8).unwrap() };
        b.poll(&mut out).unwrap();
        assert_eq!(
            out[1],
            Completion {
                user_data: 8,
                result: 0,
                flags: 0
            }
        );
        assert!(!b.is_open(fd));
        assert_eq!(b.last_close(), Some((fd, true)));
    }
}
