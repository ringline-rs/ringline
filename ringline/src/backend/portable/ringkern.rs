//! [`RingkernBackend`]: the [`CompletionBackend`] on Ringkern's ring2 kernel
//! ring, which the portable driver runs on under Hermit with the
//! `ringkern-backend` feature.
//!
//! ring2 is one completion ring for TCP sockets and NVMe (Ringkern's
//! `kernel/src/fd/ring2.rs`, whose module documentation is the reference
//! for each operation). A system call on Ringkern is a function call into
//! the kernel linked into the same image, so there is no shared-memory
//! queue: [`CompletionBackend::submit`] appends a submission to a vector,
//! and each `wait` and `poll` passes the vector to one `sys_ring2_enter`,
//! which writes completions into the backend's array. Network and NVMe
//! completions arrive on the one ring, so the worker waits in one place.
//!
//! How each operation runs:
//!
//! - `Recv`, `Send`, `SendV`, `Connect`, `ShutdownWrite`: ring2's `RECV`,
//!   `SEND`, `SENDV`, `CONNECT` and `SHUTDOWN_WR`, whose semantics are the
//!   contract's: a send never completes short, and posts a progress
//!   completion with `F_PROGRESS` and `F_WAITED` at each stop for room,
//!   holding the next one back until the previous one has been moved out
//!   (contract 4).
//! - `Writable`: a `POLL` for `POLLOUT`. ring2's `POLL` reports an error
//!   only as `POLLERR`, with no errno, and Ringkern sets `POLLERR` only on a
//!   socket closed by a reset (`tcp::Socket::ring_poll`), so the backend
//!   completes the `Writable` with `-ECONNRESET` for `POLLERR`, with
//!   `-EPIPE` for `POLLHUP` without it, and with 0 for `POLLOUT`
//!   ([`writable_result`]). Ringkern's `SO_ERROR` is no substitute: it
//!   reports `ECONNREFUSED` for every closed socket.
//! - `Hangup`: a `POLL` for `POLLIN | POLLRDHUP`, which completes with 0
//!   when `POLLRDHUP`, `POLLHUP` or `POLLERR` is set and with 1 when only
//!   `POLLIN` is ([`hangup_result`]). Ringkern sets `POLLIN` with
//!   `POLLRDHUP` after the peer's FIN whether or not bytes wait, so after a
//!   FIN the completion is 0 even with bytes waiting, which the contract
//!   allows; the driver then arms a `Recv`, which reads them. A `Recv`
//!   after a reset completes with the bytes buffered before it and then
//!   `-ECONNRESET`, so the `Hangup` consumes no error.
//! - `Close`: ring2's `CLOSE`, which completes the descriptor's other
//!   operations on the ring with `-ECANCELED` before its own completion, and
//!   with [`RING2_CLOSE_RESET`] for a reset. The descriptor's number passes
//!   to the kernel with the submission, which removes it from the table.
//!   On an NVMe descriptor, ring2's `CLOSE` cancels nothing: the operations
//!   it has not started yet are started, and it completes after every one
//!   has completed with its own result. The backend keeps those results,
//!   as `MioBackend` and `UringBackend` do for a file's `Close` (contract
//!   2): the data of a write that completed has reached the drive, and a
//!   `-ECANCELED` would report it lost. The backend also holds each
//!   `Close`'s completion until every other operation on the descriptor
//!   has completed, so contract 2's order does not rest on the kernel's.
//!   A file whose operations run on the disk-I/O pool is closed at
//!   `submit` instead.
//! - `Read`, `Write`, `Fsync` on a block device: ring2's NVMe `READ`,
//!   `WRITE` and `FLUSH`. The portable driver sends `Fsync` to the disk-I/O
//!   pool, so `FLUSH` is used only by a caller of the trait. The regions in
//!   `Config::registered_regions` are registered with the ring at setup
//!   ([`RingkernBackend::for_worker`]), and a `Read` or `Write` that names
//!   one, with a buffer inside it at a 4-byte aligned address, transfers to
//!   or from it directly; any other runs through the kernel driver's bounce
//!   buffer. `Runtime::register_region` stays unsupported on the portable
//!   driver, so a region registered after launch is not registered here.
//! - `Cancel`: ring2's `CANCEL` of the target. ring2 answers `-EALREADY`
//!   for an NVMe operation already in the device, which then completes
//!   normally; the contract has the `Cancel` complete with 0 for a target
//!   that was in flight, so the backend completes it with 0
//!   ([`cancel_result`]).
//! - `SockOpt`: `getsockopt(2)` in `submit`, completed in the next `wait` or
//!   `poll`. Ringkern's `getsockopt` registers no waker, so it does not
//!   disturb the ring's operations on the socket.
//! - `RecvFrom` and [`CompletionBackend::try_send_to`]: UDP is not supported;
//!   [`CompletionBackend::register`] refuses a datagram socket with
//!   `Unsupported`, so a UDP bind fails at launch.
//!
//! ring2 fails a second receive-side or send-side operation on a socket
//! with `-EBUSY` (`RECV` and a read `POLL`; `SEND`, `SENDV`, a `POLLOUT`
//! `POLL`, `CONNECT`, `SHUTDOWN_WR`). Contract 3 allows that failure, and
//! the portable driver submits no second operation on either side: its
//! `RecvArm` and `SendSide` states admit one of each per connection. ring2
//! also fails an operation beyond `max_ops` in flight with `-EBUSY`, which
//! contract 1 does not allow, so the backend keeps at most `max_ops`
//! operations in the kernel and queues the rest until completions free
//! slots.
//!
//! The backend reports [`Caps::SEND_WAITED`]: ring2 sets `F_WAITED` on the
//! final completion of every send that stopped for room.
//!
//! The ring's descriptor is owned by an [`Arc`] shared by the backend and
//! every [`RingkernWaker`] clone, and closed when the last one drops.
//! `WakeHandle` clones outlive the worker, so a wake after the worker has
//! exited reaches a ring that nobody enters, never a descriptor number that
//! has been reused. A ring2 wake is recorded in the ring, and only the wait
//! of an enter clears it, so a wake made before an enter that submits still
//! ends that enter.
//!
//! The kernel calls go through [`Ring2Sys`], so that tests run the backend
//! on a scripted ring on every target.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::backend::completion_backend::{
    Caps, Completion, CompletionBackend, F_EOF, F_MORE, F_PROGRESS, F_WAITED, FdKind, Limits, Op,
    Wake,
};
use crate::buffer::fixed::RegionId;
use crate::sys::{
    RING2_CLOSE_RESET, RING2_F_PROGRESS, RING2_MAX_OPS, RING2_OP_CANCEL, RING2_OP_CLOSE,
    RING2_OP_CONNECT, RING2_OP_FLUSH, RING2_OP_POLL, RING2_OP_READ, RING2_OP_RECV, RING2_OP_SEND,
    RING2_OP_SENDV, RING2_OP_SHUTDOWN_WR, RING2_OP_WRITE, RING2_POLLERR, RING2_POLLHUP,
    RING2_POLLIN, RING2_POLLOUT, RING2_POLLRDHUP, Ring2Cqe, Ring2Sqe,
};

// ring2's completion flags have the values of the contract's.
const _: () = {
    assert!(crate::sys::RING2_F_MORE == F_MORE);
    assert!(crate::sys::RING2_F_EOF == F_EOF);
    assert!(crate::sys::RING2_F_WAITED == F_WAITED);
    assert!(RING2_F_PROGRESS == F_PROGRESS);
};

/// Completions moved out per `sys_ring2_enter`. An enter that fills the
/// array is followed by another that does not wait.
const CQE_BATCH: usize = 256;

/// The kernel calls the backend makes: Ringkern's ring2 calls on Hermit,
/// a scripted ring in tests.
pub(crate) trait Ring2Sys: 'static {
    /// `sys_ring2_setup`.
    fn setup(max_ops: u32) -> io::Result<OwnedFd>;
    /// `sys_ring2_enter`.
    ///
    /// # Safety
    ///
    /// As [`crate::sys::ring2_enter`]'s.
    unsafe fn enter(
        fd: RawFd,
        sqes: &[Ring2Sqe],
        cqes: &mut [Ring2Cqe],
        min_complete: u32,
        timeout_ns: u64,
    ) -> io::Result<usize>;
    /// `sys_ring2_wake`.
    fn wake(fd: RawFd);
    /// `sys_ring2_register`.
    ///
    /// # Safety
    ///
    /// As [`crate::sys::ring2_register`]'s.
    unsafe fn register(fd: RawFd, addr: *mut u8, len: usize) -> io::Result<u16>;
    /// Whether ring2 runs NVMe operations on the file `fd`: whether it is a
    /// block device, as for the phase 2 ring (`KernelRing::takes`).
    fn takes(fd: RawFd) -> bool;
}

/// Ringkern's ring2 calls.
#[cfg(all(target_os = "hermit", feature = "ringkern-backend"))]
pub(crate) struct Kernel;

#[cfg(all(target_os = "hermit", feature = "ringkern-backend"))]
impl Ring2Sys for Kernel {
    fn setup(max_ops: u32) -> io::Result<OwnedFd> {
        crate::sys::ring2_setup(max_ops)
    }

    unsafe fn enter(
        fd: RawFd,
        sqes: &[Ring2Sqe],
        cqes: &mut [Ring2Cqe],
        min_complete: u32,
        timeout_ns: u64,
    ) -> io::Result<usize> {
        // SAFETY: the caller's obligation.
        unsafe { crate::sys::ring2_enter(fd, sqes, cqes, min_complete, timeout_ns) }
    }

    fn wake(fd: RawFd) {
        crate::sys::ring2_wake(fd);
    }

    unsafe fn register(fd: RawFd, addr: *mut u8, len: usize) -> io::Result<u16> {
        // SAFETY: the caller's obligation.
        unsafe { crate::sys::ring2_register(fd, addr, len) }
    }

    fn takes(fd: RawFd) -> bool {
        super::kernel_ring::KernelRing::takes(fd)
    }
}

/// The `Writable` result for the events a `POLL` for `POLLOUT` completed
/// with: `-ECONNRESET` for `POLLERR`, which Ringkern sets only on a socket
/// closed by a reset; `-EPIPE` for `POLLHUP`; 0 for `POLLOUT`.
pub(crate) fn writable_result(events: u32) -> i32 {
    if events & RING2_POLLERR != 0 {
        -libc::ECONNRESET
    } else if events & RING2_POLLHUP != 0 || events & RING2_POLLOUT == 0 {
        -libc::EPIPE
    } else {
        0
    }
}

/// The `Hangup` result for the events a `POLL` for `POLLIN | POLLRDHUP`
/// completed with: 0 once the peer has finished or reset its side, 1 when
/// only bytes are waiting.
pub(crate) fn hangup_result(events: u32) -> i32 {
    if events & (RING2_POLLRDHUP | RING2_POLLHUP | RING2_POLLERR) != 0 {
        0
    } else {
        i32::from(events & RING2_POLLIN != 0)
    }
}

/// The `Cancel` result for a ring2 `CANCEL` result: ring2's `-EALREADY`
/// (the target is an NVMe operation already in the device, and completes
/// normally) is 0, since the target was in flight.
pub(crate) fn cancel_result(result: i32) -> i32 {
    if result == -libc::EALREADY { 0 } else { result }
}

/// Owns the ring's descriptor; shared by the backend and its wakers.
struct RingFd(OwnedFd);

/// Wakes a [`RingkernBackend`]'s worker with `sys_ring2_wake`. Holds the
/// ring's descriptor open, so a wake after the worker has exited reaches the
/// ring, which nobody enters.
pub(crate) struct RingkernWaker<S: Ring2Sys> {
    ring: Arc<RingFd>,
    _sys: PhantomData<fn() -> S>,
}

impl<S: Ring2Sys> Clone for RingkernWaker<S> {
    fn clone(&self) -> Self {
        RingkernWaker {
            ring: Arc::clone(&self.ring),
            _sys: PhantomData,
        }
    }
}

impl<S: Ring2Sys> Wake for RingkernWaker<S> {
    fn wake(&self) {
        S::wake(self.ring.0.as_raw_fd());
    }
}

/// A descriptor registered with [`RingkernBackend`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RingkernFd {
    slot: u32,
    generation: u32,
}

/// What an operation in the backend's table is, for translating its
/// completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Recv,
    Send,
    Writable,
    Hangup,
    /// `Connect` and `ShutdownWrite`, whose results pass through.
    Plain,
    Close,
    /// `Read`, `Write`, `Fsync`.
    File,
    Cancel,
    /// A `CANCEL` that `drain` submitted; it has no driver completion.
    Internal,
}

struct OpEntry {
    generation: u32,
    live: bool,
    /// The driver's user_data.
    user_data: u64,
    fd: u32,
    kind: Kind,
}

struct FdEntry {
    generation: u32,
    /// `None` once its `Close` has been submitted.
    fd: Option<OwnedFd>,
    /// Registered as [`FdKind::File`].
    file: bool,
    /// Whether ring2 runs the file's `Read`, `Write` and `Fsync`.
    ring_file: bool,
    /// Operations on the descriptor, other than its `Close`, whose final
    /// completion has not been posted.
    ops: u32,
    /// The `Close`'s user_data, and its result once its ring completion has
    /// arrived. The completion is posted when `ops` reaches 0.
    close: Option<(u64, Option<i32>)>,
}

/// One worker's ring2 ring. See the module documentation.
pub(crate) struct RingkernBackend<S: Ring2Sys> {
    ring: Arc<RingFd>,
    max_ops: usize,
    /// Submissions not yet passed to the kernel.
    queued: VecDeque<Ring2Sqe>,
    /// Submissions passed to the kernel whose final completion has not
    /// arrived; at most `max_ops`.
    in_kernel: usize,
    /// The submissions of the next enter.
    sqes: Vec<Ring2Sqe>,
    cqes: Vec<Ring2Cqe>,
    /// Completions made in the backend, returned by the next `wait` or
    /// `poll` before the ring's.
    ready: Vec<Completion>,
    ops: Vec<OpEntry>,
    free_ops: Vec<u32>,
    fds: Vec<Option<FdEntry>>,
    fd_generations: Vec<u32>,
    free_fds: Vec<u32>,
    /// The `Read`, `Write` and `Fsync` in flight: the driver's user_data to
    /// the op index, for `Cancel`.
    file_ops: HashMap<u64, u32>,
    /// Whether the driver may run file operations here
    /// (`Limits::max_file_ops` is not 0).
    files: bool,
    /// The ring2 region id of each `RegionId` slot registered at setup,
    /// with its address range.
    regions: Vec<Option<(u16, usize, usize)>>,
    _sys: PhantomData<fn() -> S>,
}

impl<S: Ring2Sys> RingkernBackend<S> {
    /// [`CompletionBackend::setup`], then registers `regions` with the ring,
    /// slot `i` as `RegionId(i)`. A region the kernel refuses is left
    /// unregistered, and its operations take the bounce buffer.
    ///
    /// Ringkern requires a registered region to stay mapped until the ring
    /// closes, and the ring stays open while a `WakeHandle` clone does,
    /// which can be after the runtime has dropped. The kernel uses a region
    /// only for an operation naming it, and none is in flight after the
    /// worker's `drain`, so the region's `MemoryRegion` contract (mapped
    /// until the runtime drops) is enough.
    pub(crate) fn with_regions(
        limits: &Limits,
        regions: &[crate::buffer::fixed::MemoryRegion],
    ) -> io::Result<Self> {
        let mut b = Self::setup(limits)?;
        for (slot, region) in regions.iter().enumerate() {
            // SAFETY: see above.
            let id = unsafe { S::register(b.ring.0.as_raw_fd(), region.ptr(), region.len()) };
            let entry = match id {
                Ok(id) => Some((id, region.ptr() as usize, region.len())),
                Err(e) => {
                    log::warn!("ring2 refused registered region {slot}: {e}");
                    None
                }
            };
            b.regions.push(entry);
        }
        Ok(b)
    }

    /// The ring2 region for a transfer of `len` bytes at `buf` in `region`:
    /// its id when `region` was registered at setup, the transfer lies
    /// inside it and `buf` is 4-byte aligned, as ring2 requires; otherwise
    /// 0, the bounce buffer.
    fn ring_region(&self, region: RegionId, buf: usize, len: u32) -> u16 {
        let Some(Some((id, base, size))) = self.regions.get(usize::from(region.0)) else {
            return 0;
        };
        let inside = buf >= *base
            && buf
                .checked_add(len as usize)
                .is_some_and(|end| end <= base + size);
        if inside && buf % 4 == 0 { *id } else { 0 }
    }

    /// A UDP socket's pending error. No UDP socket is ever registered here.
    pub(crate) fn take_socket_error(&self, _fd: RingkernFd) -> io::Result<Option<io::Error>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "UDP is not supported on the Ringkern backend (ringkern-backend)",
        ))
    }

    fn live_fd(&self, fd: RingkernFd) -> Option<&FdEntry> {
        self.fds
            .get(fd.slot as usize)
            .and_then(Option::as_ref)
            .filter(|e| e.generation == fd.generation)
    }

    /// The ring user_data of the operation at `index` in `ops`.
    fn ring_user_data(&self, index: u32) -> u64 {
        (u64::from(self.ops[index as usize].generation) << 32) | u64::from(index)
    }

    fn new_op(&mut self, user_data: u64, fd: u32, kind: Kind) -> u64 {
        let index = match self.free_ops.pop() {
            Some(i) => i,
            None => {
                self.ops.push(OpEntry {
                    generation: 0,
                    live: false,
                    user_data: 0,
                    fd: 0,
                    kind: Kind::Internal,
                });
                (self.ops.len() - 1) as u32
            }
        };
        let e = &mut self.ops[index as usize];
        e.generation = e.generation.wrapping_add(1);
        e.live = true;
        e.user_data = user_data;
        e.fd = fd;
        e.kind = kind;
        self.ring_user_data(index)
    }

    /// Queue `sqe` for operation `kind` on `fd`, under a new ring user_data.
    fn queue(&mut self, mut sqe: Ring2Sqe, user_data: u64, fd: u32, kind: Kind) -> u64 {
        let ring_ud = self.new_op(user_data, fd, kind);
        if !matches!(kind, Kind::Close | Kind::Internal)
            && let Some(Some(e)) = self.fds.get_mut(fd as usize)
        {
            e.ops += 1;
        }
        if kind == Kind::File {
            self.file_ops.insert(user_data, ring_ud as u32);
        }
        sqe.user_data = ring_ud;
        self.queued.push_back(sqe);
        ring_ud
    }

    /// Post a `Close`'s completion and free its descriptor's slot, once its
    /// ring completion has arrived and every other operation on the
    /// descriptor has completed.
    fn finish_close(&mut self, slot: u32) {
        let Some(Some(e)) = self.fds.get(slot as usize) else {
            return;
        };
        let Some((user_data, Some(result))) = e.close else {
            return;
        };
        if e.ops > 0 {
            return;
        }
        self.ready.push(Completion {
            user_data,
            result,
            flags: 0,
        });
        self.fds[slot as usize] = None;
        self.free_fds.push(slot);
    }

    /// Translate one ring completion into `ready`.
    fn complete(&mut self, cqe: Ring2Cqe) {
        let index = cqe.user_data as u32 as usize;
        let generation = (cqe.user_data >> 32) as u32;
        let Some(op) = self.ops.get(index) else {
            return;
        };
        if !op.live || op.generation != generation {
            return;
        }
        let (user_data, fd, kind) = (op.user_data, op.fd, op.kind);
        if cqe.flags & RING2_F_PROGRESS != 0 {
            // A progress completion leaves the operation in flight
            // (contract 4). Only sends post them.
            if kind == Kind::Send {
                self.ready.push(Completion {
                    user_data,
                    result: cqe.result,
                    flags: F_PROGRESS | (cqe.flags & F_WAITED),
                });
            }
            return;
        }
        self.in_kernel -= 1;
        self.ops[index].live = false;
        self.free_ops.push(index as u32);
        let (result, flags) = match kind {
            Kind::Internal => return,
            Kind::Close => {
                if let Some(Some(e)) = self.fds.get_mut(fd as usize)
                    && let Some((_, r)) = e.close.as_mut()
                {
                    *r = Some(cqe.result);
                }
                self.finish_close(fd);
                return;
            }
            Kind::Recv => (cqe.result, cqe.flags & (F_MORE | F_EOF)),
            Kind::Send => (cqe.result, cqe.flags & F_WAITED),
            Kind::Writable if cqe.result >= 0 => (writable_result(cqe.result as u32), 0),
            Kind::Hangup if cqe.result >= 0 => (hangup_result(cqe.result as u32), 0),
            Kind::Cancel => (cancel_result(cqe.result), 0),
            Kind::File => {
                self.file_ops.remove(&user_data);
                (cqe.result, 0)
            }
            Kind::Writable | Kind::Hangup | Kind::Plain => (cqe.result, 0),
        };
        self.ready.push(Completion {
            user_data,
            result,
            flags,
        });
        if let Some(Some(e)) = self.fds.get_mut(fd as usize) {
            e.ops = e.ops.saturating_sub(1);
        }
        self.finish_close(fd);
    }

    /// One `sys_ring2_enter` with up to `max_ops` operations in the kernel,
    /// then more without waiting while the completion array fills or queued
    /// submissions find room.
    fn enter(&mut self, mut min_complete: u32, mut timeout_ns: u64) -> io::Result<()> {
        loop {
            let room = self.max_ops - self.in_kernel;
            self.sqes.clear();
            let take = room.min(self.queued.len());
            self.sqes.extend(self.queued.drain(..take));
            // SAFETY: every submission names memory the driver keeps valid
            // until its final completion (`submit`'s contract), and `sqes`
            // and `cqes` outlive the call.
            let n = unsafe {
                S::enter(
                    self.ring.0.as_raw_fd(),
                    &self.sqes,
                    &mut self.cqes,
                    min_complete,
                    timeout_ns,
                )
            };
            let n = match n {
                Ok(n) => n,
                Err(e) => {
                    // The kernel takes the submissions before it fails only
                    // for a bad descriptor or argument; keep them queued.
                    for sqe in self.sqes.drain(..).rev() {
                        self.queued.push_front(sqe);
                    }
                    return Err(e);
                }
            };
            self.in_kernel += self.sqes.len();
            for i in 0..n {
                let cqe = self.cqes[i];
                self.complete(cqe);
            }
            let more_queued = !self.queued.is_empty() && self.in_kernel < self.max_ops;
            if n < self.cqes.len() && !more_queued {
                return Ok(());
            }
            min_complete = 0;
            timeout_ns = 0;
        }
    }

    fn collect(&mut self, out: &mut Vec<Completion>) {
        out.append(&mut self.ready);
    }

    /// Operations the driver submitted whose final completion has not been
    /// returned (contract 8).
    fn outstanding(&self) -> usize {
        let ops = self
            .ops
            .iter()
            .filter(|o| o.live && o.kind != Kind::Internal)
            .count();
        let held_closes = self
            .fds
            .iter()
            .flatten()
            .filter(|e| matches!(e.close, Some((_, Some(_)))))
            .count();
        ops + held_closes + self.ready.len()
    }
}

impl<S: Ring2Sys> CompletionBackend for RingkernBackend<S> {
    type Fd = RingkernFd;
    type Waker = RingkernWaker<S>;

    fn setup(limits: &Limits) -> io::Result<Self> {
        let max_ops = limits.max_in_flight.clamp(1, RING2_MAX_OPS as usize);
        let fd = S::setup(max_ops as u32)?;
        Ok(RingkernBackend {
            ring: Arc::new(RingFd(fd)),
            max_ops,
            queued: VecDeque::new(),
            in_kernel: 0,
            sqes: Vec::new(),
            cqes: vec![Ring2Cqe::default(); CQE_BATCH],
            ready: Vec::new(),
            ops: Vec::new(),
            free_ops: Vec::new(),
            fds: Vec::new(),
            fd_generations: Vec::new(),
            free_fds: Vec::new(),
            file_ops: HashMap::new(),
            files: limits.max_file_ops > 0,
            regions: Vec::new(),
            _sys: PhantomData,
        })
    }

    fn register(&mut self, fd: OwnedFd, kind: FdKind) -> io::Result<RingkernFd> {
        if kind == FdKind::Datagram {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "UDP is not supported on the Ringkern backend (ringkern-backend)",
            ));
        }
        let ring_file = kind == FdKind::File && self.files && S::takes(fd.as_raw_fd());
        let slot = match self.free_fds.pop() {
            Some(s) => s,
            None => {
                self.fds.push(None);
                self.fd_generations.push(0);
                (self.fds.len() - 1) as u32
            }
        };
        let generation = self.fd_generations[slot as usize].wrapping_add(1);
        self.fd_generations[slot as usize] = generation;
        self.fds[slot as usize] = Some(FdEntry {
            generation,
            fd: Some(fd),
            file: kind == FdKind::File,
            ring_file,
            ops: 0,
            close: None,
        });
        Ok(RingkernFd { slot, generation })
    }

    fn file_ops(&mut self, fd: RingkernFd) -> bool {
        self.live_fd(fd).is_some_and(|e| e.ring_file)
    }

    fn caps(&self) -> Caps {
        let caps = Caps::RECV_HINTS.union(Caps::SEND_WAITED);
        if self.files {
            caps.union(Caps::FILE_OPS).union(Caps::CANCEL)
        } else {
            caps
        }
    }

    unsafe fn submit(&mut self, op: Op<RingkernFd>, user_data: u64) -> io::Result<()> {
        let fd = op.fd();
        let (raw, ring_file) = match self.live_fd(fd) {
            Some(FdEntry {
                fd: Some(owned),
                ring_file,
                ..
            }) => (owned.as_raw_fd(), *ring_file),
            // Closed, or its `Close` already submitted.
            _ => {
                self.ready.push(Completion {
                    user_data,
                    result: -libc::EBADF,
                    flags: 0,
                });
                return Ok(());
            }
        };
        let sqe = Ring2Sqe {
            fd: raw,
            ..Default::default()
        };
        let slot = fd.slot;
        let not_here = |b: &mut Self, result: i32| {
            b.ready.push(Completion {
                user_data,
                result,
                flags: 0,
            });
        };
        match op {
            Op::Recv { buf, len, .. } => {
                let sqe = Ring2Sqe {
                    opcode: RING2_OP_RECV,
                    addr: buf as u64,
                    len: u64::from(len),
                    ..sqe
                };
                self.queue(sqe, user_data, slot, Kind::Recv);
            }
            Op::Send { buf, len, .. } => {
                let sqe = Ring2Sqe {
                    opcode: RING2_OP_SEND,
                    addr: buf as u64,
                    len: u64::from(len),
                    ..sqe
                };
                self.queue(sqe, user_data, slot, Kind::Send);
            }
            Op::SendV { iov, iovcnt, .. } => {
                let sqe = Ring2Sqe {
                    opcode: RING2_OP_SENDV,
                    addr: iov as u64,
                    len: u64::from(iovcnt),
                    ..sqe
                };
                self.queue(sqe, user_data, slot, Kind::Send);
            }
            Op::Writable { .. } => {
                let sqe = Ring2Sqe {
                    opcode: RING2_OP_POLL,
                    arg: u64::from(RING2_POLLOUT),
                    ..sqe
                };
                self.queue(sqe, user_data, slot, Kind::Writable);
            }
            Op::Hangup { .. } => {
                let sqe = Ring2Sqe {
                    opcode: RING2_OP_POLL,
                    arg: u64::from(RING2_POLLIN | RING2_POLLRDHUP),
                    ..sqe
                };
                self.queue(sqe, user_data, slot, Kind::Hangup);
            }
            Op::Connect { addr, addr_len, .. } => {
                let sqe = Ring2Sqe {
                    opcode: RING2_OP_CONNECT,
                    addr: addr as u64,
                    len: u64::from(addr_len),
                    ..sqe
                };
                self.queue(sqe, user_data, slot, Kind::Plain);
            }
            Op::ShutdownWrite { .. } => {
                let sqe = Ring2Sqe {
                    opcode: RING2_OP_SHUTDOWN_WR,
                    ..sqe
                };
                self.queue(sqe, user_data, slot, Kind::Plain);
            }
            Op::Close { reset, .. } => {
                let e = self.fds[slot as usize].as_mut().expect("live descriptor");
                let owned = e.fd.take().expect("open descriptor");
                if e.file && e.ops == 0 {
                    // Nothing of it is in the ring: close it here.
                    drop(owned);
                    e.close = Some((user_data, Some(0)));
                    self.finish_close(slot);
                    return Ok(());
                }
                e.close = Some((user_data, None));
                // The kernel removes the descriptor from the table when it
                // runs the `CLOSE`.
                let sqe = Ring2Sqe {
                    opcode: RING2_OP_CLOSE,
                    flags: if reset { RING2_CLOSE_RESET } else { 0 },
                    fd: owned.into_raw_fd(),
                    ..sqe
                };
                self.queue(sqe, user_data, slot, Kind::Close);
            }
            Op::RecvFrom { .. } => not_here(self, -libc::EOPNOTSUPP),
            Op::SockOpt { level, name, .. } => {
                not_here(self, super::mio::get_int_opt(raw, level, name));
            }
            Op::Read { .. } | Op::Write { .. } | Op::Fsync { .. } if !ring_file => {
                not_here(self, -libc::EOPNOTSUPP)
            }
            Op::Read {
                offset,
                buf,
                len,
                region,
                ..
            } => {
                let sqe = Ring2Sqe {
                    opcode: RING2_OP_READ,
                    region: self.ring_region(region, buf as usize, len),
                    arg: offset,
                    addr: buf as u64,
                    len: u64::from(len),
                    ..sqe
                };
                self.queue(sqe, user_data, slot, Kind::File);
            }
            Op::Write {
                offset,
                buf,
                len,
                region,
                ..
            } => {
                let sqe = Ring2Sqe {
                    opcode: RING2_OP_WRITE,
                    region: self.ring_region(region, buf as usize, len),
                    arg: offset,
                    addr: buf as u64,
                    len: u64::from(len),
                    ..sqe
                };
                self.queue(sqe, user_data, slot, Kind::File);
            }
            Op::Fsync { .. } => {
                let sqe = Ring2Sqe {
                    opcode: RING2_OP_FLUSH,
                    ..sqe
                };
                self.queue(sqe, user_data, slot, Kind::File);
            }
            Op::Cancel { target, .. } => {
                let index = self
                    .file_ops
                    .get(&target)
                    .copied()
                    .filter(|&i| self.ops[i as usize].live && self.ops[i as usize].fd == slot);
                match index {
                    None => not_here(self, -libc::ENOENT),
                    Some(index) => {
                        let sqe = Ring2Sqe {
                            opcode: RING2_OP_CANCEL,
                            arg: self.ring_user_data(index),
                            ..sqe
                        };
                        self.queue(sqe, user_data, slot, Kind::Cancel);
                    }
                }
            }
        }
        Ok(())
    }

    fn try_send_to(
        &mut self,
        _fd: RingkernFd,
        _data: &[u8],
        _peer: &SocketAddr,
        _connected: bool,
    ) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "UDP is not supported on the Ringkern backend (ringkern-backend)",
        ))
    }

    fn wait(&mut self, out: &mut Vec<Completion>, timeout: Option<Duration>) -> io::Result<()> {
        let (min, ns) = if self.ready.is_empty() {
            let ns = timeout.map_or(u64::MAX, |t| {
                u64::try_from(t.as_nanos())
                    .unwrap_or(u64::MAX - 1)
                    .min(u64::MAX - 1)
            });
            (1, ns)
        } else {
            (0, 0)
        };
        let r = self.enter(min, ns);
        self.collect(out);
        r
    }

    fn poll(&mut self, out: &mut Vec<Completion>) -> io::Result<()> {
        let r = self.enter(0, 0);
        self.collect(out);
        r
    }

    fn waker(&self) -> RingkernWaker<S> {
        RingkernWaker {
            ring: Arc::clone(&self.ring),
            _sys: PhantomData,
        }
    }

    fn drain(&mut self, out: &mut Vec<Completion>, deadline: Instant) -> io::Result<usize> {
        // Cancel every operation in flight: socket operations complete with
        // `-ECANCELED` at once; an NVMe operation in the device completes
        // normally, and a `Close` or `Cancel` is not cancelled.
        let targets: Vec<(u32, u32)> = self
            .ops
            .iter()
            .enumerate()
            .filter(|(_, o)| {
                o.live && !matches!(o.kind, Kind::Close | Kind::Cancel | Kind::Internal)
            })
            .map(|(i, o)| (i as u32, o.fd))
            .collect();
        for (index, fd) in targets {
            // ring2's `CANCEL` names its target by user_data alone.
            let sqe = Ring2Sqe {
                opcode: RING2_OP_CANCEL,
                fd: -1,
                arg: self.ring_user_data(index),
                ..Default::default()
            };
            self.queue(sqe, 0, fd, Kind::Internal);
        }
        let mut result = Ok(());
        loop {
            self.collect(out);
            if self.outstanding() == 0 {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let ns = u64::try_from((deadline - now).as_nanos()).unwrap_or(u64::MAX - 1);
            if let Err(e) = self.enter(1, ns.max(1)) {
                result = Err(e);
                break;
            }
        }
        self.collect(out);
        result.map(|()| self.outstanding())
    }
}
