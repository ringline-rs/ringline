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
//!   only as `POLLERR`, with no errno. Ringkern sets `POLLERR` on a stream
//!   socket that is not listening only when a reset was received or sent,
//!   the socket never connected, or its TIME-WAIT expired (smoltcp's `Closed` state does not
//!   tell them apart; `tcp::Socket::ring_poll`). The driver arms `Writable`
//!   only after its connect completes, so the backend completes it with
//!   `-ECONNRESET` for `POLLERR`, with `-EPIPE` for `POLLHUP` without it,
//!   and with 0 for `POLLOUT` ([`writable_result`]). The backend reads
//!   the outcome from the poll mask and does not query `SO_ERROR`.
//! - `Hangup`: a `POLL` for `POLLIN | POLLRDHUP`, which completes with 0
//!   when `POLLRDHUP`, `POLLHUP` or `POLLERR` is set and with 1 when only
//!   `POLLIN` is ([`hangup_result`]). Ringkern sets `POLLIN` with
//!   `POLLRDHUP` after the peer's FIN whether or not bytes wait, so after a
//!   FIN the completion is 0 even with bytes waiting, which the contract
//!   allows; the driver then arms a `Recv`, which reads them. A `Recv`
//!   after a reset completes with the bytes buffered before it and then
//!   `-ECONNRESET`, so the `Hangup` consumes no error.
//! - `ReadClosed`: a `POLL` for `POLLRDHUP | POLLHUP | POLLERR`, which
//!   completes with 0 when it fires.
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
//!   has completed, so contract 2's order does not depend on the kernel's.
//!   A file with no operation in flight on the ring, which includes every
//!   file whose operations run on the disk-I/O pool, is closed at `submit`.
//! - `Read`, `Write`, `Fsync` on a block device: ring2's NVMe `READ`,
//!   `WRITE` and `FLUSH`. The portable driver sends `Fsync` to the disk-I/O
//!   pool, so `FLUSH` is used only by a caller of the trait. The regions in
//!   `Config::registered_regions` are registered with the ring at setup
//!   ([`RingkernBackend::with_regions`]), and so is each region
//!   `Runtime::register_region` adds. A `Read` or `Write` from a buffer that
//!   names one (`IoBuf::region`), inside it at a 4-byte aligned address,
//!   transfers to or from it directly; any other runs through the kernel
//!   driver's bounce buffer. No buffer of the driver's own takes part in a
//!   file operation, so only a caller's buffer can name a region.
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
    /// block device, as `KernelRing::takes` decides for the `ringkern`
    /// feature's ring.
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
/// with: `-ECONNRESET` for `POLLERR`, which Ringkern sets on a stream socket
/// that is not listening only when a reset was received or sent, the
/// socket never connected, or its TIME-WAIT expired; `-EPIPE` for `POLLHUP`; 0 for
/// `POLLOUT`.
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
    ReadClosed,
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
    /// Passed to the kernel, holding one of its `max_ops` slots. A `CANCEL`
    /// never is: ring2 completes it at submission without a slot.
    in_kernel: bool,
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
    /// Submissions not yet passed to the kernel, other than `CANCEL`s.
    queued: VecDeque<Ring2Sqe>,
    /// `CANCEL`s for the next enter. Each names an operation already in the
    /// kernel, and takes no slot, so they bypass `queued`.
    cancels: Vec<Ring2Sqe>,
    /// Operations passed to the kernel whose final completion has not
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
    /// only for an operation naming it, and none is in flight after a
    /// `drain` that returns 0, so the region's `MemoryRegion` contract
    /// (mapped until the runtime drops) is enough then. An operation `drain`
    /// leaves outstanding can still transfer to or from its region after the
    /// runtime drops, as it can into its buffer (contract 8).
    pub(crate) fn with_regions(
        limits: &Limits,
        regions: &[crate::buffer::fixed::MemoryRegion],
    ) -> io::Result<Self> {
        let mut b = Self::setup(limits)?;
        for (slot, region) in regions.iter().enumerate() {
            if let Err(e) = b.register_region(slot as u16, region) {
                log::warn!("ring2 refused registered region {slot}: {e}");
            }
        }
        Ok(b)
    }

    /// Register `region` with the ring as `RegionId(slot)`, for
    /// `Config::registered_regions` and `Runtime::register_region`. The
    /// caller keeps the memory mapped until it unregisters the slot or the
    /// runtime has shut down (`MemoryRegion`'s contract); see
    /// [`with_regions`](Self::with_regions) for why that is enough.
    pub(crate) fn register_region(
        &mut self,
        slot: u16,
        region: &crate::buffer::fixed::MemoryRegion,
    ) -> io::Result<()> {
        // SAFETY: see above.
        let id = unsafe { S::register(self.ring.0.as_raw_fd(), region.ptr(), region.len()) }?;
        let slot = usize::from(slot);
        if self.regions.len() <= slot {
            self.regions.resize(slot + 1, None);
        }
        self.regions[slot] = Some((id, region.ptr() as usize, region.len()));
        Ok(())
    }

    /// Stop naming `RegionId(slot)` in operations. ring2 has no unregister:
    /// the kernel keeps the region's page list until the ring closes and
    /// uses it only for an operation naming its ring2 id, which no later
    /// operation does. Each registration takes one of ring2's 65,535 region
    /// ids for the ring's life, so a worker that registers more than that,
    /// counting re-registrations, gets `ENOSPC`.
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn unregister_region(&mut self, slot: u16) {
        if let Some(r) = self.regions.get_mut(usize::from(slot)) {
            *r = None;
        }
    }

    /// The ring2 region for a transfer of `len` bytes at `buf` in `region`:
    /// its id when `region` is registered with the ring (at setup or by
    /// `Runtime::register_region`), the transfer lies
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
        if inside && buf.is_multiple_of(4) {
            *id
        } else {
            0
        }
    }

    /// A UDP socket's pending error. No UDP socket is ever registered here.
    #[cfg(all(target_os = "hermit", feature = "ringkern-backend"))]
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
                    in_kernel: false,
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
        e.in_kernel = false;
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
        if matches!(kind, Kind::Cancel | Kind::Internal) {
            self.cancels.push(sqe);
        } else {
            self.queued.push_back(sqe);
        }
        ring_ud
    }

    /// Cancel the operation at `index` for a `Cancel` (`kind`
    /// [`Kind::Cancel`], with the driver's `user_data`) or for `drain`
    /// ([`Kind::Internal`]). One still queued in the backend is completed
    /// here, as ring2 would: with `-ECANCELED`, and the `Cancel` with 0.
    /// Otherwise a `CANCEL` goes to the kernel.
    fn cancel_op(&mut self, index: u32, user_data: u64, fd: u32, kind: Kind) {
        let target = self.ring_user_data(index);
        if !self.ops[index as usize].in_kernel {
            if let Some(i) = self.queued.iter().position(|q| q.user_data == target) {
                self.queued.remove(i);
            }
            self.complete(Ring2Cqe {
                user_data: target,
                result: -libc::ECANCELED,
                flags: 0,
            });
            if kind == Kind::Cancel {
                self.ready.push(Completion {
                    user_data,
                    result: 0,
                    flags: 0,
                });
            }
            return;
        }
        let sqe = Ring2Sqe {
            opcode: RING2_OP_CANCEL,
            // ring2's `CANCEL` names its target by user_data alone.
            fd: -1,
            arg: target,
            ..Default::default()
        };
        self.queue(sqe, user_data, fd, kind);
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
        let (user_data, fd, kind, held) = (op.user_data, op.fd, op.kind, op.in_kernel);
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
        if held {
            self.in_kernel -= 1;
        }
        self.ops[index].live = false;
        self.free_ops.push(index as u32);
        let (result, flags) = match kind {
            Kind::Internal => return,
            Kind::Close => {
                if let Some(Some(e)) = self.fds.get_mut(fd as usize)
                    && let Some((_, r)) = e.close.as_mut()
                {
                    *r = Some(cqe.result);
                    if e.ops > 0 {
                        log::debug!(
                            "ring2: Close of descriptor {fd} held behind {} operations",
                            e.ops
                        );
                    }
                }
                self.finish_close(fd);
                return;
            }
            Kind::Recv => (cqe.result, cqe.flags & (F_MORE | F_EOF)),
            Kind::Send => (cqe.result, cqe.flags & F_WAITED),
            Kind::Writable if cqe.result >= 0 => {
                let result = writable_result(cqe.result as u32);
                if result < 0 {
                    log::debug!("ring2: POLL events {:#x}: Writable {result}", cqe.result);
                }
                (result, 0)
            }
            Kind::Hangup if cqe.result >= 0 => (hangup_result(cqe.result as u32), 0),
            Kind::ReadClosed if cqe.result >= 0 => (0, 0),
            Kind::Cancel => {
                if cqe.result == -libc::EALREADY {
                    log::debug!("ring2: CANCEL -EALREADY (target in the device): Cancel 0");
                }
                (cancel_result(cqe.result), 0)
            }
            Kind::File => {
                self.file_ops.remove(&user_data);
                if self
                    .fds
                    .get(fd as usize)
                    .and_then(Option::as_ref)
                    .is_some_and(|e| e.close.is_some())
                {
                    log::debug!(
                        "ring2: file operation on closing descriptor {fd}: result {}",
                        cqe.result
                    );
                }
                (cqe.result, 0)
            }
            Kind::Writable | Kind::Hangup | Kind::ReadClosed | Kind::Plain => (cqe.result, 0),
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
            self.sqes.append(&mut self.cancels);
            let cancels = self.sqes.len();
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
                    // The kernel fails the call, before it takes any
                    // submission, only for a bad descriptor or argument;
                    // keep them for the next enter.
                    for sqe in self.sqes.drain(cancels..).rev() {
                        self.queued.push_front(sqe);
                    }
                    self.cancels.append(&mut self.sqes);
                    return Err(e);
                }
            };
            for i in cancels..self.sqes.len() {
                let index = self.sqes[i].user_data as u32 as usize;
                self.ops[index].in_kernel = true;
            }
            self.in_kernel += self.sqes.len() - cancels;
            for i in 0..n {
                let cqe = self.cqes[i];
                self.complete(cqe);
            }
            let more_queued = !self.cancels.is_empty()
                || (!self.queued.is_empty() && self.in_kernel < self.max_ops);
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
            cancels: Vec::new(),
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
        let caps = Caps::RECV_HINTS
            .union(Caps::SEND_WAITED)
            .union(Caps::READ_CLOSED);
        if self.files {
            caps.union(Caps::FILE_OPS).union(Caps::CANCEL)
        } else {
            caps
        }
    }

    unsafe fn submit(&mut self, op: Op<RingkernFd>, user_data: u64) -> io::Result<()> {
        let Some(fd) = op.fd() else {
            self.ready.push(Completion {
                user_data,
                result: -libc::EINVAL,
                flags: 0,
            });
            return Ok(());
        };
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
            Op::ReadClosed { .. } => {
                let sqe = Ring2Sqe {
                    opcode: RING2_OP_POLL,
                    arg: u64::from(RING2_POLLRDHUP | RING2_POLLHUP | RING2_POLLERR),
                    ..sqe
                };
                self.queue(sqe, user_data, slot, Kind::ReadClosed);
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
            // The portable driver submits `SetSockOpt` only on Linux.
            Op::SetSockOpt { .. } => not_here(self, -libc::EOPNOTSUPP),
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
                    Some(index) => self.cancel_op(index, user_data, slot, Kind::Cancel),
                }
            }
            Op::RecvDontWait { .. }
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
            | Op::UringCmd80 { .. } => {
                not_here(self, -libc::EINVAL);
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
            if self.ops[index as usize].live {
                self.cancel_op(index, 0, fd, Kind::Internal);
            }
        }
        // Pass the cancels and any queued `Close` to the kernel even if the
        // deadline has passed: `submit` gave up the `Close`'s descriptor, so
        // nothing else closes it.
        let mut result = self.enter(0, 0);
        while result.is_ok() {
            self.collect(out);
            if self.outstanding() == 0 {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let ns = u64::try_from((deadline - now).as_nanos()).unwrap_or(u64::MAX - 1);
            result = self.enter(1, ns.max(1));
        }
        self.collect(out);
        result.map(|()| self.outstanding())
    }
}

/// The completion-backend contract suite on [`RingkernBackend`] over
/// loopback TCP inside one Ringkern guest, for a guest application to run
/// through `ringline::__contract::ringkern_tests`.
#[cfg(all(
    target_os = "hermit",
    feature = "ringkern-backend",
    feature = "contract-suite"
))]
pub(crate) mod contract_harness {
    use std::io::{self, Write};
    use std::mem::ManuallyDrop;
    use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::time::{Duration, Instant};

    use super::{Kernel, RingkernBackend, RingkernFd};
    use crate::backend::completion_backend::contract::{
        self, DATAGRAM_TESTS, Harness, PeerState, fill_send_buffer,
    };
    use crate::backend::completion_backend::{Completion, CompletionBackend, FdKind, Limits, Op};

    /// How long a peer write, FIN or reset waits before the harness fails.
    const DEADLINE: Duration = Duration::from_secs(10);

    /// The contract functions this harness runs: every one except
    /// [`DATAGRAM_TESTS`], since [`RingkernBackend::register`] refuses
    /// datagram sockets.
    pub(crate) fn tests() -> Vec<(&'static str, fn())> {
        contract::all::<Ring2Harness>()
            .into_iter()
            .filter(|(name, _)| !DATAGRAM_TESTS.contains(name))
            .collect()
    }

    /// Each test's harness: a loopback listener that every stream's peer
    /// connects to or is accepted from, and a ring of its own for the
    /// peers' FINs and resets. The kernel uses its loopback device when it
    /// is built without a NIC driver.
    ///
    /// Each peer's socket is registered with the harness's ring, which owns
    /// the descriptor. A peer sends its FIN with `shutdown(2)` and writes
    /// with `write(2)`, through a [`TcpStream`] on the same descriptor that
    /// does not close it. Ringkern has no `SO_LINGER`, so a peer resets with
    /// ring2's `CLOSE` with a reset. Its `read(2)` returns 0 on a socket
    /// closed by a reset, which it cannot tell from the end of the stream,
    /// so a peer reads with ring2's `RECV`, which reports `-ECONNRESET` and
    /// the end of the stream.
    pub(crate) struct Ring2Harness {
        listener: TcpListener,
        addr: SocketAddr,
        peers: RingkernBackend<Kernel>,
        /// The peers' receive state, by [`Peer::slot`]. A `RECV` writes into
        /// a slot's buffer, so the slots outlive the ring's operations
        /// (`Drop` drains the ring).
        slots: Vec<PeerSlot>,
        /// Completions from `peers` not yet claimed.
        done: Vec<Completion>,
        next_user_data: u64,
    }

    /// The far end of a registered socket.
    pub(crate) struct Peer {
        /// Writes on the descriptor `fd` names; `None` once the peer has
        /// reset the connection, which closes the descriptor.
        stream: Option<ManuallyDrop<TcpStream>>,
        fd: RingkernFd,
        slot: usize,
    }

    /// One peer's receive: the buffer of its `RECV`, the `RECV`'s
    /// `user_data` while it is in flight, and what the peer saw after the
    /// last byte once the stream has ended.
    struct PeerSlot {
        buf: Box<[u8]>,
        recv: Option<u64>,
        end: Option<PeerState>,
    }

    /// Bytes per peer `RECV`.
    const PEER_RECV: usize = 64 * 1024;

    /// The next loopback port a harness uses. Ringkern's ephemeral ports are
    /// 49153 to 65535; the harness picks its ports below that range, which
    /// also gives `refusing` a port nothing listens on. The tests run one
    /// at a time in one guest, so nothing else takes them.
    fn next_port() -> u16 {
        static NEXT: AtomicU16 = AtomicU16::new(20000);
        let port = NEXT.fetch_add(1, Ordering::Relaxed);
        assert!(port < 49152, "the harness ran out of loopback ports");
        port
    }

    fn limits() -> Limits {
        Limits {
            max_fds: 64,
            max_in_flight: 64,
            max_file_ops: 0,
        }
    }

    impl Default for Ring2Harness {
        fn default() -> Self {
            let addr = SocketAddr::from(([127, 0, 0, 1], next_port()));
            Ring2Harness {
                listener: TcpListener::bind(addr).expect("bind a loopback listener"),
                addr,
                peers: RingkernBackend::<Kernel>::setup(&limits()).expect("ring2 setup"),
                slots: Vec::new(),
                done: Vec::new(),
                next_user_data: 0,
            }
        }
    }

    impl Drop for Ring2Harness {
        /// Cancel the peers' `RECV`s and wait for them, so that no operation
        /// writes into a slot's buffer after it is freed.
        fn drop(&mut self) {
            let left = self
                .peers
                .drain(&mut self.done, Instant::now() + DEADLINE)
                .unwrap_or(usize::MAX);
            if left != 0 {
                // A buffer an operation may still write into must not be
                // freed.
                std::mem::forget(std::mem::take(&mut self.slots));
            }
        }
    }

    fn sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, u32) {
        // SAFETY: plain data.
        let mut s: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let len = crate::backend::socket_addr_to_sockaddr(addr, &mut s);
        (s, len)
    }

    /// A new IPv4 stream socket that is neither bound nor connected.
    fn tcp_socket() -> OwnedFd {
        // SAFETY: a new socket, owned by the returned `OwnedFd`.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        assert!(fd >= 0, "socket: {}", io::Error::last_os_error());
        // SAFETY: `fd` is the new socket and nothing else owns it.
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    impl Ring2Harness {
        /// `s` as a peer: non-blocking, registered with the peers' ring.
        fn peer(&mut self, s: TcpStream) -> Peer {
            s.set_nonblocking(true).unwrap();
            // SAFETY: the stream is never dropped, so it does not close the
            // descriptor the ring owns, and it is not used after the
            // descriptor is closed: by the peer's `Close` (`peer_reset`
            // takes the stream first), or when the harness drops `peers`,
            // which no `Peer` outlives (`contract::all` keeps the harness
            // alive until the contract function returns).
            let stream = ManuallyDrop::new(unsafe { TcpStream::from_raw_fd(s.as_raw_fd()) });
            let fd = self.peers.register(s.into(), FdKind::Stream).unwrap();
            self.slots.push(PeerSlot {
                buf: vec![0; PEER_RECV].into_boxed_slice(),
                recv: None,
                end: None,
            });
            Peer {
                stream: Some(stream),
                fd,
                slot: self.slots.len() - 1,
            }
        }

        fn user_data(&mut self) -> u64 {
            self.next_user_data += 1;
            self.next_user_data
        }

        /// The final result of the peers' operation `user_data`, if it has
        /// completed; removes it from `done`.
        fn take(&mut self, user_data: u64) -> Option<i32> {
            let i = self.done.iter().position(|c| c.user_data == user_data)?;
            Some(self.done.swap_remove(i).result)
        }

        /// A connected pair on the listener: the accepted end, and the
        /// connecting end as the peer.
        fn pair(&mut self) -> (TcpStream, Peer) {
            let peer = TcpStream::connect(self.addr).expect("connect");
            let (mine, _) = self.listener.accept().expect("accept");
            (mine, self.peer(peer))
        }

        /// Run `op`, which names no memory, on the peers' ring and return
        /// its result.
        fn peer_op(&mut self, op: Op<RingkernFd>) -> i32 {
            let user_data = self.user_data();
            // SAFETY: `op` names no memory.
            unsafe { self.peers.submit(op, user_data).unwrap() };
            let end = Instant::now() + DEADLINE;
            loop {
                if let Some(r) = self.take(user_data) {
                    return r;
                }
                assert!(Instant::now() < end, "the peer's {op:?} did not complete");
                self.peers
                    .wait(&mut self.done, Some(Duration::from_millis(10)))
                    .unwrap();
            }
        }
    }

    fn stream_of(p: &mut Peer) -> &mut TcpStream {
        p.stream.as_mut().expect("the peer has been reset")
    }

    impl Harness for Ring2Harness {
        type B = RingkernBackend<Kernel>;
        type Peer = Peer;

        fn limits(&self) -> Limits {
            limits()
        }

        fn setup(&mut self) -> Self::B {
            RingkernBackend::<Kernel>::setup(&self.limits()).expect("ring2 setup")
        }

        fn stream(&mut self, b: &mut Self::B) -> (RingkernFd, Peer) {
            let (mine, peer) = self.pair();
            let fd = b.register(mine.into(), FdKind::Stream).unwrap();
            (fd, peer)
        }

        fn unconnected(&mut self, b: &mut Self::B) -> (RingkernFd, libc::sockaddr_storage, u32) {
            let fd = b.register(tcp_socket(), FdKind::Stream).unwrap();
            let (addr, len) = sockaddr(self.addr);
            (fd, addr, len)
        }

        fn accept(&mut self, _b: &mut Self::B, _fd: RingkernFd) -> Peer {
            let (s, _) = self.listener.accept().expect("accept");
            self.peer(s)
        }

        /// A loopback port nothing has listened on. Ringkern answers a SYN
        /// to it with a reset.
        fn refusing(&mut self, b: &mut Self::B) -> (RingkernFd, libc::sockaddr_storage, u32) {
            let port = next_port();
            let fd = b.register(tcp_socket(), FdKind::Stream).unwrap();
            let (addr, len) = sockaddr(SocketAddr::from(([127, 0, 0, 1], port)));
            (fd, addr, len)
        }

        fn datagram(&mut self, _b: &mut Self::B) -> (RingkernFd, Peer, SocketAddr) {
            unimplemented!("RingkernBackend refuses datagram sockets")
        }

        fn peer_write(&mut self, _b: &mut Self::B, p: &mut Peer, data: &[u8]) {
            let s = stream_of(p);
            let end = Instant::now() + DEADLINE;
            let mut off = 0;
            while off < data.len() {
                match s.write(&data[off..]) {
                    Ok(0) => panic!("the peer's write returned 0"),
                    Ok(n) => off += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < end, "the peer could not write");
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(e) => panic!("peer write: {e}"),
                }
            }
        }

        fn peer_close(&mut self, _b: &mut Self::B, p: &mut Peer) {
            stream_of(p)
                .shutdown(Shutdown::Write)
                .expect("the peer's shutdown(SHUT_WR)");
        }

        fn peer_reset(&mut self, _b: &mut Self::B, p: &mut Peer) {
            p.stream.take().expect("the peer has been reset");
            let r = self.peer_op(Op::Close {
                fd: p.fd,
                reset: true,
            });
            assert_eq!(r, 0, "the peer's CLOSE with a reset");
            // The `CLOSE` completed the peer's `RECV`, if one was in flight,
            // with `-ECANCELED`.
            let slot = &mut self.slots[p.slot];
            let recv = slot.recv.take();
            slot.end = Some(PeerState::Reset);
            if let Some(user_data) = recv {
                self.take(user_data);
            }
        }

        /// Keeps a `RECV` in flight on the peer's socket and moves out what
        /// each one returns. The `RECV` stays armed after this returns, so
        /// the peer goes on reading up to `PEER_RECV` bytes until the next
        /// call.
        fn peer_read(&mut self, _b: &mut Self::B, p: &mut Peer, out: &mut Vec<u8>) -> PeerState {
            loop {
                if let Some(end) = self.slots[p.slot].end {
                    return end;
                }
                let user_data = match self.slots[p.slot].recv {
                    Some(u) => u,
                    None => {
                        let user_data = self.user_data();
                        let slot = &mut self.slots[p.slot];
                        // SAFETY: the slot's buffer outlives the operation:
                        // slots are freed only after `Drop` drains the ring.
                        unsafe {
                            self.peers
                                .submit(
                                    Op::Recv {
                                        fd: p.fd,
                                        buf: slot.buf.as_mut_ptr(),
                                        len: PEER_RECV as u32,
                                    },
                                    user_data,
                                )
                                .unwrap();
                        }
                        slot.recv = Some(user_data);
                        user_data
                    }
                };
                self.peers.poll(&mut self.done).unwrap();
                let Some(r) = self.take(user_data) else {
                    return PeerState::Open;
                };
                let slot = &mut self.slots[p.slot];
                slot.recv = None;
                match r {
                    0 => slot.end = Some(PeerState::Eof),
                    r if r == -libc::ECONNRESET => slot.end = Some(PeerState::Reset),
                    r if r > 0 => out.extend_from_slice(&slot.buf[..r as usize]),
                    r => panic!("the peer's RECV: {}", io::Error::from_raw_os_error(-r)),
                }
            }
        }

        fn peer_send_datagram(&mut self, _b: &mut Self::B, _p: &mut Peer, _data: &[u8]) {
            unimplemented!("RingkernBackend refuses datagram sockets")
        }

        fn peer_recv_datagram(&mut self, _b: &mut Self::B, _p: &mut Peer) -> Option<Vec<u8>> {
            unimplemented!("RingkernBackend refuses datagram sockets")
        }

        /// Ringkern sizes each TCP socket's send and receive buffers at
        /// `max(64 KiB, 4 * MTU)`, and its loopback device's MTU is 65,535,
        /// so the send buffer and the peer's receive buffer hold 524,280
        /// bytes together.
        fn unsendable_len(&self) -> usize {
            1 << 20
        }

        fn full_stream(&mut self, b: &mut Self::B) -> (RingkernFd, Peer) {
            let (mine, peer) = self.pair();
            mine.set_nonblocking(true).unwrap();
            fill_send_buffer(mine.as_raw_fd());
            let fd = b.register(mine.into(), FdKind::Stream).unwrap();
            (fd, peer)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::os::unix::net::UnixStream;

    use super::*;
    use crate::sys::{RING2_F_EOF, RING2_F_MORE};

    /// The scripted ring's state, per test thread.
    #[derive(Default)]
    struct FakeState {
        /// Every submission the backend passed to an enter, in order.
        submitted: Vec<Ring2Sqe>,
        /// Ring user_data of the submissions without a final completion.
        pending: Vec<u64>,
        /// Completions the next enters move out, in order.
        script: VecDeque<Ring2Cqe>,
        /// Answer each `CANCEL` as ring2 does for a socket operation: the
        /// target with `-ECANCELED`, then the `CANCEL` with 0.
        auto_cancel: bool,
        /// Complete each `CLOSE` with 0 in the enter that submits it, as
        /// ring2 does for a socket.
        auto_close: bool,
        /// What `takes` answers.
        takes: bool,
        /// `(min_complete, timeout_ns, nsqes)` of each enter.
        enters: Vec<(u32, u64, usize)>,
        /// Each wake's descriptor, with its `(st_dev, st_ino)` if it was
        /// open at the call.
        wakes: Vec<(RawFd, Option<(u64, u64)>)>,
        /// `(addr, len)` of each region registered.
        registered: Vec<(usize, usize)>,
    }

    thread_local! {
        static FAKE: RefCell<FakeState> = RefCell::new(FakeState::default());
    }

    fn fake<R>(f: impl FnOnce(&mut FakeState) -> R) -> R {
        FAKE.with(|s| f(&mut s.borrow_mut()))
    }

    fn identity(fd: RawFd) -> Option<(u64, u64)> {
        // SAFETY: plain data, filled by `fstat`.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `st` outlives the call.
        (unsafe { libc::fstat(fd, &mut st) } == 0).then_some((st.st_dev as u64, st.st_ino as u64))
    }

    /// A ring2 ring scripted by the test.
    struct Fake;

    impl Ring2Sys for Fake {
        fn setup(_max_ops: u32) -> io::Result<OwnedFd> {
            let (a, b) = UnixStream::pair()?;
            drop(b);
            Ok(a.into())
        }

        unsafe fn enter(
            _fd: RawFd,
            sqes: &[Ring2Sqe],
            cqes: &mut [Ring2Cqe],
            min_complete: u32,
            timeout_ns: u64,
        ) -> io::Result<usize> {
            fake(|s| {
                s.enters.push((min_complete, timeout_ns, sqes.len()));
                for sqe in sqes {
                    s.submitted.push(*sqe);
                    if sqe.opcode == RING2_OP_CLOSE {
                        // SAFETY: the backend passed ownership with the
                        // submission, as to the kernel.
                        unsafe { libc::close(sqe.fd) };
                    }
                    if sqe.opcode == RING2_OP_CANCEL && s.auto_cancel {
                        let cqe = |user_data, result| Ring2Cqe {
                            user_data,
                            result,
                            flags: 0,
                        };
                        if let Some(i) = s.pending.iter().position(|&p| p == sqe.arg) {
                            s.pending.remove(i);
                            s.script.push_back(cqe(sqe.arg, -libc::ECANCELED));
                            s.script.push_back(cqe(sqe.user_data, 0));
                        } else {
                            s.script.push_back(cqe(sqe.user_data, -libc::ENOENT));
                        }
                        continue;
                    }
                    s.pending.push(sqe.user_data);
                    if sqe.opcode == RING2_OP_CLOSE && s.auto_close {
                        s.script.push_back(Ring2Cqe {
                            user_data: sqe.user_data,
                            result: 0,
                            flags: 0,
                        });
                    }
                }
                let n = cqes.len().min(s.script.len());
                for slot in cqes.iter_mut().take(n) {
                    let cqe = s.script.pop_front().unwrap();
                    if cqe.flags & RING2_F_PROGRESS == 0 {
                        s.pending.retain(|&p| p != cqe.user_data);
                    }
                    *slot = cqe;
                }
                Ok(n)
            })
        }

        fn wake(fd: RawFd) {
            let id = identity(fd);
            fake(|s| s.wakes.push((fd, id)));
        }

        unsafe fn register(_fd: RawFd, addr: *mut u8, len: usize) -> io::Result<u16> {
            fake(|s| {
                s.registered.push((addr as usize, len));
                Ok(s.registered.len() as u16)
            })
        }

        fn takes(_fd: RawFd) -> bool {
            fake(|s| s.takes)
        }
    }

    type B = RingkernBackend<Fake>;

    fn limits(max_in_flight: usize) -> Limits {
        Limits {
            max_fds: 16,
            max_in_flight,
            max_file_ops: 4,
        }
    }

    fn stream(b: &mut B) -> RingkernFd {
        let (a, _) = UnixStream::pair().unwrap();
        b.register(a.into(), FdKind::Stream).unwrap()
    }

    fn block_file(b: &mut B) -> RingkernFd {
        fake(|s| s.takes = true);
        let (a, _) = UnixStream::pair().unwrap();
        let fd = b.register(a.into(), FdKind::File).unwrap();
        assert!(b.file_ops(fd));
        fd
    }

    /// The ring user_data of the last submission with `opcode`.
    fn ring_ud(opcode: u8) -> u64 {
        fake(|s| {
            s.submitted
                .iter()
                .rev()
                .find(|q| q.opcode == opcode)
                .expect("submitted")
                .user_data
        })
    }

    fn last_sqe(opcode: u8) -> Ring2Sqe {
        fake(|s| {
            *s.submitted
                .iter()
                .rev()
                .find(|q| q.opcode == opcode)
                .expect("submitted")
        })
    }

    fn script(user_data: u64, result: i32, flags: u32) {
        fake(|s| {
            s.script.push_back(Ring2Cqe {
                user_data,
                result,
                flags,
            })
        });
    }

    fn poll(b: &mut B) -> Vec<Completion> {
        let mut out = Vec::new();
        b.poll(&mut out).unwrap();
        out
    }

    fn c(user_data: u64, result: i32) -> Completion {
        Completion {
            user_data,
            result,
            flags: 0,
        }
    }

    fn finish(mut b: B) {
        fake(|s| s.auto_cancel = true);
        let mut out = Vec::new();
        let left = b
            .drain(&mut out, Instant::now() + Duration::from_secs(1))
            .unwrap();
        assert_eq!(left, 0, "nothing outstanding after drain");
    }

    /// ring2 answers `-EALREADY` to a `CANCEL` of an NVMe operation already
    /// in the device, which then completes with its own result. The
    /// contract's `Cancel` completes with 0 for a target in flight, and the
    /// target keeps its result.
    #[test]
    fn cancel_of_an_nvme_operation_in_the_device_completes_with_0() {
        let mut buf = [0u8; 4096];
        let mut b = B::setup(&limits(16)).unwrap();
        let file = block_file(&mut b);
        let read = Op::Read {
            fd: file,
            offset: 0,
            buf: buf.as_mut_ptr(),
            len: 4096,
            region: RegionId::UNREGISTERED,
        };
        // SAFETY: `buf` outlives the backend.
        unsafe { b.submit(read, 7).unwrap() };
        assert!(poll(&mut b).is_empty());
        let target = ring_ud(RING2_OP_READ);
        // SAFETY: names no memory.
        unsafe {
            b.submit(
                Op::Cancel {
                    fd: file,
                    target: 7,
                },
                8,
            )
            .unwrap()
        };
        assert!(poll(&mut b).is_empty());
        assert_eq!(
            last_sqe(RING2_OP_CANCEL).arg,
            target,
            "the CANCEL names the read"
        );
        script(ring_ud(RING2_OP_CANCEL), -libc::EALREADY, 0);
        script(target, 4096, 0);
        assert_eq!(poll(&mut b), vec![c(8, 0), c(7, 4096)]);

        // A target that is not in flight: `-ENOENT`, with nothing submitted.
        let before = fake(|s| s.submitted.len());
        // SAFETY: names no memory.
        unsafe {
            b.submit(
                Op::Cancel {
                    fd: file,
                    target: 7,
                },
                9,
            )
            .unwrap()
        };
        assert_eq!(poll(&mut b), vec![c(9, -libc::ENOENT)]);
        assert_eq!(fake(|s| s.submitted.len()), before);
        finish(b);
    }

    /// ring2's `POLL` reports a reset only as `POLLERR`. A `Writable`
    /// completes with `-ECONNRESET` for it, even beside `POLLOUT`, with
    /// `-EPIPE` for `POLLHUP` alone, and with 0 for `POLLOUT`.
    #[test]
    fn writable_reports_pollerr_as_a_reset() {
        let mut b = B::setup(&limits(16)).unwrap();
        let fd = stream(&mut b);
        let all = RING2_POLLIN | RING2_POLLOUT | RING2_POLLRDHUP | RING2_POLLHUP;
        for (events, want) in [
            (RING2_POLLOUT, 0),
            (all | RING2_POLLERR, -libc::ECONNRESET),
            (RING2_POLLERR | RING2_POLLHUP, -libc::ECONNRESET),
            (all, -libc::EPIPE),
        ] {
            // SAFETY: names no memory.
            unsafe { b.submit(Op::Writable { fd }, 1).unwrap() };
            assert!(poll(&mut b).is_empty());
            let sqe = last_sqe(RING2_OP_POLL);
            assert_eq!(sqe.arg, u64::from(RING2_POLLOUT));
            script(sqe.user_data, events as i32, 0);
            assert_eq!(poll(&mut b), vec![c(1, want)], "events {events:#x}");
        }
        // An error result passes through.
        // SAFETY: names no memory.
        unsafe { b.submit(Op::Writable { fd }, 2).unwrap() };
        poll(&mut b);
        script(ring_ud(RING2_OP_POLL), -libc::ECANCELED, 0);
        assert_eq!(poll(&mut b), vec![c(2, -libc::ECANCELED)]);
        finish(b);
    }

    /// `ReadClosed` polls for the peer's end alone, so bytes waiting do not
    /// fire it, and completes with 0 for whatever end it reports.
    #[test]
    fn read_closed_polls_for_the_end_and_completes_with_0() {
        let mut b = B::setup(&limits(16)).unwrap();
        assert!(b.caps().contains(Caps::READ_CLOSED));
        let fd = stream(&mut b);
        for events in [
            RING2_POLLIN | RING2_POLLRDHUP,
            RING2_POLLHUP,
            RING2_POLLERR | RING2_POLLHUP,
        ] {
            // SAFETY: names no memory.
            unsafe { b.submit(Op::ReadClosed { fd }, 3).unwrap() };
            poll(&mut b);
            let sqe = last_sqe(RING2_OP_POLL);
            assert_eq!(
                sqe.arg,
                u64::from(RING2_POLLRDHUP | RING2_POLLHUP | RING2_POLLERR)
            );
            script(sqe.user_data, events as i32, 0);
            assert_eq!(poll(&mut b), vec![c(3, 0)], "events {events:#x}");
        }
        finish(b);
    }

    /// A `Hangup` completes with 1 for bytes alone and with 0 once the peer
    /// has finished or reset its side, which Ringkern reports with
    /// `POLLIN` set.
    #[test]
    fn hangup_maps_poll_events() {
        let mut b = B::setup(&limits(16)).unwrap();
        let fd = stream(&mut b);
        for (events, want) in [
            (RING2_POLLIN, 1),
            (RING2_POLLIN | RING2_POLLRDHUP, 0),
            (
                RING2_POLLIN | RING2_POLLOUT | RING2_POLLRDHUP | RING2_POLLHUP | RING2_POLLERR,
                0,
            ),
        ] {
            // SAFETY: names no memory.
            unsafe { b.submit(Op::Hangup { fd }, 3).unwrap() };
            poll(&mut b);
            let sqe = last_sqe(RING2_OP_POLL);
            assert_eq!(sqe.arg, u64::from(RING2_POLLIN | RING2_POLLRDHUP));
            script(sqe.user_data, events as i32, 0);
            assert_eq!(poll(&mut b), vec![c(3, want)], "events {events:#x}");
        }
        finish(b);
    }

    /// ring2's `CLOSE` of an NVMe descriptor cancels nothing: its
    /// operations complete with their own results. The backend keeps them
    /// and posts the `Close` after the last, even when the ring's `CLOSE`
    /// completion arrives first.
    #[test]
    fn a_file_close_keeps_its_operations_results_and_completes_last() {
        let buf = [7u8; 4096];
        let mut b = B::setup(&limits(16)).unwrap();
        let file = block_file(&mut b);
        let write = Op::Write {
            fd: file,
            offset: 4096,
            buf: buf.as_ptr(),
            len: 4096,
            region: RegionId::UNREGISTERED,
        };
        // SAFETY: `buf` outlives the backend.
        unsafe { b.submit(write, 1).unwrap() };
        // SAFETY: names no memory.
        unsafe {
            b.submit(
                Op::Close {
                    fd: file,
                    reset: false,
                },
                2,
            )
            .unwrap()
        };
        assert!(poll(&mut b).is_empty());
        let w = last_sqe(RING2_OP_WRITE);
        assert_eq!((w.arg, w.len, w.region), (4096, 4096, 0));
        script(ring_ud(RING2_OP_CLOSE), 0, 0);
        assert!(poll(&mut b).is_empty(), "the Close waits for the write");
        script(w.user_data, 4096, 0);
        assert_eq!(poll(&mut b), vec![c(1, 4096), c(2, 0)]);
        assert!(!b.file_ops(file), "the descriptor is gone");
        finish(b);
    }

    /// A stream's `Close` passes ring2's `-ECANCELED` completions of its
    /// other operations through, before its own; a reset sets the flag.
    #[test]
    fn a_stream_close_completes_after_its_cancelled_operations() {
        let mut buf = [0u8; 64];
        let mut b = B::setup(&limits(16)).unwrap();
        let fd = stream(&mut b);
        let recv = Op::Recv {
            fd,
            buf: buf.as_mut_ptr(),
            len: 64,
        };
        // SAFETY: `buf` outlives the backend.
        unsafe { b.submit(recv, 1).unwrap() };
        // SAFETY: names no memory.
        unsafe { b.submit(Op::Close { fd, reset: true }, 2).unwrap() };
        poll(&mut b);
        assert_eq!(last_sqe(RING2_OP_CLOSE).flags, RING2_CLOSE_RESET);
        script(ring_ud(RING2_OP_RECV), -libc::ECANCELED, 0);
        script(ring_ud(RING2_OP_CLOSE), 0, 0);
        assert_eq!(poll(&mut b), vec![c(1, -libc::ECANCELED), c(2, 0)]);
        // The descriptor is gone: an operation on it fails at once.
        // SAFETY: `buf` outlives the backend.
        unsafe { b.submit(recv, 3).unwrap() };
        assert_eq!(poll(&mut b), vec![c(3, -libc::EBADF)]);
        finish(b);
    }

    /// Progress completions pass through with their flags and leave the
    /// send in flight; the final one keeps `F_WAITED`.
    #[test]
    fn send_progress_passes_through() {
        let buf = [1u8; 100];
        let mut b = B::setup(&limits(16)).unwrap();
        let fd = stream(&mut b);
        let send = Op::Send {
            fd,
            buf: buf.as_ptr(),
            len: 100,
        };
        // SAFETY: `buf` outlives the backend.
        unsafe { b.submit(send, 5).unwrap() };
        poll(&mut b);
        let ud = ring_ud(RING2_OP_SEND);
        script(ud, 0, RING2_F_PROGRESS | F_WAITED);
        script(ud, 60, RING2_F_PROGRESS | F_WAITED);
        script(ud, 100, F_WAITED);
        let progress = |result| Completion {
            user_data: 5,
            result,
            flags: F_PROGRESS | F_WAITED,
        };
        assert_eq!(
            poll(&mut b),
            vec![
                progress(0),
                progress(60),
                Completion {
                    user_data: 5,
                    result: 100,
                    flags: F_WAITED
                }
            ]
        );
        finish(b);
    }

    /// ring2 fails an operation beyond `max_ops` in flight with `-EBUSY`,
    /// which contract 1 does not allow: the backend holds it until a
    /// completion frees a slot.
    #[test]
    fn submissions_beyond_max_ops_wait_in_the_backend() {
        let mut bufs = [[0u8; 8]; 3];
        let mut b = B::setup(&limits(2)).unwrap();
        let fds: Vec<_> = (0..3).map(|_| stream(&mut b)).collect();
        for (i, (fd, buf)) in fds.iter().zip(bufs.iter_mut()).enumerate() {
            let recv = Op::Recv {
                fd: *fd,
                buf: buf.as_mut_ptr(),
                len: 8,
            };
            // SAFETY: `bufs` outlives the backend.
            unsafe { b.submit(recv, i as u64).unwrap() };
        }
        poll(&mut b);
        assert_eq!(fake(|s| s.submitted.len()), 2, "two in the kernel");
        let first = fake(|s| s.submitted[0].user_data);
        script(first, 8, 0);
        assert_eq!(poll(&mut b), vec![c(0, 8)]);
        assert_eq!(fake(|s| s.submitted.len()), 3, "the third went in");
        finish(b);
    }

    /// A `Close` waits in the backend's queue behind the operations
    /// submitted before it, as they do behind each other: in the ring ahead
    /// of a queued operation on its descriptor, it would remove the
    /// descriptor first and fail that operation with `-EBADF`.
    #[test]
    fn a_close_waits_in_the_queue_behind_earlier_operations() {
        let mut bufs = [[0u8; 8]; 2];
        let mut b = B::setup(&limits(1)).unwrap();
        let a = stream(&mut b);
        let s = stream(&mut b);
        for (i, (fd, buf)) in [a, s].iter().zip(bufs.iter_mut()).enumerate() {
            let recv = Op::Recv {
                fd: *fd,
                buf: buf.as_mut_ptr(),
                len: 8,
            };
            // SAFETY: `bufs` outlives the backend.
            unsafe { b.submit(recv, i as u64 + 1).unwrap() };
        }
        // SAFETY: names no memory.
        unsafe {
            b.submit(
                Op::Close {
                    fd: s,
                    reset: false,
                },
                3,
            )
            .unwrap()
        };
        let opcodes = || fake(|s| s.submitted.iter().map(|q| q.opcode).collect::<Vec<_>>());
        poll(&mut b);
        assert_eq!(opcodes(), vec![RING2_OP_RECV]);
        script(fake(|s| s.submitted[0].user_data), 8, 0);
        assert_eq!(poll(&mut b), vec![c(1, 8)]);
        assert_eq!(opcodes(), vec![RING2_OP_RECV, RING2_OP_RECV]);
        script(fake(|s| s.submitted[1].user_data), 8, 0);
        assert_eq!(poll(&mut b), vec![c(2, 8)]);
        assert_eq!(
            opcodes(),
            vec![RING2_OP_RECV, RING2_OP_RECV, RING2_OP_CLOSE]
        );
        script(ring_ud(RING2_OP_CLOSE), 0, 0);
        assert_eq!(poll(&mut b), vec![c(3, 0)]);
        finish(b);
    }

    /// A `Recv`'s final completion keeps ring2's `F_MORE` and `F_EOF`
    /// (`Caps::RECV_HINTS`).
    #[test]
    fn recv_hints_pass_through() {
        let mut buf = [0u8; 8];
        let mut b = B::setup(&limits(4)).unwrap();
        let fd = stream(&mut b);
        let recv = Op::Recv {
            fd,
            buf: buf.as_mut_ptr(),
            len: 8,
        };
        // SAFETY: `buf` outlives the backend.
        unsafe { b.submit(recv, 7).unwrap() };
        poll(&mut b);
        script(ring_ud(RING2_OP_RECV), 8, RING2_F_MORE | RING2_F_EOF);
        assert_eq!(
            poll(&mut b),
            vec![Completion {
                user_data: 7,
                result: 8,
                flags: F_MORE | F_EOF
            }]
        );
        finish(b);
    }

    /// The waker holds the ring's descriptor: after the backend has
    /// dropped, a wake still names the ring, open, and the descriptor
    /// closes with the last waker.
    #[test]
    fn a_wake_after_the_backend_drops_reaches_the_open_ring() {
        let b = B::setup(&limits(4)).unwrap();
        let fd = b.ring.0.as_raw_fd();
        let id = identity(fd).expect("ring open");
        let waker = b.waker();
        let other = waker.clone();
        finish(b);
        waker.wake();
        assert_eq!(fake(|s| s.wakes.last().copied()), Some((fd, Some(id))));
        drop(waker);
        assert_eq!(identity(fd), Some(id), "a clone still holds it");
        other.wake();
        drop(other);
        assert_ne!(identity(fd), Some(id), "closed with the last waker");
    }

    /// `wait`'s timeout reaches the enter: `None` is no limit, and with
    /// completions already made in the backend the enter does not wait.
    #[test]
    fn wait_passes_its_timeout() {
        let mut b = B::setup(&limits(4)).unwrap();
        let mut out = Vec::new();
        b.wait(&mut out, None).unwrap();
        b.wait(&mut out, Some(Duration::from_millis(5))).unwrap();
        let fd = stream(&mut b);
        // SAFETY: names no memory.
        unsafe {
            b.submit(
                Op::SockOpt {
                    fd,
                    level: libc::SOL_SOCKET,
                    name: libc::SO_SNDBUF,
                },
                1,
            )
            .unwrap()
        };
        b.wait(&mut out, None).unwrap();
        assert_eq!(out.len(), 1);
        assert!(out[0].result > 0, "SO_SNDBUF {}", out[0].result);
        assert_eq!(
            fake(|s| s.enters.clone()),
            vec![(1, u64::MAX, 0), (1, 5_000_000, 0), (0, 0, 0)]
        );
        finish(b);
    }

    /// `drain` cancels what is in flight and counts what has not completed.
    #[test]
    fn drain_cancels_in_flight_operations() {
        let mut buf = [0u8; 8];
        let mut b = B::setup(&limits(4)).unwrap();
        let fd = stream(&mut b);
        let recv = Op::Recv {
            fd,
            buf: buf.as_mut_ptr(),
            len: 8,
        };
        // SAFETY: `buf` outlives the backend.
        unsafe { b.submit(recv, 1).unwrap() };
        poll(&mut b);
        // Without an answer to the cancel, the receive is outstanding.
        let mut out = Vec::new();
        let left = b
            .drain(&mut out, Instant::now() + Duration::from_millis(20))
            .unwrap();
        assert_eq!(left, 1);
        let cancel = last_sqe(RING2_OP_CANCEL);
        assert_eq!(cancel.arg, ring_ud(RING2_OP_RECV));
        script(cancel.arg, -libc::ECANCELED, 0);
        script(cancel.user_data, 0, 0);
        let left = b
            .drain(&mut out, Instant::now() + Duration::from_secs(1))
            .unwrap();
        assert_eq!(left, 0);
        assert_eq!(out, vec![c(1, -libc::ECANCELED)]);
    }

    /// `drain` passes a queued `Close` to the kernel even when its deadline
    /// has already passed, as it has at worker exit: the backend gave up the
    /// descriptor at `submit`, so nothing else would close it.
    #[test]
    fn drain_past_its_deadline_submits_a_queued_close() {
        let mut b = B::setup(&limits(4)).unwrap();
        let fd = stream(&mut b);
        // SAFETY: names no memory.
        unsafe { b.submit(Op::Close { fd, reset: true }, 1).unwrap() };
        fake(|s| s.auto_close = true);
        let mut out = Vec::new();
        let left = b.drain(&mut out, Instant::now()).unwrap();
        let closes: Vec<_> = fake(|s| s.submitted.iter().map(|q| (q.opcode, q.flags)).collect());
        assert_eq!(closes, vec![(RING2_OP_CLOSE, RING2_CLOSE_RESET)]);
        assert_eq!(left, 0);
        assert_eq!(out, vec![c(1, 0)]);
        assert!(
            fake(|s| s.enters.iter().all(|&(min, ns, _)| (min, ns) == (0, 0))),
            "no enter waits past the deadline"
        );
    }

    /// With more `Close`s queued than the ring has free slots, `drain`
    /// submits them all past its deadline: the cancels and each batch of
    /// `CLOSE`s free the slots for the next.
    #[test]
    fn drain_past_its_deadline_submits_closes_beyond_max_ops() {
        let mut bufs = [[0u8; 8]; 2];
        let mut b = B::setup(&limits(2)).unwrap();
        for (i, buf) in bufs.iter_mut().enumerate() {
            let fd = stream(&mut b);
            let recv = Op::Recv {
                fd,
                buf: buf.as_mut_ptr(),
                len: 8,
            };
            // SAFETY: `bufs` outlives the backend.
            unsafe { b.submit(recv, i as u64).unwrap() };
        }
        poll(&mut b);
        for i in 0..5 {
            let fd = stream(&mut b);
            // SAFETY: names no memory.
            unsafe { b.submit(Op::Close { fd, reset: true }, 10 + i).unwrap() };
        }
        fake(|s| {
            s.auto_cancel = true;
            s.auto_close = true;
        });
        let mut out = Vec::new();
        let left = b.drain(&mut out, Instant::now()).unwrap();
        let closes = fake(|s| {
            s.submitted
                .iter()
                .filter(|q| q.opcode == RING2_OP_CLOSE)
                .count()
        });
        assert_eq!(closes, 5);
        assert_eq!(left, 0);
        assert_eq!(out.len(), 7, "{out:?}");
    }

    /// A registered region is used for a transfer inside it at a 4-byte
    /// aligned address; any other takes the bounce buffer (region 0).
    #[test]
    fn reads_inside_a_registered_region_name_it() {
        let mut arena = vec![0u8; 16384];
        // SAFETY: `arena` outlives the backend.
        let region = unsafe { crate::buffer::fixed::MemoryRegion::new(arena.as_mut_ptr(), 8192) };
        let mut b = B::with_regions(&limits(8), &[region]).unwrap();
        let file = block_file(&mut b);
        let base = arena.as_mut_ptr();
        for (off, len, want) in [(0, 4096, 1), (4096, 4096, 1), (4096, 4097, 0), (2, 512, 0)] {
            let read = Op::Read {
                fd: file,
                offset: 0,
                // SAFETY: inside `arena`.
                buf: unsafe { base.add(off) },
                len,
                region: RegionId(0),
            };
            // SAFETY: `arena` outlives the backend.
            unsafe { b.submit(read, 1).unwrap() };
            poll(&mut b);
            let sqe = last_sqe(RING2_OP_READ);
            assert_eq!(sqe.region, want, "offset {off} len {len}");
            script(sqe.user_data, len as i32, 0);
            poll(&mut b);
        }
        finish(b);
    }

    /// A `Cancel` of a file operation still queued in the backend (the
    /// kernel's slots were full) completes it with `-ECANCELED` and itself
    /// with 0, without a submission; the `CANCEL` of one in the kernel
    /// takes no slot.
    #[test]
    fn a_cancel_of_a_queued_operation_completes_it_in_the_backend() {
        let mut bufs = [[0u8; 512]; 2];
        let mut b = B::setup(&limits(1)).unwrap();
        let file = block_file(&mut b);
        for (i, buf) in bufs.iter_mut().enumerate() {
            let read = Op::Read {
                fd: file,
                offset: 0,
                buf: buf.as_mut_ptr(),
                len: 512,
                region: RegionId::UNREGISTERED,
            };
            // SAFETY: `bufs` outlives the backend.
            unsafe { b.submit(read, 10 + i as u64).unwrap() };
        }
        poll(&mut b);
        assert_eq!(fake(|s| s.submitted.len()), 1, "one slot");
        // SAFETY: names no memory.
        unsafe {
            b.submit(
                Op::Cancel {
                    fd: file,
                    target: 11,
                },
                21,
            )
            .unwrap()
        };
        assert_eq!(poll(&mut b), vec![c(11, -libc::ECANCELED), c(21, 0)]);
        assert_eq!(fake(|s| s.submitted.len()), 1, "nothing submitted");
        // SAFETY: names no memory.
        unsafe {
            b.submit(
                Op::Cancel {
                    fd: file,
                    target: 10,
                },
                20,
            )
            .unwrap()
        };
        poll(&mut b);
        let cancel = last_sqe(RING2_OP_CANCEL);
        assert_eq!(cancel.arg, ring_ud(RING2_OP_READ));
        script(cancel.arg, -libc::ECANCELED, 0);
        script(cancel.user_data, 0, 0);
        assert_eq!(poll(&mut b), vec![c(10, -libc::ECANCELED), c(20, 0)]);
        finish(b);
    }

    /// UDP is not supported: a datagram socket is refused.
    #[test]
    fn a_datagram_socket_is_refused() {
        let mut b = B::setup(&limits(4)).unwrap();
        let (a, _) = UnixStream::pair().unwrap();
        let err = b.register(a.into(), FdKind::Datagram).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        finish(b);
    }
}
