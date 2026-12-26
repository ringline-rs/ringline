//! libc items that differ on Hermit: constants and structs libc's Hermit
//! module lacks, the token pair that replaces pipes, and the file calls the
//! mio backend's disk pool makes, and Ringkern's own calls. On other targets each item is libc's own,
//! or a thin wrapper over it; on Hermit each item's comment states what it
//! does.

use std::io;
use std::os::fd::RawFd;

#[cfg(not(target_os = "hermit"))]
pub(crate) use libc::{AF_UNIX, O_CLOEXEC, O_DSYNC, linger, sockaddr_un};

/// Hermit has no Unix-domain sockets. No Hermit socket reports this family,
/// so a match on it never succeeds, and binding a Unix listener fails at
/// `socket(2)`.
#[cfg(target_os = "hermit")]
pub(crate) const AF_UNIX: libc::c_int = 255;

/// The layout of a BSD `sockaddr_un`, which Hermit's `sockaddr` follows
/// (`ss_len` before the family). Only built for Unix paths, which Hermit
/// refuses before a socket exists.
#[cfg(target_os = "hermit")]
#[repr(C)]
#[allow(non_camel_case_types)]
pub(crate) struct sockaddr_un {
    pub sun_len: u8,
    pub sun_family: libc::sa_family_t,
    pub sun_path: [libc::c_char; 104],
}

/// Hermit's `open` has no `O_DSYNC`, so the flag is dropped there and a
/// write returns without waiting for the storage under the file.
#[cfg(target_os = "hermit")]
pub(crate) const O_DSYNC: libc::c_int = 0;

/// `struct linger` as Linux and the BSDs define it. Hermit's libc has the
/// `SO_LINGER` option but not the struct.
#[cfg(target_os = "hermit")]
#[repr(C)]
#[allow(non_camel_case_types)]
pub(crate) struct linger {
    pub l_onoff: libc::c_int,
    pub l_linger: libc::c_int,
}

/// A non-blocking `(read end, write end)` pair that carries tokens: each
/// [`write_token`] is returned by exactly one [`read_token`].
///
/// On Hermit, which has no pipes, both ends are one semaphore eventfd (the
/// write end a `dup` of it), so each read takes one from the counter.
#[cfg(target_os = "hermit")]
pub(crate) fn token_pair() -> io::Result<(RawFd, RawFd)> {
    let flags = libc::EFD_NONBLOCK | libc::EFD_CLOEXEC | libc::EFD_SEMAPHORE;
    let fd = unsafe { libc::eventfd(0, flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let dup = unsafe { libc::dup(fd) };
    if dup < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok((fd, dup))
}

/// Write one token to the write end of a [`token_pair`] or pipe. Best effort:
/// a full pipe already holds a token for the reader.
pub(crate) fn write_token(fd: RawFd) {
    #[cfg(target_os = "hermit")]
    let token = 1u64.to_ne_bytes();
    #[cfg(not(target_os = "hermit"))]
    let token = [1u8];
    unsafe {
        libc::write(fd, token.as_ptr().cast(), token.len());
    }
}

/// Read one token from a non-blocking [`token_pair`] or pipe. False when
/// there is none, because another reader took it first.
pub(crate) fn read_token(fd: RawFd) -> bool {
    #[cfg(target_os = "hermit")]
    let mut buf = [0u8; 8];
    #[cfg(not(target_os = "hermit"))]
    let mut buf = [0u8; 1];
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    n == buf.len() as isize
}

/// The error a file operation reports on Hermit where the kernel has no
/// equivalent.
#[cfg(target_os = "hermit")]
fn no_file_io() -> io::Error {
    io::Error::from_raw_os_error(libc::ENOSYS)
}

/// Kernel calls that `hermit-abi` exports and libc's Hermit module does not
/// declare. Each returns a negative errno on failure.
#[cfg(target_os = "hermit")]
mod hermit_sys {
    unsafe extern "C" {
        pub(super) fn sys_lseek(fd: i32, offset: isize, whence: i32) -> isize;
        pub(super) fn sys_fsync(fd: i32) -> i32;
    }
}

/// Ringkern's calls, which stock Hermit does not have: a build
/// with the `ringkern` feature needs a Ringkern kernel to link. `sys_pread` and
/// `sys_pwrite` return the count or a negative errno (`ENOSYS` for a file
/// system without them), and neither uses nor moves the file position.
#[cfg(all(target_os = "hermit", feature = "ringkern"))]
mod ringkern_sys {
    unsafe extern "C" {
        pub(super) fn sys_pread(fd: i32, buf: *mut u8, len: usize, offset: isize) -> isize;
        pub(super) fn sys_pwrite(fd: i32, buf: *const u8, len: usize, offset: isize) -> isize;
        pub(super) fn sys_ring_setup(entries: u32) -> i32;
        pub(super) fn sys_ring_enter(
            fd: i32,
            sqes: *const super::RingSqe,
            nsqes: usize,
            cqes: *mut super::RingCqe,
            ncqes: usize,
            min_complete: usize,
        ) -> isize;
        /// Moves the calling thread (`pid` 0) to the lowest core of `mask`
        /// that exists, unless it runs on a core of `mask` already. Returns
        /// 0 once the thread runs there, or a negative errno. Kernels before
        /// Ringkern commit fd8746355ccffff587c078470efcb4e220a1e268 do not
        /// have it.
        #[cfg(target_arch = "x86_64")]
        pub(super) fn sys_sched_setaffinity(pid: i32, cpusetsize: usize, mask: *const u8) -> i32;
    }
}

/// Bytes in a [`core_mask`]: 1024 cores, as in Linux's `cpu_set_t`.
#[cfg(any(
    test,
    all(target_os = "hermit", target_arch = "x86_64", feature = "ringkern")
))]
const CORE_MASK_BYTES: usize = 128;

/// The affinity mask that names only `core`: bit `i` of byte `n` is core
/// `8 * n + i`. A core past the mask is an `InvalidInput` error.
#[cfg(any(
    test,
    all(target_os = "hermit", target_arch = "x86_64", feature = "ringkern")
))]
fn core_mask(core: usize) -> io::Result<[u8; CORE_MASK_BYTES]> {
    let mut mask = [0; CORE_MASK_BYTES];
    let Some(byte) = mask.get_mut(core / 8) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "CPU {core} is beyond the {} CPUs an affinity mask can name",
                8 * CORE_MASK_BYTES
            ),
        ));
    };
    *byte = 1 << (core % 8);
    Ok(mask)
}

/// Moves the calling thread to `core` with Ringkern's
/// `sys_sched_setaffinity`. A core the guest does not have is an
/// `InvalidInput` error.
#[cfg(all(target_os = "hermit", target_arch = "x86_64", feature = "ringkern"))]
pub(crate) fn move_to_core(core: usize) -> io::Result<()> {
    let mask = core_mask(core)?;
    // SAFETY: `mask` is readable for the length passed.
    let ret = unsafe { ringkern_sys::sys_sched_setaffinity(0, mask.len(), mask.as_ptr()) };
    hermit_result(ret as isize).map(|_| ())
}

/// A submission to Ringkern's completion ring, as its `sys_ring_enter`
/// takes it.
#[cfg(all(target_os = "hermit", feature = "ringkern"))]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RingSqe {
    /// [`RING_OP_READ`] or [`RING_OP_WRITE`].
    pub(crate) opcode: u8,
    /// Must be zero.
    pub(crate) reserved: [u8; 3],
    pub(crate) fd: i32,
    /// Byte offset in the file.
    pub(crate) offset: u64,
    /// Address of the buffer, which must stay valid until the completion is
    /// reaped.
    pub(crate) addr: u64,
    pub(crate) len: u64,
    /// Returned in the completion.
    pub(crate) user_data: u64,
}

/// A completion from Ringkern's completion ring.
#[cfg(all(target_os = "hermit", feature = "ringkern"))]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RingCqe {
    /// The submission's `user_data`.
    pub(crate) user_data: u64,
    /// Bytes transferred, or a negative errno.
    pub(crate) result: i64,
}

/// A read of `len` bytes at `offset` into `addr`.
#[cfg(all(target_os = "hermit", feature = "ringkern"))]
pub(crate) const RING_OP_READ: u8 = 1;
/// A write of `len` bytes from `addr` at `offset`.
#[cfg(all(target_os = "hermit", feature = "ringkern"))]
pub(crate) const RING_OP_WRITE: u8 = 2;

/// Ringkern's `sys_ring_setup`: a completion ring holding up to `entries`
/// operations not yet reaped, as a descriptor that polls readable while
/// completions wait.
#[cfg(all(target_os = "hermit", feature = "ringkern"))]
pub(crate) fn ring_setup(entries: u32) -> io::Result<std::os::fd::OwnedFd> {
    let fd = unsafe { ringkern_sys::sys_ring_setup(entries) };
    let fd = hermit_result(fd as isize)? as RawFd;
    // SAFETY: the kernel returned a new descriptor that nothing else owns.
    Ok(unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) })
}

/// Ringkern's `sys_ring_enter`: submits `sqes`, waits until `min_complete`
/// completions wait, and moves up to `cqes.len()` of them into `cqes`.
/// Returns the number moved.
#[cfg(all(target_os = "hermit", feature = "ringkern"))]
pub(crate) fn ring_enter(
    fd: RawFd,
    sqes: &[RingSqe],
    cqes: &mut [RingCqe],
    min_complete: usize,
) -> io::Result<usize> {
    hermit_result(unsafe {
        ringkern_sys::sys_ring_enter(
            fd,
            sqes.as_ptr(),
            sqes.len(),
            cqes.as_mut_ptr(),
            cqes.len(),
            min_complete,
        )
    })
}

/// Ringkern's ring2 calls, ABI version 1 (`RING2_VERSION`): one completion
/// ring for TCP sockets and NVMe. A build with the `ringkern-backend` feature
/// needs a Ringkern kernel built with its `ring2` feature to link. Each
/// returns a negative errno on failure.
#[cfg(all(target_os = "hermit", feature = "ringkern-backend"))]
mod ring2_sys {
    unsafe extern "C" {
        pub(super) fn sys_ring2_setup(args: *const super::Ring2Setup) -> i32;
        pub(super) fn sys_ring2_enter(fd: i32, args: *mut super::Ring2Enter) -> isize;
        pub(super) fn sys_ring2_wake(fd: i32) -> i32;
        pub(super) fn sys_ring2_register(fd: i32, addr: *mut u8, len: usize) -> i32;
    }
}

// The ring2 ABI: opcodes, flags and the four structs, as Ringkern's
// `kernel/src/fd/ring2.rs` defines them. Its module documentation states
// each operation's semantics. Compiled for tests on every target, where
// `RingkernBackend` runs on a scripted ring.

/// ring2 `RECV` (`addr`, `len`).
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_OP_RECV: u8 = 1;
/// ring2 `SEND` (`addr`, `len`).
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_OP_SEND: u8 = 2;
/// ring2 `POLL` (`arg` the events).
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_OP_POLL: u8 = 3;
/// ring2 `SENDV` (`addr` an `iovec` array, `len` its count).
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_OP_SENDV: u8 = 4;
/// ring2 `CONNECT` (`addr` a `sockaddr`, `len` its length).
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_OP_CONNECT: u8 = 5;
/// ring2 `SHUTDOWN_WR`.
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_OP_SHUTDOWN_WR: u8 = 6;
/// ring2 `CLOSE` (`flags` [`RING2_CLOSE_RESET`]).
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_OP_CLOSE: u8 = 7;
/// ring2 `CANCEL` (`arg` the target's `user_data`).
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_OP_CANCEL: u8 = 8;
/// ring2 NVMe `READ` (`arg` the offset, `addr`, `len`, `region`).
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_OP_READ: u8 = 9;
/// ring2 NVMe `WRITE`, as `READ`.
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_OP_WRITE: u8 = 10;
/// ring2 NVMe `FLUSH`.
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_OP_FLUSH: u8 = 11;
/// `CLOSE`'s flag: reset the connection instead of closing it with a FIN.
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_CLOSE_RESET: u8 = 1;
/// `Ring2Setup::version`.
#[cfg(all(target_os = "hermit", feature = "ringkern-backend"))]
pub(crate) const RING2_VERSION: u32 = 1;
/// The largest `max_ops` `sys_ring2_setup` accepts.
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_MAX_OPS: u32 = 0x0004_0000;
/// Completion flag: more bytes are buffered after a `RECV`.
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_F_MORE: u32 = 1 << 0;
/// Completion flag: the peer's FIN has arrived, after a `RECV`.
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_F_EOF: u32 = 1 << 1;
/// Completion flag: the send stopped for room.
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_F_WAITED: u32 = 1 << 3;
/// Completion flag: a progress completion of a `SEND` or `SENDV`.
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_F_PROGRESS: u32 = 1 << 4;
/// Ringkern's poll events (`PollEvent` in its `kernel/src/fd/mod.rs`), which
/// a `POLL` takes in `arg` and completes with.
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_POLLIN: u32 = 0x1;
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_POLLOUT: u32 = 0x4;
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_POLLERR: u32 = 0x8;
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_POLLHUP: u32 = 0x10;
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) const RING2_POLLRDHUP: u32 = 0x2000;

/// A ring2 submission.
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Ring2Sqe {
    pub(crate) opcode: u8,
    /// `CLOSE`'s [`RING2_CLOSE_RESET`]; zero otherwise.
    pub(crate) flags: u8,
    /// A region from `sys_ring2_register` for `READ` and `WRITE`, or 0.
    pub(crate) region: u16,
    pub(crate) fd: i32,
    /// `POLL`'s events, the offset of `READ` and `WRITE`, `CANCEL`'s target
    /// `user_data`; zero otherwise.
    pub(crate) arg: u64,
    pub(crate) addr: u64,
    pub(crate) len: u64,
    pub(crate) user_data: u64,
}

/// A ring2 completion.
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Ring2Cqe {
    pub(crate) user_data: u64,
    /// Bytes, events, or a negative errno.
    pub(crate) result: i32,
    pub(crate) flags: u32,
}

/// `sys_ring2_setup`'s argument.
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Ring2Setup {
    pub(crate) version: u32,
    pub(crate) max_ops: u32,
    pub(crate) flags: u32,
    /// Must be zero.
    pub(crate) reserved: [u32; 5],
}

/// `sys_ring2_enter`'s argument.
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ring2Enter {
    pub(crate) sqes: *const Ring2Sqe,
    pub(crate) cqes: *mut Ring2Cqe,
    pub(crate) nsqes: u32,
    pub(crate) ncqes: u32,
    pub(crate) min_complete: u32,
    /// Must be zero.
    pub(crate) flags: u32,
    /// `u64::MAX` waits without a limit; 0 polls once and does not wait.
    pub(crate) timeout_ns: u64,
    /// Written by the kernel: the slots the enter polled.
    pub(crate) polled: u32,
    /// Must be zero.
    pub(crate) reserved: [u32; 5],
}

// The sizes and field offsets of Ringkern's ring2 ABI, version 1.
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Ring2Sqe>() == 40);
    assert!(offset_of!(Ring2Sqe, region) == 2);
    assert!(offset_of!(Ring2Sqe, fd) == 4);
    assert!(offset_of!(Ring2Sqe, arg) == 8);
    assert!(offset_of!(Ring2Sqe, user_data) == 32);
    assert!(size_of::<Ring2Cqe>() == 16);
    assert!(offset_of!(Ring2Cqe, result) == 8);
    assert!(offset_of!(Ring2Cqe, flags) == 12);
    assert!(size_of::<Ring2Setup>() == 32);
    assert!(size_of::<Ring2Enter>() == 64);
    assert!(offset_of!(Ring2Enter, nsqes) == 16);
    assert!(offset_of!(Ring2Enter, timeout_ns) == 32);
    assert!(offset_of!(Ring2Enter, polled) == 40);
};

/// `sys_ring2_setup`: a ring with `max_ops` operation slots.
#[cfg(all(target_os = "hermit", feature = "ringkern-backend"))]
pub(crate) fn ring2_setup(max_ops: u32) -> io::Result<std::os::fd::OwnedFd> {
    let args = Ring2Setup {
        version: RING2_VERSION,
        max_ops,
        ..Default::default()
    };
    // SAFETY: `args` outlives the call.
    let fd = unsafe { ring2_sys::sys_ring2_setup(&args) };
    let fd = hermit_result(fd as isize)? as RawFd;
    // SAFETY: the kernel returned a new descriptor that nothing else owns.
    Ok(unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) })
}

/// `sys_ring2_enter`: submits `sqes`, waits until `min_complete` completions
/// wait, a wake, or `timeout_ns`, and moves up to `cqes.len()` completions
/// into `cqes`. Returns the number moved.
///
/// # Safety
///
/// Every buffer an entry of `sqes` names stays valid until its operation's
/// final completion has been moved out or the ring is closed.
#[cfg(all(target_os = "hermit", feature = "ringkern-backend"))]
pub(crate) unsafe fn ring2_enter(
    fd: RawFd,
    sqes: &[Ring2Sqe],
    cqes: &mut [Ring2Cqe],
    min_complete: u32,
    timeout_ns: u64,
) -> io::Result<usize> {
    let mut args = Ring2Enter {
        sqes: sqes.as_ptr(),
        cqes: cqes.as_mut_ptr(),
        nsqes: sqes.len() as u32,
        ncqes: cqes.len() as u32,
        min_complete,
        flags: 0,
        timeout_ns,
        polled: 0,
        reserved: [0; 5],
    };
    // SAFETY: `args` and the arrays it names outlive the call; the caller
    // keeps the operations' buffers valid.
    hermit_result(unsafe { ring2_sys::sys_ring2_enter(fd, &mut args) })
}

/// `sys_ring2_wake`: ends the current or next enter's wait. Callable from
/// any thread. An error (a descriptor that is not a ring) is ignored.
#[cfg(all(target_os = "hermit", feature = "ringkern-backend"))]
pub(crate) fn ring2_wake(fd: RawFd) {
    // SAFETY: plain call with an integer argument.
    unsafe { ring2_sys::sys_ring2_wake(fd) };
}

/// `sys_ring2_register`: registers `len` bytes at `addr` for NVMe
/// operations and returns the region id.
///
/// # Safety
///
/// Ringkern's rule: the memory stays mapped, and is not freed or reused,
/// until the ring is closed. The kernel records the region's physical page
/// addresses at registration and uses them only for `READ` and `WRITE`
/// operations naming the region (Ringkern's `fd::ring2::register`).
#[cfg(all(target_os = "hermit", feature = "ringkern-backend"))]
pub(crate) unsafe fn ring2_register(fd: RawFd, addr: *mut u8, len: usize) -> io::Result<u16> {
    // SAFETY: the caller's obligation.
    let id = unsafe { ring2_sys::sys_ring2_register(fd, addr, len) };
    hermit_result(id as isize).map(|id| id as u16)
}

/// A Hermit kernel call's return value: the value, or the negative errno it
/// carries as an error.
#[cfg(target_os = "hermit")]
fn hermit_result(ret: isize) -> io::Result<usize> {
    if ret < 0 {
        Err(io::Error::from_raw_os_error(-ret as i32))
    } else {
        Ok(ret as usize)
    }
}

/// Stock Hermit has no `pread` or `pwrite`, and Ringkern has none for some
/// file systems. Each positional call made without them seeks and then
/// reads or writes while holding this lock, so no other positional call
/// moves the file position in between. Every positional call that takes the
/// seek path takes it; a `read`, `write` or `lseek` made outside these
/// functions on the same fd can still move the position.
#[cfg(target_os = "hermit")]
static POSITIONED: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Moves `fd`'s position to `offset`. The caller holds [`POSITIONED`].
#[cfg(target_os = "hermit")]
fn seek_to(fd: RawFd, offset: u64) -> io::Result<()> {
    let offset = isize::try_from(offset).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SEEK_SET is 0 in hermit-abi.
    hermit_result(unsafe { hermit_sys::sys_lseek(fd, offset, 0) }).map(|_| ())
}

/// `fd`'s length. The caller holds [`POSITIONED`], since a seek to the end
/// moves the position.
///
/// The larger of `fstat`'s `st_size` and a seek to the end: a Hermit RAM
/// file created with data from the image reports `st_size` 0 until it
/// grows, and a seek to the end may be unsupported on some file systems.
#[cfg(target_os = "hermit")]
fn file_len(fd: RawFd) -> io::Result<u64> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let stat = hermit_result(unsafe { libc::fstat(fd, &mut st) } as isize)
        .map(|_| u64::try_from(st.st_size).unwrap_or(0));
    // SEEK_END is 2 in hermit-abi.
    let end = hermit_result(unsafe { hermit_sys::sys_lseek(fd, 0, 2) }).map(|n| n as u64);
    match (stat, end) {
        (Ok(a), Ok(b)) => Ok(a.max(b)),
        (Ok(n), Err(_)) | (Err(_), Ok(n)) => Ok(n),
        (Err(e), Err(_)) => Err(e),
    }
}

/// `pread(2)`.
///
/// On Hermit with the `ringkern` feature, Ringkern's `sys_pread`, which
/// neither uses nor moves the file position, without Ringline's
/// process-wide lock. A file whose file system has no `sys_pread` (Ringkern
/// returns `ENOSYS`), or an offset above `isize::MAX`, takes the path below.
///
/// On Hermit otherwise, a seek and a read under a process-wide lock. A read
/// at or past the end returns 0 without seeking to `offset`, since a Hermit
/// RAM file grows when its position is set past its end.
pub(crate) fn pread(fd: RawFd, buf: *mut u8, len: usize, offset: u64) -> io::Result<usize> {
    #[cfg(target_os = "hermit")]
    {
        #[cfg(feature = "ringkern")]
        if let Ok(at) = isize::try_from(offset) {
            match hermit_result(unsafe { ringkern_sys::sys_pread(fd, buf, len, at) }) {
                Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {}
                result => return result,
            }
        }
        let _guard = POSITIONED.lock().unwrap_or_else(|e| e.into_inner());
        if len == 0 || offset >= file_len(fd)? {
            return Ok(0);
        }
        seek_to(fd, offset)?;
        hermit_result(unsafe { libc::read(fd, buf, len) })
    }
    #[cfg(not(target_os = "hermit"))]
    {
        let n = unsafe { libc::pread(fd, buf.cast(), len, offset as libc::off_t) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}

/// `pwrite(2)`.
///
/// On Hermit with the `ringkern` feature, Ringkern's `sys_pwrite`, with the
/// same fallback as [`pread`].
///
/// On Hermit otherwise, a seek and a write under a process-wide lock (see
/// [`pread`]). A zero-length write returns 0 without seeking, so it does not
/// extend the file.
pub(crate) fn pwrite(fd: RawFd, buf: *const u8, len: usize, offset: u64) -> io::Result<usize> {
    #[cfg(target_os = "hermit")]
    {
        #[cfg(feature = "ringkern")]
        if let Ok(at) = isize::try_from(offset) {
            match hermit_result(unsafe { ringkern_sys::sys_pwrite(fd, buf, len, at) }) {
                Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {}
                result => return result,
            }
        }
        if len == 0 {
            return Ok(0);
        }
        let _guard = POSITIONED.lock().unwrap_or_else(|e| e.into_inner());
        seek_to(fd, offset)?;
        hermit_result(unsafe { libc::write(fd, buf, len) })
    }
    #[cfg(not(target_os = "hermit"))]
    {
        let n = unsafe { libc::pwrite(fd, buf.cast(), len, offset as libc::off_t) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}

/// `fsync(2)`.
pub(crate) fn fsync(fd: RawFd) -> io::Result<()> {
    #[cfg(target_os = "hermit")]
    {
        hermit_result(unsafe { hermit_sys::sys_fsync(fd) } as isize).map(|_| ())
    }
    #[cfg(not(target_os = "hermit"))]
    {
        if unsafe { libc::fsync(fd) } < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

/// `rename(2)`. Hermit's kernel has no rename; there it fails with `ENOSYS`.
pub(crate) fn rename(from: &std::ffi::CStr, to: &std::ffi::CStr) -> io::Result<()> {
    #[cfg(target_os = "hermit")]
    {
        let _ = (from, to);
        Err(no_file_io())
    }
    #[cfg(not(target_os = "hermit"))]
    {
        if unsafe { libc::rename(from.as_ptr(), to.as_ptr()) } < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

/// `open(2)`, close-on-exec. Hermit cannot exec, so there the flag is not
/// passed.
pub(crate) fn open(path: &std::ffi::CStr, flags: libc::c_int, mode: u32) -> io::Result<RawFd> {
    #[cfg(target_os = "hermit")]
    {
        let fd = unsafe { libc::open(path.as_ptr(), flags, mode as libc::mode_t) };
        hermit_result(fd as isize).map(|fd| fd as RawFd)
    }
    #[cfg(not(target_os = "hermit"))]
    {
        let fd = unsafe { libc::open(path.as_ptr(), flags | O_CLOEXEC, mode as libc::c_uint) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(fd)
        }
    }
}

#[cfg(test)]
mod core_mask_tests {
    use super::core_mask;

    /// Ringkern reads bit `i` of byte `n` as core `8 * n + i`.
    #[test]
    fn core_mask_names_only_the_core() {
        for (core, byte, bits) in [(0, 0, 0x01), (7, 0, 0x80), (8, 1, 0x01), (1023, 127, 0x80)] {
            let mut expected = [0u8; 128];
            expected[byte] = bits;
            assert_eq!(core_mask(core).unwrap(), expected, "core {core}");
        }
    }

    #[test]
    fn core_mask_refuses_a_core_past_the_mask() {
        for core in [1024, usize::MAX] {
            let e = core_mask(core).expect_err("a core past the mask");
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{e}");
        }
    }
}
