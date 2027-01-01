//! Async filesystem I/O.
//!
//! Provides buffered file read/write and metadata operations (stat,
//! symlink_metadata, rename, remove, mkdir). Reads and writes that bypass the
//! page cache are in [`crate::direct_io`]. File operations do not block the worker thread:
//! on io_uring the kernel completes them inline or on its own threads (see
//! below); on mio they run on a thread pool, except that with the `ringkern`
//! feature on Hermit reads and writes on a block device go to Ringkern's
//! completion ring, and in a `ringline_uring_backend` build all filesystem
//! operations go to the worker's io_uring ring (with no disk-I/O thread pool).
//! On io_uring [`close`] does not
//! wait for the file to close; on mio it closes the fd on the worker unless
//! an operation queued on it still holds it.
//!
//! Reads and writes are independent of each other on both backends, including
//! those on one file: io_uring does not order independent submissions, and
//! the mio pool's threads take requests from one queue. A write is in the
//! file when its future resolves, not when `write_from` returns. To order a
//! read and a write, or two writes to overlapping ranges, await the first
//! before submitting the second. Two operations are ordered for you:
//! [`fsync`] waits for every write submitted before it through the same
//! [`File`] handle (not through another handle opened on the same path), so
//! once an `fsync` submitted after two `write_from`s, with no await in
//! between, resolves to `Ok`, what both writes wrote is durable; and an
//! operation submitted before [`close`] still runs against the file. A write
//! submitted after an `fsync` does not wait for it.
//!
//! On io_uring a call that finds the ring's submission queue full submits the
//! queue inline before pushing (under [`sqpoll`](crate::ConfigBuilder::sqpoll)
//! it waits for the SQ thread to free an entry). If that submit
//! (`io_uring_enter(2)`) fails, for example with `Interrupted`, `EBUSY` or
//! `EAGAIN`, the worker queues the operation and pushes it again after its
//! next wait, with waits of up to 10 ms between attempts while the kernel
//! keeps refusing, and the call returns its future as usual. While any
//! operation is queued, later calls queue behind it, and the queue is pushed
//! in the order the calls were made. The submission
//! queue holds `sq_entries` entries per worker, shared by every operation on
//! it.
//!
//! ## Blocking file I/O and connection closes (io_uring)
//!
//! When the kernel cannot finish an io_uring operation without blocking, it
//! runs the operation on io-wq: kernel threads that belong to the thread that
//! submitted it, which is the ringline worker, or its SQPOLL thread when
//! [`sqpoll`](crate::ConfigBuilder::sqpoll) is set. io-wq keeps two pools.
//! File and path operations go to the bounded one, whose size limit is given
//! below. These are the pool operations:
//!
//! - always: [`fsync`], [`stat`], [`symlink_metadata`], [`rename`],
//!   [`remove`], [`mkdir`], and [`open`] with `CREATE` or `TRUNCATE`
//!   (including [`create`]);
//! - on overlayfs (the usual root filesystem of a Docker or Kubernetes
//!   container; a mounted volume usually is not) and tmpfs: every read and
//!   write;
//! - on a filesystem that cannot run buffered writes asynchronously, such as
//!   ext4 or f2fs (XFS and btrfs can): every write;
//! - otherwise, opens, reads and writes the kernel cannot finish without
//!   blocking, except that a buffered read that misses the page cache on
//!   ext4, XFS or btrfs waits for the page in task work rather than on the
//!   pool.
//!
//! [`direct_io`](crate::direct_io) uses the same pool: its fsync always, its
//! reads and writes always on overlayfs and tmpfs and elsewhere when they
//! would block, and its open when the kernel cannot finish it without
//! blocking.
//!
//! The pool has `min(sq_entries, 4 × the host's online CPUs)` threads per
//! worker; a container's CPU limit does not lower it. With the default
//! [`sq_entries`](crate::ConfigBuilder::sq_entries) of 4096 that is 4 × the
//! CPU count on hosts with up to 1024 CPUs.
//! [`ConfigBuilder::iowq_max_workers`](crate::ConfigBuilder::iowq_max_workers)
//! lowers it.
//!
//! Before Linux 6.13, or when ringline cannot read the kernel version, each
//! connection close runs a `shutdown` on the same pool first. Pool operations
//! on the worker therefore delay its closes. The peer's FIN arrives late, and
//! the connection's slot stays in use until the close completes, counting
//! against the worker's connection limit. Measured on Linux 6.12 on a
//! 16-vCPU VM, with one worker running 32 concurrent write-and-`fsync` loops
//! on separate files, the wait for a closed connection's EOF was:
//!
//! | pool size         | file I/O | p50     | p99     |
//! |-------------------|----------|---------|---------|
//! | 64 (kernel limit) | none     | 0.20 ms | 0.44 ms |
//! | 64 (kernel limit) | 32 loops | 0.21 ms | 11.8 ms |
//! | 16                | 32 loops | 11.6 ms | 37.6 ms |
//! | 4                 | 32 loops | 28.2 ms | 82.3 ms |
//!
//! On these kernels:
//!
//! - Upgrade to Linux 6.13 or later if you can. From 6.13 a close does not
//!   use the pool.
//! - Keep the number of pool operations a worker has in flight below the
//!   pool size, and do not set `iowq_max_workers` below that count. Writes to
//!   the same file run one at a time and count once; `fsync` calls do not,
//!   even on the same file. This shortens the delay; it does not remove it
//!   (the `64 (kernel limit)`, `32 loops` row above).
//! - Move the heaviest file I/O, such as an `fsync` loop, to `std::fs::File`
//!   inside [`spawn_blocking`](crate::spawn_blocking), which does not use
//!   io_uring. A ringline [`File`] cannot be used there. That pool is shared
//!   by all workers, has 4 threads by default
//!   ([`ConfigBuilder::blocking_threads`](crate::ConfigBuilder::blocking_threads)),
//!   and runs at `SCHED_BATCH` on Linux, sharing the CPUs with the
//!   workers.
//!
//! On every kernel, `shutdown_write` (on
//! [`Connection`](crate::Connection::shutdown_write) or
//! [`SendHalf`](crate::SendHalf::shutdown_write)) sends a `shutdown` that
//! runs on the pool. A close issued before that `shutdown` finishes waits for
//! it.
//!
//! On the mio backend, file I/O that runs on the disk-I/O pool does not delay
//! a close. In a `ringline_uring_backend` build all filesystem operations run
//! on the worker's ring, and a connection close submits
//! an `ASYNC_CANCEL` of the connection's own requests, then, once they have
//! completed, removes the socket from the ring's fixed file table. Before
//! Linux 6.13, or when the kernel version is unknown, it first calls
//! `shutdown(2)` with `SHUT_RDWR` on a descriptor
//! `IORING_OP_FIXED_FD_INSTALL` makes for the call; a reset close of a TCP
//! connection instead disconnects it with `IORING_OP_CONNECT` to
//! `AF_UNSPEC`, on every kernel. File I/O on the ring therefore does not
//! delay the FIN. Before Linux 6.13 the fixed file table's reference to the
//! socket is dropped only after earlier requests on fixed files complete,
//! but the `shutdown(2)` or the disconnect has already ended the
//! connection.

use std::ffi::CString;
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;

use crate::buf::{IoBuf, IoBufMut};
use crate::driver_ops::DriverOps;
use crate::runtime::CURRENT_TASK_ID;
use crate::runtime::io::{CURRENT_DRIVER, DiskIoFuture, with_state};
use crate::runtime::waker::pending;

/// Opaque handle to an opened file.
///
/// The handle names a slot in the table of the worker that opened it, so it is
/// not `Send`: use it on that worker. Another worker's table can hold a
/// different file in the same slot. A handler is created on its worker's
/// thread and stays there, so it can keep a handle in a field.
///
/// ```
/// fn assert_copy<T: Copy>() {}
/// assert_copy::<ringline::fs::File>();
/// ```
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ringline::fs::File>();
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct File {
    pub(crate) index: u16,
    pub(crate) generation: u32,
    /// Makes the handle `!Send`.
    _not_send: PhantomData<*const ()>,
}

impl std::fmt::Debug for File {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("File")
            .field("index", &self.index)
            .field("generation", &self.generation)
            .finish()
    }
}

impl File {
    pub(crate) fn new(index: u16, generation: u32) -> Self {
        File {
            index,
            generation,
            _not_send: PhantomData,
        }
    }

    /// Returns the file slot index.
    pub fn index(&self) -> usize {
        self.index as usize
    }
}

/// Flags for [`open()`]: one access mode, combined with `|` with any of the
/// other flags.
///
/// The access modes are the `open(2)` values, not bits: `READ` is 0 and
/// `WRITE` is 1, so `READ | WRITE` is `WRITE`, which opens the file
/// write-only and fails every read with `EBADF`. The read-write mode is
/// [`READ_WRITE`](Self::READ_WRITE).
///
/// ```
/// use ringline::fs::OpenFlags;
/// assert_eq!(OpenFlags::READ | OpenFlags::WRITE, OpenFlags::WRITE);
/// assert_ne!(OpenFlags::READ_WRITE, OpenFlags::WRITE);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenFlags(pub(crate) i32);

impl OpenFlags {
    /// Open for reading only (`O_RDONLY`).
    pub const READ: Self = Self(libc::O_RDONLY);
    /// Open for writing only (`O_WRONLY`).
    pub const WRITE: Self = Self(libc::O_WRONLY);
    /// Open for reading and writing (`O_RDWR`).
    pub const READ_WRITE: Self = Self(libc::O_RDWR);
    /// Create the file if it does not exist (`O_CREAT`), with the permission
    /// bits [`open()`]'s `mode` gives.
    pub const CREATE: Self = Self(libc::O_CREAT);
    /// Truncate an existing regular file to zero length (`O_TRUNC`).
    pub const TRUNCATE: Self = Self(libc::O_TRUNC);
    /// Append every write to the end of the file (`O_APPEND`). On Linux the
    /// `offset` argument of [`write_from()`] is then ignored, on
    /// both backends; on macOS `pwrite` writes at `offset` regardless.
    pub const APPEND: Self = Self(libc::O_APPEND);
    /// Open with `O_DSYNC`, so a write completes only once the kernel has
    /// sent its data to the device (on Linux, to stable storage).
    ///
    /// On a Linux block device the kernel follows each write with a cache
    /// flush of the device; for writes that bypass the page cache and carry
    /// the FUA bit instead, see
    /// [`DirectIoOpenOptions::dsync`](crate::direct_io::DirectIoOpenOptions::dsync). The kernel sends no FUA
    /// and no flush when the device reports a write-through cache
    /// (`/sys/block/<dev>/queue/write_cache`). On a file in a filesystem,
    /// each write also commits the metadata needed to read it back. On macOS
    /// the write reaches the drive but the drive's own cache is not flushed,
    /// as with `fsync(2)`.
    pub const DSYNC: Self = Self(crate::sys::O_DSYNC);
}

impl std::ops::BitOr for OpenFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// File metadata returned by [`stat()`] and [`symlink_metadata()`].
#[derive(Debug, Clone)]
pub struct Metadata {
    len: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    accessed: SystemTime,
    modified: SystemTime,
    status_changed: SystemTime,
    is_file: bool,
    is_dir: bool,
    is_symlink: bool,
}

impl Metadata {
    /// Size in bytes (`st_size`). For a symbolic link from
    /// [`symlink_metadata()`], the length of the path it holds.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether the size is 0.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `st_mode`: the file type bits (`S_IFMT`), the setuid, setgid and
    /// sticky bits, and the permission bits.
    pub fn mode(&self) -> u32 {
        self.mode
    }

    /// Owner's user ID.
    pub fn uid(&self) -> u32 {
        self.uid
    }

    /// Owner's group ID.
    pub fn gid(&self) -> u32 {
        self.gid
    }

    /// Last access time (`st_atime`). Times before 1970 are represented.
    pub fn accessed(&self) -> SystemTime {
        self.accessed
    }

    /// Last modification time (`st_mtime`). Times before 1970 are
    /// represented.
    pub fn modified(&self) -> SystemTime {
        self.modified
    }

    /// Last status change time (`st_ctime`). Times before 1970 are
    /// represented.
    pub fn status_changed(&self) -> SystemTime {
        self.status_changed
    }

    /// A regular file.
    pub fn is_file(&self) -> bool {
        self.is_file
    }

    /// A directory.
    pub fn is_dir(&self) -> bool {
        self.is_dir
    }

    /// A symbolic link. Only [`symlink_metadata()`] reports one; [`stat()`]
    /// follows the link.
    pub fn is_symlink(&self) -> bool {
        self.is_symlink
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn from_statx(stx: &libc::statx) -> Self {
        let time = |t: libc::statx_timestamp| epoch_time(t.tv_sec, i64::from(t.tv_nsec));
        let kind = stx.stx_mode & libc::S_IFMT as u16;
        Metadata {
            len: stx.stx_size,
            mode: stx.stx_mode as u32,
            uid: stx.stx_uid,
            gid: stx.stx_gid,
            accessed: time(stx.stx_atime),
            modified: time(stx.stx_mtime),
            status_changed: time(stx.stx_ctime),
            is_file: kind == libc::S_IFREG as u16,
            is_dir: kind == libc::S_IFDIR as u16,
            is_symlink: kind == libc::S_IFLNK as u16,
        }
    }

    /// Construct `Metadata` from a POSIX `libc::stat` result.
    ///
    /// Used by the mio backend's disk I/O pool for `fs_stat` on platforms
    /// that don't have `statx` (e.g., macOS).
    #[cfg(not(has_io_uring))]
    #[allow(clippy::unnecessary_cast)]
    pub(crate) fn from_stat(st: &libc::stat) -> Self {
        let time = |secs, nsecs| epoch_time(secs as i64, nsecs as i64);
        Metadata {
            len: st.st_size as u64,
            mode: st.st_mode as u32,
            uid: st.st_uid,
            gid: st.st_gid,
            #[cfg(not(target_os = "hermit"))]
            accessed: time(st.st_atime, st.st_atime_nsec),
            #[cfg(not(target_os = "hermit"))]
            modified: time(st.st_mtime, st.st_mtime_nsec),
            #[cfg(not(target_os = "hermit"))]
            status_changed: time(st.st_ctime, st.st_ctime_nsec),
            #[cfg(target_os = "hermit")]
            accessed: time(st.st_atim.tv_sec, st.st_atim.tv_nsec),
            #[cfg(target_os = "hermit")]
            modified: time(st.st_mtim.tv_sec, st.st_mtim.tv_nsec),
            #[cfg(target_os = "hermit")]
            status_changed: time(st.st_ctim.tv_sec, st.st_ctim.tv_nsec),
            is_file: (st.st_mode & libc::S_IFMT) == libc::S_IFREG,
            is_dir: (st.st_mode & libc::S_IFMT) == libc::S_IFDIR,
            is_symlink: (st.st_mode & libc::S_IFMT) == libc::S_IFLNK,
        }
    }
}

/// The time `secs` seconds and `nsecs` nanoseconds after the Unix epoch.
/// `secs` is negative for a time before 1970. Linux keeps `nsecs` in
/// `[0, 10^9)`, so -1 s and 5 ns is 999,999,995 ns before the epoch; Apple
/// platforms can report a negative `nsecs` with `secs` rounded toward zero
/// (0 s and -900,000,000 ns for 0.9 s before the epoch, where Linux reports
/// -1 s and 100,000,000 ns), which is normalised first. A time `SystemTime`
/// cannot represent is reported as the epoch.
fn epoch_time(secs: i64, nsecs: i64) -> SystemTime {
    const NS: i64 = 1_000_000_000;
    secs.checked_add(nsecs.div_euclid(NS))
        .and_then(|s| {
            if s >= 0 {
                UNIX_EPOCH.checked_add(Duration::from_secs(s as u64))
            } else {
                UNIX_EPOCH.checked_sub(Duration::from_secs(s.unsigned_abs()))
            }
        })
        .and_then(|t| t.checked_add(Duration::from_nanos(nsecs.rem_euclid(NS) as u64)))
        .unwrap_or(UNIX_EPOCH)
}

/// Configuration for async filesystem I/O.
#[derive(Clone, Debug)]
pub struct FsConfig {
    /// Maximum number of files that can be opened simultaneously.
    pub(crate) max_files: u16,
    /// Maximum I/O commands in flight across all files per worker.
    pub(crate) max_commands_in_flight: u16,
}

impl Default for FsConfig {
    fn default() -> Self {
        FsConfig {
            max_files: 64,
            max_commands_in_flight: 256,
        }
    }
}

impl FsConfig {
    /// Set the most files open at once on each worker. Defaults to 64.
    pub fn max_files(mut self, max_files: u16) -> Self {
        self.max_files = max_files;
        self
    }

    /// Set the most I/O commands in flight across all files, per worker. Defaults to 256.
    ///
    /// Every operation of this module except `close` counts from submission
    /// until its completion is processed. One submitted at the limit fails
    /// with an error of kind `WouldBlock`, `filesystem command slab
    /// exhausted`, on both backends.
    pub fn max_commands_in_flight(mut self, max_commands_in_flight: u16) -> Self {
        self.max_commands_in_flight = max_commands_in_flight;
        self
    }
}

/// Operation type for tracking what kind of fs I/O was submitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum FsOp {
    Open,
    Read,
    Write,
    Fsync,
    Close,
    Statx,
    Rename,
    Unlink,
    Mkdir,
}

/// Which file table an operation uses: [`File`]s or
/// [`DirectIoFile`](crate::direct_io::DirectIoFile)s. Both kinds run the same
/// code, each with its own file table and in-flight bound, sized by its own
/// config (`FsConfig`, `DirectIoConfig`): on io_uring also a command slab and
/// fixed-file range, on mio an fd vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum FileKind {
    Fs,
    DirectIo,
}

impl FileKind {
    pub(crate) fn not_configured(self) -> io::Error {
        io::Error::other(match self {
            FileKind::Fs => "filesystem I/O not configured",
            FileKind::DirectIo => "direct I/O not configured",
        })
    }

    pub(crate) fn table_full(self) -> io::Error {
        io::Error::other(match self {
            FileKind::Fs => "filesystem file table full",
            FileKind::DirectIo => "direct I/O file table full",
        })
    }

    #[cfg_attr(not(has_io_uring), allow(dead_code))]
    pub(crate) fn slab_exhausted(self) -> io::Error {
        io::Error::new(
            io::ErrorKind::WouldBlock,
            match self {
                FileKind::Fs => "filesystem command slab exhausted",
                FileKind::DirectIo => "direct I/O command slab exhausted",
            },
        )
    }

    pub(crate) fn invalid_handle(self) -> io::Error {
        io::Error::other(match self {
            FileKind::Fs => "invalid filesystem file handle",
            FileKind::DirectIo => "invalid direct I/O file handle",
        })
    }

    pub(crate) fn stale_handle(self) -> io::Error {
        io::Error::other(match self {
            FileKind::Fs => "stale filesystem file handle",
            FileKind::DirectIo => "stale direct I/O file handle",
        })
    }

    #[cfg(not(has_io_uring))]
    pub(crate) fn fd_not_found(self) -> io::Error {
        io::Error::other(match self {
            FileKind::Fs => "filesystem file fd not found",
            FileKind::DirectIo => "direct I/O file fd not found",
        })
    }

    #[cfg(has_io_uring)]
    pub(crate) fn op_tag(self) -> crate::completion::OpTag {
        match self {
            FileKind::Fs => crate::completion::OpTag::Fs,
            FileKind::DirectIo => crate::completion::OpTag::DirectIo,
        }
    }

    #[cfg(has_io_uring)]
    pub(crate) fn disk_io_kind(self) -> crate::handler::DiskIoKind {
        match self {
            FileKind::Fs => crate::handler::DiskIoKind::Fs,
            FileKind::DirectIo => crate::handler::DiskIoKind::DirectIo,
        }
    }

    /// The `FileClose` payload of this kind's fixed-file slots.
    #[cfg(has_io_uring)]
    pub(crate) fn file_close_payload(self) -> u32 {
        match self {
            FileKind::Fs => crate::completion::FILE_CLOSE_FS,
            FileKind::DirectIo => crate::completion::FILE_CLOSE_DIRECT_IO,
        }
    }

    #[cfg(not(has_io_uring))]
    pub(crate) fn pool_subsystem(self) -> crate::disk_io_pool::PoolSubsystem {
        match self {
            FileKind::Fs => crate::disk_io_pool::PoolSubsystem::Fs,
            FileKind::DirectIo => crate::disk_io_pool::PoolSubsystem::DirectIo,
        }
    }
}

/// Per-file state tracked by the driver.
pub(crate) struct FsFileState {
    /// Index in the io_uring fixed file table. Unused on mio, where the fd
    /// lives in the driver's `fs_fds`.
    pub fd_index: u32,
    /// Whether this slot is in use.
    pub active: bool,
    /// Generation counter for stale-handle detection.
    pub generation: u32,
    /// Number of read, write and fsync commands pushed to the SQ and not
    /// completed (io_uring).
    pub in_flight: u32,
    /// `close` was called (io_uring): the handle is refused. The fixed slot
    /// is closed with `IORING_OP_CLOSE` once `in_flight` is 0, and the table
    /// slot is released when that close completes (#859, #845).
    pub closing: bool,
}

impl FsFileState {
    pub fn new() -> Self {
        FsFileState {
            fd_index: u32::MAX,
            active: false,
            generation: 0,
            in_flight: 0,
            closing: false,
        }
    }
}

/// Tracks filesystem file slots with allocation/release.
pub(crate) struct FsFileTable {
    slots: Vec<FsFileState>,
    free_list: Vec<u16>,
}

impl FsFileTable {
    pub fn new(max_files: u16) -> Self {
        let mut slots = Vec::with_capacity(max_files as usize);
        let mut free_list = Vec::with_capacity(max_files as usize);
        for i in (0..max_files).rev() {
            slots.push(FsFileState::new());
            free_list.push(i);
        }
        FsFileTable { slots, free_list }
    }

    pub fn allocate(&mut self) -> Option<u16> {
        let index = self.free_list.pop()?;
        let slot = &mut self.slots[index as usize];
        slot.active = true;
        Some(index)
    }

    pub fn release(&mut self, index: u16) {
        let slot = &mut self.slots[index as usize];
        slot.active = false;
        slot.fd_index = u32::MAX;
        slot.in_flight = 0;
        slot.closing = false;
        slot.generation = slot.generation.wrapping_add(1);
        self.free_list.push(index);
    }

    pub fn get(&self, index: u16) -> Option<&FsFileState> {
        self.slots.get(index as usize).filter(|s| s.active)
    }

    pub fn get_mut(&mut self, index: u16) -> Option<&mut FsFileState> {
        self.slots.get_mut(index as usize).filter(|s| s.active)
    }
}

/// Per-command tracking entry in the command slab.
pub(crate) struct FsCmdEntry {
    file_index: u16,
    pub(crate) op: FsOp,
    in_use: bool,
    /// The SQE's user_data, recorded before the SQE is pushed.
    user_data: u64,
    /// The operation's disk-I/O key, which its completion is delivered to.
    key: crate::runtime::DiskIoKey,
    /// Owned path for open/stat/unlink/mkdir (kept alive until CQE).
    pub path: Option<CString>,
    /// Second path for rename (kept alive until CQE).
    pub path2: Option<CString>,
    /// The statx buffer of a stat; the kernel writes it until the CQE through
    /// a pointer into this entry.
    #[cfg(target_os = "linux")]
    pub statx_buf: libc::statx,
}

/// Tracks in-flight filesystem commands for resource cleanup on completion.
pub(crate) struct FsCmdSlab {
    /// Filled in `new` and never resized: an in-flight stat holds a pointer
    /// into its entry.
    entries: Vec<FsCmdEntry>,
    free_list: Vec<u16>,
}

impl FsCmdSlab {
    pub fn new(capacity: u16) -> Self {
        let mut entries = Vec::with_capacity(capacity as usize);
        let mut free_list = Vec::with_capacity(capacity as usize);
        for i in (0..capacity).rev() {
            entries.push(FsCmdEntry {
                file_index: 0,
                op: FsOp::Read,
                in_use: false,
                user_data: 0,
                key: 0,
                path: None,
                path2: None,
                #[cfg(target_os = "linux")]
                statx_buf: unsafe { std::mem::zeroed() },
            });
            free_list.push(i);
        }
        FsCmdSlab { entries, free_list }
    }

    /// Allocate a command slot for the operation `key`. Returns the slab
    /// index.
    pub fn allocate(
        &mut self,
        file_index: u16,
        op: FsOp,
        key: crate::runtime::DiskIoKey,
    ) -> Option<u16> {
        let idx = self.free_list.pop()?;
        let entry = &mut self.entries[idx as usize];
        entry.file_index = file_index;
        entry.op = op;
        entry.key = key;
        entry.in_use = true;
        Some(idx)
    }

    /// Release a command slot. Returns (file_index, op).
    pub fn release(&mut self, idx: u16) -> (u16, FsOp) {
        let entry = &mut self.entries[idx as usize];
        let file_index = entry.file_index;
        let op = entry.op;
        entry.in_use = false;
        entry.path = None;
        entry.path2 = None;
        self.free_list.push(idx);
        (file_index, op)
    }

    pub fn in_use(&self, idx: u16) -> bool {
        self.entries.get(idx as usize).is_some_and(|e| e.in_use)
    }

    /// Whether any command holds a slot, so its operation has not completed.
    pub fn has_in_flight(&self) -> bool {
        self.free_list.len() < self.entries.len()
    }

    /// Record the user_data of slot `idx`'s SQE, which worker exit cancels.
    pub fn set_user_data(&mut self, idx: u16, user_data: u64) {
        self.entries[idx as usize].user_data = user_data;
    }

    /// The user_data of every command that holds a slot.
    pub fn in_flight_user_data(&self) -> impl Iterator<Item = u64> + '_ {
        self.entries
            .iter()
            .filter(|e| e.in_use)
            .map(|e| e.user_data)
    }

    /// The disk-I/O key of the operation in slot `idx`, if the slot holds the
    /// operation whose SQE carried `user_data`.
    pub fn key_for(&self, idx: u16, user_data: u64) -> Option<crate::runtime::DiskIoKey> {
        self.entries
            .get(idx as usize)
            .filter(|e| e.in_use && e.user_data == user_data)
            .map(|e| e.key)
    }

    /// Get a reference to an entry (must be in use).
    pub fn get(&self, idx: u16) -> Option<&FsCmdEntry> {
        self.entries.get(idx as usize).filter(|e| e.in_use)
    }

    /// Get a mutable reference to an entry (must be in use).
    pub fn get_mut(&mut self, idx: u16) -> Option<&mut FsCmdEntry> {
        self.entries.get_mut(idx as usize).filter(|e| e.in_use)
    }
}

// ── Helper: convert Path to CString ───────────────────────────────────

pub(crate) fn path_to_cstring(path: &std::path::Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::other("path contains null byte"))
}

// ── Async public API ──────────────────────────────────────────────────

/// Open a file.
///
/// On io_uring this can run on the worker's io-wq pool; before Linux 6.13
/// that can delay the worker's connection closes. See
/// [the module docs](self#blocking-file-io-and-connection-closes-io_uring)
/// for when.
///
/// `flags` is one access mode with any other [`OpenFlags`] or'ed in;
/// `mode` is the permission bits (for example `0o644`) a file created with
/// [`OpenFlags::CREATE`] gets, less the process umask, and is ignored
/// otherwise.
///
/// Returns an [`OpenFuture`] that resolves to a [`File`] handle on success.
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn open(
    path: impl AsRef<std::path::Path>,
    flags: OpenFlags,
    mode: u32,
) -> io::Result<OpenFuture> {
    with_state(|driver, executor| {
        let mut ctx = driver.make_ctx();
        let (key, (file_index, generation)) =
            submit_with_key(executor, |key| ctx.fs_open(path.as_ref(), flags, mode, key))?;
        Ok(OpenFuture {
            state: OpenState::new(FileKind::Fs, key, file_index, generation),
        })
    })
}

/// Create a file (shorthand for open with CREATE | WRITE | TRUNCATE, mode 0o644).
///
/// On io_uring this always runs on the worker's io-wq pool; before Linux 6.13
/// that can delay the worker's connection closes. See
/// [the module docs](self#blocking-file-io-and-connection-closes-io_uring).
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn create(path: impl AsRef<std::path::Path>) -> io::Result<OpenFuture> {
    open(
        path,
        OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
        0o644,
    )
}

/// Future that resolves to a [`File`] handle when the open completes.
///
/// Dropping it before it resolves closes the file: on the event loop's next
/// iteration if the open has completed, otherwise when it completes. The slot
/// is free once the close completes; on io_uring that is an
/// `IORING_OP_CLOSE`, so an open right after the drop can find the table
/// full.
///
/// Polled from a task on another worker it stays pending until a task on the
/// owning worker drives it; polled outside the ringline executor it panics.
/// Dropped on a thread other than the owning worker, it leaves the file open
/// and its slot taken until the owning worker exits.
pub struct OpenFuture {
    state: OpenState,
}

impl Future for OpenFuture {
    type Output = io::Result<File>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<File>> {
        self.state
            .poll_open(cx)
            .map_ok(|(index, generation)| File::new(index, generation))
    }
}

/// An open in flight, held by [`OpenFuture`] and
/// [`direct_io::OpenFuture`](crate::direct_io::OpenFuture). Dropped before it
/// resolves, it queues the open on `ORPHANED_OPENS`.
pub(crate) struct OpenState {
    kind: FileKind,
    key: crate::runtime::DiskIoKey,
    file_index: u16,
    generation: u32,
    /// Set once `poll_open` has returned `Ready`: the caller owns the outcome.
    done: bool,
    /// The worker whose executor holds `key`.
    owner: u32,
}

impl OpenState {
    pub(crate) fn new(
        kind: FileKind,
        key: crate::runtime::DiskIoKey,
        file_index: u16,
        generation: u32,
    ) -> Self {
        OpenState {
            kind,
            key,
            file_index,
            generation,
            done: false,
            owner: crate::runtime::waker::current_worker(),
        }
    }

    /// Poll the open. Resolves to the file's `(slot, generation)`.
    pub(crate) fn poll_open(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(u16, u32)>> {
        assert!(!self.done, "OpenFuture polled after completion");
        let poll = with_state(|_driver, executor| {
            // On another worker `key` names that worker's entry, and the
            // result is not there.
            if self.owner != crate::runtime::waker::current_worker() {
                return pending(cx);
            }
            let task_id = CURRENT_TASK_ID.with(|c| c.get());
            match executor.poll_disk_io(self.key, task_id) {
                Some((result, _)) if result < 0 => {
                    Poll::Ready(Err(io::Error::from_raw_os_error(-result)))
                }
                Some(_) => Poll::Ready(Ok((self.file_index, self.generation))),
                None => pending(cx),
            }
        });
        if poll.is_ready() {
            self.done = true;
        }
        poll
    }
}

impl Drop for OpenState {
    fn drop(&mut self) {
        // Only the owning worker's executor holds `key`. Dropped elsewhere
        // (the future is `Send`), the file and its slot stay open there (#575).
        if self.done || crate::runtime::waker::current_worker() != self.owner {
            return;
        }
        // Queued rather than handled here: a connection's task is dropped
        // outside any task poll, where the driver is not reachable. The event
        // loop releases the queue on its next iteration. A queue left at
        // worker exit is dropped with the driver's file table.
        let _ = ORPHANED_OPENS.try_with(|orphans| {
            orphans
                .borrow_mut()
                .push((self.kind, self.key, self.file_index, self.generation));
            if !crate::r203_mut(4) { crate::runtime::note_orphan_queued(); }
        });
    }
}

thread_local! {
    // Opens whose future was dropped before it resolved, as `(file kind,
    // disk I/O key, file slot, generation)`. Nothing holds a handle to these
    // files.
    static ORPHANED_OPENS: std::cell::RefCell<Vec<(FileKind, crate::runtime::DiskIoKey, u16, u32)>> =
        const { std::cell::RefCell::new(Vec::new()) };
    // Disk-I/O keys of operations whose future (`DiskIoFuture`,
    // `StatFuture`) was dropped outside the executor, before it resolved.
    static ORPHANED_KEYS: std::cell::RefCell<Vec<crate::runtime::DiskIoKey>> =
        const { std::cell::RefCell::new(Vec::new()) };
    // Buffers of reads and writes whose future was dropped outside the
    // executor, before it resolved.
    static ORPHANED_BUFFERS: std::cell::RefCell<OrphanedBuffers> =
        const { std::cell::RefCell::new(OrphanedBuffers(Vec::new())) };
}

/// Buffers of abandoned reads and writes, as `(disk I/O key, user_data to
/// cancel, buffer)`, waiting for the event loop to park or drop them.
struct OrphanedBuffers(Vec<(crate::runtime::DiskIoKey, u64, Box<dyn std::any::Any>)>);

impl Drop for OrphanedBuffers {
    fn drop(&mut self) {
        // Dropped when the worker thread exits. The operations may still be
        // using these buffers, so leak them, as the executor does with parked
        // buffers at exit.
        for (_, _, buf) in self.0.drain(..) {
            std::mem::forget(buf);
        }
    }
}

/// Release what futures dropped outside the executor queued. First the
/// timer slots, spawns, pidfd waits, connects, and blocking and resolve
/// entries queued by [`crate::runtime::defer_release`]; then what dropped fs
/// futures queued:
/// drop abandoned operations' results, or stop tracking their keys so the
/// results are discarded on arrival; close the files of abandoned opens and
/// free their slots; and park or drop the buffers of abandoned reads and
/// writes. Called by the event loop at the start of every task-poll pass,
/// after the first pass, and before the worker waits for I/O.
///
/// An open that has completed is closed now. One still in flight is marked
/// abandoned (`Executor::abandon_disk_io_open`), and its completion handler
/// closes it. A buffer whose operation has completed is dropped now; one still
/// in flight is parked (`DiskIoEntry::Parked`) until the completion arrives.
pub(crate) fn release_orphans(
    driver: &mut crate::backend::ActiveDriver,
    executor: &mut crate::runtime::Executor,
) {
    // Nothing was queued since the last call. Cleared before the queues are
    // read: what the releases below queue sets it again, for the next call.
    if !crate::runtime::take_orphans_queued() {
        return;
    }
    // Timer slots, spawns, pidfd waits, connects, and blocking and resolve
    // entries of futures dropped outside the executor (#575, #582).
    crate::runtime::release_orphans(driver, executor);

    let keys = ORPHANED_KEYS.with(|orphans| std::mem::take(&mut *orphans.borrow_mut()));
    for key in keys {
        executor.abandon_disk_io(key);
    }

    let buffers = ORPHANED_BUFFERS.with(|orphans| {
        let mut orphans = orphans.borrow_mut();
        if orphans.0.is_empty() {
            Vec::new()
        } else {
            std::mem::take(&mut orphans.0)
        }
    });
    for (key, target, buf) in buffers {
        drop(park_buffer(driver, executor, key, target, buf));
    }

    let orphans = ORPHANED_OPENS.with(|orphans| {
        let mut orphans = orphans.borrow_mut();
        if orphans.is_empty() {
            Vec::new()
        } else {
            std::mem::take(&mut *orphans)
        }
    });
    for (kind, key, index, generation) in orphans {
        match executor.take_disk_io_result(key) {
            Some(result) if result >= 0 => {
                let _ = driver.make_ctx().file_close(kind, index, generation);
            }
            // The open failed, and its slot is already free.
            Some(_) => {}
            None => executor.abandon_disk_io_open(key),
        }
    }
}

// ── Owned-buffer API ──────────────────────────────────────────────────

/// Read from a file at the given offset into `buf`'s spare capacity.
///
/// On io_uring this can run on the worker's io-wq pool; before Linux 6.13
/// that can delay the worker's connection closes. See
/// [the module docs](self#blocking-file-io-and-connection-closes-io_uring)
/// for when.
///
/// `buf` is any [`IoBufMut`], such as a [`BytesMut`], a `Vec<u8>` or an
/// [`AlignedBuf`](crate::buf::AlignedBuf). The kernel writes into its spare
/// capacity (`bytes_total() - bytes_init()`). On success, the returned future
/// yields `(Ok(n), buf)` with the initialized length extended by `n` bytes. On
/// failure, the buffer is returned unchanged alongside the error.
///
/// If the future is dropped before the I/O completes, the buffer is kept
/// until the operation completes and then dropped. On io_uring a best-effort
/// `ASYNC_CANCEL` is also submitted. If the worker exits first, or the future
/// is dropped on a thread other than the worker that created it, the buffer
/// is leaked.
///
/// An operation that cannot be submitted resolves at once to `(Err(e), buf)`,
/// with `buf` unchanged: [`io::ErrorKind::WouldBlock`] when the command slab
/// or the in-flight bound is full, which a later retry with the same buffer
/// can pass; [`io::ErrorKind::InvalidInput`] for a `buf` with no spare
/// capacity or more than `u32::MAX` bytes of it. On io_uring it is also
/// `InvalidInput` for a `buf` whose range is not inside the region its
/// [`IoBuf::region`] names. Any other refusal is an error of kind `Other`,
/// for example for a stale handle. The
/// read's length is the whole spare capacity; to read fewer bytes, pass a
/// buffer with that much spare capacity (an `AlignedBuf`'s capacity is
/// exact). A spare capacity above `i32::MAX` is refused by macOS with
/// `EINVAL` and read short by Linux, which reads at most `0x7ffff000` bytes
/// per call.
///
/// # Panics
///
/// Panics if called outside the ringline async executor, unless `buf` is
/// refused before submission (no spare capacity, or more than `u32::MAX`
/// bytes of it).
pub fn read_into<B: IoBufMut>(file: File, offset: u64, buf: B) -> ReadFuture<B> {
    read_into_file(FileKind::Fs, file.index, file.generation, offset, buf)
}

/// [`read_into`] on a file of `kind`.
pub(crate) fn read_into_file<B: IoBufMut>(
    kind: FileKind,
    index: u16,
    generation: u32,
    offset: u64,
    mut buf: B,
) -> ReadFuture<B> {
    let (ptr, len, initial_len) = match spare_region(&mut buf) {
        Ok(region) => region,
        Err(e) => return ReadFuture::failed(e, buf),
    };
    let region = buf.region();
    with_state(|driver, executor| {
        // Safety: the future owns `buf`, or parks it on drop until the
        // operation completes (`ReadFuture::drop`), so the memory outlives
        // the kernel's use of it.
        let mut ctx = driver.make_ctx();
        match submit_with_key(executor, |key| unsafe {
            ctx.file_read(kind, index, generation, offset, ptr, len, region, key)
        }) {
            Ok((key, target)) => ReadFuture::new(key, target, initial_len, None, buf),
            Err(e) => ReadFuture::failed(e, buf),
        }
    })
}

/// Write to a file at the given offset from `buf`'s initialized bytes.
///
/// On io_uring this can run on the worker's io-wq pool; before Linux 6.13
/// that can delay the worker's connection closes. See
/// [the module docs](self#blocking-file-io-and-connection-closes-io_uring)
/// for when.
///
/// `buf` is any [`IoBuf`], such as a [`BytesMut`], a [`Bytes`](bytes::Bytes),
/// a `Vec<u8>` or an [`AlignedBuf`](crate::buf::AlignedBuf). The kernel reads
/// its `bytes_init()` bytes. The future yields `(io::Result<usize>, buf)`;
/// the buffer is returned unchanged.
///
/// If the future is dropped before the I/O completes, the buffer is kept
/// until the operation completes and then dropped. On io_uring a best-effort
/// `ASYNC_CANCEL` is also submitted. If the worker exits first, or the future
/// is dropped on a thread other than the worker that created it, the buffer
/// is leaked.
///
/// An operation that cannot be submitted resolves at once to
/// `(Err(e), buf)`, as for [`read_into`]; so does an initialized length above
/// `u32::MAX`, with [`io::ErrorKind::InvalidInput`]. A length above
/// `i32::MAX` is refused by macOS with `EINVAL` and written short by Linux,
/// which writes at most `0x7ffff000` bytes per call.
///
/// # Panics
///
/// Panics if called outside the ringline async executor, unless `buf` is
/// refused before submission (an initialized length above `u32::MAX`).
pub fn write_from<B: IoBuf>(file: File, offset: u64, buf: B) -> WriteFuture<B> {
    write_from_file(FileKind::Fs, file.index, file.generation, offset, buf)
}

/// [`write_from`] on a file of `kind`.
pub(crate) fn write_from_file<B: IoBuf>(
    kind: FileKind,
    index: u16,
    generation: u32,
    offset: u64,
    buf: B,
) -> WriteFuture<B> {
    let (ptr, len) = match init_region(&buf) {
        Ok(region) => region,
        Err(e) => return WriteFuture::failed(e, buf),
    };
    let region = buf.region();
    with_state(|driver, executor| {
        // Safety: the future owns `buf`, or parks it on drop until the
        // operation completes (`WriteFuture::drop`).
        let mut ctx = driver.make_ctx();
        match submit_with_key(executor, |key| unsafe {
            ctx.file_write(kind, index, generation, offset, ptr, len, region, key)
        }) {
            Ok((key, target)) => WriteFuture::new(key, target, None, buf),
            Err(e) => WriteFuture::failed(e, buf),
        }
    })
}

/// The spare capacity of `buf` a read writes into: its start, its length and
/// the initialized length before it.
pub(crate) fn spare_region<B: IoBufMut>(buf: &mut B) -> io::Result<(*mut u8, u32, usize)> {
    let initial_len = buf.bytes_init();
    let cap = buf.bytes_total();
    if initial_len >= cap {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "buffer has no spare capacity",
        ));
    }
    let spare = cap - initial_len;
    if spare > u32::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "spare capacity exceeds u32::MAX",
        ));
    }
    // Safety: `initial_len < bytes_total()`, so the offset is inside the
    // buffer's memory (`IoBufMut`'s contract).
    let ptr = unsafe { buf.stable_mut_ptr().add(initial_len) };
    Ok((ptr, spare as u32, initial_len))
}

/// The initialized bytes of `buf` a write sends: their start and length.
pub(crate) fn init_region<B: IoBuf>(buf: &B) -> io::Result<(*const u8, u32)> {
    let len = buf.bytes_init();
    if len > u32::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "buffer len exceeds u32::MAX",
        ));
    }
    Ok((buf.stable_ptr(), len as u32))
}

/// Allocate a disk-I/O key for the current task's operation and submit the
/// operation with it, releasing the key if the submission fails.
pub(crate) fn submit_with_key<T>(
    executor: &mut crate::runtime::Executor,
    submit: impl FnOnce(crate::runtime::DiskIoKey) -> io::Result<T>,
) -> io::Result<(crate::runtime::DiskIoKey, T)> {
    let task_id = CURRENT_TASK_ID.with(|c| c.get());
    let key = executor.begin_disk_io(task_id);
    match submit(key) {
        Ok(value) => Ok((key, value)),
        Err(e) => {
            executor.abandon_disk_io(key);
            Err(e)
        }
    }
}

/// Future returned by [`read_into()`] and [`nvme_read()`](crate::nvme_read).
///
/// Resolves to `(io::Result<usize>, B)`. On success the buffer's initialized
/// length is extended by the number of bytes read.
///
/// Polled from a task on another worker it stays pending until a task on the
/// owning worker drives it; polled outside the ringline executor it panics,
/// except that a future whose submission failed resolves on its first poll
/// wherever it is polled. Dropped on a thread other than the owning worker,
/// it leaks the buffer and leaves its result slot on the owning worker taken
/// until that worker exits.
#[must_use = "dropping a read's future discards its result, and on io_uring cancels the read"]
pub struct ReadFuture<B: IoBufMut = BytesMut> {
    key: crate::runtime::DiskIoKey,
    /// The user_data a drop cancels (io_uring).
    target: u64,
    initial_len: usize,
    /// For an NVMe read, the bytes a successful command transfers; its
    /// completion carries a status, not a count.
    fill: Option<u32>,
    buf: Option<B>,
    /// The worker whose executor holds `key`.
    owner: u32,
    /// The submission failed with this error: nothing is in flight, and the
    /// first poll returns it with the buffer.
    failed: Option<io::Error>,
}

impl<B: IoBufMut> ReadFuture<B> {
    /// A future that resolves at once to `(Err(error), buf)`.
    pub(crate) fn failed(error: io::Error, buf: B) -> Self {
        ReadFuture {
            key: 0,
            target: 0,
            initial_len: 0,
            fill: None,
            buf: Some(buf),
            owner: crate::runtime::waker::current_worker(),
            failed: Some(error),
        }
    }

    pub(crate) fn new(
        key: crate::runtime::DiskIoKey,
        target: u64,
        initial_len: usize,
        fill: Option<u32>,
        buf: B,
    ) -> Self {
        ReadFuture {
            key,
            target,
            initial_len,
            fill,
            buf: Some(buf),
            owner: crate::runtime::waker::current_worker(),
            failed: None,
        }
    }
}

// The future holds no self-references; `buf` is moved, never pinned.
impl<B: IoBufMut> Unpin for ReadFuture<B> {}

impl<B: IoBufMut> Future for ReadFuture<B> {
    type Output = (io::Result<usize>, B);

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let me = self.get_mut();
        assert!(me.buf.is_some(), "ReadFuture polled after completion");
        if let Some(error) = me.failed.take() {
            return Poll::Ready((Err(error), me.buf.take().expect("checked above")));
        }
        with_state(|_driver, executor| {
            // On another worker `key` names that worker's entry, and the
            // result is not there.
            if me.owner != crate::runtime::waker::current_worker() {
                return pending(cx);
            }
            let task_id = CURRENT_TASK_ID.with(|c| c.get());
            match executor.poll_disk_io(me.key, task_id) {
                Some((result, _)) if result < 0 => {
                    let buf = me.buf.take().expect("ReadFuture polled after completion");
                    Poll::Ready((
                        Err(crate::runtime::io::disk_io_error(me.fill.is_some(), result)),
                        buf,
                    ))
                }
                Some((result, _)) => {
                    let mut buf = me.buf.take().expect("ReadFuture polled after completion");
                    let n = me.fill.map_or(result as usize, |fill| fill as usize);
                    let n = n.min(buf.bytes_total().saturating_sub(me.initial_len));
                    // Safety: the operation wrote `n` bytes into the spare
                    // region [initial_len, initial_len + n), initializing
                    // them.
                    unsafe { buf.set_init(me.initial_len + n) };
                    Poll::Ready((Ok(n), buf))
                }
                None => pending(cx),
            }
        })
    }
}

impl<B: IoBufMut> Drop for ReadFuture<B> {
    fn drop(&mut self) {
        let Some(buf) = self.buf.take() else { return };
        if self.failed.is_some() {
            // Nothing was submitted.
            return;
        }
        drop_buffer(self.owner, self.key, self.target, buf);
    }
}

/// Future returned by [`write_from()`] and [`nvme_write()`](crate::nvme_write).
///
/// Resolves to `(io::Result<usize>, B)`. The buffer is returned unchanged
/// regardless of success or failure.
///
/// Polled from a task on another worker it stays pending until a task on the
/// owning worker drives it; polled outside the ringline executor it panics,
/// except that a future whose submission failed resolves on its first poll
/// wherever it is polled. Dropped on a thread other than the owning worker,
/// it leaks the buffer and leaves its result slot on the owning worker taken
/// until that worker exits.
#[must_use = "dropping a write's future discards its result, and on io_uring cancels the write"]
pub struct WriteFuture<B: IoBuf = BytesMut> {
    key: crate::runtime::DiskIoKey,
    /// The user_data a drop cancels (io_uring).
    target: u64,
    /// For an NVMe write, the bytes a successful command transfers; its
    /// completion carries a status, not a count.
    fill: Option<u32>,
    buf: Option<B>,
    /// The worker whose executor holds `key`.
    owner: u32,
    /// The submission failed with this error: nothing is in flight, and the
    /// first poll returns it with the buffer.
    failed: Option<io::Error>,
}

impl<B: IoBuf> WriteFuture<B> {
    /// A future that resolves at once to `(Err(error), buf)`.
    pub(crate) fn failed(error: io::Error, buf: B) -> Self {
        WriteFuture {
            key: 0,
            target: 0,
            fill: None,
            buf: Some(buf),
            owner: crate::runtime::waker::current_worker(),
            failed: Some(error),
        }
    }

    pub(crate) fn new(
        key: crate::runtime::DiskIoKey,
        target: u64,
        fill: Option<u32>,
        buf: B,
    ) -> Self {
        WriteFuture {
            key,
            target,
            fill,
            buf: Some(buf),
            owner: crate::runtime::waker::current_worker(),
            failed: None,
        }
    }
}

// The future holds no self-references; `buf` is moved, never pinned.
impl<B: IoBuf> Unpin for WriteFuture<B> {}

impl<B: IoBuf> Future for WriteFuture<B> {
    type Output = (io::Result<usize>, B);

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let me = self.get_mut();
        assert!(me.buf.is_some(), "WriteFuture polled after completion");
        if let Some(error) = me.failed.take() {
            return Poll::Ready((Err(error), me.buf.take().expect("checked above")));
        }
        with_state(|_driver, executor| {
            // On another worker `key` names that worker's entry, and the
            // result is not there.
            if me.owner != crate::runtime::waker::current_worker() {
                return pending(cx);
            }
            let task_id = CURRENT_TASK_ID.with(|c| c.get());
            match executor.poll_disk_io(me.key, task_id) {
                Some((result, _)) if result < 0 => {
                    let buf = me.buf.take().expect("WriteFuture polled after completion");
                    Poll::Ready((
                        Err(crate::runtime::io::disk_io_error(me.fill.is_some(), result)),
                        buf,
                    ))
                }
                Some((result, _)) => {
                    let buf = me.buf.take().expect("WriteFuture polled after completion");
                    let n = me.fill.map_or(result as usize, |fill| fill as usize);
                    Poll::Ready((Ok(n), buf))
                }
                None => pending(cx),
            }
        })
    }
}

impl<B: IoBuf> Drop for WriteFuture<B> {
    fn drop(&mut self) {
        let Some(buf) = self.buf.take() else { return };
        if self.failed.is_some() {
            // Nothing was submitted.
            return;
        }
        drop_buffer(self.owner, self.key, self.target, buf);
    }
}

/// Drop-side handler shared by [`ReadFuture`] and [`WriteFuture`]. Only the
/// owning worker's executor tracks `key`; dropped on another thread (the
/// futures are `Send` when `B` is), the operation may still be using `buf`
/// and no executor here can park it, so it is leaked (#575).
fn drop_buffer<B: 'static>(owner: u32, key: crate::runtime::DiskIoKey, target: u64, buf: B) {
    if crate::runtime::waker::current_worker() == owner {
        park_or_drop(key, target, Box::new(buf));
    } else {
        std::mem::forget(buf);
    }
}

/// Called from [`ReadFuture`] and [`WriteFuture`] drops. Inside a task poll
/// it calls [`park_buffer`]. Outside one (a connection's task dropped at
/// teardown) it queues the buffer on `ORPHANED_BUFFERS`, which
/// [`release_orphans`] passes to `park_buffer`.
fn park_or_drop(key: crate::runtime::DiskIoKey, target: u64, buf: Box<dyn std::any::Any>) {
    let Some(mut non_null) = CURRENT_DRIVER.with(|c| c.get()) else {
        // Outside the executor: a connection's task is dropped outside any
        // task poll. Queue the buffer; the event loop releases it after its
        // next task-poll pass.
        // If the queue is gone (the thread is exiting), leak the buffer
        // rather than free memory the operation may still write into.
        let mut pending = Some(buf);
        let _ = ORPHANED_BUFFERS.try_with(|orphans| {
            if let Some(buf) = pending.take() {
                orphans.borrow_mut().0.push((key, target, buf));
                if !crate::r203_mut(3) { crate::runtime::note_orphan_queued(); }
            }
        });
        if let Some(buf) = pending {
            std::mem::forget(buf);
        }
        return;
    };
    let completed = {
        let state = unsafe { non_null.as_mut() };
        let driver = unsafe { &mut *state.driver.as_mut() };
        let executor = unsafe { &mut *state.executor.as_mut() };
        park_buffer(driver, executor, key, target, buf)
    };
    // Dropped after the borrows of the driver and executor end.
    drop(completed);
}

/// Return `buf` for the caller to drop if its operation has completed (its
/// result has arrived), otherwise park it under `key`; `wake_disk_io` frees
/// it when the operation completes.
///
/// On io_uring, also submit a best-effort `ASYNC_CANCEL` of `target` to speed
/// up the completion, which then arrives with `-ECANCELED` or the natural
/// result. On the portable driver a disk-I/O pool thread runs the
/// operation, which may not have started yet, and there is nothing to
/// cancel, unless the backend runs it and can cancel it (`UringBackend`),
/// which is then asked to (`Driver::cancel_backend_disk`).
#[cfg_attr(not(has_io_uring), allow(unused_variables))]
fn park_buffer(
    driver: &mut crate::backend::ActiveDriver,
    executor: &mut crate::runtime::Executor,
    key: crate::runtime::DiskIoKey,
    target: u64,
    buf: Box<dyn std::any::Any>,
) -> Option<Box<dyn std::any::Any>> {
    if executor.take_disk_io_result(key).is_some() {
        // The operation has completed and released the buffer.
        return Some(buf);
    }
    executor.park_disk_io(key, buf);
    // The cancel CQE handler is a no-op (event_loop.rs), so the conn_index
    // encoded into the cancel SQE's own user_data is unused: pass 0 to
    // satisfy `UserData::encode`'s 24-bit guard.
    #[cfg(has_io_uring)]
    let _ = driver.ring.submit_async_cancel(target, 0);
    #[cfg(not(has_io_uring))]
    driver.cancel_backend_disk(key);
    None
}

/// Fsync a file: `fsync(2)`, which persists the writes to it.
///
/// The fsync waits in ringline, not submitted, until every write submitted
/// before it on `file` has completed, successfully or not, and then runs, so
/// it covers those writes without their futures being awaited first. Writes
/// through another handle opened on the same path are not waited for. A
/// write submitted after it does not wait for it, and is covered only if it
/// completes before the fsync runs. On macOS
/// `fsync(2)` does not flush the drive's own cache.
///
/// On io_uring this always runs on the worker's io-wq pool; before Linux 6.13
/// that can delay the worker's connection closes. See
/// [the module docs](self#blocking-file-io-and-connection-closes-io_uring).
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn fsync(file: File) -> io::Result<DiskIoFuture> {
    fsync_file(FileKind::Fs, file.index, file.generation)
}

/// [`fsync`] on a file of `kind`.
pub(crate) fn fsync_file(kind: FileKind, index: u16, generation: u32) -> io::Result<DiskIoFuture> {
    with_state(|driver, executor| {
        let mut ctx = driver.make_ctx();
        let (key, ()) =
            submit_with_key(executor, |key| ctx.file_fsync(kind, index, generation, key))?;
        Ok(DiskIoFuture::new(key, false))
    })
}

/// Close a file handle.
///
/// On success the handle is invalid when this returns, and a read, write or
/// fsync already issued on it completes against the file. On io_uring
/// nothing blocks the worker: the file's fixed-file slot is closed with
/// `IORING_OP_CLOSE` once no such operation is in flight (at once, or after
/// the last of them completes), and its slot in the file table is free when
/// that close completes, so until then an open can fail because the table is
/// full. On mio the slot is free when this returns, and the fd closes once
/// the operations already queued on it have finished.
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn close(file: File) -> io::Result<()> {
    close_file(FileKind::Fs, file.index, file.generation)
}

/// [`close`] on a file of `kind`.
pub(crate) fn close_file(kind: FileKind, index: u16, generation: u32) -> io::Result<()> {
    with_state(|driver, _| {
        let mut ctx = driver.make_ctx();
        ctx.file_close(kind, index, generation)
    })
}

/// Get file metadata (stat) for a path. A symbolic link is followed, so the
/// metadata is the target's and [`Metadata::is_symlink`] is false; see
/// [`symlink_metadata`] for the link's own.
///
/// On io_uring this always runs on the worker's io-wq pool; before Linux 6.13
/// that can delay the worker's connection closes. See
/// [the module docs](self#blocking-file-io-and-connection-closes-io_uring).
///
/// Returns a [`StatFuture`] that resolves to [`Metadata`] on success.
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn stat(path: impl AsRef<std::path::Path>) -> io::Result<StatFuture> {
    stat_with(path.as_ref(), false)
}

/// Get file metadata for a path without following a final symbolic link
/// (`lstat`; on io_uring a statx with `AT_SYMLINK_NOFOLLOW`). If the path
/// names a link, the metadata is the link's own and [`Metadata::is_symlink`]
/// is true; a trailing `/` makes the link be followed, as it does for `lstat`.
/// Any other path gives what [`stat`] gives.
///
/// Runs where [`stat`] runs, with the same effect on connection closes.
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn symlink_metadata(path: impl AsRef<std::path::Path>) -> io::Result<StatFuture> {
    stat_with(path.as_ref(), true)
}

fn stat_with(path: &std::path::Path, nofollow: bool) -> io::Result<StatFuture> {
    with_state(|driver, executor| {
        let mut ctx = driver.make_ctx();
        let (key, ()) = submit_with_key(executor, |key| ctx.fs_stat(path, nofollow, key))?;
        Ok(StatFuture {
            key,
            done: false,
            owner: crate::runtime::waker::current_worker(),
        })
    })
}

/// Future that resolves to the file's [`Metadata`]. Dropping it before it
/// resolves discards the result.
///
/// Polled from a task on another worker it stays pending until a task on the
/// owning worker drives it; polled outside the ringline executor it panics.
/// Dropped on a thread other than the owning worker, it leaves its result slot
/// on the owning worker taken until that worker exits.
// On io_uring the statx buffer is the command slab entry's, and on
// completion the handler converts it to `Metadata` and delivers it with the
// result. On mio the disk-I/O pool returns the `Metadata`.
pub struct StatFuture {
    key: crate::runtime::DiskIoKey,
    /// Set once `poll` has returned `Ready`: the result has been taken.
    done: bool,
    /// The worker whose executor holds `key`.
    owner: u32,
}

impl Future for StatFuture {
    type Output = io::Result<Metadata>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<Metadata>> {
        assert!(!self.done, "StatFuture polled after completion");
        let poll = with_state(|_driver, executor| {
            // On another worker `key` names that worker's entry, and the
            // result is not there.
            if self.owner != crate::runtime::waker::current_worker() {
                return pending(cx);
            }
            let task_id = CURRENT_TASK_ID.with(|c| c.get());
            match executor.poll_disk_io(self.key, task_id) {
                Some((result, _)) if result < 0 => {
                    Poll::Ready(Err(io::Error::from_raw_os_error(-result)))
                }
                Some((_, Some(metadata))) => Poll::Ready(Ok(metadata)),
                // Unreachable: a successful stat's completion carries its
                // metadata.
                Some((_, None)) => Poll::Ready(Err(io::Error::other("stat result missing"))),
                None => pending(cx),
            }
        });
        if poll.is_ready() {
            self.done = true;
        }
        poll
    }
}

impl Drop for StatFuture {
    fn drop(&mut self) {
        // Only the owning worker's executor holds the key. Dropped elsewhere
        // (the future is `Send`), the key stays held there (#575).
        if !self.done && crate::runtime::waker::current_worker() == self.owner {
            abandon_disk_io_key(self.key);
        }
    }
}

/// Forget a disk-I/O operation whose future was dropped before it resolved,
/// so its key and result are not held for the life of the worker (#574).
/// Inside a task poll this calls [`Executor::abandon_disk_io`]; outside one
/// (a connection's task dropped at teardown) it queues the key for
/// [`release_orphans`].
///
/// [`Executor::abandon_disk_io`]: crate::runtime::Executor::abandon_disk_io
pub(crate) fn abandon_disk_io_key(key: crate::runtime::DiskIoKey) {
    match CURRENT_DRIVER.with(|c| c.get()) {
        Some(mut non_null) => {
            let state = unsafe { non_null.as_mut() };
            let executor = unsafe { &mut *state.executor.as_mut() };
            executor.abandon_disk_io(key);
        }
        None => {
            let _ = ORPHANED_KEYS.try_with(|orphans| {
                orphans.borrow_mut().push(key);
                if !crate::r203_mut(2) { crate::runtime::note_orphan_queued(); }
            });
        }
    }
}

/// Rename a file.
///
/// On io_uring this always runs on the worker's io-wq pool; before Linux 6.13
/// that can delay the worker's connection closes. See
/// [the module docs](self#blocking-file-io-and-connection-closes-io_uring).
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn rename(
    from: impl AsRef<std::path::Path>,
    to: impl AsRef<std::path::Path>,
) -> io::Result<DiskIoFuture> {
    with_state(|driver, executor| {
        let mut ctx = driver.make_ctx();
        let (key, ()) = submit_with_key(executor, |key| {
            ctx.fs_rename(from.as_ref(), to.as_ref(), key)
        })?;
        Ok(DiskIoFuture::new(key, false))
    })
}

/// Remove a file (unlink).
///
/// On io_uring this always runs on the worker's io-wq pool; before Linux 6.13
/// that can delay the worker's connection closes. See
/// [the module docs](self#blocking-file-io-and-connection-closes-io_uring).
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn remove(path: impl AsRef<std::path::Path>) -> io::Result<DiskIoFuture> {
    with_state(|driver, executor| {
        let mut ctx = driver.make_ctx();
        let (key, ()) = submit_with_key(executor, |key| ctx.fs_unlink(path.as_ref(), key))?;
        Ok(DiskIoFuture::new(key, false))
    })
}

/// Create a directory.
///
/// On io_uring this always runs on the worker's io-wq pool; before Linux 6.13
/// that can delay the worker's connection closes. See
/// [the module docs](self#blocking-file-io-and-connection-closes-io_uring).
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn mkdir(path: impl AsRef<std::path::Path>, mode: u32) -> io::Result<DiskIoFuture> {
    with_state(|driver, executor| {
        let mut ctx = driver.make_ctx();
        let (key, ()) = submit_with_key(executor, |key| ctx.fs_mkdir(path.as_ref(), mode, key))?;
        Ok(DiskIoFuture::new(key, false))
    })
}

#[cfg(test)]
mod tests {
    use super::epoch_time;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn epoch_time_represents_times_before_1970() {
        assert_eq!(epoch_time(0, 0), UNIX_EPOCH);
        assert_eq!(epoch_time(10, 5), UNIX_EPOCH + Duration::new(10, 5));
        // -1 s and 5 ns: the kernel keeps nanoseconds non-negative.
        assert_eq!(
            epoch_time(-1, 5),
            UNIX_EPOCH - Duration::from_nanos(999_999_995)
        );
        // 1960-01-01T00:00:00Z.
        assert_eq!(
            epoch_time(-315_619_200, 0),
            UNIX_EPOCH - Duration::from_secs(315_619_200)
        );
        // Apple's form of 0.9 s before the epoch: seconds rounded toward
        // zero and a negative nanosecond field.
        assert_eq!(
            epoch_time(0, -900_000_000),
            UNIX_EPOCH - Duration::from_millis(900)
        );
        assert_eq!(
            epoch_time(-1, -500_000_000),
            UNIX_EPOCH - Duration::from_millis(1500)
        );
    }

    use super::*;

    #[test]
    fn builder_sets_each_field_and_default_keeps_the_rest() {
        let d = FsConfig::default();
        assert_eq!((d.max_files, d.max_commands_in_flight), (64, 256));
        let c = FsConfig::default().max_files(3).max_commands_in_flight(7);
        assert_eq!((c.max_files, c.max_commands_in_flight), (3, 7));
    }

    #[test]
    fn file_table_alloc_release() {
        let mut table = FsFileTable::new(4);
        let a = table.allocate().unwrap();
        let b = table.allocate().unwrap();
        assert_ne!(a, b);
        assert!(table.get(a).is_some());

        table.release(a);
        assert!(table.get(a).is_none());

        // Re-allocate reuses the slot.
        let c = table.allocate().unwrap();
        assert_eq!(c, a);
        // Generation incremented.
        assert_eq!(table.get(c).unwrap().generation, 1);
    }

    /// A slot reused 65,536 times does not repeat its first generation, so a
    /// handle kept from the first open stays stale (#862).
    #[test]
    fn generation_does_not_repeat_after_65536_releases() {
        let mut table = FsFileTable::new(1);
        let index = table.allocate().unwrap();
        let first = table.get(index).unwrap().generation;
        for _ in 0..65_536 {
            table.release(index);
            assert_eq!(table.allocate(), Some(index));
        }
        assert_ne!(table.get(index).unwrap().generation, first);
    }

    #[test]
    fn cmd_slab_alloc_release() {
        let mut slab = FsCmdSlab::new(8);
        let a = slab.allocate(0, FsOp::Read, 0).unwrap();
        let b = slab.allocate(1, FsOp::Write, 0).unwrap();
        assert!(slab.in_use(a));
        assert!(slab.in_use(b));

        let (file, op) = slab.release(a);
        assert_eq!(file, 0);
        assert_eq!(op, FsOp::Read);
        assert!(!slab.in_use(a));

        let (file, op) = slab.release(b);
        assert_eq!(file, 1);
        assert_eq!(op, FsOp::Write);
    }

    #[test]
    fn cmd_slab_clears_owned_data_on_release() {
        let mut slab = FsCmdSlab::new(4);
        let a = slab.allocate(0, FsOp::Statx, 0).unwrap();
        {
            let entry = slab.get_mut(a).unwrap();
            entry.path = Some(CString::new("/tmp/test").unwrap());
        }
        slab.release(a);
        // After release, the entry is not in use and its path is None.
        // We can verify by re-allocating and checking.
        let b = slab.allocate(0, FsOp::Read, 0).unwrap();
        assert_eq!(b, a);
        let entry = slab.get(b).unwrap();
        assert!(entry.path.is_none());
    }

    #[test]
    fn file_table_exhaustion() {
        let mut table = FsFileTable::new(2);
        assert!(table.allocate().is_some());
        assert!(table.allocate().is_some());
        assert!(table.allocate().is_none());
    }
}
