//! The operations shared code asks of a driver.
//!
//! Each driver's `DriverCtx` (`backend::uring::ctx`, `backend::portable::ctx`)
//! implements [`DriverOps`]. Shared code reaches the one this build runs
//! through `backend::DriverCtx`, made by `ActiveDriver::make_ctx`, so every
//! call resolves statically to one implementation. Nothing names
//! `dyn DriverOps`.
//!
//! The io_uring driver alone supports the NVMe operations here
//! (`open_nvme_device`, `close_nvme_device`, `nvme_lba_size`, `nvme_flush`);
//! the portable driver's implementations refuse them with
//! [`io::ErrorKind::Unsupported`]. `send_parts` and the batch zero-copy
//! operations are supported on the io_uring driver and on the portable driver
//! running on `UringBackend` (`uring_engine_only`), and refused with
//! [`io::ErrorKind::Unsupported`] on `MioBackend` and `RingkernBackend`. The
//! trait does not cover every operation: `nvme_read` and `nvme_write` are
//! inherent methods of both contexts, and `send_parts_awaited`,
//! `zero_copy_over_cap` and the batch checks (`batch_plain_slots`,
//! `batch_plain_ready`) are inherent methods on `DriverCtx` where zero-copy
//! sends are compiled (`has_io_uring` and `uring_engine_only`).
//!
//! [`DriverCore`] holds the borrows both contexts make of their driver's
//! state, so an operation whose body is the same on both drivers is a
//! default method here.

use std::io;
use std::net::SocketAddr;
use std::task::{Context, Poll};

use crate::buffer::send_copy::SendCopyPool;
use crate::fs::FileKind;
use crate::handler::{ConnId, ConnSendState};
use crate::runtime::DiskIoKey;
use crate::runtime::Executor;
use crate::runtime::send_completion::SendId;

/// The send-pool slots a send batch takes
/// ([`DriverOps::batch_zero_copy_slots`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BatchSlots {
    /// The slots the batch cannot be sent without: on io_uring, one for a
    /// plaintext batch's copy parts and none for guards alone.
    pub(crate) required: usize,
    /// The batch is gathered into one slot when a slot is free: on io_uring,
    /// a plaintext batch with guards below `send_zc_threshold` that fits a
    /// slot.
    pub(crate) gathers: bool,
}

impl BatchSlots {
    /// `slots` slots that the batch needs whatever the pool holds.
    pub(crate) fn required(slots: usize) -> Self {
        BatchSlots {
            required: slots,
            gathers: false,
        }
    }

    /// The slots the batch takes when it is submitted with a slot free: what
    /// admission charges a batch that waits.
    pub(crate) fn taken(self) -> usize {
        self.required.max(usize::from(self.gathers))
    }
}

/// The socket option a `SockOptFuture` reads or writes on a TCP connection.
/// On mio a connection has at most one operation in flight; on io_uring an
/// install a dropped future left in flight and a new future's install can
/// both be (`ConnSendState::sockopt_req`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum SockOptReq {
    /// Read `SO_SNDBUF` (`SendHalf::send_buffer_size`).
    #[default]
    SendBuffer,
    /// Set `SO_MAX_PACING_RATE` to this many bytes per second
    /// (`SendHalf::set_max_pacing_rate`). Linux only.
    SetMaxPacingRate(u64),
    /// Read `SO_MAX_PACING_RATE`, as a 64-bit value. Tests read back what
    /// `SetMaxPacingRate` set through it on io_uring, where the connection
    /// has no descriptor of its own to read the option from.
    #[cfg(all(test, has_io_uring))]
    MaxPacingRate,
}

/// The driver state both drivers' `DriverCtx` hold, under the same names and
/// types. `make_ctx` fills it from the driver's fields of the same names,
/// except that `shutdown_requested` borrows `shutdown_local`, `tls_table`
/// points into the driver's `Option<TlsTable>` (null when it is `None`), and
/// `ticket_waiting` starts `false`.
pub(crate) struct DriverCore<'a> {
    pub(crate) connections: &'a mut crate::connection::ConnectionTable,
    pub(crate) send_copy_pool: &'a mut SendCopyPool,
    // SAFETY: Raw pointer for borrow splitting with the connection table.
    // Sound because: (1) single-threaded — a DriverCtx is only created and
    // used on the worker thread that owns the Driver; (2) the pointer is
    // derived from `&mut Driver` which is live for the entire duration of any
    // DriverCtx borrow; (3) no mutable alias exists while the DriverCtx holds
    // this pointer since it borrows the other Driver fields mutably via split
    // borrows. Null when plaintext (TLS feature disabled or no TLS config).
    pub(crate) tls_table: *mut crate::tls::TlsTable,
    /// The driver's `shutdown_local`.
    pub(crate) shutdown_requested: &'a mut bool,
    /// Whether to set TCP_NODELAY on outbound connections.
    pub(crate) tcp_nodelay: bool,
    /// Per-connection send queues for serializing sends.
    pub(crate) send_queues: &'a mut Vec<ConnSendState>,
    /// Worker-wide bounded-send results that no completion will carry, keyed
    /// by the id the submitting future holds; the driver's `settled_sends`,
    /// drained by the event loop into `Executor::complete_send`.
    ///
    /// A `DriverCtx` is a borrow of driver fields and has no executor access,
    /// so an operation it settles synchronously has nowhere else to go.
    pub(crate) settled_sends: &'a mut std::collections::VecDeque<(SendId, io::Result<u32>)>,
    /// Mirror of `Driver::capacity_released`: set when a copy-pool slot goes
    /// back to the pool so the event loop wakes the send-capacity head once
    /// per iteration rather than once per released slot.
    pub(crate) capacity_released: &'a mut bool,
    /// Filesystem file table. `None` when fs is not configured.
    pub(crate) fs_files: &'a mut Option<crate::fs::FsFileTable>,
    /// Direct I/O file table. `None` when direct I/O is not configured.
    pub(crate) direct_io_files: &'a mut Option<crate::fs::FsFileTable>,
    /// A bounded send, or (on io_uring) TLS output the send pool had no slots
    /// for (`ConnSendState::sealed`), waits on the connection this context is
    /// made for (`docs/send-pool-partition-design.md`, section 2). A
    /// non-waiting send that would take send-pool slots is then refused with
    /// [`ticket_waiting_error`](crate::handler::ticket_waiting_error), so it
    /// does not go out ahead of the waiting send or output. Set by the entry
    /// points of the non-waiting sends; false elsewhere.
    pub(crate) ticket_waiting: bool,
}

impl DriverCore<'_> {
    /// The file table for `kind`, if that subsystem is configured.
    fn file_table(&self, kind: FileKind) -> Option<&crate::fs::FsFileTable> {
        match kind {
            FileKind::Fs => self.fs_files.as_ref(),
            FileKind::DirectIo => self.direct_io_files.as_ref(),
        }
    }

    /// The file table for `kind`, mutably.
    fn file_table_mut(&mut self, kind: FileKind) -> Option<&mut crate::fs::FsFileTable> {
        match kind {
            FileKind::Fs => self.fs_files.as_mut(),
            FileKind::DirectIo => self.direct_io_files.as_mut(),
        }
    }
}

/// The operations shared code asks of a driver, on a `DriverCtx<'a>` borrowed
/// from it.
pub(crate) trait DriverOps<'a> {
    /// The builder [`send_parts`](Self::send_parts) returns: a scatter-gather
    /// send whose guard parts go out without a copy.
    type PartsBuilder<'b>
    where
        Self: 'b;

    /// What [`validate_file`](Self::validate_file) resolves a file to: the
    /// handle the driver submits the file's operations with.
    type FileRef;

    /// The driver state both contexts borrow.
    fn core(&self) -> &DriverCore<'_>;

    /// The driver state both contexts borrow, mutably.
    fn core_mut(&mut self) -> &mut DriverCore<'a>;

    // ── worker ──────────────────────────────────────────────────────────

    /// Request shutdown of this worker's event loop.
    /// The worker stops at its next shutdown check, which each driver's event
    /// loop makes once per iteration.
    fn request_shutdown(&mut self) {
        *self.core_mut().shutdown_requested = true;
    }

    // ── sends ───────────────────────────────────────────────────────────

    /// Send a copy of `data` on `conn`, unawaited.
    ///
    /// On `Err` nothing has been queued, except that a TLS encryption failure
    /// closes the connection. The io_uring `send_inner` documents its
    /// admission rules. Every public send attaches an id
    /// ([`send_awaited`](Self::send_awaited)), so only tests call this.
    #[cfg_attr(not(test), allow(dead_code))]
    fn send(&mut self, conn: ConnId, data: &[u8]) -> io::Result<()> {
        self.send_inner(conn, data, None, false)
    }

    /// [`send`](Self::send), with `id` attached to the send: it settles with
    /// `data.len()` once the send's last byte is written. On `Err` nothing was
    /// queued and `id` is the caller's to cancel.
    fn send_awaited(&mut self, conn: ConnId, data: &[u8], id: SendId) -> io::Result<()> {
        self.send_inner(conn, data, Some(id), false)
    }

    /// The body of [`send`](Self::send), [`send_awaited`](Self::send_awaited)
    /// and, with `bounded`, [`send_bounded`](Self::send_bounded): a driver
    /// whose bounded sends take another path ignores `bounded`.
    fn send_inner(
        &mut self,
        conn: ConnId,
        data: &[u8],
        id: Option<SendId>,
        bounded: bool,
    ) -> io::Result<()>;

    /// Send a copy of `data` on `conn` against the slots the send pool
    /// reserved for it; the send's result settles `id`.
    fn send_bounded(&mut self, conn: ConnId, data: &[u8], id: SendId) -> io::Result<()>;

    /// Begin a scatter-gather send of copy and zero-copy guard parts on
    /// `conn`. A driver without zero-copy sends (`MioBackend`,
    /// `RingkernBackend`) refuses it with [`io::ErrorKind::Unsupported`].
    #[cfg_attr(not(any(has_io_uring, uring_engine_only)), allow(dead_code))]
    fn send_parts(&mut self, conn: ConnId) -> io::Result<Self::PartsBuilder<'_>>;

    /// Whether a send batch on `conn_index` goes out through
    /// [`submit_batch_zero_copy`](Self::submit_batch_zero_copy) rather than
    /// gathered into one copy: a plaintext connection on a driver with zero-copy
    /// sends (`has_io_uring` or `uring_engine_only`). False on `MioBackend` and
    /// `RingkernBackend`.
    fn batch_zero_copy(&self, conn_index: u32) -> bool;

    /// The send-pool slots a [`batch_zero_copy`](Self::batch_zero_copy)
    /// batch of `parts` takes. `MioBackend` and `RingkernBackend` refuse it
    /// with [`io::ErrorKind::Unsupported`].
    fn batch_zero_copy_slots(
        &self,
        parts: &[crate::handler::SendPart<'_>],
    ) -> io::Result<BatchSlots>;

    /// Submit a [`batch_zero_copy`](Self::batch_zero_copy) batch of `parts`
    /// on `conn` under `id` through [`send_parts`](Self::send_parts), and
    /// return how many parts were submitted. Every check runs before a part
    /// is consumed, so on `Err` `parts` holds every part. `MioBackend` and
    /// `RingkernBackend` refuse it with [`io::ErrorKind::Unsupported`].
    fn submit_batch_zero_copy(
        &mut self,
        conn: ConnId,
        parts: &mut Vec<crate::handler::SendPart<'_>>,
        id: SendId,
    ) -> io::Result<usize>;

    // ── connection lifecycle ────────────────────────────────────────────

    /// Close `conn` once its queued sends drain.
    fn close(&mut self, conn: ConnId);

    /// Shut down `conn`'s write half once its queued sends drain.
    fn shutdown_write(&mut self, conn: ConnId);

    /// The TLS session details of `conn`, if it is a live TLS connection.
    /// Fields its handshake has not yet negotiated are `None`.
    fn tls_info(&self, conn: ConnId) -> Option<crate::tls::TlsInfo> {
        let core = self.core();
        let cs = core.connections.get(conn.index)?;
        if cs.generation != conn.generation {
            return None;
        }
        if core.tls_table.is_null() {
            return None;
        }
        // SAFETY: see `DriverCore::tls_table`.
        let tls_table = unsafe { &*core.tls_table };
        tls_table.get_info(conn.index)
    }

    /// Start an outbound TCP connect to `addr`.
    fn start_connect(
        &mut self,
        addr: SocketAddr,
        timeout: Option<std::time::Duration>,
    ) -> Result<ConnId, crate::error::Error>;

    /// Start an outbound Unix-domain connect to `addr`.
    fn start_connect_unix(
        &mut self,
        addr: &crate::backend::UnixAddr,
        timeout: Option<std::time::Duration>,
    ) -> Result<ConnId, crate::error::Error>;

    /// Start an outbound TLS connect to `addr`, verifying `server_name`.
    fn start_connect_tls(
        &mut self,
        addr: SocketAddr,
        server_name: &str,
        timeout: Option<std::time::Duration>,
    ) -> Result<ConnId, crate::error::Error>;

    /// Arm a connect timeout of `timeout_ms` on the connection in slot
    /// `conn_index`.
    fn arm_connect_timeout(&mut self, conn_index: u32, timeout_ms: u64);

    // ── NVMe ────────────────────────────────────────────────────────────

    /// Open the NVMe namespace `nsid` of the character device at `path`.
    fn open_nvme_device(&mut self, path: &str, nsid: u32) -> io::Result<crate::nvme::NvmeDevice>;

    /// Close an NVMe device opened by
    /// [`open_nvme_device`](Self::open_nvme_device).
    fn close_nvme_device(&mut self, device: crate::nvme::NvmeDevice) -> io::Result<()>;

    /// The logical block size of `device`.
    fn nvme_lba_size(&self, device: crate::nvme::NvmeDevice) -> io::Result<u32>;

    /// Submit a flush of `device`, completing `key`.
    fn nvme_flush(&mut self, device: crate::nvme::NvmeDevice, key: DiskIoKey) -> io::Result<()>;

    // ── files (fs and direct I/O) ───────────────────────────────────────

    /// The file table for `kind`, if that subsystem is configured.
    fn file_table(&self, kind: FileKind) -> Option<&crate::fs::FsFileTable> {
        self.core().file_table(kind)
    }

    /// The file table for `kind`, mutably.
    fn file_table_mut<'s>(&'s mut self, kind: FileKind) -> Option<&'s mut crate::fs::FsFileTable>
    where
        'a: 's,
    {
        self.core_mut().file_table_mut(kind)
    }

    /// Submit an open of `path` into `kind`'s file table, completing `key`;
    /// returns the slot and its generation. `nocache` asks the driver to
    /// bypass the page cache where `flags` cannot (`F_NOCACHE` on macOS); a
    /// driver for which `flags` already does ignores it.
    fn file_open(
        &mut self,
        kind: FileKind,
        path: &std::path::Path,
        flags: i32,
        mode: u32,
        nocache: bool,
        key: DiskIoKey,
    ) -> io::Result<(u16, u32)>;

    /// Submit an fsync of the file in `kind`'s slot `index`, completing `key`.
    fn file_fsync(
        &mut self,
        kind: FileKind,
        index: u16,
        generation: u32,
        key: DiskIoKey,
    ) -> io::Result<()>;

    /// Close the file in `kind`'s slot `index`.
    fn file_close(&mut self, kind: FileKind, index: u16, generation: u32) -> io::Result<()>;

    /// Check that `kind`'s slot `index` holds the file of `generation`, and
    /// return its handle.
    fn validate_file(
        &self,
        kind: FileKind,
        index: u16,
        generation: u32,
    ) -> io::Result<Self::FileRef>;

    /// Submit an open of `path` for direct I/O, completing `key`.
    fn direct_io_open(
        &mut self,
        path: &std::path::Path,
        options: crate::direct_io::DirectIoOpenOptions,
        key: DiskIoKey,
    ) -> io::Result<(u16, u32)>;

    /// Submit an open of `path` for the fs subsystem, completing `key`.
    fn fs_open(
        &mut self,
        path: &std::path::Path,
        flags: crate::fs::OpenFlags,
        mode: u32,
        key: DiskIoKey,
    ) -> io::Result<(u16, u32)> {
        self.file_open(FileKind::Fs, path, flags.0, mode, false, key)
    }

    /// Submit an fsync of `file`, completing `key`.
    #[cfg(all(test, not(uring_engine_only)))]
    fn fs_fsync(&mut self, file: crate::fs::File, key: DiskIoKey) -> io::Result<()> {
        self.file_fsync(FileKind::Fs, file.index, file.generation, key)
    }

    /// Submit a stat of `path`, completing `key`.
    fn fs_stat(&mut self, path: &std::path::Path, nofollow: bool, key: DiskIoKey)
    -> io::Result<()>;

    /// Submit a rename of `from` to `to`, completing `key`.
    fn fs_rename(
        &mut self,
        from: &std::path::Path,
        to: &std::path::Path,
        key: DiskIoKey,
    ) -> io::Result<()>;

    /// Submit an unlink of `path`, completing `key`.
    fn fs_unlink(&mut self, path: &std::path::Path, key: DiskIoKey) -> io::Result<()>;

    /// Submit a mkdir of `path`, completing `key`.
    fn fs_mkdir(&mut self, path: &std::path::Path, mode: u32, key: DiskIoKey) -> io::Result<()>;
}

/// The operations `runtime/io.rs` asks of the driver itself, where it holds
/// `&mut ActiveDriver` rather than a [`DriverOps`] context.
///
/// Both drivers implement it (`backend::uring::conn_io`,
/// `backend::portable::conn_io`), and shared code reaches the one this build
/// runs through `backend::ActiveDriver`, so every call resolves statically.
/// An operation the portable driver has only on `UringBackend` (the
/// zero-copy forward, sealed TLS output) or not at all is a no-op or returns
/// its idle value there, as listed on each method.
///
/// Shared code reaches two other parts of the drivers without this trait,
/// because both drivers have them under the same name and type, and the build
/// of each backend checks that:
///
/// - state both drivers hold under the same name and type, read as fields
///   (`connections`, `accumulators`, `send_queues`, `send_copy_pool`,
///   `arrival`, `wake_handle` and others): shared code borrows several of
///   them at once, which methods taking `&mut self` would not allow;
/// - the inherent methods `make_ctx`, `recv_buffered`, `recv_readable`,
///   `close_connection`, `abort` and `send_idle`. A trait method of the same
///   name would never be called, since an inherent method takes precedence.
pub(crate) trait DriverIo {
    /// Whether `forward_recv_buf` may detach the accumulator inside a reader
    /// callback, so the callback must be recorded
    /// (`runtime::io::in_reader_callback`) and the bytes it forwarded read
    /// back afterwards ([`take_forward_zc_consumed`](Self::take_forward_zc_consumed)).
    /// False on the portable driver, which forwards by copying, except in a
    /// `ringline_uring_backend` build.
    const ZERO_COPY_FORWARD: bool;

    // ── receive ─────────────────────────────────────────────────────────

    /// Whether `conn_index` receives directly into its accumulator (a
    /// plaintext TCP or Unix connection). The caller checks the generation.
    fn is_recv_direct(&self, conn_index: u32) -> bool;

    /// Mark a new outbound plaintext connection as receiving directly into
    /// its accumulator. A no-op on the portable driver, which derives it.
    fn mark_recv_direct(&mut self, conn_index: u32);

    /// Arm `conn_index`'s receive for a reader that has seen every buffered
    /// byte (`runtime::io::park_recv`). If the connection closed instead, the
    /// reader's error is recorded in `executor` and its task woken.
    fn arm_reader(&mut self, executor: &mut Executor, conn_index: u32, need: Option<usize>);

    /// Bytes a zero-copy `forward_recv_buf` detached from the accumulator
    /// during the closure that just ran, cleared as it is read. Always 0 on
    /// the portable driver outside a `ringline_uring_backend` build.
    fn take_forward_zc_consumed(&mut self, conn_index: u32) -> usize;

    /// `forward_recv_buf` of `data` on `conn`, whose generation the caller
    /// checked, sent from the detached accumulator under a guard when `data`
    /// is the whole accumulator inside the connection's reader callback.
    /// `None` when that path does not apply and the caller copies; always
    /// `None` on the portable driver outside a `ringline_uring_backend`
    /// build.
    fn forward_recv_buf_zero_copy(
        &mut self,
        executor: &mut Executor,
        conn: ConnId,
        data: &[u8],
    ) -> Option<io::Result<crate::runtime::io::SendCompletion>>;

    // ── connection lifecycle ────────────────────────────────────────────

    /// Close `conn_index` once its queued sends drain, sending a TLS
    /// connection's close_notify behind them. Both drivers call
    /// `close_connection_graceful`.
    fn close_graceful(&mut self, conn_index: u32);

    // ── sends ───────────────────────────────────────────────────────────

    /// Bring the send queues' sealed TLS output up to date. A no-op on the
    /// portable driver outside `ringline_uring_backend`, which holds no sealed
    /// output.
    fn sync_sealed_output(&mut self, executor: &mut Executor);

    /// Whether sealed TLS output waits on `conn_index`. Always false on the
    /// portable driver outside `ringline_uring_backend`.
    fn sealed_output_waiting(&self, conn_index: u32) -> bool;

    /// Whether `conn_index`'s TLS close_notify is queued, after which sends
    /// are refused.
    fn close_notify_queued(&self, conn_index: u32) -> bool;

    /// An error the driver recorded for `conn_index` of `generation` outside
    /// the executor's receive errors: the failed send's error while the
    /// connection reads its socket before its read half ends, and on io_uring
    /// the error a hangup peek took from the socket.
    fn recorded_conn_error(&self, conn_index: u32, generation: u32) -> Option<io::Error>;

    // ── writable and send buffer size ───────────────────────────────────

    /// Register `task` as the task a `writable` future on `conn_index` waits
    /// in. On io_uring `blocked` says whether it waits for queued and
    /// waiting sends rather than on the socket.
    fn register_writable(&mut self, conn_index: u32, task: u32, blocked: bool);

    /// Clear `conn_index`'s `writable` registration and event while they are
    /// still `task`'s. The caller checks the generation.
    fn clear_writable(&mut self, conn_index: u32, task: Option<u32>);

    /// The body of `WritableFuture::poll` after its refusal check.
    fn poll_writable(
        &mut self,
        executor: &mut Executor,
        fut: &mut crate::runtime::io::WritableFuture,
        task: u32,
        cx: &Context<'_>,
    ) -> Poll<io::Result<()>>;

    /// The body of `SockOptFuture::poll` after its refusal check. Resolves
    /// with the option's value for a read and 0 for a write.
    fn poll_sock_opt(
        &mut self,
        conn_index: u32,
        generation: u32,
        req: SockOptReq,
        submitted: &mut bool,
        task: u32,
        cx: &Context<'_>,
    ) -> Poll<io::Result<u64>>;

    /// A `SockOptFuture` is refused: clear what its submit
    /// registered, if the driver clears it here.
    fn sock_opt_refused(&mut self, conn_index: u32, generation: u32, submitted: &mut bool);

    /// A `SockOptFuture` that submitted is dropped.
    fn sock_opt_dropped(&mut self, conn_index: u32, generation: u32);

    // ── UDP ─────────────────────────────────────────────────────────────

    /// Send `data` to `peer` on socket `udp_index`, in `segment_size`
    /// datagrams when it is set.
    fn udp_send(
        &mut self,
        udp_index: u32,
        peer: SocketAddr,
        data: &[u8],
        segment_size: Option<u16>,
    ) -> Result<(), crate::error::UdpSendError>;

    /// Take socket `udp_index`'s pending send error: on the io_uring driver
    /// and in a `ringline_uring_backend` build, the first send completion error
    /// since the last report; elsewhere on the portable driver, the socket's
    /// `SO_ERROR`.
    fn udp_take_error(&mut self, udp_index: u32) -> io::Result<Option<io::Error>>;

    /// Return a received datagram's provided buffer `bid` to socket
    /// `udp_index`'s ring. A no-op on `MioBackend` and `RingkernBackend`,
    /// which hand out no provided buffers.
    fn release_udp_buf(&mut self, udp_index: u32, bid: u16);

    /// The body of `UdpSendReadyFuture::poll`. `yielded` is the future's own
    /// state, used only on `MioBackend` and `RingkernBackend`.
    fn poll_udp_send_ready(
        &mut self,
        executor: &mut Executor,
        udp_index: u32,
        yielded: &mut bool,
        cx: &Context<'_>,
    ) -> Poll<()>;
}

/// What `worker.rs` asks of the driver this build runs: the steps of
/// `RinglineBuilder::launch` that differ between drivers, a worker's event
/// loop, and the `Runtime` methods for registered regions and fixed-buffer
/// sends.
///
/// Associated functions and constants of `backend::ActiveDriver`, so every
/// call resolves statically. The io_uring driver implements it in
/// `backend::uring::launch`, the portable driver in
/// `backend::portable::launch`. On the portable driver the launch steps do
/// nothing and the region operations report
/// [`Unsupported`](io::ErrorKind::Unsupported) or their idle value, as listed
/// on each item.
pub(crate) trait DriverLaunch {
    /// Whether `AcceptMode::Merged` takes effect: TCP listeners accept on the
    /// worker rings. False on the portable driver, where a merged-mode config
    /// accepts as in pool mode.
    const MERGED_ACCEPT: bool;

    /// Whether the extra file slots (UDP sockets, files, NVMe devices) live
    /// in each worker's fixed file table, which the kernel checks against
    /// `RLIMIT_NOFILE` per table, so that the limit does not scale with the
    /// worker count. False on the portable driver, which keeps a process
    /// descriptor for each UDP socket and each open file in every worker.
    const PER_TABLE_FILES: bool;

    /// Whether connections live only in each worker's fixed file table, with
    /// no process descriptor, so that the limit counts them once rather than
    /// per worker. True on the io_uring driver, and on the portable driver in
    /// the `ringline_uring_backend` build (`UringBackend::register`); false
    /// on `MioBackend` and `RingkernBackend`, whose connections are process
    /// descriptors held in each worker.
    const PER_TABLE_CONNECTIONS: bool;

    /// The soft `RLIMIT_NOFILE` launch raises the limit to when the hard limit
    /// allows, above what the descriptors need (`nofile_requirement`), or 0
    /// for none. `UringBackend` sizes each worker's fixed file table as the
    /// smaller of its `Limits::max_fds` and the soft limit, and `max_fds`
    /// allows twice `max_connections`, since a connection can register
    /// before the `Close` of the one whose slot it took has run; it returns
    /// `max_fds`. The kernel refuses a fixed file table larger than the soft
    /// limit, and a table entry holds no process descriptor.
    fn nofile_wanted(_config: &crate::config::Config) -> u64 {
        0
    }

    /// Refuse a running kernel the driver cannot run on. Always `Ok` on
    /// `MioBackend` and `RingkernBackend`; `UringBackend` checks the Linux 6.8
    /// floor.
    fn check_kernel() -> Result<(), crate::error::Error>;

    /// Make sure `RLIMIT_MEMLOCK` covers what `workers` workers will charge
    /// to it, fitting the ring sizes in `config` when the hard limit is too
    /// low. Runs before the descriptor-limit check, since it can lower
    /// `max_connections`. Always `Ok` on `MioBackend` and `RingkernBackend`;
    /// `UringBackend` checks its rings, configured `registered_regions`,
    /// registered TLS send pool, and UDP provided buffer rings.
    fn ensure_memlock_limit(
        config: &mut crate::config::Config,
        workers: usize,
    ) -> Result<(), crate::error::Error>;

    /// Before the workers start, with
    /// [`fixed_buffer_sends`](crate::ConfigBuilder::fixed_buffer_sends) on:
    /// make room in `RLIMIT_MEMLOCK` for the fixed-buffer send probe, and
    /// with regions configured run the probe and mark which regions lie in
    /// base pages only. A no-op on `MioBackend` and `RingkernBackend`.
    fn prepare_fixed_buffer_sends(config: &mut crate::config::Config, workers: usize);

    /// Build worker `config`'s event loop. `wake` is the worker's
    /// `WakeSource` and the carrier other threads wake it through; each
    /// driver uses the half it needs. `MioBackend` drops `region_rx`, which it
    /// never reads; `UringBackend` and `RingkernBackend` drain it.
    #[allow(clippy::too_many_arguments)]
    fn new_event_loop<A: crate::runtime::handler::AsyncEventHandler>(
        config: &crate::config::Config,
        handler: A,
        accept_rx: Option<crate::handoff::Receiver<crate::acceptor::AcceptedConn>>,
        wake: (crate::wakeup::WakeSource, crate::wakeup::WakeFd),
        shutdown_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
        resolve_rx: Option<crossbeam_channel::Receiver<crate::resolver::ResolveResponse>>,
        resolve_tx: Option<crossbeam_channel::Sender<crate::resolver::ResolveResponse>>,
        resolver: Option<std::sync::Arc<crate::resolver::ResolverPool>>,
        spawn_rx: Option<crossbeam_channel::Receiver<crate::spawner::SpawnResponse>>,
        spawn_tx: Option<crossbeam_channel::Sender<crate::spawner::SpawnResponse>>,
        spawner: Option<std::sync::Arc<crate::spawner::SpawnerPool>>,
        blocking_rx: Option<crossbeam_channel::Receiver<crate::blocking::BlockingResponse>>,
        blocking_tx: Option<crossbeam_channel::Sender<crate::blocking::BlockingResponse>>,
        blocking_pool: Option<std::sync::Arc<crate::blocking::BlockingPool>>,
        region_rx: crate::region_registry::RegionControlRx,
    ) -> Result<crate::backend::AsyncEventLoop<A>, crate::error::Error>;

    /// The body of `Runtime::register_region`. `MioBackend` refuses it with
    /// [`Unsupported`](io::ErrorKind::Unsupported).
    fn register_region(
        registrar: &crate::region_registry::RegionRegistrar,
        fixed_buffer_sends: bool,
        region: crate::buffer::fixed::MemoryRegion,
    ) -> io::Result<crate::buffer::fixed::RegionId>;

    /// The body of `Runtime::fixed_buffer_sends`, with the setting
    /// `enabled`. Always
    /// [`Unsupported`](crate::FixedBufferSends::Unsupported) on `MioBackend`
    /// and `RingkernBackend`.
    fn fixed_buffer_sends(enabled: bool) -> crate::FixedBufferSends;

    /// The body of `Runtime::region_fixed_buffer_sends`, with the setting
    /// `enabled`. Always `None` on `MioBackend` and `RingkernBackend`.
    fn region_fixed_buffer_sends(
        registrar: &crate::region_registry::RegionRegistrar,
        enabled: bool,
        id: crate::buffer::fixed::RegionId,
    ) -> Option<crate::FixedBufferSends>;

    /// The body of `Runtime::unregister_region`. `MioBackend` refuses it with
    /// [`Unsupported`](io::ErrorKind::Unsupported).
    fn unregister_region(
        registrar: &crate::region_registry::RegionRegistrar,
        id: crate::buffer::fixed::RegionId,
    ) -> io::Result<()>;
}
