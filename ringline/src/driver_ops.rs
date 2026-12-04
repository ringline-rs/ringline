//! The operations shared code asks of a driver.
//!
//! Each driver's `DriverCtx` (`backend::uring::ctx`, `backend::portable::ctx`)
//! implements [`DriverOps`]. Shared code reaches the one this build runs
//! through `backend::DriverCtx`, made by `ActiveDriver::make_ctx`, so every
//! call resolves statically to one implementation. Nothing names
//! `dyn DriverOps`.
//!
//! The io_uring driver alone supports `send_parts` and the NVMe operations
//! here (`open_nvme_device`, `close_nvme_device`, `nvme_lba_size`,
//! `nvme_flush`); the portable driver's implementations refuse them with
//! [`io::ErrorKind::Unsupported`]. The trait does not cover every operation:
//! `nvme_read` and `nvme_write` are inherent methods of both contexts, and
//! io_uring-only operations such as `send_parts_awaited`,
//! `zero_copy_over_cap` and the batch checks are inherent methods of the
//! io_uring `DriverCtx`.
//!
//! [`DriverCore`] holds the borrows both contexts make of their driver's
//! state, so an operation whose body is the same on both drivers is a
//! default method here.

use std::io;
use std::net::SocketAddr;

use crate::buffer::send_copy::SendCopyPool;
use crate::fs::FileKind;
use crate::handler::{ConnId, ConnSendState};
use crate::runtime::DiskIoKey;
use crate::runtime::send_completion::SendId;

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
    /// `conn`. A driver without zero-copy sends refuses it with
    /// [`io::ErrorKind::Unsupported`]; only the io_uring arms of shared code
    /// call it.
    #[cfg_attr(not(has_io_uring), allow(dead_code))]
    fn send_parts(&mut self, conn: ConnId) -> io::Result<Self::PartsBuilder<'_>>;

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

    /// Start an outbound Unix-domain connect to `path`.
    fn start_connect_unix(
        &mut self,
        path: &std::path::Path,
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
    #[cfg(test)]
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
