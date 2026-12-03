//! The operations shared code asks of a driver.
//!
//! Each driver's `DriverCtx` (`backend::uring::ctx`, `backend::portable::ctx`)
//! implements [`DriverOps`]. Shared code reaches the one this build runs
//! through `backend::DriverCtx`, made by `ActiveDriver::make_ctx`, so every
//! call resolves statically to one implementation. Nothing names
//! `dyn DriverOps`.
//!
//! An operation only one driver supports is still a method here: the other
//! driver's implementation refuses it with [`io::ErrorKind::Unsupported`].

use std::io;
use std::net::SocketAddr;

use crate::fs::FileKind;
use crate::handler::ConnId;
use crate::runtime::DiskIoKey;
use crate::runtime::send_completion::SendId;

/// The operations shared code asks of a driver, on a `DriverCtx` borrowed
/// from it.
pub(crate) trait DriverOps {
    /// The builder [`send_parts`](Self::send_parts) returns: a scatter-gather
    /// send whose guard parts go out without a copy.
    type PartsBuilder<'b>
    where
        Self: 'b;

    /// What [`validate_file`](Self::validate_file) resolves a file to: the
    /// handle the driver submits the file's operations with.
    type FileRef;

    // ── worker ──────────────────────────────────────────────────────────

    /// Request shutdown of this worker's event loop.
    fn request_shutdown(&mut self);

    // ── sends ───────────────────────────────────────────────────────────

    /// Send a copy of `data` on `conn`, unawaited.
    #[cfg_attr(not(test), allow(dead_code))]
    fn send(&mut self, conn: ConnId, data: &[u8]) -> io::Result<()>;

    /// Send a copy of `data` on `conn`; the send's result settles `id`.
    fn send_awaited(&mut self, conn: ConnId, data: &[u8], id: SendId) -> io::Result<()>;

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

    /// The TLS session details of `conn`, if it is a TLS connection whose
    /// handshake has completed.
    fn tls_info(&self, conn: ConnId) -> Option<crate::tls::TlsInfo>;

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
    fn file_table(&self, kind: FileKind) -> Option<&crate::fs::FsFileTable>;

    /// The file table for `kind`, mutably.
    fn file_table_mut(&mut self, kind: FileKind) -> Option<&mut crate::fs::FsFileTable>;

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
    ) -> io::Result<(u16, u32)>;

    /// Submit an fsync of `file`, completing `key`.
    #[cfg(test)]
    fn fs_fsync(&mut self, file: crate::fs::File, key: DiskIoKey) -> io::Result<()>;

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
