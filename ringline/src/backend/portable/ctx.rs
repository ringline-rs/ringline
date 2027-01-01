//! The portable driver's `DriverCtx`: a short-lived borrow of driver fields,
//! built by `Driver::make_ctx`, and its implementation.

use std::io;
use std::net::SocketAddr;

use crate::driver_ops::DriverOps;
use crate::fs::FileKind;
use crate::handler::*;

/// A short-lived borrow of driver fields, built by `Driver::make_ctx`.
pub(crate) struct DriverCtx<'a> {
    /// The state both drivers' contexts borrow (`driver_ops::DriverCore`).
    pub(crate) core: crate::driver_ops::DriverCore<'a>,
    /// See `Driver::connect_slots`.
    pub(crate) connect_slots:
        &'a mut Vec<Option<crate::backend::portable::driver::InFlightConnect>>,
    pub(crate) connect_slots_free: &'a mut Vec<u32>,
    /// Per-connection sends not yet submitted (mio backend; see
    /// `Driver::queued_sends`). `DriverCtx::send` pushes here; the pass
    /// before each wait submits them.
    pub(crate) queued_sends:
        &'a mut Vec<std::collections::VecDeque<crate::backend::portable::driver::PendingSend>>,
    /// Per connection: its stream's state on the backend (for
    /// `shutdown_write` and `start_connect`).
    pub(crate) backend_conns: &'a mut Vec<crate::backend::portable::driver::BackendConn>,
    /// The worker's backend (for `start_connect`).
    pub(crate) backend: &'a mut crate::backend::portable::PortableBackend,
    /// Slab of in-flight zero-copy sends on `UringBackend`.
    #[cfg(uring_engine_only)]
    pub(crate) send_slab: &'a mut crate::buffer::send_slab::InFlightSendSlab,
    /// `Config::send_zc_threshold`, for zero-copy sends on `UringBackend`.
    #[cfg(uring_engine_only)]
    pub(crate) send_zc_threshold: u32,
    /// `Config::zero_copy_hold_cap`, for zero-copy sends on `UringBackend`.
    #[cfg(uring_engine_only)]
    pub(crate) zero_copy_hold_cap: usize,
    /// Set when a [`SendBuilder`] with an awaited id queued or settled that id.
    /// `AsyncSendBuilder::build` reads it after its closure returns.
    #[cfg(uring_engine_only)]
    pub(crate) parts_id_carried: bool,
    /// See `Driver::sealed_dirty`.
    #[cfg(uring_engine_only)]
    pub(crate) sealed_dirty: &'a mut Vec<u32>,
    /// See `Driver::sealed_bytes`.
    #[cfg(uring_engine_only)]
    pub(crate) sealed_bytes: &'a mut usize,
    /// See `Driver::tls_send_chunks`.
    #[cfg(uring_engine_only)]
    pub(crate) tls_send_chunks: &'a mut Vec<crate::tls::backend_portable_uring::PoolChunk>,
    pub(crate) pending_closes: &'a mut Vec<u32>,
    /// Per-connection connect timeout deadlines.
    pub(crate) connect_deadlines: &'a mut Vec<Option<std::time::Instant>>,
    /// `Driver::connect_deadline_min`.
    pub(crate) connect_deadline_min: &'a mut Option<std::time::Instant>,
    pub(crate) sends_dirty: &'a mut Vec<u32>,
    pub(crate) sends_dirty_flag: &'a mut Vec<bool>,
    pub(crate) connect_pending: &'a mut u32,
    /// This worker's disk I/O pool.
    pub(crate) disk_io_pool: &'a Option<std::sync::Arc<crate::disk_io_pool::DiskIoPool>>,
    /// Per-worker disk I/O response send channel (included in each request).
    pub(crate) disk_io_tx:
        &'a Option<crossbeam_channel::Sender<crate::disk_io_pool::DiskIoResponse>>,
    /// Wake handle for this worker (used to wake after disk I/O completion).
    pub(crate) wake_handle: crate::wakeup::WakeFd,
    /// See `Driver::disk_io_wake_pending`.
    pub(crate) disk_io_wake_pending: &'a std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Keys of pool operations not yet drained; see `Driver::disk_io_in_flight`.
    pub(crate) disk_io_in_flight: &'a mut std::collections::HashMap<
        crate::runtime::DiskIoKey,
        crate::disk_io_pool::PoolSubsystem,
    >,
    /// See `Driver::disk_io_counts`.
    pub(crate) disk_io_counts: &'a mut [u16; 2],
    /// See `Driver::disk_io_limits`.
    pub(crate) disk_io_limits: [Option<u16>; 2],
    /// See `Driver::disk_io_borrowing`.
    pub(crate) disk_io_borrowing: &'a mut std::collections::HashSet<crate::runtime::DiskIoKey>,
    /// See `Driver::write_orders`.
    pub(crate) write_orders:
        &'a mut crate::disk_order::WriteOrders<crate::backend::portable::driver::HeldFsync>,
    /// Filesystem fds, indexed by file slot.
    pub(crate) fs_fds: &'a mut Vec<Option<std::sync::Arc<std::os::fd::OwnedFd>>>,
    /// Pending fs_open requests: maps disk-I/O key → file_index.
    pub(crate) pending_fs_opens:
        &'a mut std::collections::HashMap<crate::runtime::DiskIoKey, (FileKind, u16)>,
    /// Direct I/O fds, indexed by file slot.
    pub(crate) direct_io_fds: &'a mut Vec<Option<std::sync::Arc<std::os::fd::OwnedFd>>>,
    /// See `Driver::disk_slots`.
    pub(crate) disk_slots: &'a mut Vec<
        Option<(
            crate::runtime::DiskIoKey,
            crate::backend::portable::BackendFd,
        )>,
    >,
    pub(crate) disk_slots_free: &'a mut Vec<u32>,
    /// See `Driver::fs_meta_slots`.
    #[cfg(uring_engine_only)]
    pub(crate) fs_meta_slots: &'a mut Vec<Option<crate::backend::portable::driver::InFlightFsMeta>>,
    #[cfg(uring_engine_only)]
    pub(crate) fs_meta_slots_free: &'a mut Vec<u32>,
    /// See `Driver::deferred_file_closes`.
    #[cfg(uring_engine_only)]
    pub(crate) deferred_file_closes: &'a mut std::collections::HashMap<
        crate::disk_order::OrderKey,
        crate::backend::portable::BackendFd,
    >,
    /// See `Driver::fs_backend_fds`.
    pub(crate) fs_backend_fds: &'a mut Vec<Option<crate::backend::portable::BackendFd>>,
    /// See `Driver::direct_io_backend_fds`.
    pub(crate) direct_io_backend_fds: &'a mut Vec<Option<crate::backend::portable::BackendFd>>,
    /// See `Driver::nvme_devices`.
    #[cfg(uring_engine_only)]
    pub(crate) nvme_devices: &'a mut Option<crate::nvme::NvmeDeviceTable>,
    /// See `Driver::nvme_backend_fds`.
    #[cfg(uring_engine_only)]
    pub(crate) nvme_backend_fds: &'a mut Vec<Option<crate::backend::portable::BackendFd>>,
    /// See `Driver::nvme_cmd_slab`.
    #[cfg(uring_engine_only)]
    pub(crate) nvme_cmd_slab: &'a mut Option<crate::nvme::NvmeCmdSlab>,
    /// See `Driver::nvme_op_seq`.
    #[cfg(uring_engine_only)]
    pub(crate) nvme_op_seq: &'a mut u16,
}

impl<'a> DriverCtx<'a> {
    /// Queue a TLS connection's close_notify alert through its send queue
    /// from `DriverCtx::close`.
    fn queue_tls_close_notify(&mut self, conn: ConnId) {
        let idx = conn.index as usize;
        #[cfg(not(uring_engine_only))]
        {
            let tls_table = unsafe { &mut *self.core.tls_table };
            let Some(alert) = crate::tls::backend_mio::close_notify_mio(tls_table, conn.index)
            else {
                return;
            };
            self.backend_conns[idx].close_notify_queued = true;
            self.queued_sends[idx]
                .push_back(crate::backend::portable::driver::PendingSend::plain(alert));
            self.mark_send_dirty(idx);
        }
        #[cfg(uring_engine_only)]
        {
            let tls_table = unsafe { &mut *self.core.tls_table };
            let hold = self.core.send_queues[idx].sealed.is_some();
            let mut chunks = Vec::new();
            let mut held = Vec::new();
            tls_table.send_close_notify_queued(
                conn.index,
                conn.generation,
                self.core.send_copy_pool,
                &mut crate::tls::backend_portable_uring::TlsOutput {
                    chunks: &mut chunks,
                    held: &mut held,
                    hold,
                },
            );
            let queued_any = !chunks.is_empty();
            for chunk in chunks {
                self.queued_sends[idx].push_back(
                    crate::backend::portable::driver::PendingSend::pool_slot(
                        chunk.slot,
                        chunk.ptr,
                        chunk.len as usize,
                        None,
                    ),
                );
            }
            if queued_any {
                self.mark_send_dirty(idx);
            }
            let alert = tls_table.close_notify_sent(conn.index);
            let held_any = if !held.is_empty() {
                if hold_sealed(
                    &mut self.core.send_queues[idx],
                    self.core.send_copy_pool,
                    self.sealed_dirty,
                    self.sealed_bytes,
                    conn.index,
                    &held,
                    alert,
                    false,
                ) {
                    true
                } else {
                    if alert {
                        crate::metrics::POOL.increment(crate::metrics::pool::CLOSE_NOTIFY_DROPPED);
                        self.backend_conns[idx].close_notify_queued = false;
                        tls_table.close_notify_dropped(conn.index);
                    }
                    false
                }
            } else {
                false
            };
            if queued_any || held_any {
                self.backend_conns[idx].close_notify_queued = true;
            }
        }
    }

    /// Return an unfilled admission permit to the copy pool and record that
    /// capacity came back, so the event loop wakes the send-capacity head.
    fn release_permit(&mut self, permit: crate::buffer::send_copy::SlotReservation) {
        self.core.send_copy_pool.release_reservation(permit);
        *self.core.capacity_released = true;
    }

    /// Discard every queued send for `idx`, failing each bounded entry's id
    /// with `err()` and returning its permit — the `DriverCtx` form of
    /// [`crate::backend::portable::driver::Driver::clear_pending_sends`]. A
    /// bare `queued_sends[idx].clear()` would drop live `SlotReservation`s.
    fn clear_pending_sends(&mut self, idx: usize, err: impl Fn() -> io::Error) {
        crate::backend::portable::driver::clear_pending_sends_into(
            &mut self.queued_sends[idx],
            self.core.send_copy_pool,
            #[cfg(uring_engine_only)]
            self.send_slab,
            self.core.settled_sends,
            self.core.capacity_released,
            err,
        );
    }

    /// Record `idx` in the dirty-sends list so the pass before the next
    /// wait submits its sends (`Driver::mark_send_dirty`).
    fn mark_send_dirty(&mut self, idx: usize) {
        if !self.sends_dirty_flag[idx] {
            self.sends_dirty_flag[idx] = true;
            self.sends_dirty.push(idx as u32);
        }
    }

    /// Validate an NVMe device handle and return `(backend_fd, nsid)`.
    #[cfg(uring_engine_only)]
    fn validate_nvme_device(
        &self,
        device: crate::nvme::NvmeDevice,
    ) -> io::Result<(crate::backend::portable::BackendFd, u32)> {
        let devices = self
            .nvme_devices
            .as_ref()
            .ok_or_else(|| io::Error::other("NVMe not configured"))?;
        let dev = devices
            .get(device.index)
            .ok_or_else(|| io::Error::other("invalid NVMe device handle"))?;
        if dev.closing || dev.generation != device.generation {
            return Err(io::Error::other("stale NVMe device handle"));
        }
        let backend_fd = self
            .nvme_backend_fds
            .get(device.index as usize)
            .and_then(|f| *f)
            .ok_or_else(|| io::Error::other("invalid NVMe device handle"))?;
        Ok((backend_fd, dev.nsid))
    }

    /// Submit an NVMe passthrough command (`Op::UringCmd80`) to `UringBackend`.
    #[cfg(uring_engine_only)]
    #[allow(clippy::too_many_arguments)]
    unsafe fn submit_nvme_cmd(
        &mut self,
        device: crate::nvme::NvmeDevice,
        backend_fd: crate::backend::portable::BackendFd,
        cmd: &crate::nvme::NvmeUringCmd,
        buf_addr: u64,
        buf_len: u32,
        region: crate::buffer::fixed::RegionId,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<u64> {
        use crate::backend::completion_backend::{CompletionBackend as _, Op};
        use crate::backend::portable::driver::{UD_NVME, encode_user_data};
        let slab = self
            .nvme_cmd_slab
            .as_mut()
            .ok_or_else(|| io::Error::other("NVMe not configured"))?;
        let slab_idx = slab.allocate(device.index, key).ok_or_else(|| {
            io::Error::new(io::ErrorKind::WouldBlock, "NVMe command slab exhausted")
        })?;
        let seq = *self.nvme_op_seq;
        *self.nvme_op_seq = seq.wrapping_add(1);
        let payload = (u32::from(seq) << 16) | u32::from(slab_idx);
        let ud = encode_user_data(UD_NVME, u32::from(device.index), payload);
        if let Some(slab) = self.nvme_cmd_slab.as_mut() {
            slab.set_user_data(slab_idx, ud);
        }
        let cmd_bytes = cmd.to_bytes();
        let op = Op::UringCmd80 {
            fd: backend_fd,
            cmd_op: crate::nvme::NVME_URING_CMD_IO,
            cmd: &raw const cmd_bytes,
            buf_addr,
            buf_len,
            region,
        };
        // SAFETY: `cmd_bytes` lives for the duration of `submit`, and the
        // caller keeps any data buffer referenced by `cmd` valid until the
        // completion arrives.
        match unsafe { self.backend.submit(op, ud) } {
            Ok(()) => {
                if let Some(devices) = self.nvme_devices.as_mut()
                    && let Some(dev) = devices.get_mut(device.index)
                {
                    dev.in_flight += 1;
                }
                Ok(ud)
            }
            Err(e) => {
                if let Some(slab) = self.nvme_cmd_slab.as_mut() {
                    slab.release(slab_idx);
                }
                Err(e)
            }
        }
    }

    /// Submit an NVMe read command.
    ///
    /// On `UringBackend` (`--cfg ringline_uring_backend`), submits
    /// `IORING_OP_URING_CMD` (with `IORING_URING_CMD_FIXED` when `region`
    /// names a registered region); on other portable backends, returns
    /// `Unsupported`.
    ///
    /// # Safety
    ///
    /// `buf_addr` must point to a valid, aligned buffer of at least `buf_len`
    /// bytes that remains valid and exclusively accessible until the
    /// corresponding completion arrives.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn nvme_read(
        &mut self,
        device: crate::nvme::NvmeDevice,
        lba: u64,
        num_blocks: u16,
        buf_addr: u64,
        buf_len: u32,
        region: crate::buffer::fixed::RegionId,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<u64> {
        #[cfg(not(uring_engine_only))]
        {
            let _ = (device, lba, num_blocks, buf_addr, buf_len, region, key);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "NVMe passthrough requires the io_uring backend",
            ))
        }
        #[cfg(uring_engine_only)]
        {
            use crate::backend::completion_backend::{Caps, CompletionBackend as _};
            if !self.backend.caps().contains(Caps::NVME) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "NVMe passthrough requires the io_uring backend",
                ));
            }
            if num_blocks == 0 {
                return Err(io::Error::other("num_blocks must be >= 1"));
            }
            let (backend_fd, nsid) = self.validate_nvme_device(device)?;
            if region != crate::buffer::fixed::RegionId::UNREGISTERED {
                self.backend
                    .validate_region(region, buf_addr as *const u8, buf_len)?;
            }
            let cmd = crate::nvme::NvmeUringCmd::read(nsid, lba, num_blocks, buf_addr, buf_len);
            // SAFETY: caller's contract on `buf_addr..buf_addr + buf_len`.
            unsafe {
                self.submit_nvme_cmd(device, backend_fd, &cmd, buf_addr, buf_len, region, key)
            }
        }
    }

    /// Submit an NVMe write command.
    ///
    /// On `UringBackend` (`--cfg ringline_uring_backend`), submits
    /// `IORING_OP_URING_CMD` (with `IORING_URING_CMD_FIXED` when `region`
    /// names a registered region); on other portable backends, returns
    /// `Unsupported`.
    ///
    /// # Safety
    ///
    /// `buf_addr` must point to a valid, aligned buffer of at least `buf_len`
    /// bytes that remains valid and exclusively accessible until the
    /// corresponding completion arrives.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn nvme_write(
        &mut self,
        device: crate::nvme::NvmeDevice,
        lba: u64,
        num_blocks: u16,
        buf_addr: u64,
        buf_len: u32,
        region: crate::buffer::fixed::RegionId,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<u64> {
        #[cfg(not(uring_engine_only))]
        {
            let _ = (device, lba, num_blocks, buf_addr, buf_len, region, key);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "NVMe passthrough requires the io_uring backend",
            ))
        }
        #[cfg(uring_engine_only)]
        {
            use crate::backend::completion_backend::{Caps, CompletionBackend as _};
            if !self.backend.caps().contains(Caps::NVME) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "NVMe passthrough requires the io_uring backend",
                ));
            }
            if num_blocks == 0 {
                return Err(io::Error::other("num_blocks must be >= 1"));
            }
            let (backend_fd, nsid) = self.validate_nvme_device(device)?;
            if region != crate::buffer::fixed::RegionId::UNREGISTERED {
                self.backend
                    .validate_region(region, buf_addr as *const u8, buf_len)?;
            }
            let cmd = crate::nvme::NvmeUringCmd::write(nsid, lba, num_blocks, buf_addr, buf_len);
            // SAFETY: caller's contract on `buf_addr..buf_addr + buf_len`.
            unsafe {
                self.submit_nvme_cmd(device, backend_fd, &cmd, buf_addr, buf_len, region, key)
            }
        }
    }

    // ── Disk-I/O pool ─────────────────────────────────────────────────

    /// Submit work to the disk I/O pool as the operation `key`.
    /// `borrows` is true when `work` reads or writes through a caller's
    /// buffer address, which worker exit must then wait for. Fails when
    /// `subsystem` is not configured, or already has its
    /// `max_commands_in_flight` operations submitted and not drained.
    fn submit_disk_io(
        &mut self,
        subsystem: crate::disk_io_pool::PoolSubsystem,
        work: Box<dyn FnOnce() -> crate::disk_io_pool::DiskIoResult + Send>,
        borrows: bool,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        self.submit_disk_io_ordered(subsystem, work, borrows, None, key)
    }

    /// [`submit_disk_io`](Self::submit_disk_io) for a write or an fsync on
    /// a file. A write is recorded in `write_orders`; an fsync is held there,
    /// not sent, until the writes submitted before it on the file complete
    /// (#905). A held fsync counts against the bound.
    fn submit_disk_io_ordered(
        &mut self,
        subsystem: crate::disk_io_pool::PoolSubsystem,
        work: Box<dyn FnOnce() -> crate::disk_io_pool::DiskIoResult + Send>,
        borrows: bool,
        order: Option<DiskOrder>,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        // An unconfigured subsystem fails first, with io_uring's error, even
        // when this worker has no pool. A missing pool with the subsystem
        // configured is unreachable through `ConfigBuilder`, which refuses it
        // on this backend.
        let limit =
            self.disk_io_limits[subsystem as usize].ok_or_else(|| subsystem.not_configured())?;
        let pool = self.disk_io_pool.as_ref().ok_or_else(|| {
            io::Error::new(io::ErrorKind::Unsupported, "disk I/O pool not configured")
        })?;
        let tx = self.disk_io_tx.as_ref().ok_or_else(|| {
            io::Error::new(io::ErrorKind::Unsupported, "disk I/O pool not configured")
        })?;
        if self.disk_io_counts[subsystem as usize] >= limit {
            return Err(subsystem.exhausted());
        }

        #[cfg(not(uring_engine_only))]
        let to_send = match order {
            Some(DiskOrder::Sync(file)) => self.write_orders.sync(file, (key, work)),
            _ => Some((key, work)),
        };
        #[cfg(uring_engine_only)]
        let to_send = match order {
            Some(DiskOrder::Sync(file)) => self
                .write_orders
                .sync(
                    file,
                    crate::backend::portable::driver::HeldFsync::Pool((key, work)),
                )
                .map(|h| match h {
                    crate::backend::portable::driver::HeldFsync::Pool(req) => req,
                    crate::backend::portable::driver::HeldFsync::Backend { .. } => {
                        unreachable!("sync just passed HeldFsync::Pool")
                    }
                }),
            _ => Some((key, work)),
        };
        if let Some((key, work)) = to_send {
            crate::disk_io_pool::send_request(
                pool,
                tx,
                self.wake_handle,
                self.disk_io_wake_pending,
                key,
                work,
            )?;
        }
        self.disk_io_in_flight.insert(key, subsystem);
        self.disk_io_counts[subsystem as usize] += 1;
        if borrows {
            self.disk_io_borrowing.insert(key);
        }
        if let Some(DiskOrder::Write(file)) = order {
            self.write_orders.begin_write(file, key);
        }

        Ok(())
    }

    /// Submit `op`, a `Read` or `Write` on the file `(kind, index)`, to the
    /// backend as the operation `key`, if the backend runs the file's
    /// operations (`Driver::fs_backend_fds`) and `len` is at most
    /// `FILE_OP_MAX_LEN`; `None` otherwise, for the caller to send it to the
    /// pool. Counted, bounded and ordered as a pool request is; the
    /// completion is `UD_DISK`.
    ///
    /// # Safety
    ///
    /// The buffer `op` names stays valid until the completion: the caller's
    /// promise for `file_read`'s and `file_write`'s buffer.
    unsafe fn submit_backend_file(
        &mut self,
        kind: FileKind,
        index: u16,
        op: impl FnOnce(
            crate::backend::portable::BackendFd,
        )
            -> crate::backend::completion_backend::Op<crate::backend::portable::BackendFd>,
        len: u32,
        order: Option<DiskOrder>,
        key: crate::runtime::DiskIoKey,
    ) -> Option<io::Result<()>> {
        let fds = match kind {
            FileKind::Fs => &*self.fs_backend_fds,
            FileKind::DirectIo => &*self.direct_io_backend_fds,
        };
        let fd = (*fds.get(index as usize)?)?;
        if len > crate::backend::completion_backend::FILE_OP_MAX_LEN {
            return None;
        }
        let subsystem = kind.pool_subsystem();
        let Some(limit) = self.disk_io_limits[subsystem as usize] else {
            return Some(Err(subsystem.not_configured()));
        };
        if self.disk_io_counts[subsystem as usize] >= limit {
            return Some(Err(subsystem.exhausted()));
        }
        let slot = match self.disk_slots_free.pop() {
            Some(slot) => slot,
            None => {
                self.disk_slots.push(None);
                (self.disk_slots.len() - 1) as u32
            }
        };
        self.disk_slots[slot as usize] = Some((key, fd));
        let user_data = crate::backend::portable::driver::encode_user_data(
            crate::backend::portable::driver::UD_DISK,
            0,
            slot,
        );
        use crate::backend::completion_backend::CompletionBackend as _;
        // SAFETY: the caller's promise for the buffer.
        if let Err(e) = unsafe { self.backend.submit(op(fd), user_data) } {
            self.disk_slots[slot as usize] = None;
            self.disk_slots_free.push(slot);
            return Some(Err(e));
        }
        self.disk_io_in_flight.insert(key, subsystem);
        self.disk_io_counts[subsystem as usize] += 1;
        self.disk_io_borrowing.insert(key);
        if let Some(DiskOrder::Write(file)) = order {
            self.write_orders.begin_write(file, key);
        }
        Some(Ok(()))
    }

    /// Submit an fs metadata operation (`OpenAt`, `Statx`, `RenameAt`,
    /// `UnlinkAt`, `MkDirAt`) to `UringBackend`, enforcing `subsystem`'s
    /// `max_commands_in_flight` bound and keeping heap pointers alive in
    /// `fs_meta_slots` until completion.
    #[cfg(uring_engine_only)]
    fn submit_backend_fs_meta(
        &mut self,
        subsystem: crate::disk_io_pool::PoolSubsystem,
        key: crate::runtime::DiskIoKey,
        meta_op: crate::backend::portable::driver::FsMetaOp,
        path: std::ffi::CString,
        path2: Option<std::ffi::CString>,
        make_op: impl FnOnce(
            *const libc::c_char,
            *const libc::c_char,
        ) -> crate::backend::completion_backend::Op<
            crate::backend::portable::BackendFd,
        >,
    ) -> io::Result<()> {
        use crate::backend::completion_backend::CompletionBackend as _;
        use crate::backend::portable::driver::{InFlightFsMeta, UD_FS_META, encode_user_data};
        let reclaim_op = |op| {
            InFlightFsMeta {
                key,
                op,
                path: std::ptr::null_mut(),
                path2: std::ptr::null_mut(),
            }
            .reclaim();
        };
        let Some(limit) = self.disk_io_limits[subsystem as usize] else {
            reclaim_op(meta_op);
            return Err(subsystem.not_configured());
        };
        if self.disk_io_counts[subsystem as usize] >= limit {
            reclaim_op(meta_op);
            return Err(subsystem.exhausted());
        }
        let path_raw = path.into_raw();
        let path2_raw = path2.map_or(std::ptr::null_mut(), std::ffi::CString::into_raw);
        let entry = InFlightFsMeta {
            key,
            op: meta_op,
            path: path_raw,
            path2: path2_raw,
        };
        let slot = match self.fs_meta_slots_free.pop() {
            Some(slot) => slot,
            None => {
                self.fs_meta_slots.push(None);
                (self.fs_meta_slots.len() - 1) as u32
            }
        };
        let op = make_op(path_raw.cast_const(), path2_raw.cast_const());
        let user_data = encode_user_data(UD_FS_META, 0, slot);
        self.fs_meta_slots[slot as usize] = Some(entry);
        // SAFETY: `path_raw`, `path2_raw`, and any `Statx::buf` are owned by
        // `fs_meta_slots[slot]` via `into_raw` and reclaimed only after
        // completion (or after `backend.drain` returns `Ok(0)`).
        if let Err(e) = unsafe { self.backend.submit(op, user_data) } {
            if let Some(entry) = self.fs_meta_slots[slot as usize].take() {
                entry.reclaim();
            }
            self.fs_meta_slots_free.push(slot);
            return Err(e);
        }
        self.disk_io_in_flight.insert(key, subsystem);
        self.disk_io_counts[subsystem as usize] += 1;
        Ok(())
    }

    fn file_fds(&self, kind: FileKind) -> &[Option<std::sync::Arc<std::os::fd::OwnedFd>>] {
        match kind {
            FileKind::Fs => self.fs_fds,
            FileKind::DirectIo => self.direct_io_fds,
        }
    }

    fn file_fds_mut(
        &mut self,
        kind: FileKind,
    ) -> &mut [Option<std::sync::Arc<std::os::fd::OwnedFd>>] {
        match kind {
            FileKind::Fs => self.fs_fds,
            FileKind::DirectIo => self.direct_io_fds,
        }
    }

    /// Submit a read of `len` bytes at `offset` into `buf`: to the backend
    /// when it runs the file's operations (`submit_backend_file`), otherwise
    /// as a `pread` on the pool. The returned cancel target is always 0; a
    /// read the backend runs is cancelled through `Driver::cancel_backend_disk`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) unsafe fn file_read(
        &mut self,
        kind: FileKind,
        index: u16,
        generation: u32,
        offset: u64,
        buf: *mut u8,
        len: u32,
        region: crate::buffer::fixed::RegionId,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<u64> {
        let fd = self.validate_file(kind, index, generation)?;
        #[cfg(uring_engine_only)]
        if region != crate::buffer::fixed::RegionId::UNREGISTERED {
            self.backend.validate_region(region, buf, len)?;
        }
        let buf_addr = buf as usize;
        // On `UringBackend` no disk-I/O pool is started; Linux transfers at
        // most `FILE_OP_MAX_LEN` (0x7fff_f000) bytes per read anyway, so cap
        // the length here to stay on the ring, matching `backend/uring`.
        #[cfg(uring_engine_only)]
        let op_len = len.min(crate::backend::completion_backend::FILE_OP_MAX_LEN);
        #[cfg(not(uring_engine_only))]
        let op_len = len;
        let read = |fd| crate::backend::completion_backend::Op::Read {
            fd,
            offset,
            buf,
            len: op_len,
            region,
        };
        // SAFETY: the caller keeps `buf` valid until the completion.
        if let Some(submitted) =
            unsafe { self.submit_backend_file(kind, index, read, op_len, None, key) }
        {
            return submitted.map(|()| 0);
        }
        let work = Box::new(move || {
            let r = match crate::sys::pread(
                std::os::fd::AsRawFd::as_raw_fd(&*fd),
                buf_addr as *mut u8,
                len as usize,
                offset,
            ) {
                Ok(n) => n as i32,
                Err(e) => -(e.raw_os_error().unwrap_or(libc::EIO)),
            };
            crate::disk_io_pool::DiskIoResult {
                result: r,
                metadata: None,
                opened: None,
            }
        });
        self.submit_disk_io(kind.pool_subsystem(), work, true, key)?;
        Ok(0)
    }

    /// Submit a write of `len` bytes from `buf` at `offset`: to the backend
    /// when it runs the file's operations (`submit_backend_file`), otherwise
    /// as a `pwrite` on the pool. The returned cancel target is always 0; a
    /// write the backend runs is cancelled through
    /// `Driver::cancel_backend_disk`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) unsafe fn file_write(
        &mut self,
        kind: FileKind,
        index: u16,
        generation: u32,
        offset: u64,
        buf: *const u8,
        len: u32,
        region: crate::buffer::fixed::RegionId,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<u64> {
        let fd = self.validate_file(kind, index, generation)?;
        #[cfg(uring_engine_only)]
        if region != crate::buffer::fixed::RegionId::UNREGISTERED {
            self.backend.validate_region(region, buf, len)?;
        }
        let buf_addr = buf as usize;
        // On `UringBackend` no disk-I/O pool is started; Linux transfers at
        // most `FILE_OP_MAX_LEN` (0x7fff_f000) bytes per write anyway, so cap
        // the length here to stay on the ring, matching `backend/uring`.
        #[cfg(uring_engine_only)]
        let op_len = len.min(crate::backend::completion_backend::FILE_OP_MAX_LEN);
        #[cfg(not(uring_engine_only))]
        let op_len = len;
        let write = |fd| crate::backend::completion_backend::Op::Write {
            fd,
            offset,
            buf,
            len: op_len,
            region,
        };
        let order = Some(DiskOrder::Write(crate::disk_order::OrderKey {
            kind,
            index,
            generation,
        }));
        // SAFETY: the caller keeps `buf` valid until the completion.
        if let Some(submitted) =
            unsafe { self.submit_backend_file(kind, index, write, op_len, order, key) }
        {
            return submitted.map(|()| 0);
        }
        let work = Box::new(move || {
            let r = match crate::sys::pwrite(
                std::os::fd::AsRawFd::as_raw_fd(&*fd),
                buf_addr as *const u8,
                len as usize,
                offset,
            ) {
                Ok(n) => n as i32,
                Err(e) => -(e.raw_os_error().unwrap_or(libc::EIO)),
            };
            crate::disk_io_pool::DiskIoResult {
                result: r,
                metadata: None,
                opened: None,
            }
        });
        let order = DiskOrder::Write(crate::disk_order::OrderKey {
            kind,
            index,
            generation,
        });
        self.submit_disk_io_ordered(kind.pool_subsystem(), work, true, Some(order), key)?;
        Ok(0)
    }

    /// [`send_parts`](DriverOps::send_parts), with `id` settled by the send's
    /// completion once `submit` queues it. `submit` refuses an empty batch
    /// with `InvalidInput`.
    #[cfg(uring_engine_only)]
    pub(crate) fn send_parts_awaited(
        &mut self,
        conn: ConnId,
        id: crate::runtime::send_completion::SendId,
    ) -> SendBuilder<'_, 'a> {
        SendBuilder::new(self, conn).with_send_id(id)
    }

    /// Whether a zero-copy send on `conn` is refused: the connection holds
    /// `zero_copy_hold_cap` send slab entries and the slab is over half used.
    #[cfg(uring_engine_only)]
    pub(crate) fn zero_copy_over_cap(&self, conn: ConnId) -> bool {
        self.send_slab
            .zero_copy_over_cap(conn.index, conn.generation, self.zero_copy_hold_cap)
    }

    /// The `send_zc_threshold` a guarded send on `conn_index` is compared
    /// with: `u32::MAX` once the kernel has copied one of the connection's
    /// zero-copy sends (`ConnSendState::zc_copied`, #842), so that its
    /// guarded sends are gathered into a pool slot whenever one can take
    /// them.
    #[cfg(uring_engine_only)]
    pub(crate) fn guard_zc_threshold(&self, conn_index: u32) -> u32 {
        if self.core.send_queues[conn_index as usize].zc_copied {
            u32::MAX
        } else {
            self.send_zc_threshold
        }
    }

    /// The send-pool slots a batch of `parts` on a plaintext connection
    /// takes, or the refusal [`SendBuilder::submit`] would give it for its
    /// shape. Copy parts need one slot. A batch with guards whose parts
    /// together total less than `send_zc_threshold` and fit one slot is
    /// gathered into one slot when a slot is free (`submit_small_gather`),
    /// so it takes one slot then even when it has only guards. Reads the
    /// parts and consumes nothing, so a refusal can return every part.
    #[cfg(uring_engine_only)]
    pub(crate) fn batch_plain_slots(
        &self,
        conn_index: u32,
        parts: &[SendPart<'_>],
    ) -> io::Result<crate::driver_ops::BatchSlots> {
        use crate::buffer::send_slab::{MAX_GUARDS, MAX_IOVECS};
        if parts.len() > MAX_IOVECS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many send parts (max 32)",
            ));
        }
        let mut copy_len = 0usize;
        let mut guards = 0usize;
        let mut total = 0u64;
        for part in parts {
            match part {
                SendPart::Copy(data) => {
                    copy_len += data.len();
                    total += data.len() as u64;
                }
                SendPart::Guard(guard) => {
                    guards += 1;
                    let bytes = guard.as_bytes();
                    total += bytes.len() as u64;
                    let region = guard.region();
                    if region != crate::buffer::fixed::RegionId::UNREGISTERED {
                        let len = u32::try_from(bytes.len()).map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "send batch longer than u32::MAX bytes",
                            )
                        })?;
                        self.backend.validate_region(region, bytes.as_ptr(), len)?;
                    }
                }
            }
        }
        if guards > MAX_GUARDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many guards (max 8)",
            ));
        }
        if total > u64::from(u32::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "send batch longer than u32::MAX bytes",
            ));
        }
        if copy_len > self.core.send_copy_pool.slot_size() as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "total copy data exceeds send pool slot size",
            ));
        }
        let threshold = u64::from(self.guard_zc_threshold(conn_index));
        Ok(crate::driver_ops::BatchSlots {
            required: usize::from(copy_len > 0),
            gathers: guards > 0
                && total < threshold
                && total <= u64::from(self.core.send_copy_pool.slot_size()),
        })
    }

    /// Whether [`SendBuilder::submit`] can queue a waiting batch of `parts`
    /// on plaintext connection `conn` now, checked without consuming a part:
    /// the connection checks, [`batch_plain_slots`](Self::batch_plain_slots),
    /// a free pool slot for copy parts, and, for a batch with guards that
    /// does not fit the small-send gather, a free send-slab entry the
    /// connection may take (`zero_copy_over_cap`). On `Ok`, `submit` does not
    /// refuse the batch.
    #[cfg(uring_engine_only)]
    pub(crate) fn batch_plain_ready(&self, conn: ConnId, parts: &[SendPart<'_>]) -> io::Result<()> {
        let conn_state = self
            .core
            .connections
            .get(conn.index)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "invalid connection"))?;
        if conn_state.generation != conn.generation {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "stale connection",
            ));
        }
        if let Some(e) = self.core.send_queues[conn.index as usize].closing_refusal() {
            return Err(e);
        }
        if let Some(e) = self.core.send_queues[conn.index as usize]
            .write_shutdown_refusal(conn_state.write, conn.generation)
        {
            return Err(e);
        }
        if self.backend_conns[conn.index as usize].close_notify_queued {
            return Err(close_notify_sent_error());
        }
        if let Some(e) = self.core.send_queues[conn.index as usize].split_refusal(conn.generation) {
            return Err(e);
        }
        let slots = self.batch_plain_slots(conn.index, parts)?;
        let free = self.core.send_copy_pool.free_count();
        if free < slots.required {
            return Err(io::Error::other("send copy pool exhausted"));
        }
        if parts.iter().any(|p| matches!(p, SendPart::Guard(_))) {
            let gathers = slots.gathers && free >= 1;
            if !gathers && !self.send_slab.has_free() {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "send slab exhausted",
                ));
            }
            if !gathers && self.zero_copy_over_cap(conn) {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    ZERO_COPY_CAP_REFUSAL,
                ));
            }
        }
        Ok(())
    }

    /// Return the slot of every chunk left in `tls_send_chunks` to the pool
    /// and empty it. Only a panic caught while sealing leaves any there.
    #[cfg(uring_engine_only)]
    #[cold]
    fn release_tls_send_chunks(&mut self) {
        for chunk in self.tls_send_chunks.drain(..) {
            self.core.send_copy_pool.release(chunk.slot);
        }
        *self.core.capacity_released = true;
    }

    /// Encrypt `data` on TLS connection `conn` into `SendCopyPool` slots,
    /// reserving the pre-mutation ciphertext bound first and releasing unused
    /// slots afterwards, and append their chunks to `tls_send_chunks`, which
    /// is left as it was on `Err`. On failure after encryption starts, closes `conn`
    /// because sealed records have spent TLS sequence numbers.
    #[cfg(uring_engine_only)]
    fn encrypt_tls_send(&mut self, conn: ConnId, data: &[u8], bounded: bool) -> io::Result<()> {
        // SAFETY: read-only probe; see `DriverCore::tls_table`.
        if unsafe { (*self.core.tls_table).close_notify_sent(conn.index) } {
            return Err(close_notify_sent_error());
        }
        if bounded {
            bounded_send_slots(
                self.core.send_copy_pool,
                self.core.tls_table,
                conn.index,
                data.len(),
            )?;
        }
        let slot_size = self.core.send_copy_pool.slot_size() as usize;
        // SAFETY: single-threaded borrow-splitting contract; no other
        // reference to `tls_table` is live across this call.
        let tls_table = unsafe { &mut *self.core.tls_table };
        let bound = tls_table
            .ciphertext_capacity(conn.index, data.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "no TLS state"))?;
        let Some(needed) = bound.slots(slot_size) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a TLS send needs a send-pool slot of at least {} bytes to hold one whole \
                     record, but Config::send_copy_slot_size is {slot_size}",
                    bound.min_slot_size()
                ),
            ));
        };
        let owner = crate::buffer::send_copy::SlotOwner::conn(conn.index, conn.generation);
        let mut permit = match self.core.send_copy_pool.reserve_slots(owner, needed) {
            Ok(r) => r,
            Err(crate::buffer::send_copy::ReserveError::Exhausted) => {
                return Err(io::Error::other("send copy pool exhausted"));
            }
            Err(crate::buffer::send_copy::ReserveError::TooLarge { needed, capacity }) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "a TLS send of {} bytes needs up to {needed} send-pool slots of \
                         ciphertext but the pool has {capacity} (raise Config::send_pool)",
                        data.len()
                    ),
                ));
            }
        };
        let result = crate::tls::backend_portable_uring::encrypt_to_chunks(
            tls_table,
            self.core.send_copy_pool,
            conn.index,
            data,
            &mut permit,
            self.tls_send_chunks,
        );
        let surplus = permit.remaining() > 0;
        self.core.send_copy_pool.release_reservation(permit);
        if surplus {
            *self.core.capacity_released = true;
        }
        match result {
            Ok(()) => Ok(()),
            Err(e) => {
                let marking = self.core.send_copy_pool.pause_passing();
                self.close(conn);
                self.core.send_copy_pool.resume_passing(marking);
                Err(e)
            }
        }
    }

    /// Queue a plaintext send of `data` (not empty) in `SendCopyPool` slots,
    /// one `PendingSend::pool_slot` per slot, with `id` on the last.
    ///
    /// Every slot is reserved before the first byte is copied, so a refusal
    /// queues nothing and takes no capacity: `Other` ("send copy pool
    /// exhausted") when the pool cannot admit the whole buffer now,
    /// `InvalidInput` when it needs more slots than the pool has. The
    /// messages are the io_uring driver's.
    #[cfg(uring_engine_only)]
    fn send_plain_pool(
        &mut self,
        conn: ConnId,
        data: &[u8],
        id: Option<crate::runtime::send_completion::SendId>,
        len: u32,
    ) -> io::Result<()> {
        let slot_size = self.core.send_copy_pool.slot_size() as usize;
        let owner = crate::buffer::send_copy::SlotOwner::conn(conn.index, conn.generation);
        let idx = conn.index as usize;
        // One slot: `copy_in` takes and fills it with the accounting a
        // one-slot reservation filled at once leaves (the owner's charge,
        // the passing mark, the exhausted count on a refusal), without the
        // reservation or the chunk iterator.
        if data.len() <= slot_size && self.core.send_copy_pool.slot_count() > 0 {
            let Some((slot, ptr, chunk_len)) = self.core.send_copy_pool.copy_in(owner, data) else {
                return Err(io::Error::other("send copy pool exhausted"));
            };
            self.queued_sends[idx].push_back(
                crate::backend::portable::driver::PendingSend::pool_slot(
                    slot,
                    ptr,
                    chunk_len as usize,
                    id.map(|id| (id, len)),
                ),
            );
            self.mark_send_dirty(idx);
            return Ok(());
        }
        let needed = data.len().div_ceil(slot_size);
        let mut reservation = match self.core.send_copy_pool.reserve_slots(owner, needed) {
            Ok(r) => r,
            Err(crate::buffer::send_copy::ReserveError::Exhausted) => {
                return Err(io::Error::other("send copy pool exhausted"));
            }
            Err(crate::buffer::send_copy::ReserveError::TooLarge { needed, capacity }) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "send of {} bytes needs {needed} send-pool slots but the pool has \
                         {capacity} (raise Config::send_pool)",
                        data.len()
                    ),
                ));
            }
        };
        let mut chunks = data.chunks(slot_size).peekable();
        while let Some(chunk) = chunks.next() {
            let (slot, ptr, chunk_len) = self
                .core
                .send_copy_pool
                .copy_in_reserved(&mut reservation, chunk);
            let send_id = if chunks.peek().is_none() {
                id.map(|id| (id, len))
            } else {
                None
            };
            self.queued_sends[idx].push_back(
                crate::backend::portable::driver::PendingSend::pool_slot(
                    slot,
                    ptr,
                    chunk_len as usize,
                    send_id,
                ),
            );
        }
        // Every promised slot was filled; this returns a zero remainder.
        self.core.send_copy_pool.release_reservation(reservation);
        self.mark_send_dirty(idx);
        Ok(())
    }

    /// Submit a filesystem read via the disk I/O pool.
    #[cfg(all(test, not(uring_engine_only)))]
    pub(crate) unsafe fn fs_read(
        &mut self,
        file: crate::fs::File,
        offset: u64,
        buf: *mut u8,
        len: u32,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<u64> {
        let (index, generation) = (file.index, file.generation);
        unsafe {
            self.file_read(
                FileKind::Fs,
                index,
                generation,
                offset,
                buf,
                len,
                crate::buffer::fixed::RegionId::UNREGISTERED,
                key,
            )
        }
    }

    /// Submit a filesystem write via the disk I/O pool.
    #[cfg(all(test, not(uring_engine_only)))]
    pub(crate) unsafe fn fs_write(
        &mut self,
        file: crate::fs::File,
        offset: u64,
        buf: *const u8,
        len: u32,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<u64> {
        let (index, generation) = (file.index, file.generation);
        unsafe {
            self.file_write(
                FileKind::Fs,
                index,
                generation,
                offset,
                buf,
                len,
                crate::buffer::fixed::RegionId::UNREGISTERED,
                key,
            )
        }
    }

    /// Common outbound stream connect path for TCP and Unix-domain sockets.
    fn start_connect_with(
        &mut self,
        make_socket: impl FnOnce() -> io::Result<std::os::fd::OwnedFd>,
        storage: Box<libc::sockaddr_storage>,
        addr_len: u32,
        peer_addr: crate::connection::PeerAddr,
        timeout: Option<std::time::Duration>,
    ) -> Result<ConnId, crate::error::Error> {
        use crate::backend::completion_backend::{CompletionBackend, FdKind, Op};
        use crate::backend::portable::driver::{
            BackendConn, InFlightConnect, SendSide, UD_CLOSE, UD_CONNECT, encode_user_data,
        };

        let conn_index =
            self.core.connections.allocate_outbound().ok_or_else(|| {
                crate::error::Error::Io(io::Error::other("connection table full"))
            })?;

        let registered = make_socket().and_then(|fd| self.backend.register(fd, FdKind::Stream));
        let fd = match registered {
            Ok(r) => r,
            Err(e) => {
                self.core.connections.release(conn_index);
                return Err(crate::error::Error::Io(e));
            }
        };

        let generation = self.core.connections.generation(conn_index);
        let addr_ptr: *const libc::sockaddr_storage = &*storage;
        let slot = match self.connect_slots_free.pop() {
            Some(slot) => slot,
            None => {
                self.connect_slots.push(None);
                (self.connect_slots.len() - 1) as u32
            }
        };
        let op = Op::Connect {
            fd,
            addr: addr_ptr,
            addr_len,
        };
        // SAFETY: the address is in a box `connect_slots[slot]` owns until
        // the completion, and nothing writes it.
        if let Err(e) = unsafe {
            self.backend
                .submit(op, encode_user_data(UD_CONNECT, conn_index, slot))
        } {
            // Over the limits the backend was set up with, which
            // `backend_limits` sizes for every connection.
            debug_assert!(false, "Connect refused: {e}");
            self.connect_slots_free.push(slot);
            // SAFETY: the operation names no memory.
            let _ = unsafe {
                self.backend.submit(
                    Op::Close { fd, reset: false },
                    encode_user_data(UD_CLOSE, conn_index, 0),
                )
            };
            self.core.connections.release(conn_index);
            return Err(crate::error::Error::Io(e));
        }
        self.connect_slots[slot as usize] = Some(InFlightConnect {
            conn_index,
            generation,
            addr: storage,
            addr_len,
        });

        let idx = conn_index as usize;
        self.backend_conns[idx] = BackendConn {
            fd: Some(fd),
            send: SendSide::Connect { slot },
            ..BackendConn::default()
        };
        // Defensive, as at accept: a freshly allocated slot should have an
        // empty send queue, but anything left must go through the
        // permit-aware clear rather than being dropped.
        self.clear_pending_sends(idx, || {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection slot reused by a new connect",
            )
        });
        if let Some(cs) = self.core.connections.get_mut(conn_index) {
            cs.peer_addr = Some(peer_addr);
        }
        if let Some(timeout) = timeout {
            let ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
            self.arm_connect_timeout(conn_index, ms);
        }

        Ok(ConnId::new(conn_index, generation))
    }
}

impl<'a> DriverOps<'a> for DriverCtx<'a> {
    #[cfg(uring_engine_only)]
    type PartsBuilder<'b>
        = SendBuilder<'b, 'a>
    where
        Self: 'b;
    #[cfg(not(uring_engine_only))]
    type PartsBuilder<'b>
        = std::convert::Infallible
    where
        Self: 'b;
    type FileRef = std::sync::Arc<std::os::fd::OwnedFd>;

    fn core(&self) -> &crate::driver_ops::DriverCore<'_> {
        &self.core
    }

    fn core_mut(&mut self) -> &mut crate::driver_ops::DriverCore<'a> {
        &mut self.core
    }

    /// Begin building a scatter-gather send with mixed copy + zero-copy guard
    /// parts on `UringBackend`; refused on `MioBackend` and `RingkernBackend`.
    #[cfg(uring_engine_only)]
    fn send_parts(&mut self, conn: ConnId) -> io::Result<SendBuilder<'_, 'a>> {
        Ok(SendBuilder::new(self, conn))
    }

    /// Zero-copy sends are not supported on `MioBackend` or `RingkernBackend`.
    #[cfg(not(uring_engine_only))]
    fn send_parts(&mut self, _conn: ConnId) -> io::Result<std::convert::Infallible> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "zero-copy sends are not supported on this backend",
        ))
    }

    /// Every batch is gathered into one copy, except on `UringBackend`, where
    /// plaintext batches go through `SendBuilder` (`submit_batch_zero_copy`).
    #[inline]
    fn batch_zero_copy(&self, conn_index: u32) -> bool {
        #[cfg(uring_engine_only)]
        {
            let tls =
                !self.core.tls_table.is_null() && unsafe { (*self.core.tls_table).has(conn_index) };
            !tls
        }
        #[cfg(not(uring_engine_only))]
        {
            let _ = conn_index;
            false
        }
    }

    /// Send-pool slots for a plaintext batch on `UringBackend`; refused
    /// elsewhere (never called when `batch_zero_copy` is false).
    fn batch_zero_copy_slots(
        &self,
        conn_index: u32,
        parts: &[crate::handler::SendPart<'_>],
    ) -> io::Result<crate::driver_ops::BatchSlots> {
        #[cfg(uring_engine_only)]
        {
            self.batch_plain_slots(conn_index, parts)
        }
        #[cfg(not(uring_engine_only))]
        {
            let _ = (conn_index, parts);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "zero-copy sends are not supported on this backend",
            ))
        }
    }

    /// Submit an admitted plaintext batch through `SendBuilder` on
    /// `UringBackend`; refused elsewhere.
    fn submit_batch_zero_copy(
        &mut self,
        conn: ConnId,
        parts: &mut Vec<crate::handler::SendPart<'_>>,
        id: crate::runtime::send_completion::SendId,
    ) -> io::Result<usize> {
        #[cfg(uring_engine_only)]
        {
            self.batch_plain_ready(conn, parts)?;
            let n = parts.len();
            let mut builder = self.send_parts(conn)?;
            for part in parts.drain(..) {
                builder = match part {
                    SendPart::Copy(data) => builder.copy(data),
                    SendPart::Guard(guard) => builder.guard(guard),
                };
            }
            let submitted = builder.submit_awaited(id);
            debug_assert!(
                submitted.is_ok(),
                "batch_plain_ready passed a batch that submit refused: {submitted:?}"
            );
            submitted.map(|()| n)
        }
        #[cfg(not(uring_engine_only))]
        {
            let _ = (conn, parts, id);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "zero-copy sends are not supported on this backend",
            ))
        }
    }

    fn send_inner(
        &mut self,
        conn: ConnId,
        data: &[u8],
        id: Option<crate::runtime::send_completion::SendId>,
        bounded: bool,
    ) -> io::Result<()> {
        // A completion reports the length as `u32`.
        let len = send_len(data.len())?;
        let conn_state = self
            .core
            .connections
            .get(conn.index)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "invalid connection"))?;
        if conn_state.generation != conn.generation {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "stale connection",
            ));
        }
        // As the io_uring `send`. Of the three flags `closing_refusal`
        // reads, mio sets `aborted` and `app_closed`.
        if let Some(e) = self.core.send_queues[conn.index as usize].closing_refusal() {
            return Err(e);
        }
        if let Some(e) = self.core.send_queues[conn.index as usize]
            .write_shutdown_refusal(conn_state.write, conn.generation)
        {
            return Err(e);
        }
        // As the io_uring `send`: a record queued after the close_notify
        // would follow the alert, and the peer discards it.
        if self.backend_conns[conn.index as usize].close_notify_queued {
            return Err(close_notify_sent_error());
        }
        // Every non-waiting mio send comes through here and is queued in
        // order on the connection, so each is refused behind a waiting one,
        // guards included. `forward_to_conn` queues its chunks from the event
        // loop (`Driver::forward_take_accumulated`, which calls
        // `forward_queue`), and nothing on that path checks
        // `ticket_waiting`: a chunk can go out ahead of a waiting send, which
        // has queued nothing. `forward_take_accumulated` checks
        // `split_refusal` (through `forward_refusal`) before it takes a
        // chunk, since a chunk queued between two pieces would land inside
        // the message.
        if !bounded && self.core.ticket_waiting {
            return Err(ticket_waiting_error());
        }
        // A split bounded send between pieces: see `ConnSendState::split_open`.
        // Defensive: between pieces the next piece waits in the FIFO, so
        // `ticket_waiting` has refused the send already. This keeps the
        // refusal if a piece is ever between pieces without a waiting ticket.
        if !bounded
            && let Some(e) =
                self.core.send_queues[conn.index as usize].split_refusal(conn.generation)
        {
            return Err(e);
        }

        // TLS path: on `uring_engine_only`, seal records directly into
        // `SendCopyPool` slots; elsewhere encrypt into an owned `Vec<u8>`.
        let tls =
            !self.core.tls_table.is_null() && unsafe { (*self.core.tls_table).has(conn.index) };
        let idx = conn.index as usize;
        #[cfg(uring_engine_only)]
        if tls {
            // The chunks go into `tls_send_chunks` and are drained into the
            // queue below. A panic caught while sealing can leave chunks
            // there; they belong to no queued send.
            if !self.tls_send_chunks.is_empty() {
                self.release_tls_send_chunks();
            }
            self.encrypt_tls_send(conn, data, bounded)?;
            if self.tls_send_chunks.is_empty() {
                if let Some(id) = id {
                    self.core.settled_sends.push_back((id, Ok(len)));
                    *self.core.capacity_released = true;
                }
                return Ok(());
            }
            let count = self.tls_send_chunks.len();
            for (i, chunk) in self.tls_send_chunks.drain(..).enumerate() {
                let send_id = if i + 1 == count {
                    id.map(|id| (id, len))
                } else {
                    None
                };
                self.queued_sends[idx].push_back(
                    crate::backend::portable::driver::PendingSend::pool_slot(
                        chunk.slot,
                        chunk.ptr,
                        chunk.len as usize,
                        send_id,
                    ),
                );
            }
            self.mark_send_dirty(idx);
            return Ok(());
        }
        #[cfg(not(uring_engine_only))]
        let bytes = if tls {
            let tls_table = unsafe { &mut *self.core.tls_table };
            match crate::tls::backend_mio::encrypt_for_send_mio(tls_table, conn.index, data) {
                Ok(bytes) => bytes,
                Err(e) => {
                    // The record layer is finished: a record rustls sealed
                    // before the failure spent a sequence number with no
                    // ciphertext queued for it, so the next record would be
                    // `bad_record_mac` at the peer, and TLS 1.2 cannot
                    // rekey. Same rule as io_uring's `encrypt_tls_send`.
                    self.close(conn);
                    return Err(e);
                }
            }
        } else {
            data.to_vec()
        };
        // Plaintext on `uring_engine_only`: copy into `SendCopyPool` slots,
        // as the io_uring driver's `send` does. An empty send keeps the
        // entry below, which allocates nothing.
        #[cfg(uring_engine_only)]
        if !data.is_empty() {
            return self.send_plain_pool(conn, data, id, len);
        }
        #[cfg(uring_engine_only)]
        let bytes = Vec::new();
        let entry = match id {
            // Nothing to write, so nothing will complete it: settle now.
            Some(id) if bytes.is_empty() => {
                self.core.settled_sends.push_back((id, Ok(len)));
                return Ok(());
            }
            Some(id) => crate::backend::portable::driver::PendingSend::awaited(bytes, id, len),
            None if tls && bytes.is_empty() => return Ok(()),
            None => crate::backend::portable::driver::PendingSend::plain(bytes),
        };
        self.queued_sends[idx].push_back(entry);
        self.mark_send_dirty(idx);
        Ok(())
    }

    /// Queue a bounded (`send_backpressured`) send, admitting it against the
    /// copy pool first.
    ///
    /// Outside `uring_engine_only`, mio never copies into pool memory — the
    /// bytes go through a `Vec` like every other mio send — so here the pool
    /// is purely the *admission budget*: the call reserves
    /// `ceil(len / slot_size)` slots and holds that reservation unfilled as
    /// the entry's permit, so the same `Config::send_pool` knob throttles
    /// bounded sends identically on both backends
    /// (`docs/mio-bounded-send-design.md`, "What a bounded send is on mio",
    /// records the decision and the alternatives). In a
    /// `ringline_uring_backend` build (`uring_engine_only`), TLS sends seal
    /// directly into `SendCopyPool` slots through `send_inner`, and a
    /// plaintext `send` copies into slots there too (`send_plain_pool`),
    /// while a plaintext bounded send still holds an unfilled permit over a
    /// `Vec`.
    ///
    /// Nothing is written synchronously: admission *is* the reservation.
    /// On `Ok` the operation is queued and exactly one completion for `id`
    /// will reach `Driver::settled_sends` — `Ok(len)` when the backend
    /// reports its last byte written, by a progress completion or the final
    /// one (`Driver::complete_send`), `Err` if
    /// it is discarded first (`Driver::clear_pending_sends`,
    /// `Driver::fail_in_flight_sends`). On `Err` nothing was
    /// reserved or queued and no completion for `id` will ever be produced,
    /// so the caller owns the failure.
    ///
    /// Called by `Admission::poll_waiting` once the
    /// send-capacity FIFO says it is this id's turn.
    fn send_bounded(
        &mut self,
        conn: ConnId,
        data: &[u8],
        id: crate::runtime::send_completion::SendId,
    ) -> io::Result<()> {
        #[cfg(uring_engine_only)]
        if !self.core.tls_table.is_null() && unsafe { (*self.core.tls_table).has(conn.index) } {
            return self.send_inner(conn, data, Some(id), true);
        }
        // A completion reports the length as `u32`.
        let len = send_len(data.len())?;
        let conn_state = self
            .core
            .connections
            .get(conn.index)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "invalid connection"))?;
        if conn_state.generation != conn.generation {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "stale connection",
            ));
        }
        // Same refusal, kind and message as the io_uring `send`. On mio
        // `abort` and the application's `close` set the flags it reads:
        // `close_submitted` is set by the io_uring close path alone (a mio close defers teardown until the
        // connection's sends complete, and `finish_close` fails whatever is
        // still queued).
        if let Some(e) = self.core.send_queues[conn.index as usize].closing_refusal() {
            return Err(e);
        }
        if let Some(e) = self.core.send_queues[conn.index as usize]
            .write_shutdown_refusal(conn_state.write, conn.generation)
        {
            return Err(e);
        }
        if self.backend_conns[conn.index as usize].close_notify_queued {
            return Err(close_notify_sent_error());
        }

        let idx = conn.index as usize;
        #[cfg(not(uring_engine_only))]
        let slot_size = self.core.send_copy_pool.slot_size() as usize;

        // A TLS connection is admitted against the *ciphertext* bound, sized
        // before rustls mutates: past the first record a shortfall would
        // close the connection instead of applying backpressure. Plain sends
        // keep the plaintext sizing they have always had.
        #[cfg(not(uring_engine_only))]
        let tls_bound = if self.core.tls_table.is_null() {
            None
        } else {
            let tls_table = unsafe { &*self.core.tls_table };
            tls_table.ciphertext_capacity(conn.index, data.len())
        };
        // The same number `send_backpressured`'s future enqueued, by
        // construction rather than by agreement.
        let needed = bounded_send_slots(
            self.core.send_copy_pool,
            self.core.tls_table,
            conn.index,
            data.len(),
        )?;
        let owner = crate::buffer::send_copy::SlotOwner::conn(conn.index, conn.generation);
        let permit = match self.core.send_copy_pool.reserve_slots(owner, needed) {
            Ok(r) => r,
            Err(crate::buffer::send_copy::ReserveError::Exhausted) => {
                return Err(io::Error::other("send copy pool exhausted"));
            }
            Err(crate::buffer::send_copy::ReserveError::TooLarge { needed, capacity }) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "send of {} bytes needs {needed} send-pool slots but the pool has \
                         {capacity} (raise Config::send_pool)",
                        data.len()
                    ),
                ));
            }
        };

        // TLS: encrypt first, then carry the id and permit on the ciphertext
        // entry. The permit was sized by the conservative bound above; once
        // the records exist the true cost is known, so the surplus goes back
        // to the pool rather than sitting on a queued entry until it is sent.
        #[cfg(not(uring_engine_only))]
        if let Some(bound) = tls_bound {
            let mut permit = permit;
            let tls_table = unsafe { &mut *self.core.tls_table };
            let ciphertext =
                match crate::tls::backend_mio::encrypt_for_send_mio(tls_table, conn.index, data) {
                    Ok(c) => c,
                    Err(e) => {
                        // rustls has already advanced; nothing is queued, so
                        // give the permit back and let the caller see the
                        // error (no completion for `id` is produced). The
                        // connection is closed for the reason `send_inner`
                        // gives: a sealed record's sequence number is spent.
                        self.release_permit(permit);
                        self.close(conn);
                        return Err(e);
                    }
                };
            // The tripwire. Two hazards are modelled rather than measured —
            // unbuffered record waste, and rustls draining a queued alert or
            // key_update into the same destination. A bound checked only by
            // the tests written for it drifts; if one is ever beaten, a debug
            // build says so here rather than closing a connection in
            // production.
            debug_assert!(
                ciphertext.len() <= bound.bytes(),
                "TLS ciphertext bound beaten: bounded {} bytes, rustls produced {}",
                bound.bytes(),
                ciphertext.len(),
            );
            if ciphertext.is_empty() {
                // Nothing to queue and therefore nothing that could ever
                // complete the id: settle it here.
                self.release_permit(permit);
                self.core.settled_sends.push_back((id, Ok(len)));
                return Ok(());
            }
            // `.min(needed)` cannot normally bind — the tripwire above fires
            // first if it would — but in a release build it keeps a beaten
            // bound from turning into a grow, which `shrink_reservation`
            // refuses. Holding the larger permit is the safe direction.
            let keep = ciphertext.len().div_ceil(slot_size).min(needed);
            if keep < permit.remaining() {
                self.core
                    .send_copy_pool
                    .shrink_reservation(&mut permit, keep);
                // Slots came back, so the send-capacity head may now fit.
                *self.core.capacity_released = true;
            }
            self.queued_sends[idx].push_back(
                crate::backend::portable::driver::PendingSend::bounded(ciphertext, id, len, permit),
            );
            self.mark_send_dirty(idx);
            return Ok(());
        }

        if data.is_empty() {
            // Nothing to write, so no operation would carry it: complete it
            // here.
            self.release_permit(permit);
            self.core.settled_sends.push_back((id, Ok(0)));
            return Ok(());
        }

        self.queued_sends[idx].push_back(crate::backend::portable::driver::PendingSend::bounded(
            data.to_vec(),
            id,
            len,
            permit,
        ));
        self.mark_send_dirty(idx);
        Ok(())
    }

    /// Close a connection. Marks it `Closing` and defers teardown (socket,
    /// buffers, executor cleanup, slot release) to the event loop's
    /// drain_pending_closes — releasing the slot here left the executor's
    /// parked future and waiter flags alive into the slot's next occupant.
    ///
    /// On a TLS connection this queues the close_notify immediately while the
    /// write half is open and arms `CLOSE_NOTIFY_TIMEOUT`, matching
    /// `backend/uring`'s `DriverCtx::close`; a plaintext connection waits for
    /// its queued sends with no deadline.
    fn close(&mut self, conn: ConnId) {
        if let Some(cs) = self.core.connections.get_mut(conn.index) {
            if cs.generation != conn.generation {
                return;
            }
            if cs.close_requested() {
                return;
            }
        } else {
            return;
        }
        // A split bounded send between pieces: shut the write half first, so
        // no close_notify follows the queued prefix of its message
        // (`ConnSendState::truncate_split_open`).
        if self.core.send_queues[conn.index as usize].truncate_split_open(conn.generation) {
            self.shutdown_write(conn);
        }
        let Some(cs) = self.core.connections.get_mut(conn.index) else {
            return;
        };
        cs.lifecycle = crate::connection::Lifecycle::Closing;
        let alert_allowed = matches!(cs.write, crate::connection::WriteHalf::Open);
        let idx = conn.index as usize;
        let tls =
            !self.core.tls_table.is_null() && unsafe { (*self.core.tls_table).has(conn.index) };
        if tls {
            if alert_allowed
                && self.backend_conns[idx].fd.is_some()
                && !self.backend_conns[idx].close_notify_queued
                && !self.backend_conns[idx].send_failed
                && !self.core.send_queues[idx].aborted
            {
                self.queue_tls_close_notify(conn);
            }
            let state = &mut self.core.send_queues[idx];
            if state.close_notify_deadline.is_none() {
                state.close_notify_deadline =
                    Some(std::time::Instant::now() + CLOSE_NOTIFY_TIMEOUT);
            }
        }
        self.core.send_queues[idx].close_pending = true;
        self.pending_closes.push(conn.index);
    }

    /// Shut down the write half of a connection.
    ///
    /// With nothing queued or in flight, marks the write half `Shutdown`
    /// and leaves a `ShutdownWrite` due, which goes out before the next wait
    /// ahead of any send queued after this call. Otherwise records
    /// `WriteHalf::ShutdownPending`, and `Driver::submit_sends` submits the
    /// `ShutdownWrite` once the queue drains.
    fn shutdown_write(&mut self, conn: ConnId) {
        let idx = conn.index as usize;
        let Some(cs) = self.core.connections.get_mut(conn.index) else {
            return;
        };
        if cs.generation != conn.generation {
            return;
        }
        // Idempotent, and a requested close owns the socket from here on.
        if !matches!(cs.write, crate::connection::WriteHalf::Open) || cs.close_requested() {
            return;
        }
        #[cfg(uring_engine_only)]
        let sealed_waiting = self.core.send_queues[idx].sealed.is_some();
        #[cfg(not(uring_engine_only))]
        let sealed_waiting = false;
        if !sealed_waiting
            && !crate::backend::portable::driver::sends_outstanding(
                &self.queued_sends[idx],
                &self.backend_conns[idx],
            )
        {
            cs.write = crate::connection::WriteHalf::Shutdown;
            // On a connection still connecting, the `ShutdownWrite` waits
            // for the `Connect`, the send-side operation in flight.
            self.backend_conns[idx].shutdown_due = true;
        } else {
            // Defer the FIN until the queue drains: the completion of the
            // send that drains it marks the connection, and the pass that
            // submits sends the `ShutdownWrite`.
            cs.write = crate::connection::WriteHalf::ShutdownPending;
        }
        self.mark_send_dirty(idx);
    }

    /// Start an outbound TCP connection. Returns its token immediately; the
    /// caller registers the waiter that takes the connection.
    ///
    /// The socket is registered with the backend at once and its `Connect`
    /// submitted, so the backend makes the `connect(2)` call, in its next
    /// wait. Its completion (`AsyncEventLoop::complete_connect`) resolves
    /// the connect; an error `connect(2)` returns at once, such as
    /// `ENETUNREACH`, reaches the caller that way too. With `timeout`, the
    /// connect's deadline is armed that far from now (`arm_connect_timeout`).
    fn start_connect(
        &mut self,
        addr: SocketAddr,
        timeout: Option<std::time::Duration>,
    ) -> Result<ConnId, crate::error::Error> {
        // SAFETY: plain data.
        let mut storage: Box<libc::sockaddr_storage> = Box::new(unsafe { std::mem::zeroed() });
        let addr_len = crate::backend::socket_addr_to_sockaddr(addr, &mut storage);
        let tcp_nodelay = self.core.tcp_nodelay;
        self.start_connect_with(
            || crate::backend::portable::driver::connect_socket(&addr, tcp_nodelay),
            storage,
            addr_len,
            crate::connection::PeerAddr::Tcp(addr),
            timeout,
        )
    }

    /// Start an outbound Unix-domain socket connection (filesystem path, or
    /// Linux abstract name). Rejects an invalid address with `InvalidInput`
    /// before taking a connection slot; on Hermit returns `Unsupported`.
    fn start_connect_unix(
        &mut self,
        addr: &crate::backend::UnixAddr,
        timeout: Option<std::time::Duration>,
    ) -> Result<ConnId, crate::error::Error> {
        // Reject an address that does not fit before taking a slot.
        // SAFETY: plain data.
        let mut storage: Box<libc::sockaddr_storage> = Box::new(unsafe { std::mem::zeroed() });
        let addr_len = addr
            .to_sockaddr(&mut storage)
            .map_err(crate::error::Error::Io)?;
        let peer_addr = addr.peer_addr();
        self.start_connect_with(
            crate::backend::portable::driver::connect_unix_socket,
            storage,
            addr_len,
            peer_addr,
            timeout,
        )
    }

    /// Arm a connect timeout on a connect that has already been submitted. Does
    /// not depend on the transport. Mirrors the io_uring method of the same
    /// name (#528). `start_connect_with` calls it.
    fn arm_connect_timeout(&mut self, conn_index: u32, timeout_ms: u64) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        // With no deadline armed, the cached minimum may be a deadline of a
        // connect that has since finished; drop it.
        if *self.connect_pending == 0 {
            *self.connect_deadline_min = None;
        }
        if self.connect_deadlines[conn_index as usize]
            .replace(deadline)
            .is_none()
        {
            *self.connect_pending += 1;
        }
        *self.connect_deadline_min = Some(match *self.connect_deadline_min {
            Some(min) => min.min(deadline),
            None => deadline,
        });
    }

    /// Start an outbound TLS connection. Returns its token immediately; the
    /// caller registers the waiter that takes the connection once both
    /// handshakes complete.
    fn start_connect_tls(
        &mut self,
        addr: SocketAddr,
        server_name: &str,
        timeout: Option<std::time::Duration>,
    ) -> Result<ConnId, crate::error::Error> {
        if self.core.tls_table.is_null() {
            return Err(crate::error::Error::RingSetup(
                "TLS not configured".to_string(),
            ));
        }
        let tls_table = unsafe { &mut *self.core.tls_table };
        if !tls_table.has_client_config() {
            return Err(crate::error::Error::RingSetup(
                "TLS client config not set".to_string(),
            ));
        }

        // Perform the TCP connect first.
        let token = self.start_connect(addr, timeout)?;

        // Create TLS client state (buffers ClientHello internally). On
        // failure the already-established TCP connection must be torn down —
        // returning early here used to leak the slot and the registered
        // stream on every failed TLS connect attempt.
        let sni = match ringline_tls::pki_types::ServerName::try_from(server_name.to_owned()) {
            Ok(sni) => sni,
            Err(e) => {
                self.close(token);
                return Err(crate::error::Error::RingSetup(format!(
                    "invalid server name: {e}"
                )));
            }
        };
        if let Err(e) = tls_table.create_client(token.index, sni) {
            self.close(token);
            return Err(crate::error::Error::RingSetup(format!(
                "TLS client setup failed: {e}"
            )));
        }

        Ok(token)
    }

    /// Open an NVMe device on `UringBackend`; returns `Unsupported` elsewhere.
    fn open_nvme_device(&mut self, path: &str, nsid: u32) -> io::Result<crate::nvme::NvmeDevice> {
        #[cfg(not(uring_engine_only))]
        {
            let _ = (path, nsid);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "NVMe passthrough requires the io_uring backend",
            ))
        }
        #[cfg(uring_engine_only)]
        {
            use crate::backend::completion_backend::{Caps, CompletionBackend as _, FdKind};
            use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
            if !self.backend.caps().contains(Caps::NVME) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "NVMe passthrough requires the io_uring backend",
                ));
            }
            let devices = self
                .nvme_devices
                .as_mut()
                .ok_or_else(|| io::Error::other("NVMe not configured"))?;
            // Convert the path before allocating, so a bad path holds no slot.
            let c_path = std::ffi::CString::new(path)
                .map_err(|_| io::Error::other("invalid device path"))?;
            let index = devices
                .allocate()
                .ok_or_else(|| io::Error::other("NVMe device table full"))?;

            // SAFETY: `c_path` is a valid NUL-terminated path.
            let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
            if fd < 0 {
                devices.release(index);
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fd` is a fresh open descriptor owned exclusively here.
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };

            // The logical block size, so a read knows how many bytes a command
            // transfers. A failure is kept for the reads and writes to return;
            // the device still opens, for flushes.
            let lba_size = crate::nvme::identify_lba_size(owned.as_raw_fd(), nsid)
                .map_err(|e| (e.kind(), e.to_string()));

            let backend_fd = match self.backend.register(owned, FdKind::File) {
                Ok(fd) => fd,
                Err(_) => {
                    devices.release(index);
                    return Err(io::Error::other("failed to register NVMe fd"));
                }
            };

            self.nvme_backend_fds[index as usize] = Some(backend_fd);
            if let Some(dev) = devices.get_mut(index) {
                dev.nsid = nsid;
                dev.lba_size = lba_size;
            }
            let generation = devices.get(index).map(|d| d.generation).unwrap_or(0);
            Ok(crate::nvme::NvmeDevice::new(index, generation))
        }
    }

    /// Close an NVMe device on `UringBackend`; returns `Unsupported` elsewhere.
    fn close_nvme_device(&mut self, device: crate::nvme::NvmeDevice) -> io::Result<()> {
        #[cfg(not(uring_engine_only))]
        {
            let _ = device;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "NVMe passthrough requires the io_uring backend",
            ))
        }
        #[cfg(uring_engine_only)]
        {
            use crate::backend::completion_backend::{Caps, CompletionBackend as _, Op};
            use crate::backend::portable::driver::{UD_NVME_CLOSE, encode_user_data};
            if !self.backend.caps().contains(Caps::NVME) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "NVMe passthrough requires the io_uring backend",
                ));
            }
            let (backend_fd, _nsid) = self.validate_nvme_device(device)?;
            let Some(dev) = self
                .nvme_devices
                .as_mut()
                .and_then(|devices| devices.get_mut(device.index))
            else {
                return Ok(());
            };
            dev.closing = true;
            // SAFETY: `Op::Close` names no memory and waits on `FdKind::File`
            // until every in-flight command on `backend_fd` finishes (contract 2).
            let _ = unsafe {
                self.backend.submit(
                    Op::Close {
                        fd: backend_fd,
                        reset: false,
                    },
                    encode_user_data(UD_NVME_CLOSE, 0, u32::from(device.index)),
                )
            };
            Ok(())
        }
    }

    /// NVMe logical block size on `UringBackend`; returns `Unsupported` elsewhere.
    fn nvme_lba_size(&self, device: crate::nvme::NvmeDevice) -> io::Result<u32> {
        #[cfg(not(uring_engine_only))]
        {
            let _ = device;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "NVMe passthrough requires the io_uring backend",
            ))
        }
        #[cfg(uring_engine_only)]
        {
            use crate::backend::completion_backend::{Caps, CompletionBackend as _};
            if !self.backend.caps().contains(Caps::NVME) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "NVMe passthrough requires the io_uring backend",
                ));
            }
            self.validate_nvme_device(device)?;
            let dev = self
                .nvme_devices
                .as_ref()
                .and_then(|devices| devices.get(device.index))
                .ok_or_else(|| io::Error::other("invalid NVMe device handle"))?;
            dev.lba_size.clone().map_err(|(kind, message)| {
                io::Error::new(
                    kind,
                    format!("NVMe Identify Namespace failed at open: {message}"),
                )
            })
        }
    }

    /// NVMe flush on `UringBackend`; returns `Unsupported` elsewhere.
    fn nvme_flush(
        &mut self,
        device: crate::nvme::NvmeDevice,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        #[cfg(not(uring_engine_only))]
        {
            let _ = (device, key);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "NVMe passthrough requires the io_uring backend",
            ))
        }
        #[cfg(uring_engine_only)]
        {
            use crate::backend::completion_backend::{Caps, CompletionBackend as _};
            if !self.backend.caps().contains(Caps::NVME) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "NVMe passthrough requires the io_uring backend",
                ));
            }
            let (backend_fd, nsid) = self.validate_nvme_device(device)?;
            let cmd = crate::nvme::NvmeUringCmd::flush(nsid);
            // SAFETY: flush carries no data buffer (`addr = 0, data_len = 0`).
            unsafe {
                self.submit_nvme_cmd(
                    device,
                    backend_fd,
                    &cmd,
                    0,
                    0,
                    crate::buffer::fixed::RegionId::UNREGISTERED,
                    key,
                )
            }
            .map(|_| ())
        }
    }

    // ── fs and direct I/O files ───────────────────────────────────────
    //
    // fs files and direct I/O files run the same code, each kind with its own
    // file table, fd vector and pool bound (`FileKind`).

    /// Open `path` into a slot of `kind`'s table. In a `ringline_uring_backend`
    /// build this submits `Op::OpenAt` on the worker's ring; otherwise it runs
    /// on the disk I/O pool (setting `F_NOCACHE` with `nocache` on macOS and
    /// returning the opened fd in `DiskIoResult::opened`).
    ///
    /// Returns `(file_index, generation)`.
    fn file_open(
        &mut self,
        kind: FileKind,
        path: &std::path::Path,
        flags: i32,
        mode: u32,
        nocache: bool,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<(u16, u32)> {
        let files = self
            .file_table_mut(kind)
            .ok_or_else(|| kind.not_configured())?;
        // Convert the path before allocating, so a bad path holds no slot.
        let c_path = crate::fs::path_to_cstring(path)?;
        let file_index = files.allocate().ok_or_else(|| kind.table_full())?;
        let generation = files.get(file_index).map(|f| f.generation).unwrap_or(0);

        #[cfg(uring_engine_only)]
        {
            use crate::backend::completion_backend::{Caps, CompletionBackend as _, Op};
            use crate::backend::portable::driver::FsMetaOp;
            if self.backend.caps().contains(Caps::FS_META) {
                return match self.submit_backend_fs_meta(
                    kind.pool_subsystem(),
                    key,
                    FsMetaOp::Open { kind, file_index },
                    c_path,
                    None,
                    |path, _| Op::OpenAt { path, flags, mode },
                ) {
                    Ok(()) => Ok((file_index, generation)),
                    Err(e) => {
                        if let Some(files) = self.file_table_mut(kind) {
                            files.release(file_index);
                        }
                        Err(e)
                    }
                };
            }
        }

        #[cfg(not(target_os = "macos"))]
        let _ = nocache;
        let work = Box::new(move || {
            let fd = match crate::sys::open(&c_path, flags, mode) {
                Ok(fd) => fd,
                Err(e) => {
                    return crate::disk_io_pool::DiskIoResult {
                        result: -e.raw_os_error().unwrap_or(libc::EIO),
                        metadata: None,
                        opened: None,
                    };
                }
            };
            // macOS has no O_DIRECT; F_NOCACHE bypasses the page cache.
            #[cfg(target_os = "macos")]
            if nocache {
                unsafe {
                    libc::fcntl(fd, libc::F_NOCACHE, 1);
                }
            }
            // Return the fd as the result (positive value), and as an owned
            // fd so a result that reaches no worker closes it.
            crate::disk_io_pool::DiskIoResult {
                result: fd,
                metadata: None,
                // SAFETY: `open` returned a fresh descriptor nothing else owns.
                opened: Some(unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) }),
            }
        });

        match self.submit_disk_io(kind.pool_subsystem(), work, false, key) {
            Ok(()) => {
                self.pending_fs_opens.insert(key, (kind, file_index));
                Ok((file_index, generation))
            }
            Err(e) => {
                if let Some(files) = self.file_table_mut(kind) {
                    files.release(file_index);
                }
                Err(e)
            }
        }
    }

    /// Submit an `fsync`, held until the writes submitted before it on the
    /// file complete (#905). Runs on `UringBackend` when the file is
    /// registered there and `Caps::FS_META` is set, otherwise on the pool.
    fn file_fsync(
        &mut self,
        kind: FileKind,
        index: u16,
        generation: u32,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        let fd = self.validate_file(kind, index, generation)?;
        #[cfg(uring_engine_only)]
        {
            use crate::backend::completion_backend::{Caps, CompletionBackend as _, Op};
            use crate::backend::portable::driver::{HeldFsync, UD_DISK, encode_user_data};
            let backend_fd = match kind {
                FileKind::Fs => self.fs_backend_fds.get(index as usize).copied().flatten(),
                FileKind::DirectIo => self
                    .direct_io_backend_fds
                    .get(index as usize)
                    .copied()
                    .flatten(),
            };
            if let Some(backend_fd) = backend_fd
                && self.backend.caps().contains(Caps::FS_META)
            {
                let subsystem = kind.pool_subsystem();
                let limit = self.disk_io_limits[subsystem as usize]
                    .ok_or_else(|| subsystem.not_configured())?;
                if self.disk_io_counts[subsystem as usize] >= limit {
                    return Err(subsystem.exhausted());
                }
                let order_key = crate::disk_order::OrderKey {
                    kind,
                    index,
                    generation,
                };
                if self
                    .write_orders
                    .sync(
                        order_key,
                        HeldFsync::Backend {
                            key,
                            fd: backend_fd,
                            order: order_key,
                        },
                    )
                    .is_some()
                {
                    let slot = match self.disk_slots_free.pop() {
                        Some(slot) => slot,
                        None => {
                            self.disk_slots.push(None);
                            (self.disk_slots.len() - 1) as u32
                        }
                    };
                    self.disk_slots[slot as usize] = Some((key, backend_fd));
                    let user_data = encode_user_data(UD_DISK, 0, slot);
                    // SAFETY: `Op::Fsync` names no memory.
                    if let Err(e) =
                        unsafe { self.backend.submit(Op::Fsync { fd: backend_fd }, user_data) }
                    {
                        self.disk_slots[slot as usize] = None;
                        self.disk_slots_free.push(slot);
                        return Err(e);
                    }
                }
                self.disk_io_in_flight.insert(key, subsystem);
                self.disk_io_counts[subsystem as usize] += 1;
                return Ok(());
            }
        }
        let work = Box::new(move || {
            let r = match crate::sys::fsync(std::os::fd::AsRawFd::as_raw_fd(&*fd)) {
                Ok(()) => 0,
                Err(e) => -(e.raw_os_error().unwrap_or(libc::EIO)),
            };
            crate::disk_io_pool::DiskIoResult {
                result: r,
                metadata: None,
                opened: None,
            }
        });
        let order = DiskOrder::Sync(crate::disk_order::OrderKey {
            kind,
            index,
            generation,
        });
        self.submit_disk_io_ordered(kind.pool_subsystem(), work, false, Some(order), key)
    }

    /// Close a file and release its slot.
    ///
    /// The fd closes once the operations already queued on it have finished;
    /// the handle is invalid at once.
    fn file_close(&mut self, kind: FileKind, index: u16, generation: u32) -> io::Result<()> {
        self.validate_file(kind, index, generation)?;
        // The backend's duplicate closes once the reads and writes it runs
        // on it have completed (contract 2).
        let backend_fds = match kind {
            FileKind::Fs => &mut *self.fs_backend_fds,
            FileKind::DirectIo => &mut *self.direct_io_backend_fds,
        };
        if let Some(fd) = backend_fds.get_mut(index as usize).and_then(Option::take) {
            #[cfg(uring_engine_only)]
            let defer_close = {
                let order_key = crate::disk_order::OrderKey {
                    kind,
                    index,
                    generation,
                };
                if self.write_orders.has_held(order_key) {
                    self.deferred_file_closes.insert(order_key, fd);
                    true
                } else {
                    false
                }
            };
            #[cfg(not(uring_engine_only))]
            let defer_close = false;
            if !defer_close {
                let user_data = crate::backend::portable::driver::encode_user_data(
                    crate::backend::portable::driver::UD_FILE_CLOSE,
                    0,
                    0,
                );
                use crate::backend::completion_backend::CompletionBackend as _;
                // SAFETY: the operation names no memory.
                let _ = unsafe {
                    self.backend.submit(
                        crate::backend::completion_backend::Op::Close { fd, reset: false },
                        user_data,
                    )
                };
            }
        }
        self.file_fds_mut(kind)[index as usize] = None;
        if let Some(files) = self.file_table_mut(kind) {
            files.release(index);
        }
        Ok(())
    }

    /// Validate a file handle and return a hold on its fd.
    fn validate_file(
        &self,
        kind: FileKind,
        index: u16,
        generation: u32,
    ) -> io::Result<std::sync::Arc<std::os::fd::OwnedFd>> {
        let files = self.file_table(kind).ok_or_else(|| kind.not_configured())?;
        let f = files.get(index).ok_or_else(|| kind.invalid_handle())?;
        if f.generation != generation {
            return Err(kind.stale_handle());
        }
        self.file_fds(kind)[index as usize]
            .clone()
            .ok_or_else(|| kind.fd_not_found())
    }

    /// Open `path` for direct I/O (on the worker's ring in a
    /// `ringline_uring_backend` build, otherwise on the disk I/O pool):
    /// `O_RDWR` and the flags of `options`, with `O_DIRECT` on Linux and
    /// `F_NOCACHE` on macOS.
    ///
    /// Returns `(file_index, generation)`.
    fn direct_io_open(
        &mut self,
        path: &std::path::Path,
        options: crate::direct_io::DirectIoOpenOptions,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<(u16, u32)> {
        #[cfg(target_os = "linux")]
        let flags = libc::O_RDWR | libc::O_DIRECT;
        #[cfg(not(target_os = "linux"))]
        let flags = libc::O_RDWR;
        self.file_open(
            FileKind::DirectIo,
            path,
            flags | options.extra_flags(),
            0,
            true,
            key,
        )
    }

    /// Submit a stat (with `nofollow`, an lstat): `Op::Statx` on the worker's
    /// ring in a `ringline_uring_backend` build, otherwise `libc::stat` /
    /// `libc::lstat` on the disk I/O pool.
    fn fs_stat(
        &mut self,
        path: &std::path::Path,
        nofollow: bool,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        let c_path = crate::fs::path_to_cstring(path)?;
        #[cfg(uring_engine_only)]
        {
            use crate::backend::completion_backend::{Caps, CompletionBackend as _, Op};
            use crate::backend::portable::driver::FsMetaOp;
            if self.backend.caps().contains(Caps::FS_META) {
                // SAFETY: `libc::statx` is plain data.
                let buf = Box::into_raw(Box::new(unsafe { std::mem::zeroed::<libc::statx>() }));
                return self.submit_backend_fs_meta(
                    crate::disk_io_pool::PoolSubsystem::Fs,
                    key,
                    FsMetaOp::Statx { buf },
                    c_path,
                    None,
                    |path, _| Op::Statx {
                        path,
                        buf: buf.cast(),
                        nofollow,
                    },
                );
            }
        }
        let work = Box::new(move || {
            let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
            let result = if nofollow {
                unsafe { libc::lstat(c_path.as_ptr(), &mut stat_buf) }
            } else {
                unsafe { libc::stat(c_path.as_ptr(), &mut stat_buf) }
            };
            if result < 0 {
                let errno = io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO);
                crate::disk_io_pool::DiskIoResult {
                    result: -errno,
                    metadata: None,
                    opened: None,
                }
            } else {
                let metadata = crate::fs::Metadata::from_stat(&stat_buf);
                crate::disk_io_pool::DiskIoResult {
                    result: 0,
                    metadata: Some(metadata),
                    opened: None,
                }
            }
        });
        self.submit_disk_io(crate::disk_io_pool::PoolSubsystem::Fs, work, false, key)
    }

    /// Submit a rename via `UringBackend` (when `Caps::FS_META` is set) or
    /// the disk I/O pool.
    fn fs_rename(
        &mut self,
        from: &std::path::Path,
        to: &std::path::Path,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        let c_from = crate::fs::path_to_cstring(from)?;
        let c_to = crate::fs::path_to_cstring(to)?;
        #[cfg(uring_engine_only)]
        {
            use crate::backend::completion_backend::{Caps, CompletionBackend as _, Op};
            use crate::backend::portable::driver::FsMetaOp;
            if self.backend.caps().contains(Caps::FS_META) {
                return self.submit_backend_fs_meta(
                    crate::disk_io_pool::PoolSubsystem::Fs,
                    key,
                    FsMetaOp::PathOnly,
                    c_from,
                    Some(c_to),
                    |old, new| Op::RenameAt { old, new },
                );
            }
        }
        let work = Box::new(move || {
            let r = match crate::sys::rename(&c_from, &c_to) {
                Ok(()) => 0,
                Err(e) => -(e.raw_os_error().unwrap_or(libc::EIO)),
            };
            crate::disk_io_pool::DiskIoResult {
                result: r,
                metadata: None,
                opened: None,
            }
        });
        self.submit_disk_io(crate::disk_io_pool::PoolSubsystem::Fs, work, false, key)
    }

    /// Submit an unlink via `UringBackend` (when `Caps::FS_META` is set) or
    /// the disk I/O pool.
    fn fs_unlink(
        &mut self,
        path: &std::path::Path,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        let c_path = crate::fs::path_to_cstring(path)?;
        #[cfg(uring_engine_only)]
        {
            use crate::backend::completion_backend::{Caps, CompletionBackend as _, Op};
            use crate::backend::portable::driver::FsMetaOp;
            if self.backend.caps().contains(Caps::FS_META) {
                return self.submit_backend_fs_meta(
                    crate::disk_io_pool::PoolSubsystem::Fs,
                    key,
                    FsMetaOp::PathOnly,
                    c_path,
                    None,
                    |path, _| Op::UnlinkAt { path, flags: 0 },
                );
            }
        }
        let work = Box::new(move || {
            let result = unsafe { libc::unlink(c_path.as_ptr()) };
            let r = if result < 0 {
                -(io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO))
            } else {
                0
            };
            crate::disk_io_pool::DiskIoResult {
                result: r,
                metadata: None,
                opened: None,
            }
        });
        self.submit_disk_io(crate::disk_io_pool::PoolSubsystem::Fs, work, false, key)
    }

    /// Submit a mkdir via `UringBackend` (when `Caps::FS_META` is set) or
    /// the disk I/O pool.
    fn fs_mkdir(
        &mut self,
        path: &std::path::Path,
        mode: u32,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        let c_path = crate::fs::path_to_cstring(path)?;
        #[cfg(uring_engine_only)]
        {
            use crate::backend::completion_backend::{Caps, CompletionBackend as _, Op};
            use crate::backend::portable::driver::FsMetaOp;
            if self.backend.caps().contains(Caps::FS_META) {
                return self.submit_backend_fs_meta(
                    crate::disk_io_pool::PoolSubsystem::Fs,
                    key,
                    FsMetaOp::PathOnly,
                    c_path,
                    None,
                    |path, _| Op::MkDirAt { path, mode },
                );
            }
        }
        let work = Box::new(move || {
            let result = unsafe { libc::mkdir(c_path.as_ptr(), mode as libc::mode_t) };
            let r = if result < 0 {
                -(io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO))
            } else {
                0
            };
            crate::disk_io_pool::DiskIoResult {
                result: r,
                metadata: None,
                opened: None,
            }
        });
        self.submit_disk_io(crate::disk_io_pool::PoolSubsystem::Fs, work, false, key)
    }
}

#[cfg(uring_engine_only)]
/// Part type in a scatter-gather send on `UringBackend`.
#[derive(Clone, Copy)]
enum PartSlot {
    Empty,
    Copy { slice_idx: u8 },
    Guard { guard_idx: u8 },
}

#[cfg(uring_engine_only)]
/// Builder for scatter-gather sends with mixed copy + zero-copy guard parts
/// on the portable driver running on `UringBackend`.
pub struct SendBuilder<'b, 'a> {
    ctx: &'b mut DriverCtx<'a>,
    conn: ConnId,
    parts: [PartSlot; crate::buffer::send_slab::MAX_IOVECS],
    part_count: u8,
    copy_slices: [(*const u8, usize); crate::buffer::send_slab::MAX_IOVECS],
    copy_count: u8,
    total_copy_len: usize,
    guards: [Option<crate::guard::GuardBox>; crate::buffer::send_slab::MAX_GUARDS],
    guard_count: u8,
    total_len: u32,
    error: Option<io::Error>,
    /// Settled by the send's completion; see `submit_awaited`.
    send_id: Option<crate::runtime::send_completion::SendId>,
    /// Whether `zero_copy_hold_cap` refuses the send. Cleared by
    /// `forward_recv_buf` (`without_zero_copy_cap`), which `forward_hold_cap`
    /// bounds instead.
    zero_copy_capped: bool,
}

#[cfg(uring_engine_only)]
impl<'b, 'a> SendBuilder<'b, 'a> {
    /// An empty builder for a send on `conn`.
    pub(crate) fn new(ctx: &'b mut DriverCtx<'a>, conn: ConnId) -> Self {
        use crate::buffer::send_slab::{MAX_GUARDS, MAX_IOVECS};
        SendBuilder {
            ctx,
            conn,
            parts: [PartSlot::Empty; MAX_IOVECS],
            part_count: 0,
            copy_slices: [(std::ptr::null(), 0); MAX_IOVECS],
            copy_count: 0,
            total_copy_len: 0,
            guards: [const { None }; MAX_GUARDS],
            guard_count: 0,
            total_len: 0,
            error: None,
            send_id: None,
            zero_copy_capped: true,
        }
    }

    /// Attach `id`: the send's completion settles it once `submit` queues
    /// the send.
    pub(crate) fn with_send_id(mut self, id: crate::runtime::send_completion::SendId) -> Self {
        self.send_id = Some(id);
        self
    }

    /// Exempt the send from `zero_copy_hold_cap`. A connection that forwards
    /// its receive buffers stops receiving at `forward_hold_cap` entries; a
    /// refusal below that would leave it receiving into its accumulator.
    pub(crate) fn without_zero_copy_cap(mut self) -> Self {
        self.zero_copy_capped = false;
        self
    }

    /// Add a copy part. The data will be copied into the send pool on `submit()`.
    /// The data reference must outlive the builder (guaranteed by the `'b` lifetime).
    pub fn copy(mut self, data: &'b [u8]) -> Self {
        if self.error.is_some() {
            return self;
        }
        if self.part_count as usize >= crate::buffer::send_slab::MAX_IOVECS {
            self.error = Some(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many send parts (max 32)",
            ));
            return self;
        }
        let Some(total_len) = u32::try_from(data.len())
            .ok()
            .and_then(|len| self.total_len.checked_add(len))
        else {
            self.error = Some(io::Error::new(
                io::ErrorKind::InvalidInput,
                "send batch longer than u32::MAX bytes",
            ));
            return self;
        };
        let idx = self.copy_count;
        self.copy_slices[idx as usize] = (data.as_ptr(), data.len());
        self.copy_count += 1;
        self.parts[self.part_count as usize] = PartSlot::Copy { slice_idx: idx };
        self.part_count += 1;
        self.total_len = total_len;
        self.total_copy_len += data.len();
        self
    }

    /// Add a zero-copy guard part. The guard keeps the memory alive until the
    /// kernel releases it via the `F_NOTIF` completion, or, on a Unix-domain
    /// connection, until the plain `sendmsg` that sends it completes.
    pub fn guard(mut self, guard: crate::guard::GuardBox) -> Self {
        if self.error.is_some() {
            return self;
        }
        if self.part_count as usize >= crate::buffer::send_slab::MAX_IOVECS {
            self.error = Some(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many send parts (max 32)",
            ));
            return self;
        }
        if self.guard_count as usize >= crate::buffer::send_slab::MAX_GUARDS {
            self.error = Some(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many guards (max 8)",
            ));
            return self;
        }
        let Some(total_len) = u32::try_from(guard.as_bytes().len())
            .ok()
            .and_then(|len| self.total_len.checked_add(len))
        else {
            self.error = Some(io::Error::new(
                io::ErrorKind::InvalidInput,
                "send batch longer than u32::MAX bytes",
            ));
            return self;
        };
        let gidx = self.guard_count;
        self.guards[gidx as usize] = Some(guard);
        self.guard_count += 1;
        self.parts[self.part_count as usize] = PartSlot::Guard { guard_idx: gidx };
        self.part_count += 1;
        self.total_len = total_len;
        self
    }

    /// [`submit`](Self::submit), with `id` settled by the send's completion
    /// with the total length of its parts. On `Err` nothing was queued and
    /// `id` is the caller's to cancel.
    pub(crate) fn submit_awaited(
        mut self,
        id: crate::runtime::send_completion::SendId,
    ) -> io::Result<()> {
        self.send_id = Some(id);
        self.submit()
    }

    /// Submit the scatter-gather send.
    ///
    /// A batch with no parts, or whose parts carry no bytes, is refused with
    /// `InvalidInput` on a live connection; a stale or closing connection is
    /// reported as `NotConnected`, or `ConnectionAborted` after `abort`, as
    /// for any batch.
    pub fn submit(mut self) -> io::Result<()> {
        if let Some(e) = self.error.take() {
            return Err(e);
        }

        // Validate connection + generation.
        let conn_state = self
            .ctx
            .core
            .connections
            .get(self.conn.index)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "invalid connection"))?;
        if conn_state.generation != self.conn.generation {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "stale connection",
            ));
        }
        if let Some(e) = self.ctx.core.send_queues[self.conn.index as usize].closing_refusal() {
            return Err(e);
        }
        if let Some(e) = self.ctx.core.send_queues[self.conn.index as usize]
            .write_shutdown_refusal(conn_state.write, self.conn.generation)
        {
            return Err(e);
        }
        if self.ctx.backend_conns[self.conn.index as usize].close_notify_queued {
            return Err(close_notify_sent_error());
        }

        if self.part_count == 0 || self.total_len == 0 {
            if self.send_id.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty send batch",
                ));
            }
            return Ok(());
        }

        if self.ctx.core.ticket_waiting && self.takes_pool_slot() {
            return Err(ticket_waiting_error());
        }
        if let Some(e) =
            self.ctx.core.send_queues[self.conn.index as usize].split_refusal(self.conn.generation)
        {
            return Err(e);
        }

        // TLS path: gather all data, encrypt, copy-send. Drop guards immediately.
        if !self.ctx.core.tls_table.is_null() {
            let tls_table = unsafe { &*self.ctx.core.tls_table };
            if tls_table.has(self.conn.index) {
                return self.submit_tls();
            }
        }

        // No guards: gather all copy parts into one pool slot, submit as plain Send.
        if self.guard_count == 0 {
            return self.submit_copy_only();
        }

        // Small guard sends: gather everything into one pool slot and submit as
        // a plain Send. Falls through to zero-copy when the pool is exhausted
        // or the gather doesn't fit a slot.
        let threshold = self.ctx.guard_zc_threshold(self.conn.index);
        if threshold > 0 && self.total_len < threshold && self.submit_small_gather()? {
            return Ok(());
        }

        if self.zero_copy_capped && self.ctx.zero_copy_over_cap(self.conn) {
            return Err(io::Error::other(ZERO_COPY_CAP_REFUSAL));
        }
        self.submit_with_guards()
    }

    /// Whether [`submit`](Self::submit) would take a send-pool slot: on a TLS
    /// connection, for copy parts, or for a batch below the connection's
    /// guard threshold (`guard_zc_threshold`) that fits one slot, which is
    /// gathered into it. Any other batch of guards only takes a send slab
    /// entry and no slot.
    fn takes_pool_slot(&self) -> bool {
        let tls = !self.ctx.core.tls_table.is_null()
            && unsafe { (*self.ctx.core.tls_table).has(self.conn.index) };
        let threshold = self.ctx.guard_zc_threshold(self.conn.index);
        tls || self.copy_count > 0
            || (threshold > 0
                && self.total_len < threshold
                && self.total_len <= self.ctx.core.send_copy_pool.slot_size())
    }

    fn submit_tls(mut self) -> io::Result<()> {
        let mut plaintext = Vec::with_capacity(self.total_len as usize);
        for i in 0..self.part_count as usize {
            match self.parts[i] {
                PartSlot::Copy { slice_idx } => {
                    let (ptr, len) = self.copy_slices[slice_idx as usize];
                    // SAFETY: copy slices borrow caller data outliving `self`.
                    let data = unsafe { std::slice::from_raw_parts(ptr, len) };
                    plaintext.extend_from_slice(data);
                }
                PartSlot::Guard { guard_idx } => {
                    if let Some(ref g) = self.guards[guard_idx as usize] {
                        plaintext.extend_from_slice(g.as_bytes());
                    }
                }
                PartSlot::Empty => {}
            }
        }
        for g in self.guards.iter_mut() {
            *g = None;
        }
        send_len(plaintext.len())?;
        self.ctx
            .send_inner(self.conn, &plaintext, self.send_id, false)?;
        if self.send_id.is_some() {
            self.ctx.parts_id_carried = true;
        }
        Ok(())
    }

    fn submit_copy_only(self) -> io::Result<()> {
        if self.total_copy_len > self.ctx.core.send_copy_pool.slot_size() as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "total copy data exceeds send pool slot size",
            ));
        }
        // SAFETY: every slice in `copy_slices` borrows caller data outliving `self`.
        let (slot, ptr, len) = unsafe {
            self.ctx.core.send_copy_pool.copy_in_gather(
                crate::buffer::send_copy::SlotOwner::conn(self.conn.index, self.conn.generation),
                &self.copy_slices[..self.copy_count as usize],
                self.total_copy_len,
            )
        }
        .ok_or_else(|| io::Error::other("send copy pool exhausted"))?;

        let idx = self.conn.index as usize;
        let entry = crate::backend::portable::driver::PendingSend::pool_slot(
            slot,
            ptr,
            len as usize,
            self.send_id.map(|id| (id, len)),
        );
        self.ctx.queued_sends[idx].push_back(entry);
        self.ctx.mark_send_dirty(idx);
        if self.send_id.is_some() {
            self.ctx.parts_id_carried = true;
        }
        Ok(())
    }

    #[allow(clippy::needless_range_loop)]
    fn submit_small_gather(&mut self) -> io::Result<bool> {
        use crate::buffer::send_slab::MAX_IOVECS;
        let mut slices: [(*const u8, usize); MAX_IOVECS] = [(std::ptr::null(), 0); MAX_IOVECS];
        let mut n = 0usize;
        for i in 0..self.part_count as usize {
            match self.parts[i] {
                PartSlot::Copy { slice_idx } => {
                    slices[n] = self.copy_slices[slice_idx as usize];
                    n += 1;
                }
                PartSlot::Guard { guard_idx } => {
                    let g = self.guards[guard_idx as usize]
                        .as_ref()
                        .expect("guard slot must be Some in submit_small_gather");
                    let bytes = g.as_bytes();
                    slices[n] = (bytes.as_ptr(), bytes.len());
                    n += 1;
                }
                PartSlot::Empty => {}
            }
        }
        let gathered: usize = slices[..n].iter().map(|&(_, len)| len).sum();
        if gathered == 0 {
            if let Some(id) = self.send_id {
                self.ctx.core.settled_sends.push_back((id, Ok(0)));
                self.ctx.parts_id_carried = true;
            }
            return Ok(true);
        }
        // SAFETY: copy slices outlive `self` and guard slices borrow `self.guards`.
        let Some((slot, ptr, len)) = (unsafe {
            self.ctx.core.send_copy_pool.copy_in_gather(
                crate::buffer::send_copy::SlotOwner::conn(self.conn.index, self.conn.generation),
                &slices[..n],
                gathered,
            )
        }) else {
            return Ok(false);
        };
        let idx = self.conn.index as usize;
        let entry = crate::backend::portable::driver::PendingSend::pool_slot(
            slot,
            ptr,
            len as usize,
            self.send_id.map(|id| (id, len)),
        );
        self.ctx.queued_sends[idx].push_back(entry);
        self.ctx.mark_send_dirty(idx);
        if self.send_id.is_some() {
            self.ctx.parts_id_carried = true;
        }
        Ok(true)
    }

    #[allow(clippy::needless_range_loop)]
    fn submit_with_guards(mut self) -> io::Result<()> {
        use crate::buffer::fixed::RegionId;
        use crate::buffer::send_slab::{MAX_GUARDS, MAX_IOVECS};

        let slot_size = self.ctx.core.send_copy_pool.slot_size() as usize;
        if self.total_copy_len > slot_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "total copy data exceeds send pool slot size",
            ));
        }

        let (slot, pool_ptr) = if self.total_copy_len > 0 {
            // SAFETY: copy slices borrow caller data outliving `self`.
            let (slot, pool_ptr, _pool_len) = unsafe {
                self.ctx.core.send_copy_pool.copy_in_gather(
                    crate::buffer::send_copy::SlotOwner::conn(
                        self.conn.index,
                        self.conn.generation,
                    ),
                    &self.copy_slices[..self.copy_count as usize],
                    self.total_copy_len,
                )
            }
            .ok_or_else(|| io::Error::other("send copy pool exhausted"))?;
            (slot, pool_ptr)
        } else {
            (u16::MAX, std::ptr::null())
        };

        let mut iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; MAX_IOVECS];
        let mut guard_iov = [u8::MAX; MAX_GUARDS];
        let mut copy_offset: usize = 0;
        for i in 0..self.part_count as usize {
            match self.parts[i] {
                PartSlot::Copy { slice_idx } => {
                    let (_src_ptr, src_len) = self.copy_slices[slice_idx as usize];
                    iovecs[i] = libc::iovec {
                        iov_base: pool_ptr.wrapping_add(copy_offset) as *mut _,
                        iov_len: src_len,
                    };
                    copy_offset += src_len;
                }
                PartSlot::Guard { guard_idx } => guard_iov[guard_idx as usize] = i as u8,
                PartSlot::Empty => {}
            }
        }

        let guards = std::mem::take(&mut self.guards);
        let (slab_idx, _msg_ptr) = self
            .ctx
            .send_slab
            .allocate(
                self.conn.index,
                self.conn.generation,
                &iovecs[..self.part_count as usize],
                slot,
                guards,
                self.guard_count,
                0,
            )
            .ok_or_else(|| {
                if slot != u16::MAX {
                    self.ctx.core.send_copy_pool.release(slot);
                    *self.ctx.core.capacity_released = true;
                }
                io::Error::other("send slab exhausted")
            })?;

        let placed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.place_guards(slab_idx, &guard_iov)
        }));
        let buf_region = match placed {
            Ok(Ok(region)) => region,
            Ok(Err(e)) => {
                self.release_unsent(slab_idx);
                return Err(e);
            }
            Err(panic) => {
                self.release_unsent(slab_idx);
                std::panic::resume_unwind(panic);
            }
        };

        if self.total_len == 0 {
            self.release_unsent(slab_idx);
            if let Some(id) = self.send_id {
                self.ctx.core.settled_sends.push_back((id, Ok(0)));
                self.ctx.parts_id_carried = true;
            }
            return Ok(());
        }

        let region = if slot == u16::MAX {
            buf_region.unwrap_or(RegionId::UNREGISTERED)
        } else {
            RegionId::UNREGISTERED
        };
        let idx = self.conn.index as usize;
        let entry = crate::backend::portable::driver::PendingSend::zero_copy(
            slab_idx,
            region,
            self.total_len as usize,
            self.send_id.map(|id| (id, self.total_len)),
        );
        self.ctx.queued_sends[idx].push_back(entry);
        self.ctx.mark_send_dirty(idx);
        if self.send_id.is_some() {
            self.ctx.parts_id_carried = true;
        }
        Ok(())
    }

    fn place_guards(
        &mut self,
        slab_idx: u16,
        guard_iov: &[u8; crate::buffer::send_slab::MAX_GUARDS],
    ) -> io::Result<Option<crate::buffer::fixed::RegionId>> {
        use crate::buffer::fixed::RegionId;

        let guard_bytes = self.ctx.send_slab.place_guards(slab_idx, guard_iov);
        let too_long = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "send batch longer than u32::MAX bytes",
            )
        };
        let total =
            u32::try_from(guard_bytes + self.total_copy_len as u64).map_err(|_| too_long())?;

        let mut common: Option<Option<RegionId>> = Some(None);
        for (k, &iov) in guard_iov.iter().enumerate() {
            if iov == u8::MAX {
                continue;
            }
            let region = self
                .ctx
                .send_slab
                .guard(slab_idx, k)
                .expect("a guard is stored for each placed iovec")
                .region();
            if region == RegionId::UNREGISTERED {
                common = None;
                continue;
            }
            let placed = self.ctx.send_slab.iovec(slab_idx, iov as usize);
            let len = u32::try_from(placed.iov_len).map_err(|_| too_long())?;
            self.ctx
                .backend
                .validate_region(region, placed.iov_base as *const u8, len)?;
            common = match common {
                Some(None) => Some(Some(region)),
                Some(Some(prev)) if prev == region => Some(Some(prev)),
                _ => None,
            };
        }

        self.ctx.send_slab.set_total_len(slab_idx, total);
        self.total_len = total;
        Ok(common.flatten())
    }

    fn release_unsent(&mut self, slab_idx: u16) {
        for ps in self.ctx.send_slab.release(slab_idx) {
            self.ctx.core.send_copy_pool.release(ps);
            *self.ctx.core.capacity_released = true;
        }
    }
}
