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
    /// `Config::send_zc_threshold`, for fixed-buffer sends on `UringBackend`.
    #[cfg(uring_engine_only)]
    pub(crate) send_zc_threshold: usize,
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
        &'a mut crate::disk_order::WriteOrders<crate::disk_io_pool::HeldRequest>,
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
    /// See `Driver::fs_backend_fds`.
    pub(crate) fs_backend_fds: &'a mut Vec<Option<crate::backend::portable::BackendFd>>,
    /// See `Driver::direct_io_backend_fds`.
    pub(crate) direct_io_backend_fds: &'a mut Vec<Option<crate::backend::portable::BackendFd>>,
}

impl<'a> DriverCtx<'a> {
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

    /// NVMe read (not supported on mio backend).
    ///
    /// # Safety
    ///
    /// Mirrors the io_uring backend's contract (caller-supplied DMA address
    /// must be valid and outlive the operation); this stub always errors.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn nvme_read(
        &mut self,
        _device: crate::nvme::NvmeDevice,
        _lba: u64,
        _num_blocks: u16,
        _buf_addr: u64,
        _buf_len: u32,
        _region: crate::buffer::fixed::RegionId,
        _key: crate::runtime::DiskIoKey,
    ) -> io::Result<u64> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "NVMe passthrough requires the io_uring backend",
        ))
    }

    /// NVMe write (not supported on mio backend).
    ///
    /// # Safety
    ///
    /// Mirrors the io_uring backend's contract; this stub always errors.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn nvme_write(
        &mut self,
        _device: crate::nvme::NvmeDevice,
        _lba: u64,
        _num_blocks: u16,
        _buf_addr: u64,
        _buf_len: u32,
        _region: crate::buffer::fixed::RegionId,
        _key: crate::runtime::DiskIoKey,
    ) -> io::Result<u64> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "NVMe passthrough requires the io_uring backend",
        ))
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

        let to_send = match order {
            Some(DiskOrder::Sync(file)) => self.write_orders.sync(file, (key, work)),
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
        let read = |fd| crate::backend::completion_backend::Op::Read {
            fd,
            offset,
            buf,
            len,
            region,
        };
        // SAFETY: the caller keeps `buf` valid until the completion.
        if let Some(submitted) =
            unsafe { self.submit_backend_file(kind, index, read, len, None, key) }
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
        let write = |fd| crate::backend::completion_backend::Op::Write {
            fd,
            offset,
            buf,
            len,
            region,
        };
        let order = Some(DiskOrder::Write(crate::disk_order::OrderKey {
            kind,
            index,
            generation,
        }));
        // SAFETY: the caller keeps `buf` valid until the completion.
        if let Some(submitted) =
            unsafe { self.submit_backend_file(kind, index, write, len, order, key) }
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

    /// Classify a batch of `SendPart`s for fixed-buffer sending on
    /// `UringBackend`. Every guard naming a registered region is validated
    /// against the worker's fixed-buffer table (returning `InvalidInput` on a
    /// bad region or out-of-bounds pointer). Returns `Some((region, slices,
    /// total))` when the send is eligible to be queued as a guard-only
    /// fixed-buffer send (plaintext, `Caps::FIXED_BUFFER_SENDS`, no non-empty
    /// copy parts, all guards in one registered region, total at least
    /// `send_zc_threshold`, at most `MAX_SEND_IOVECS` non-empty slices);
    /// otherwise `None`, for the caller to gather and copy.
    #[cfg(uring_engine_only)]
    #[allow(clippy::type_complexity)]
    pub(crate) fn classify_fixed_guards_parts(
        &self,
        conn_index: u32,
        parts: &[crate::handler::SendPart<'_>],
    ) -> io::Result<
        Option<(
            crate::buffer::fixed::RegionId,
            Vec<(*const u8, usize)>,
            usize,
        )>,
    > {
        let tls =
            !self.core.tls_table.is_null() && unsafe { (*self.core.tls_table).has(conn_index) };
        let classified = self.classify_fixed_guards_parts_plain(parts)?;
        if tls {
            return Ok(None);
        }
        Ok(classified)
    }

    /// Plaintext half of
    /// [`classify_fixed_guards_parts`](Self::classify_fixed_guards_parts),
    /// called when the caller already checked that the connection is plaintext.
    #[cfg(uring_engine_only)]
    #[allow(clippy::type_complexity)]
    fn classify_fixed_guards_parts_plain(
        &self,
        parts: &[crate::handler::SendPart<'_>],
    ) -> io::Result<
        Option<(
            crate::buffer::fixed::RegionId,
            Vec<(*const u8, usize)>,
            usize,
        )>,
    > {
        use crate::backend::completion_backend::{Caps, CompletionBackend as _};
        use crate::buffer::fixed::RegionId;
        use crate::handler::SendPart;

        let mut has_copy = false;
        let mut common: Option<Option<RegionId>> = Some(None);
        let mut slices = Vec::new();
        let mut total = 0usize;

        for part in parts {
            match part {
                SendPart::Copy(data) => {
                    if !data.is_empty() {
                        has_copy = true;
                    }
                }
                SendPart::Guard(guard) => {
                    let bytes = guard.as_bytes();
                    let region = guard.region();
                    if region == RegionId::UNREGISTERED {
                        common = None;
                    } else {
                        let len = u32::try_from(bytes.len()).map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "send batch longer than u32::MAX bytes",
                            )
                        })?;
                        self.backend.validate_region(region, bytes.as_ptr(), len)?;
                        common = match common {
                            Some(None) => Some(Some(region)),
                            Some(Some(r)) if r == region => Some(Some(r)),
                            _ => None,
                        };
                    }
                    if !bytes.is_empty() {
                        slices.push((bytes.as_ptr(), bytes.len()));
                        total = total.checked_add(bytes.len()).ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "send batch longer than u32::MAX bytes",
                            )
                        })?;
                    }
                }
            }
        }

        if has_copy
            || !self.backend.caps().contains(Caps::FIXED_BUFFER_SENDS)
            || total < self.send_zc_threshold
            || slices.is_empty()
            || slices.len() > crate::backend::portable::driver::MAX_SEND_IOVECS
        {
            return Ok(None);
        }
        let Some(region) = common.flatten() else {
            return Ok(None);
        };
        send_len(total)?;
        Ok(Some((region, slices, total)))
    }

    /// As [`classify_fixed_guards_parts`](Self::classify_fixed_guards_parts),
    /// for a slice of guards built through `MioSendBuilder` with no copy parts.
    #[cfg(uring_engine_only)]
    #[allow(clippy::type_complexity)]
    pub(crate) fn classify_fixed_guards_vec(
        &self,
        conn_index: u32,
        guards: &[crate::guard::GuardBox],
    ) -> io::Result<
        Option<(
            crate::buffer::fixed::RegionId,
            Vec<(*const u8, usize)>,
            usize,
        )>,
    > {
        use crate::backend::completion_backend::{Caps, CompletionBackend as _};
        use crate::buffer::fixed::RegionId;

        let mut common: Option<Option<RegionId>> = Some(None);
        let mut slices = Vec::with_capacity(guards.len());
        let mut total = 0usize;

        for guard in guards {
            let bytes = guard.as_bytes();
            let region = guard.region();
            if region == RegionId::UNREGISTERED {
                common = None;
            } else {
                let len = u32::try_from(bytes.len()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "send batch longer than u32::MAX bytes",
                    )
                })?;
                self.backend.validate_region(region, bytes.as_ptr(), len)?;
                common = match common {
                    Some(None) => Some(Some(region)),
                    Some(Some(r)) if r == region => Some(Some(r)),
                    _ => None,
                };
            }
            if !bytes.is_empty() {
                slices.push((bytes.as_ptr(), bytes.len()));
                total = total.checked_add(bytes.len()).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "send batch longer than u32::MAX bytes",
                    )
                })?;
            }
        }

        let tls =
            !self.core.tls_table.is_null() && unsafe { (*self.core.tls_table).has(conn_index) };
        if tls
            || !self.backend.caps().contains(Caps::FIXED_BUFFER_SENDS)
            || total < self.send_zc_threshold
            || slices.is_empty()
            || slices.len() > crate::backend::portable::driver::MAX_SEND_IOVECS
        {
            return Ok(None);
        }
        let Some(region) = common.flatten() else {
            return Ok(None);
        };
        send_len(total)?;
        Ok(Some((region, slices, total)))
    }

    /// Queue a validated guard-only send from one registered region.
    #[cfg(uring_engine_only)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_fixed_guards(
        &mut self,
        conn: ConnId,
        guards: Vec<crate::guard::GuardBox>,
        slices: Vec<(*const u8, usize)>,
        total: usize,
        region: crate::buffer::fixed::RegionId,
        id: crate::runtime::send_completion::SendId,
        check_ticket_waiting: bool,
    ) -> io::Result<()> {
        let len = send_len(total)?;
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
        if check_ticket_waiting && self.core.ticket_waiting {
            return Err(ticket_waiting_error());
        }
        if check_ticket_waiting
            && let Some(e) =
                self.core.send_queues[conn.index as usize].split_refusal(conn.generation)
        {
            return Err(e);
        }
        let idx = conn.index as usize;
        let fixed = crate::backend::portable::driver::FixedGuardSend {
            _guards: guards,
            slices,
            total,
            region,
        };
        self.queued_sends[idx].push_back(
            crate::backend::portable::driver::PendingSend::fixed_guards(fixed, id, len),
        );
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
}

impl<'a> DriverOps<'a> for DriverCtx<'a> {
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

    /// Zero-copy sends need the io_uring driver: this driver refuses them.
    fn send_parts(&mut self, _conn: ConnId) -> io::Result<std::convert::Infallible> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "zero-copy sends are not supported on this backend",
        ))
    }

    /// Every batch is gathered into one copy, except on `UringBackend`, where
    /// plaintext guard-only batches from one registered region go out as
    /// fixed-buffer sends.
    #[inline]
    fn batch_zero_copy(&self, conn_index: u32) -> bool {
        #[cfg(uring_engine_only)]
        {
            use crate::backend::completion_backend::{Caps, CompletionBackend as _};
            let tls =
                !self.core.tls_table.is_null() && unsafe { (*self.core.tls_table).has(conn_index) };
            !tls && self.backend.caps().contains(Caps::FIXED_BUFFER_SENDS)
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
        parts: &[crate::handler::SendPart<'_>],
    ) -> io::Result<crate::driver_ops::BatchSlots> {
        #[cfg(uring_engine_only)]
        {
            use crate::handler::SendPart;
            // Validate guards and check if the batch is a fixed-buffer send
            // (needs 0 pool slots). Plaintext connection (`batch_zero_copy` is
            // only true on plaintext).
            if self.classify_fixed_guards_parts_plain(parts)?.is_some() {
                return Ok(crate::driver_ops::BatchSlots {
                    required: 0,
                    gathers: false,
                });
            }
            let total: usize = parts
                .iter()
                .map(|p| match p {
                    SendPart::Copy(d) => d.len(),
                    SendPart::Guard(g) => g.as_bytes().len(),
                })
                .sum();
            bounded_send_slots(self.core.send_copy_pool, std::ptr::null_mut(), 0, total)
                .map(crate::driver_ops::BatchSlots::required)
        }
        #[cfg(not(uring_engine_only))]
        {
            let _ = parts;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "zero-copy sends are not supported on this backend",
            ))
        }
    }

    /// Submit an admitted plaintext batch on `UringBackend`; refused elsewhere.
    fn submit_batch_zero_copy(
        &mut self,
        conn: ConnId,
        parts: &mut Vec<crate::handler::SendPart<'_>>,
        id: crate::runtime::send_completion::SendId,
    ) -> io::Result<usize> {
        #[cfg(uring_engine_only)]
        {
            use crate::handler::SendPart;
            if let Some((region, slices, total)) =
                self.classify_fixed_guards_parts(conn.index, parts)?
            {
                let n = parts.len();
                // Check connection refusals before draining `parts` so a
                // refusal returns every part to the caller.
                let conn_state = self.core.connections.get(conn.index).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotConnected, "invalid connection")
                })?;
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
                let guards: Vec<_> = parts
                    .drain(..)
                    .filter_map(|p| match p {
                        SendPart::Guard(g) => Some(g),
                        SendPart::Copy(_) => None,
                    })
                    .collect();
                self.send_fixed_guards(conn, guards, slices, total, region, id, false)?;
                return Ok(n);
            }
            let total: usize = parts
                .iter()
                .map(|p| match p {
                    SendPart::Copy(d) => d.len(),
                    SendPart::Guard(g) => g.as_bytes().len(),
                })
                .sum();
            let mut buf = Vec::with_capacity(total);
            for part in parts.iter() {
                match part {
                    SendPart::Copy(data) => buf.extend_from_slice(data),
                    SendPart::Guard(guard) => buf.extend_from_slice(guard.as_bytes()),
                }
            }
            self.send_bounded(conn, &buf, id)?;
            let n = parts.len();
            parts.clear();
            Ok(n)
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
        _bounded: bool,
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
        // As the io_uring `send`. Of the two flags `closing_refusal` reads,
        // mio sets only `aborted`.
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
        // loop (`Driver::forward_push`), which does not check
        // `ticket_waiting`: a chunk can go out ahead of a waiting send, which
        // has queued nothing. It does check `split_refusal`, since a chunk
        // queued between two pieces would land inside the message.
        if self.core.ticket_waiting {
            return Err(ticket_waiting_error());
        }
        // A split bounded send between pieces: see `ConnSendState::split_open`.
        // Defensive: between pieces the next piece waits in the FIFO, so
        // `ticket_waiting` has refused the send already. This keeps the
        // refusal if a piece is ever between pieces without a waiting ticket.
        if let Some(e) = self.core.send_queues[conn.index as usize].split_refusal(conn.generation) {
            return Err(e);
        }

        // TLS path: encrypt and push ciphertext into the pending send queue.
        let tls =
            !self.core.tls_table.is_null() && unsafe { (*self.core.tls_table).has(conn.index) };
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
        let idx = conn.index as usize;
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
    /// mio never copies into pool memory — the bytes go through a `Vec` like
    /// every other mio send — so here the pool is purely the *admission
    /// budget*: the call reserves `ceil(len / slot_size)` slots and holds
    /// that reservation unfilled as the entry's permit, so the same
    /// `Config::send_pool` knob throttles bounded sends identically on both
    /// backends (`docs/mio-bounded-send-design.md`, "What a bounded send is
    /// on mio", records the decision and the alternatives).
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
        // Same refusal, kind and message as the io_uring `send`. On mio only
        // `abort` sets a flag it reads: `close_submitted` is set by the
        // io_uring close path alone (a mio close defers teardown until the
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
        let slot_size = self.core.send_copy_pool.slot_size() as usize;

        // A TLS connection is admitted against the *ciphertext* bound, sized
        // before rustls mutates: past the first record a shortfall would
        // close the connection instead of applying backpressure. Plain sends
        // keep the plaintext sizing they have always had.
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
        let mut permit = match self.core.send_copy_pool.reserve_slots(owner, needed) {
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
        if let Some(bound) = tls_bound {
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
    /// On a TLS connection the close waits for the queued sends and the
    /// close_notify behind them until `CLOSE_NOTIFY_TIMEOUT` from now, as on
    /// io_uring; a plaintext connection's waits for its queued sends with no
    /// deadline.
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
        if let Some(cs) = self.core.connections.get_mut(conn.index) {
            cs.lifecycle = crate::connection::Lifecycle::Closing;
        }
        let tls =
            !self.core.tls_table.is_null() && unsafe { (*self.core.tls_table).has(conn.index) };
        let state = &mut self.core.send_queues[conn.index as usize];
        state.close_pending = true;
        if tls && state.close_notify_deadline.is_none() {
            state.close_notify_deadline = Some(std::time::Instant::now() + CLOSE_NOTIFY_TIMEOUT);
        }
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
        if !crate::backend::portable::driver::sends_outstanding(
            &self.queued_sends[idx],
            &self.backend_conns[idx],
        ) {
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
        use crate::backend::completion_backend::{CompletionBackend, FdKind, Op};
        use crate::backend::portable::driver::{
            BackendConn, InFlightConnect, SendSide, UD_CLOSE, UD_CONNECT, encode_user_data,
        };

        let conn_index =
            self.core.connections.allocate_outbound().ok_or_else(|| {
                crate::error::Error::Io(io::Error::other("connection table full"))
            })?;

        let registered =
            crate::backend::portable::driver::connect_socket(&addr, self.core.tcp_nodelay)
                .and_then(|fd| self.backend.register(fd, FdKind::Stream));
        let fd = match registered {
            Ok(r) => r,
            Err(e) => {
                self.core.connections.release(conn_index);
                return Err(crate::error::Error::Io(e));
            }
        };

        let generation = self.core.connections.generation(conn_index);
        // SAFETY: plain data.
        let mut storage: Box<libc::sockaddr_storage> = Box::new(unsafe { std::mem::zeroed() });
        let addr_len = crate::backend::socket_addr_to_sockaddr(addr, &mut storage);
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
            cs.peer_addr = Some(crate::connection::PeerAddr::Tcp(addr));
        }
        if let Some(timeout) = timeout {
            let ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
            self.arm_connect_timeout(conn_index, ms);
        }

        Ok(ConnId::new(conn_index, generation))
    }

    /// Unix domain socket connects are not implemented on mio. An address
    /// that io_uring would refuse (an empty path, a path with a NUL, or one
    /// too long) is refused with the same `InvalidInput` first.
    fn start_connect_unix(
        &mut self,
        addr: &crate::backend::UnixAddr,
        _timeout: Option<std::time::Duration>,
    ) -> Result<ConnId, crate::error::Error> {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        addr.to_sockaddr(&mut storage)
            .map_err(crate::error::Error::Io)?;
        Err(crate::error::Error::Io(io::Error::other(
            "mio connect_unix not yet implemented",
        )))
    }

    /// Arm a connect timeout on a connect that has already been submitted. Does
    /// not depend on the transport. Mirrors the io_uring method of the same
    /// name (#528). `start_connect` calls it.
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

    /// Open an NVMe device (not supported on mio backend).
    fn open_nvme_device(&mut self, _path: &str, _nsid: u32) -> io::Result<crate::nvme::NvmeDevice> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "NVMe passthrough requires the io_uring backend",
        ))
    }

    /// Close an NVMe device (not supported on mio backend).
    fn close_nvme_device(&mut self, _device: crate::nvme::NvmeDevice) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "NVMe passthrough requires the io_uring backend",
        ))
    }

    /// NVMe logical block size (not supported on mio backend).
    fn nvme_lba_size(&self, _device: crate::nvme::NvmeDevice) -> io::Result<u32> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "NVMe passthrough requires the io_uring backend",
        ))
    }

    /// NVMe flush (not supported on mio backend).
    fn nvme_flush(
        &mut self,
        _device: crate::nvme::NvmeDevice,
        _key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "NVMe passthrough requires the io_uring backend",
        ))
    }

    // ── fs and direct I/O files ───────────────────────────────────────
    //
    // fs files and direct I/O files run the same code, each kind with its own
    // file table, fd vector and pool bound (`FileKind`).

    /// Open `path` into a slot of `kind`'s table on the disk I/O pool. With
    /// `nocache` on macOS the pool also sets `F_NOCACHE` on the new fd.
    ///
    /// On completion the pool sends back the opened fd in
    /// `DiskIoResult::opened`; the event loop moves it into the kind's fd
    /// vector when it drains the response.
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

    /// Submit an `fsync` on the pool, held until the writes submitted before
    /// it on the file complete (#905).
    fn file_fsync(
        &mut self,
        kind: FileKind,
        index: u16,
        generation: u32,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        let fd = self.validate_file(kind, index, generation)?;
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

    /// Open `path` for direct I/O on the disk I/O pool: `O_RDWR` and the
    /// flags of `options`, with `O_DIRECT` on Linux and `F_NOCACHE` on macOS.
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

    /// Submit a stat via the disk I/O pool; with `nofollow`, an lstat.
    ///
    /// Uses `libc::stat` (portable) instead of `statx` (Linux-only). The
    /// result is converted to `crate::fs::Metadata` inside the pool closure
    /// and delivered via `DiskIoResponse::metadata`.
    fn fs_stat(
        &mut self,
        path: &std::path::Path,
        nofollow: bool,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        let c_path = crate::fs::path_to_cstring(path)?;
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

    /// Submit a rename via the disk I/O pool.
    fn fs_rename(
        &mut self,
        from: &std::path::Path,
        to: &std::path::Path,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        let c_from = crate::fs::path_to_cstring(from)?;
        let c_to = crate::fs::path_to_cstring(to)?;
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

    /// Submit an unlink via the disk I/O pool.
    fn fs_unlink(
        &mut self,
        path: &std::path::Path,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        let c_path = crate::fs::path_to_cstring(path)?;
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

    /// Submit a mkdir via the disk I/O pool.
    fn fs_mkdir(
        &mut self,
        path: &std::path::Path,
        mode: u32,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        let c_path = crate::fs::path_to_cstring(path)?;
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
