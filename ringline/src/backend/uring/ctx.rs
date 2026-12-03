//! The io_uring driver's `DriverCtx`: a short-lived borrow of driver fields,
//! built by `Driver::make_ctx`, and its implementation.

use std::io;
use std::net::SocketAddr;

use crate::buffer::send_copy::SendCopyPool;
use crate::buffer::send_slab::{InFlightSendSlab, MAX_GUARDS, MAX_IOVECS};
use crate::fs::FileKind;
use crate::handler::*;

/// A short-lived borrow of driver fields, built by `Driver::make_ctx`.
pub(crate) struct DriverCtx<'a> {
    pub(crate) ring: &'a mut crate::backend::Ring,
    pub(crate) connections: &'a mut crate::connection::ConnectionTable,
    pub(crate) fixed_buffers: &'a mut crate::buffer::fixed::FixedBufferRegistry,
    pub(crate) send_copy_pool: &'a mut SendCopyPool,
    #[cfg(has_io_uring)]
    pub(crate) send_slab: &'a mut InFlightSendSlab,
    // SAFETY: Raw pointer for borrow splitting with the connection table.
    // Sound because: (1) single-threaded — DriverCtx is only created and used
    // on the worker thread that owns the Driver; (2) the pointer is derived
    // from `&mut Driver` which is live for the entire duration of any DriverCtx
    // borrow; (3) no mutable alias exists while DriverCtx holds this pointer
    // since DriverCtx borrows the other Driver fields mutably via split borrows.
    // Null when plaintext (TLS feature disabled or no TLS config).
    pub(crate) tls_table: *mut crate::tls::TlsTable,
    pub(crate) shutdown_requested: &'a mut bool,
    /// Pre-allocated sockaddr storage for outbound connect SQEs.
    pub(crate) connect_addrs: &'a mut Vec<libc::sockaddr_storage>,
    /// Whether to set TCP_NODELAY on outbound connections.
    pub(crate) tcp_nodelay: bool,
    /// Guard sends below this total length fall back to copy (0 = always ZC).
    pub(crate) send_zc_threshold: u32,
    /// Which guard-only sends whose guards all lie in one registered region
    /// name that region's buffer (`IORING_RECVSEND_FIXED_BUF`): those the
    /// kernel probe passed, when
    /// [`ConfigBuilder::fixed_buffer_sends`](crate::ConfigBuilder::fixed_buffer_sends)
    /// is on.
    pub(crate) fixed_buffer_sends: crate::backend::uring::fixed_send::Allowed,
    /// Send slab entries a connection may hold before its zero-copy sends are
    /// refused, once the slab is over half used
    /// (`ConfigBuilder::zero_copy_hold_cap`).
    pub(crate) zero_copy_hold_cap: usize,
    /// The worker's connect deadlines (io_uring only).
    #[cfg(has_io_uring)]
    pub(crate) connect_deadlines:
        &'a mut crate::backend::uring::connect_deadlines::ConnectDeadlines,
    /// The worker's connects to push again (`Driver::connect_retries`).
    #[cfg(has_io_uring)]
    pub(crate) connect_retries: &'a mut Vec<crate::backend::uring::driver::ConnectRetry>,
    /// Per-connection send queues for serializing sends.
    pub(crate) send_queues: &'a mut Vec<ConnSendState>,
    /// Connection indices with armed `close_notify_deadline`s. See the
    /// matching field on `backend::uring::driver::Driver` — the event
    /// loop's deadline check iterates this instead of all send queues
    /// so non-TLS workloads pay zero per-iteration cost.
    pub(crate) close_notify_armed: &'a mut Vec<u32>,
    /// NVMe device table. `None` when NVMe is not configured.
    pub(crate) nvme_devices: &'a mut Option<crate::nvme::NvmeDeviceTable>,
    /// NVMe command slab. `None` when NVMe is not configured.
    pub(crate) nvme_cmd_slab: &'a mut Option<crate::nvme::NvmeCmdSlab>,
    /// Base offset in the fixed file table for NVMe device fds.
    pub(crate) nvme_fd_base: u32,
    /// Filesystem file table. `None` when fs is not configured.
    pub(crate) fs_files: &'a mut Option<crate::fs::FsFileTable>,
    /// Filesystem command slab. `None` when fs is not configured.
    pub(crate) fs_cmd_slab: &'a mut Option<crate::fs::FsCmdSlab>,
    /// Base offset in the fixed file table for filesystem file fds.
    pub(crate) fs_fd_base: u32,
    /// Direct I/O file table. `None` when direct I/O is not configured.
    pub(crate) direct_io_files: &'a mut Option<crate::fs::FsFileTable>,
    /// Direct I/O command slab. `None` when direct I/O is not configured.
    pub(crate) direct_io_cmd_slab: &'a mut Option<crate::fs::FsCmdSlab>,
    /// Base offset in the fixed file table for direct I/O file fds.
    pub(crate) direct_io_fd_base: u32,
    /// Connections whose `close_pending` was set from this ctx (e.g.
    /// `DriverCtx::close`); the event loop re-drives `try_finalize_close`
    /// for each before the iteration ends. This keeps ctx-initiated closes
    /// on the same deferred path as `close_connection` — the Close SQE is
    /// only submitted once in-flight and queued sends drain.
    pub(crate) pending_finalize_closes: &'a mut Vec<u32>,
    /// `Shutdown` SQEs the ring refused; see `Driver::pending_shutdown_retries`.
    pub(crate) pending_shutdown_retries: &'a mut Vec<(u32, u32)>,
    /// Connections whose queued head send could not be pushed (SQ still
    /// full after submit); `submit_or_queue` parks the entry here instead of
    /// failing. Same list as `backend::uring::driver::Driver::pending_send_retries`,
    /// drained by the event loop's `drain_send_retries`.
    pub(crate) pending_send_retries: &'a mut Vec<(u32, u32)>,
    /// Worker-wide bounded-send results that no CQE will carry, keyed by
    /// the id the submitting future holds. Same queue as
    /// `backend::uring::driver::Driver::settled_sends`, drained by
    /// the event loop into `Executor::complete_send`.
    ///
    /// `send_bounded` needs it for the same reason mio's `DriverCtx` has
    /// one: a `DriverCtx` is a borrow of driver fields and has no executor
    /// access, so an operation it settles synchronously has nowhere else to
    /// go.
    pub(crate) settled_sends: &'a mut std::collections::VecDeque<(
        crate::runtime::send_completion::SendId,
        io::Result<u32>,
    )>,
    /// Mirror of `Driver::capacity_released`: set when a copy-pool slot goes
    /// back to the pool so the event loop wakes the send-capacity head once
    /// per iteration rather than once per released slot.
    pub(crate) capacity_released: &'a mut bool,
    pub(crate) next_disk_io_seq: &'a mut u16,
    /// See `Driver::write_orders`.
    pub(crate) write_orders: &'a mut crate::disk_order::WriteOrders<(u32, u64)>,
    /// Set when a [`SendBuilder`] with an awaited id gave the id to
    /// `attach_send_id`. `AsyncSendBuilder::build` reads it after its
    /// closure returns: a closure that returned `Ok` without a successful
    /// `submit` left the id with nothing to settle it.
    pub(crate) parts_id_carried: bool,
    /// A bounded send, or TLS output the send pool had no slots for
    /// (`ConnSendState::sealed`), waits on the connection this context is
    /// made for (`docs/send-pool-partition-design.md`, section 2). A
    /// non-waiting send that would take send-pool slots is then refused with
    /// [`ticket_waiting_error`], so it does not go out ahead of the waiting
    /// send or output. Set by the entry points of the non-waiting sends;
    /// false elsewhere.
    pub(crate) ticket_waiting: bool,
    /// See `Driver::sealed_dirty`.
    pub(crate) sealed_dirty: &'a mut Vec<u32>,
    /// See `Driver::sealed_bytes`.
    pub(crate) sealed_bytes: &'a mut usize,
}

/// The refusal of a TLS send made after this side's close_notify was queued:

impl<'a> DriverCtx<'a> {
    /// Request shutdown of this worker's event loop.
    /// The worker stops at its next shutdown check. It checks once per
    /// iteration, after draining the completions its wait returned and before
    /// polling tasks.
    pub fn request_shutdown(&mut self) {
        *self.shutdown_requested = true;
    }

    /// Whether the connection is Unix-domain. The kernel refuses `SENDMSG_ZC`
    /// on a Unix socket with `EOPNOTSUPP`, so its guard sends go out as plain
    /// `sendmsg`s (#829).
    pub(crate) fn conn_is_unix(&self, conn_index: u32) -> bool {
        self.connections
            .get(conn_index)
            .is_some_and(|c| matches!(c.peer_addr, Some(crate::connection::PeerAddr::Unix(_))))
    }

    /// Get TLS session information for a connection.
    pub fn tls_info(&self, conn: ConnId) -> Option<crate::tls::TlsInfo> {
        let cs = self.connections.get(conn.index)?;
        if cs.generation != conn.generation {
            return None;
        }
        if self.tls_table.is_null() {
            return None;
        }
        let tls_table = unsafe { &*self.tls_table };
        tls_table.get_info(conn.index)
    }

    /// Encrypt a TLS send into pool-backed sends, taking the slots its
    /// ciphertext can need before rustls mutates.
    ///
    /// The slots are reserved against the bound `send_backpressured` uses
    /// (`TlsTable::ciphertext_capacity`), encryption writes into them
    /// (`SendCopyPool::alloc_raw_reserved`), and the ones it did not use are
    /// returned. Encryption therefore cannot run out of pool after rustls has
    /// sealed a record, which would leave the sealed records' sequence
    /// numbers spent with no ciphertext on the wire and fail every later
    /// record with `bad_record_mac` at the peer. A send the pool cannot cover
    /// gets the refusal the plaintext path gives: `Other` while the pool is
    /// short, `InvalidInput` when it never could hold the message, nothing
    /// committed either way.
    ///
    /// No bound is expressible for the unbuffered engine with a slot too
    /// small for one whole record, and the send is refused with
    /// `InvalidInput`. `Config::validate` rejects such a slot for every
    /// configured rustls config, so a runtime does not reach that case. If
    /// encryption fails after rustls has sealed anything, the connection is
    /// closed: by departure 1 a record gap is fatal, and leaving the
    /// connection open only lets it emit records the peer will reject.
    ///
    /// The caller has checked that `conn` is current and has TLS state.
    pub(crate) fn encrypt_tls_send(
        &mut self,
        conn: ConnId,
        data: &[u8],
    ) -> io::Result<Vec<BuiltSend>> {
        // SAFETY: read-only probe; see the `tls_table` field's contract.
        if unsafe { (*self.tls_table).close_notify_sent(conn.index) } {
            return Err(close_notify_sent_error());
        }
        let slot_size = self.send_copy_pool.slot_size() as usize;
        // SAFETY: same single-threaded borrow-splitting contract as every
        // other `tls_table` use in this module; no other reference to the
        // table is live across this function.
        let tls_table = unsafe { &mut *self.tls_table };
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
        let mut permit = match self.send_copy_pool.reserve_slots(owner, needed) {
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
        let result = crate::tls::encrypt_to_sends(
            tls_table,
            self.send_copy_pool,
            conn.index,
            conn.generation,
            data,
            &mut permit,
        );
        // The slots encryption did not use go back before anything else
        // allocates, the close's close_notify included.
        self.send_copy_pool.release_reservation(permit);
        match result {
            Ok(sends) => Ok(sends),
            Err(e) => {
                // `encrypt_to_sends` released every slot it took, but any
                // record it sealed first spent a sequence number.
                //
                // The close queues a close_notify into pool slots. Those
                // belong to no passing send, so a send that was passing a
                // head stops marking around it.
                let marking = self.send_copy_pool.pause_passing();
                self.close(conn);
                self.send_copy_pool.resume_passing(marking);
                Err(e)
            }
        }
    }

    /// Regular (copying) send — copies data into library-owned pool before SQE submission.
    ///
    /// Data larger than one send-pool slot is split across slots and queued
    /// in order. Admission is transactional: every slot is reserved before
    /// the first byte is copied, so on `Err` nothing has been queued or
    /// transmitted and the same buffer may be sent again later. A send wider
    /// than the whole pool is refused with `InvalidInput`. Submission-queue
    /// pressure is absorbed by the per-connection queue and is not an error
    /// here. The TLS branch admits against the ciphertext bound before
    /// rustls mutates, so the same holds there (see `encrypt_tls_send`,
    /// which also names the one case that stays fatal). The user-facing
    /// contract lives on `SendHalf::send`. Every public send attaches an id
    /// (`send_awaited`), so only tests call this.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn send(&mut self, conn: ConnId, data: &[u8]) -> io::Result<()> {
        self.send_inner(conn, data, None, false)
    }

    /// [`send`](Self::send), with `id` attached to the send's final chunk:
    /// its completion settles `id` with `data.len()`. On `Err` nothing was
    /// queued and `id` is the caller's to cancel.
    pub(crate) fn send_awaited(
        &mut self,
        conn: ConnId,
        data: &[u8],
        id: crate::runtime::send_completion::SendId,
    ) -> io::Result<()> {
        self.send_inner(conn, data, Some(id), false)
    }

    /// The body of `send`, `send_awaited` and `send_bounded`. `id`, if any,
    /// is attached to the send's final chunk. On a TLS connection `bounded`
    /// adds a refusal with `InvalidInput` when no ciphertext bound is
    /// expressible for the slot size, after the close_notify check, and gives
    /// an oversize send `bounded_send_slots`' message. Both re-check what the
    /// send's future already checked with `bounded_send_slots` on the same
    /// inputs.
    fn send_inner(
        &mut self,
        conn: ConnId,
        data: &[u8],
        id: Option<crate::runtime::send_completion::SendId>,
        bounded: bool,
    ) -> io::Result<()> {
        // A completion reports the length as `u32`.
        let total = send_len(data.len())?;
        let conn_state = self
            .connections
            .get(conn.index)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "invalid connection"))?;
        if conn_state.generation != conn.generation {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "stale connection",
            ));
        }
        // Aborted, or the Close already submitted — a new send SQE would
        // race it, and a parked one would never be re-driven (the retry
        // drain skips connections whose Close is committed). Same refusal as
        // `send_parts`.
        if let Some(e) = self.send_queues[conn.index as usize].closing_refusal() {
            return Err(e);
        }
        if !bounded && self.ticket_waiting {
            return Err(ticket_waiting_error());
        }

        // SAFETY: read-only probe; see the `tls_table` field's contract.
        if !self.tls_table.is_null() && unsafe { (*self.tls_table).has(conn.index) } {
            if bounded {
                // SAFETY: as above.
                if unsafe { (*self.tls_table).close_notify_sent(conn.index) } {
                    return Err(close_notify_sent_error());
                }
                bounded_send_slots(self.send_copy_pool, self.tls_table, conn.index, data.len())?;
            }
            let sends = self.encrypt_tls_send(conn, data)?;
            if let Some(id) = id {
                self.attach_send_id(sends.last(), id, total);
            }
            // Route every ciphertext chunk through the per-connection
            // send queue: io_uring doesn't order independent SQEs, and
            // a partial-send resubmit would interleave chunks on the
            // wire (bad_record_mac at the peer). Infallible: rustls has
            // already advanced its record sequence, so the ciphertext
            // must reach the wire — SQ pressure parks it, never drops it.
            self.queue_built_sends(conn.index, sends);
            return Ok(());
        }

        let slot_size = self.send_copy_pool.slot_size() as usize;

        // Reserve every slot the buffer needs before copying the first byte.
        // Without this, pool exhaustion on chunk k left chunks 1..k-1 queued
        // (or on the wire) behind an `Err`, and a retry duplicated the prefix.
        // The reservation is a count, not popped slots, so a refusal has no
        // side effects (see `SendCopyPool::reserve_slots`).
        let needed = data.len().div_ceil(slot_size);
        let owner = crate::buffer::send_copy::SlotOwner::conn(conn.index, conn.generation);
        let mut reservation = match self.send_copy_pool.reserve_slots(owner, needed) {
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

        // Chunk data that exceeds the send copy slot size. Each chunk gets its
        // own pool slot; only the final chunk carries the send's id, so the
        // send settles once. A send of one chunk goes through
        // `submit_or_queue`. The chunks of a larger send are queued together
        // and then submitted by `submit_queued_run`, which sends up to 32 of
        // them as one `sendmsg` when nothing is in flight and the send slab
        // has a free entry, instead of the first slot alone.
        //
        // Both are infallible: an SQE that cannot be pushed is parked at the
        // queue head. So once the reservation is granted the whole buffer is
        // committed, in order.
        let several = needed >= 2;
        let mut chunks = data.chunks(slot_size).peekable();
        if chunks.peek().is_none()
            && let Some(id) = id
        {
            // No bytes, no SQE, no completion: settle now.
            self.settled_sends_push(id, Ok(0));
        }
        while let Some(chunk) = chunks.next() {
            let (slot, ptr, len) = self
                .send_copy_pool
                .copy_in_reserved(&mut reservation, chunk);
            let end_of_send = chunks.peek().is_none();
            if end_of_send && let Some(id) = id {
                self.send_copy_pool.set_send_id(slot, id, total);
            }

            let user_data = crate::completion::UserData::encode(
                crate::completion::OpTag::Send,
                conn.index,
                crate::completion::UserData::send_payload(slot, conn.generation),
            );
            let entry =
                crate::backend::uring::sqe::Sqe::stream_send(conn.index, ptr, len, user_data.raw());

            let built = BuiltSend {
                entry,
                pool_slot: slot,
                slab_idx: u16::MAX,
            };

            if several {
                self.send_queues[conn.index as usize].queue.push_back(built);
            } else {
                self.submit_or_queue(conn.index, built);
            }
        }
        if several {
            self.submit_queued_run(conn.index);
        }

        // Every promised slot was filled; this returns a zero remainder.
        self.send_copy_pool.release_reservation(reservation);
        Ok(())
    }

    /// Submit a bounded (`SendHalf::send_backpressured`) send, tagging the
    /// operation's identity onto the slot whose completion settles it.
    ///
    /// `send_awaited` plus the bounded checks in `send_inner`'s TLS branch:
    /// the same generation check, `closing_refusal`, `reserve_slots` error
    /// mappings and chunk loop, with
    /// `id` and the **logical (plaintext) length** attached to the
    /// final slot, so the completion handler can resolve exactly this
    /// operation with exactly the number the caller passed. The length
    /// travels because nothing downstream can recompute it: a TLS send's
    /// final `OpTag::Send` chunk is one ciphertext record.
    ///
    /// Admission is the caller's: the send-capacity FIFO admits this id only
    /// when `free_count()` covers `bounded_send_slots`, and this function
    /// reserves the same number before copying or encrypting. For a TLS
    /// connection that number is the ciphertext bound
    /// (`TlsTable::ciphertext_capacity`), not the plaintext length;
    /// `encrypt_tls_send` encrypts into the reserved slots and returns the
    /// ones it did not use.
    ///
    /// On `Ok` exactly one completion for `id` is coming: from a send CQE,
    /// from a teardown that destroys the queued entry
    /// (`Driver::settled_sends`), or — when the message produced no
    /// SQE at all — from this call, synchronously. On `Err` nothing was
    /// queued and no completion for `id` will ever be produced, so the
    /// caller owns the failure.
    ///
    /// Departure 1 (`docs/uring-bounded-send-design.md`): a TLS failure here
    /// lands after `encrypt_to_sends` has advanced rustls' record sequence,
    /// so the connection cannot carry further records. It fails *this*
    /// operation and closes the connection.
    pub(crate) fn send_bounded(
        &mut self,
        conn: ConnId,
        data: &[u8],
        id: crate::runtime::send_completion::SendId,
    ) -> io::Result<()> {
        self.send_inner(conn, data, Some(id), true)
    }

    /// Record a bounded-send result that no completion will ever carry, and
    /// note that pool capacity came back.
    ///
    /// `DriverCtx` is a borrow of driver fields with no executor access —
    /// the same reason mio's driver owns a completion queue — so a
    /// synchronous settle goes onto `Driver::settled_sends` for the
    /// event loop to hand to `Executor::complete_send`. The queue
    /// carries successes as well as failures: what unites its entries is
    /// that no CQE is coming for them.
    fn settled_sends_push(
        &mut self,
        id: crate::runtime::send_completion::SendId,
        result: io::Result<u32>,
    ) {
        self.settled_sends.push_back((id, result));
        *self.capacity_released = true;
    }

    /// The user_data payload of a disk-I/O operation in command-slab slot
    /// `slab_idx`: the subsystem in the top 2 bits, a 14-bit sequence below
    /// it, and the slab index in the low 16. CQE handlers take the slab
    /// index from the low 16 bits, and the slab entry holds the operation's
    /// disk-I/O key. The sequence makes the user_data of an operation differ
    /// from that of an earlier one in the same slot, which a cancel of the
    /// earlier one could otherwise reach.
    pub(crate) fn disk_op_id(&mut self, kind: DiskIoKind, slab_idx: u16) -> u32 {
        let seq = *self.next_disk_io_seq;
        *self.next_disk_io_seq = seq.wrapping_add(1);
        ((kind as u32) << 30) | (((seq as u32) & 0x3FFF) << 16) | slab_idx as u32
    }

    /// Attach `id` to the resource whose completion ends `built`: its slab
    /// entry if it has one, otherwise its pool slot. `len` is what the send
    /// reports on success. With no `built` (a send that produced no SQE),
    /// `id` settles now with `len`.
    pub(crate) fn attach_send_id(
        &mut self,
        built: Option<&BuiltSend>,
        id: crate::runtime::send_completion::SendId,
        len: u32,
    ) {
        match built {
            Some(b) if b.slab_idx != u16::MAX => self.send_slab.set_send_id(b.slab_idx, id, len),
            Some(b) if b.pool_slot != u16::MAX => {
                self.send_copy_pool.set_send_id(b.pool_slot, id, len)
            }
            Some(_) => debug_assert!(false, "an awaited send without a carrier"),
            None => self.settled_sends_push(id, Ok(len)),
        }
    }

    /// Queue a batch of built sends in order through the per-connection
    /// send queue. Two or more go out as one run (`submit_queued_run`).
    /// Infallible: both paths park under SQ pressure rather than failing, so
    /// every entry is committed in order and nothing needs releasing here.
    pub(crate) fn queue_built_sends(&mut self, conn_index: u32, sends: Vec<BuiltSend>) {
        if sends.len() < 2 {
            for built in sends {
                self.submit_or_queue(conn_index, built);
            }
            return;
        }
        self.send_queues[conn_index as usize].queue.extend(sends);
        self.submit_queued_run(conn_index);
    }

    /// Submit a built send SQE, or queue it if a send is already in flight.
    ///
    /// Infallible: the entry is committed to the connection's stream on
    /// return. If the push fails (SQ still full after submit) the entry is
    /// parked at the head of the (empty) queue with `in_flight = true` and
    /// the connection is registered on `pending_send_retries`; the event
    /// loop's `drain_send_retries` re-pushes it each iteration until the ring
    /// takes it. Nothing is dropped or released here (Domain Invariant 7).
    pub(crate) fn submit_or_queue(&mut self, conn_index: u32, built: BuiltSend) {
        // A non-empty queue implies `in_flight`, which `submit_next_queued`
        // relies on.
        let state = &mut self.send_queues[conn_index as usize];
        if state.in_flight {
            state.queue.push_back(built);
            state.in_flight = true;
            return;
        }
        match unsafe { self.ring.push_sqe(&built.entry) } {
            Ok(()) => state.in_flight = true,
            Err(_) => {
                // SQ still full after submit: park at the head and retry next
                // iteration (see `drain_send_retries`). Nothing is dropped.
                state.queue.push_back(built);
                state.in_flight = true;
                state.parked = true;
                let generation = self.connections.generation(conn_index);
                self.pending_send_retries.push((conn_index, generation));
            }
        }
    }

    /// Submit the sends just queued on `conn_index`, as one `sendmsg`
    /// (`submit_coalesced_run`), or the head alone if the run cannot be
    /// coalesced. With a send already in flight they wait in the queue, as in
    /// `submit_or_queue`. Infallible in the same way: on a full SQ the head is
    /// parked and the connection goes on `pending_send_retries`.
    pub(crate) fn submit_queued_run(&mut self, conn_index: u32) {
        let ci = conn_index as usize;
        let state = &mut self.send_queues[ci];
        if state.in_flight || state.queue.is_empty() {
            state.in_flight |= !state.queue.is_empty();
            return;
        }
        state.in_flight = true;
        let generation = self.connections.generation(conn_index);
        let pushed = crate::backend::uring::driver::submit_coalesced_run(
            crate::backend::uring::driver::RunParts {
                ring: self.ring,
                send_slab: self.send_slab,
                send_copy_pool: self.send_copy_pool,
                send_queues: self.send_queues,
                pending_send_retries: self.pending_send_retries,
            },
            conn_index,
            generation,
        );
        if pushed.is_some() {
            return;
        }
        let state = &mut self.send_queues[ci];
        match unsafe { self.ring.push_sqe(&state.queue[0].entry) } {
            Ok(()) => {
                state.queue.pop_front();
            }
            Err(_) => {
                state.parked = true;
                self.pending_send_retries.push((conn_index, generation));
            }
        }
    }

    /// [`send_parts`](Self::send_parts), with `id` settled by the send's
    /// completion once `submit` queues it. `submit` refuses an empty batch
    /// with `InvalidInput`.
    pub(crate) fn send_parts_awaited(
        &mut self,
        conn: ConnId,
        id: crate::runtime::send_completion::SendId,
    ) -> SendBuilder<'_, 'a> {
        let mut builder = self.send_parts(conn);
        builder.send_id = Some(id);
        builder
    }

    /// The send-pool slots a waiting batch of `parts` on a plaintext
    /// connection waits for, or the refusal [`SendBuilder::submit`] would give it
    /// for its shape: one slot if it has copy parts, none if it has only
    /// guards. Reads the parts and consumes nothing, so a refusal can return
    /// every part.
    #[cfg(has_io_uring)]
    pub(crate) fn batch_plain_slots(&self, parts: &[SendPart<'_>]) -> io::Result<usize> {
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
                        self.fixed_buffers
                            .validate_region_ptr(region, bytes.as_ptr(), len)
                            .map_err(|e| {
                                io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
                            })?;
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
        if copy_len > self.send_copy_pool.slot_size() as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "total copy data exceeds send pool slot size",
            ));
        }
        Ok(usize::from(copy_len > 0))
    }

    /// Whether [`SendBuilder::submit`] can queue a waiting batch of `parts`
    /// on plaintext connection `conn` now, checked without consuming a part:
    /// the connection checks, [`batch_plain_slots`](Self::batch_plain_slots),
    /// a free pool slot for copy parts, and, for a batch with guards that
    /// does not fit the small-send gather, a free send-slab entry the
    /// connection may take (`zero_copy_over_cap`). On `Ok`, `submit` does not
    /// refuse the batch.
    #[cfg(has_io_uring)]
    pub(crate) fn batch_plain_ready(&self, conn: ConnId, parts: &[SendPart<'_>]) -> io::Result<()> {
        let conn_state = self
            .connections
            .get(conn.index)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "invalid connection"))?;
        if conn_state.generation != conn.generation {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "stale connection",
            ));
        }
        if let Some(e) = self.send_queues[conn.index as usize].closing_refusal() {
            return Err(e);
        }
        let needed = self.batch_plain_slots(parts)?;
        let free = self.send_copy_pool.free_count();
        if free < needed {
            return Err(io::Error::other("send copy pool exhausted"));
        }
        let has_guards = parts.iter().any(|p| matches!(p, SendPart::Guard(_)));
        if has_guards {
            let total: usize = parts
                .iter()
                .map(|p| match p {
                    SendPart::Copy(d) => d.len(),
                    SendPart::Guard(g) => g.as_bytes().len(),
                })
                .sum();
            // `submit_small_gather` takes one slot when one is free and the
            // whole batch fits it; otherwise the batch needs a slab entry.
            let threshold = self.send_zc_threshold as usize;
            let gathers = threshold > 0
                && total < threshold
                && total <= self.send_copy_pool.slot_size() as usize
                && free >= 1;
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

    /// Whether a zero-copy send on `conn` is refused: the connection holds
    /// `zero_copy_hold_cap` send slab entries and the slab is over half used.
    #[cfg(has_io_uring)]
    pub(crate) fn zero_copy_over_cap(&self, conn: ConnId) -> bool {
        self.send_slab
            .zero_copy_over_cap(conn.index, conn.generation, self.zero_copy_hold_cap)
    }

    /// Begin building a scatter-gather send with mixed copy + zero-copy guard parts.
    pub fn send_parts(&mut self, conn: ConnId) -> SendBuilder<'_, 'a> {
        SendBuilder::new(self, conn)
    }

    /// Close a connection.
    ///
    /// The close is serialized behind the connection's outstanding work:
    /// queued and in-flight sends drain first (their bytes still reach the
    /// wire), then the deferred Close SQE is submitted by the event loop's
    /// `try_finalize_close`.
    pub fn close(&mut self, conn: ConnId) {
        if let Some(conn_state) = self.connections.get_mut(conn.index) {
            if conn_state.generation != conn.generation {
                return;
            }
            // Already closing (e.g. a task-side close raced this one):
            // re-running would queue a duplicate close_notify and, after the
            // first finalize cleared close_pending, submit a duplicate Close
            // SQE. Same guard as close_connection and the mio ctx close.
            if conn_state.close_requested() {
                return;
            }
            conn_state.lifecycle = crate::connection::Lifecycle::Closing;
            // No alert once a write shutdown has been requested: the rule
            // `Driver::queue_tls_close_notify` applies to the application's
            // close.
            let alert_allowed = matches!(conn_state.write, crate::connection::WriteHalf::Open);

            // Graceful TLS shutdown: queue close_notify ciphertext through
            // the per-connection send queue so it serializes behind any
            // in-flight sends (the linked-SQE variant is only sound when
            // the Close SQE immediately follows in the same push).
            if !self.tls_table.is_null() {
                let tls_table = unsafe { &mut *self.tls_table };
                if tls_table.has(conn.index) {
                    if alert_allowed {
                        let mut sends = Vec::new();
                        let mut held = Vec::new();
                        let hold = self.send_queues[conn.index as usize].sealed.is_some();
                        tls_table.send_close_notify_queued(
                            conn.index,
                            conn.generation,
                            self.send_copy_pool,
                            &mut crate::tls::TlsOutput {
                                sends: &mut sends,
                                held: &mut held,
                                hold,
                            },
                        );
                        if !sends.is_empty() {
                            self.queue_built_sends(conn.index, sends);
                        }
                        // Output the pool had no slots for, or that follows
                        // sealed output already waiting, waits behind it.
                        // It ends in the alert when the engine queued one.
                        let alert = tls_table.close_notify_sent(conn.index);
                        if !held.is_empty()
                            && !hold_sealed(
                                &mut self.send_queues[conn.index as usize],
                                self.send_copy_pool,
                                self.sealed_dirty,
                                self.sealed_bytes,
                                conn.index,
                                &held,
                                alert,
                                false,
                            )
                            && alert
                        {
                            crate::metrics::POOL
                                .increment(crate::metrics::pool::CLOSE_NOTIFY_DROPPED);
                            tls_table.close_notify_dropped(conn.index);
                        }
                    }
                    // Arm the close_notify deadline so the event loop
                    // force-closes if the deferred Close never fires (peer
                    // stops reading and the queue can't drain). Live now
                    // that `close_pending` is actually set on this path.
                    let state = &mut self.send_queues[conn.index as usize];
                    state.close_notify_deadline =
                        Some(std::time::Instant::now() + CLOSE_NOTIFY_TIMEOUT);
                    if !self.close_notify_armed.contains(&conn.index) {
                        self.close_notify_armed.push(conn.index);
                    }
                }
            }

            // Defer the Close behind whatever is outstanding; the event loop
            // re-drives try_finalize_close before the iteration ends, and
            // each send CQE registers the connection again for that drain
            // (`defer_finalize_close`).
            self.send_queues[conn.index as usize].close_pending = true;
            if !self.pending_finalize_closes.contains(&conn.index) {
                self.pending_finalize_closes.push(conn.index);
            }
        }
    }

    /// Shutdown the write side of a connection.
    ///
    /// If a send is in flight or queued, or TLS output waits in the
    /// connection's sealed output, the shutdown is deferred until the send
    /// queue drains with no sealed output left (`submit_next_queued_inner`'s
    /// empty-queue arm submits it): io_uring does not order an independent
    /// Shutdown SQE behind those sends.
    pub fn shutdown_write(&mut self, conn: ConnId) {
        let Some(cs) = self.connections.get_mut(conn.index) else {
            return;
        };
        if cs.generation != conn.generation {
            return;
        }
        // Idempotent: a second request while pending or after the FIN is a
        // no-op. Once a close is requested, the Close and its lead end the
        // write half; no Shutdown is submitted.
        if !matches!(cs.write, crate::connection::WriteHalf::Open) || cs.close_requested() {
            return;
        }
        let idx = conn.index as usize;
        // Close already submitted — a Shutdown SQE would race it.
        if self.send_queues[idx].close_submitted {
            return;
        }
        let state = &self.send_queues[idx];
        if state.in_flight || !state.queue.is_empty() || state.sealed.is_some() {
            // Defer until the send queue drains (submit_next_queued issues it).
            cs.write = crate::connection::WriteHalf::ShutdownPending;
        } else {
            let generation = cs.generation;
            cs.write = crate::connection::WriteHalf::Shutdown;
            // The slot must outlive the SQE, pushed or parked: see
            // `shutdown_inflight`.
            self.send_queues[idx].shutdown_inflight = true;
            if self.ring.submit_shutdown(conn.index, generation).is_err() {
                // Refused (ring backpressure): parked, and pushed again by
                // `drain_shutdown_retries`, as a refused send or Close is.
                self.pending_shutdown_retries.push((conn.index, generation));
            }
        }
    }

    /// Start an outbound TCP connection, with its connect deadline `timeout`
    /// from now when one is given. Returns its token immediately; the caller
    /// registers the waiter that takes the connection. A Connect push the ring
    /// refuses is retried until the deadline with a timeout, and is
    /// `WouldBlock` without one (`push_connect`).
    pub(crate) fn start_connect(
        &mut self,
        addr: SocketAddr,
        timeout: Option<std::time::Duration>,
    ) -> Result<ConnId, crate::error::Error> {
        let conn_index = self
            .connections
            .allocate_outbound()
            .ok_or(crate::error::Error::ConnectionLimitReached)?;
        let generation = self.connections.generation(conn_index);

        // Store peer address.
        if let Some(cs) = self.connections.get_mut(conn_index) {
            cs.peer_addr = Some(crate::connection::PeerAddr::Tcp(addr));
        }

        // Create socket.
        let domain = if addr.is_ipv4() {
            libc::AF_INET
        } else {
            libc::AF_INET6
        };
        let raw_fd = unsafe {
            libc::socket(
                domain,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if raw_fd < 0 {
            self.connections.release(conn_index);
            return Err(crate::error::Error::Io(io::Error::last_os_error()));
        }

        // Set TCP_NODELAY if configured.
        if self.tcp_nodelay {
            let optval: libc::c_int = 1;
            unsafe {
                libc::setsockopt(
                    raw_fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_NODELAY,
                    &optval as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }

        // Register in the direct file table, then close the original fd.
        if let Err(e) = self.ring.register_files_update(conn_index, &[raw_fd]) {
            unsafe {
                libc::close(raw_fd);
            }
            self.connections.release(conn_index);
            return Err(crate::error::Error::Io(e));
        }
        unsafe {
            libc::close(raw_fd);
        }

        // Fill sockaddr_storage for the connect SQE.
        let addrlen = crate::backend::socket_addr_to_sockaddr(
            addr,
            &mut self.connect_addrs[conn_index as usize],
        );

        if let Err(e) = self.push_connect(conn_index, generation, addrlen, timeout) {
            // Stale fixed file entry is overwritten when the slot is reused.
            let _ = self.ring.register_files_update(conn_index, &[-1]);
            self.connections.release(conn_index);
            return Err(crate::error::Error::Io(e));
        }

        Ok(ConnId::new(conn_index, generation))
    }

    /// Start an outbound Unix domain socket connection, with its connect
    /// deadline `timeout` from now when one is given. Returns its token
    /// immediately; the caller registers the waiter that takes the connection.
    /// A refused push is handled as in `start_connect`.
    pub(crate) fn start_connect_unix(
        &mut self,
        path: &std::path::Path,
        timeout: Option<std::time::Duration>,
    ) -> Result<ConnId, crate::error::Error> {
        // Reject a path that does not fit before taking a slot.
        let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let addrlen = crate::backend::unix_path_to_sockaddr(path, &mut addr)
            .map_err(crate::error::Error::Io)?;

        let conn_index = self
            .connections
            .allocate_outbound()
            .ok_or(crate::error::Error::ConnectionLimitReached)?;
        let generation = self.connections.generation(conn_index);

        // Store peer address.
        if let Some(cs) = self.connections.get_mut(conn_index) {
            cs.peer_addr = Some(crate::connection::PeerAddr::Unix(path.to_path_buf()));
        }

        // Create AF_UNIX socket.
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if raw_fd < 0 {
            self.connections.release(conn_index);
            return Err(crate::error::Error::Io(io::Error::last_os_error()));
        }

        // Register in the direct file table, then close the original fd.
        if let Err(e) = self.ring.register_files_update(conn_index, &[raw_fd]) {
            unsafe {
                libc::close(raw_fd);
            }
            self.connections.release(conn_index);
            return Err(crate::error::Error::Io(e));
        }
        unsafe {
            libc::close(raw_fd);
        }

        // Fill sockaddr_storage for the connect SQE.
        self.connect_addrs[conn_index as usize] = addr;

        if let Err(e) = self.push_connect(conn_index, generation, addrlen, timeout) {
            // Stale fixed file entry is overwritten when the slot is reused.
            let _ = self.ring.register_files_update(conn_index, &[-1]);
            self.connections.release(conn_index);
            return Err(crate::error::Error::Io(e));
        }

        Ok(ConnId::new(conn_index, generation))
    }

    /// Start an outbound TLS connection, with its connect deadline `timeout`
    /// from now when one is given. Returns its token immediately; the caller
    /// registers the waiter that takes the connection once both handshakes
    /// complete. A refused push is handled as in `start_connect`.
    pub(crate) fn start_connect_tls(
        &mut self,
        addr: SocketAddr,
        server_name: &str,
        timeout: Option<std::time::Duration>,
    ) -> Result<ConnId, crate::error::Error> {
        if self.tls_table.is_null() {
            return Err(crate::error::Error::RingSetup(
                "TLS not configured".to_string(),
            ));
        }
        let tls_table = unsafe { &mut *self.tls_table };
        if !tls_table.has_client_config() {
            return Err(crate::error::Error::RingSetup(
                "TLS client config not set".to_string(),
            ));
        }

        let conn_index = self
            .connections
            .allocate_outbound()
            .ok_or(crate::error::Error::ConnectionLimitReached)?;
        let generation = self.connections.generation(conn_index);

        // Store peer address.
        if let Some(cs) = self.connections.get_mut(conn_index) {
            cs.peer_addr = Some(crate::connection::PeerAddr::Tcp(addr));
        }

        // Create socket.
        let domain = if addr.is_ipv4() {
            libc::AF_INET
        } else {
            libc::AF_INET6
        };
        let raw_fd = unsafe {
            libc::socket(
                domain,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if raw_fd < 0 {
            self.connections.release(conn_index);
            return Err(crate::error::Error::Io(io::Error::last_os_error()));
        }

        // Set TCP_NODELAY if configured.
        if self.tcp_nodelay {
            let optval: libc::c_int = 1;
            unsafe {
                libc::setsockopt(
                    raw_fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_NODELAY,
                    &optval as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }

        // Register in the direct file table, then close the original fd.
        if let Err(e) = self.ring.register_files_update(conn_index, &[raw_fd]) {
            unsafe {
                libc::close(raw_fd);
            }
            self.connections.release(conn_index);
            return Err(crate::error::Error::Io(e));
        }
        unsafe {
            libc::close(raw_fd);
        }

        // Create TLS client state (buffers ClientHello internally).
        let sni =
            ringline_tls::pki_types::ServerName::try_from(server_name.to_owned()).map_err(|e| {
                // Stale fixed file entry is overwritten when the slot is reused.
                let _ = self.ring.register_files_update(conn_index, &[-1]);
                self.connections.release(conn_index);
                crate::error::Error::RingSetup(format!("invalid server name: {e}"))
            })?;
        if let Err(e) = tls_table.create_client(conn_index, sni) {
            // Stale fixed file entry is overwritten when the slot is reused.
            let _ = self.ring.register_files_update(conn_index, &[-1]);
            self.connections.release(conn_index);
            return Err(crate::error::Error::RingSetup(format!(
                "TLS client setup failed: {e}"
            )));
        }

        // Fill sockaddr_storage for the connect SQE.
        let addrlen = crate::backend::socket_addr_to_sockaddr(
            addr,
            &mut self.connect_addrs[conn_index as usize],
        );

        if let Err(e) = self.push_connect(conn_index, generation, addrlen, timeout) {
            tls_table.remove(conn_index);
            // Stale fixed file entry is overwritten when the slot is reused.
            let _ = self.ring.register_files_update(conn_index, &[-1]);
            self.connections.release(conn_index);
            return Err(crate::error::Error::Io(e));
        }

        Ok(ConnId::new(conn_index, generation))
    }

    /// Arm the connect deadline of the connect a `start_connect*` set up in
    /// `conn_index` (its socket registered, `connect_addrs` filled), when
    /// `timeout` is given, and push its Connect.
    ///
    /// A push the ring refuses (`Ring::submit_connect` returns the
    /// `io_uring_enter` error, for example `EAGAIN` or `EBUSY` under
    /// backpressure; any push error counts as a refusal) has
    /// committed nothing. With a timeout the slot is kept and the push is
    /// retried from `connect_retries` until it succeeds or the deadline passes
    /// (`AsyncEventLoop::retry_connects`, `check_connect_deadlines`). Without
    /// one this returns `WouldBlock`, and the caller releases the slot.
    fn push_connect(
        &mut self,
        conn_index: u32,
        generation: u32,
        addrlen: libc::socklen_t,
        timeout: Option<std::time::Duration>,
    ) -> io::Result<()> {
        if let Some(timeout) = timeout {
            let ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
            self.arm_connect_timeout(conn_index, ms);
        }
        // `connect_addrs[conn_index]` stays untouched until the slot is
        // released, which happens only after the Connect SQE has been
        // submitted; the kernel copies the address at submission (Domain
        // Invariant 1).
        let Err(e) = self.ring.submit_connect(
            conn_index,
            generation,
            &self.connect_addrs[conn_index as usize] as *const _ as *const libc::sockaddr,
            addrlen,
        ) else {
            return Ok(());
        };
        if timeout.is_some() {
            crate::backend::uring::driver::schedule_connect_retry(
                self.connect_retries,
                conn_index,
                generation,
                std::time::Instant::now(),
            );
            return Ok(());
        }
        if let Some(cs) = self.connections.get_mut(conn_index) {
            cs.connect_deadline = None;
        }
        Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            format!("the io_uring submission queue refused the connect: {e}"),
        ))
    }

    // ── NVMe passthrough methods ──────────────────────────────────────────

    /// Open an NVMe device for passthrough I/O.
    ///
    /// `path` must be an NVMe-generic character device (e.g., `/dev/ng0n1`).
    /// `nsid` is the NVMe namespace ID (usually 1).
    ///
    /// The device fd is registered in the io_uring fixed file table. Returns
    /// an [`NvmeDevice`](crate::nvme::NvmeDevice) handle for subsequent operations.
    pub fn open_nvme_device(
        &mut self,
        path: &str,
        nsid: u32,
    ) -> io::Result<crate::nvme::NvmeDevice> {
        let devices = self
            .nvme_devices
            .as_mut()
            .ok_or_else(|| io::Error::other("NVMe not configured"))?;

        // Convert the path before allocating, so a bad path holds no slot.
        let c_path =
            std::ffi::CString::new(path).map_err(|_| io::Error::other("invalid device path"))?;
        let index = devices
            .allocate()
            .ok_or_else(|| io::Error::other("NVMe device table full"))?;

        // Open the NVMe-generic character device.
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if fd < 0 {
            devices.release(index);
            return Err(io::Error::last_os_error());
        }

        // The logical block size, so a read knows how many bytes a command
        // transfers. A failure is kept for the reads and writes to return;
        // the device still opens, for flushes.
        let lba_size =
            crate::nvme::identify_lba_size(fd, nsid).map_err(|e| (e.kind(), e.to_string()));

        // Register in the fixed file table.
        let fd_index = self.nvme_fd_base + index as u32;
        if self.ring.register_files_update(fd_index, &[fd]).is_err() {
            devices.release(index);
            unsafe {
                libc::close(fd);
            }
            return Err(io::Error::other("failed to register NVMe fd"));
        }
        unsafe {
            libc::close(fd);
        }

        // Store device state.
        if let Some(dev) = devices.get_mut(index) {
            dev.fd_index = fd_index;
            dev.nsid = nsid;
            dev.lba_size = lba_size;
        }

        let generation = devices.get(index).map(|d| d.generation).unwrap_or(0);
        Ok(crate::nvme::NvmeDevice::new(index, generation))
    }

    /// Submit an NVMe read command.
    ///
    /// Reads `num_blocks` logical blocks starting at `lba` into the buffer
    /// at `buf_addr` with length `buf_len`.
    ///
    /// The command completes to `key`. Returns its user_data, which
    /// [`nvme_read`](crate::nvme_read)'s future cancels if it is dropped first.
    ///
    /// # Safety
    ///
    /// `buf_addr` must point to a valid, aligned buffer of at least `buf_len`
    /// bytes that remains valid and exclusively accessible until the
    /// corresponding CQE completes.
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
        if num_blocks == 0 {
            return Err(io::Error::other("num_blocks must be >= 1"));
        }
        let (fd_index, nsid) = self.validate_nvme_device(device)?;
        let buf_index = self.fixed_buf_index(region, buf_addr as *const u8, buf_len)?;

        let slab = self
            .nvme_cmd_slab
            .as_mut()
            .ok_or_else(|| io::Error::other("NVMe not configured"))?;
        let slab_idx = slab.allocate(device.index, key).ok_or_else(|| {
            io::Error::new(io::ErrorKind::WouldBlock, "NVMe command slab exhausted")
        })?;

        let cmd = crate::nvme::NvmeUringCmd::read(nsid, lba, num_blocks, buf_addr, buf_len);
        let op_id = self.disk_op_id(DiskIoKind::Nvme, slab_idx);
        let ud = crate::completion::UserData::encode(
            crate::completion::OpTag::NvmeCmd,
            device.index as u32,
            op_id,
        );
        if let Some(slab) = self.nvme_cmd_slab.as_mut() {
            slab.set_user_data(slab_idx, ud.raw());
        }

        match unsafe { self.ring.submit_nvme_cmd(fd_index, &cmd, buf_index, ud) } {
            Ok(()) => {
                if let Some(devices) = self.nvme_devices.as_mut()
                    && let Some(dev) = devices.get_mut(device.index)
                {
                    dev.in_flight += 1;
                }
                Ok(ud.raw())
            }
            Err(e) => {
                if let Some(slab) = self.nvme_cmd_slab.as_mut() {
                    slab.release(slab_idx);
                }
                Err(e)
            }
        }
    }

    /// Submit an NVMe write command.
    ///
    /// Writes `num_blocks` logical blocks starting at `lba` from the buffer
    /// at `buf_addr` with length `buf_len`.
    ///
    /// The command completes to `key`. Returns its user_data, which
    /// [`nvme_write`](crate::nvme_write)'s future cancels if it is dropped first.
    ///
    /// # Safety
    ///
    /// `buf_addr` must point to a valid, aligned buffer of at least `buf_len`
    /// bytes that remains valid and exclusively accessible until the
    /// corresponding CQE completes.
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
        if num_blocks == 0 {
            return Err(io::Error::other("num_blocks must be >= 1"));
        }
        let (fd_index, nsid) = self.validate_nvme_device(device)?;
        let buf_index = self.fixed_buf_index(region, buf_addr as *const u8, buf_len)?;

        let slab = self
            .nvme_cmd_slab
            .as_mut()
            .ok_or_else(|| io::Error::other("NVMe not configured"))?;
        let slab_idx = slab.allocate(device.index, key).ok_or_else(|| {
            io::Error::new(io::ErrorKind::WouldBlock, "NVMe command slab exhausted")
        })?;

        let cmd = crate::nvme::NvmeUringCmd::write(nsid, lba, num_blocks, buf_addr, buf_len);
        let op_id = self.disk_op_id(DiskIoKind::Nvme, slab_idx);
        let ud = crate::completion::UserData::encode(
            crate::completion::OpTag::NvmeCmd,
            device.index as u32,
            op_id,
        );
        if let Some(slab) = self.nvme_cmd_slab.as_mut() {
            slab.set_user_data(slab_idx, ud.raw());
        }

        match unsafe { self.ring.submit_nvme_cmd(fd_index, &cmd, buf_index, ud) } {
            Ok(()) => {
                if let Some(devices) = self.nvme_devices.as_mut()
                    && let Some(dev) = devices.get_mut(device.index)
                {
                    dev.in_flight += 1;
                }
                Ok(ud.raw())
            }
            Err(e) => {
                if let Some(slab) = self.nvme_cmd_slab.as_mut() {
                    slab.release(slab_idx);
                }
                Err(e)
            }
        }
    }

    /// Submit an NVMe flush command.
    ///
    /// The command completes to `key`, which
    /// [`nvme_flush`](crate::nvme_flush)'s future holds.
    pub fn nvme_flush(
        &mut self,
        device: crate::nvme::NvmeDevice,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        let (fd_index, nsid) = self.validate_nvme_device(device)?;

        let slab = self
            .nvme_cmd_slab
            .as_mut()
            .ok_or_else(|| io::Error::other("NVMe not configured"))?;
        let slab_idx = slab.allocate(device.index, key).ok_or_else(|| {
            io::Error::new(io::ErrorKind::WouldBlock, "NVMe command slab exhausted")
        })?;

        let cmd = crate::nvme::NvmeUringCmd::flush(nsid);
        let op_id = self.disk_op_id(DiskIoKind::Nvme, slab_idx);
        let ud = crate::completion::UserData::encode(
            crate::completion::OpTag::NvmeCmd,
            device.index as u32,
            op_id,
        );
        if let Some(slab) = self.nvme_cmd_slab.as_mut() {
            slab.set_user_data(slab_idx, ud.raw());
        }

        match unsafe { self.ring.submit_nvme_cmd(fd_index, &cmd, None, ud) } {
            Ok(()) => {
                if let Some(devices) = self.nvme_devices.as_mut()
                    && let Some(dev) = devices.get_mut(device.index)
                {
                    dev.in_flight += 1;
                }
                Ok(())
            }
            Err(e) => {
                if let Some(slab) = self.nvme_cmd_slab.as_mut() {
                    slab.release(slab_idx);
                }
                Err(e)
            }
        }
    }

    /// Close an NVMe device. The handle goes stale at once. The device's
    /// fixed-file slot is closed with `IORING_OP_CLOSE` once no command on it
    /// is in flight (at once, or by the last completion), and the table slot
    /// is free when that close completes.
    pub fn close_nvme_device(&mut self, device: crate::nvme::NvmeDevice) -> io::Result<()> {
        let (fd_index, _nsid) = self.validate_nvme_device(device)?;

        let Some(dev) = self
            .nvme_devices
            .as_mut()
            .and_then(|devices| devices.get_mut(device.index))
        else {
            return Ok(());
        };
        dev.closing = true;
        if dev.in_flight == 0 {
            self.ring.submit_fixed_close(
                fd_index,
                crate::completion::UserData::encode(
                    crate::completion::OpTag::FileClose,
                    device.index as u32,
                    crate::completion::FILE_CLOSE_NVME,
                ),
            );
        }
        Ok(())
    }

    /// The logical block size of `device`'s namespace, in bytes.
    pub(crate) fn nvme_lba_size(&self, device: crate::nvme::NvmeDevice) -> io::Result<u32> {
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

    /// Validate an NVMe device handle and return (fd_index, nsid).
    fn validate_nvme_device(&self, device: crate::nvme::NvmeDevice) -> io::Result<(u32, u32)> {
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
        Ok((dev.fd_index, dev.nsid))
    }

    // ── fs and direct I/O files ───────────────────────────────────────────
    //
    // fs files and direct I/O files run the same code, each kind with its own
    // file table, command slab and fixed-file range (`FileKind`).

    fn file_table(&self, kind: FileKind) -> Option<&crate::fs::FsFileTable> {
        match kind {
            FileKind::Fs => self.fs_files.as_ref(),
            FileKind::DirectIo => self.direct_io_files.as_ref(),
        }
    }

    fn file_table_mut(&mut self, kind: FileKind) -> Option<&mut crate::fs::FsFileTable> {
        match kind {
            FileKind::Fs => self.fs_files.as_mut(),
            FileKind::DirectIo => self.direct_io_files.as_mut(),
        }
    }

    fn file_cmd_slab_mut(&mut self, kind: FileKind) -> Option<&mut crate::fs::FsCmdSlab> {
        match kind {
            FileKind::Fs => self.fs_cmd_slab.as_mut(),
            FileKind::DirectIo => self.direct_io_cmd_slab.as_mut(),
        }
    }

    fn file_fd_base(&self, kind: FileKind) -> u32 {
        match kind {
            FileKind::Fs => self.fs_fd_base,
            FileKind::DirectIo => self.direct_io_fd_base,
        }
    }

    /// Take a command slot for `op` on file slot `file_index`, completing to
    /// `key`, and record the SQE's user_data in it. Returns
    /// `(slab_idx, user_data)`.
    fn file_command(
        &mut self,
        kind: FileKind,
        file_index: u16,
        op: crate::fs::FsOp,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<(u16, crate::completion::UserData)> {
        let slab = self
            .file_cmd_slab_mut(kind)
            .ok_or_else(|| kind.not_configured())?;
        let slab_idx = slab
            .allocate(file_index, op, key)
            .ok_or_else(|| kind.slab_exhausted())?;
        let op_id = self.disk_op_id(kind.disk_io_kind(), slab_idx);
        let ud = crate::completion::UserData::encode(kind.op_tag(), file_index as u32, op_id);
        if let Some(slab) = self.file_cmd_slab_mut(kind) {
            slab.set_user_data(slab_idx, ud.raw());
        }
        Ok((slab_idx, ud))
    }

    /// Count a pushed read, write or fsync against its file, or release its
    /// command slot if the push failed.
    fn file_pushed(
        &mut self,
        kind: FileKind,
        file_index: u16,
        slab_idx: u16,
        pushed: io::Result<()>,
    ) -> io::Result<()> {
        match pushed {
            Ok(()) => {
                if let Some(f) = self
                    .file_table_mut(kind)
                    .and_then(|files| files.get_mut(file_index))
                {
                    f.in_flight += 1;
                }
                Ok(())
            }
            Err(e) => {
                if let Some(slab) = self.file_cmd_slab_mut(kind) {
                    slab.release(slab_idx);
                }
                Err(e)
            }
        }
    }

    /// Open `path` into a slot of `kind`'s table with an `OpenAt` that
    /// installs the file directly in the fixed file table.
    ///
    /// Returns `(file_index, generation)`; the open completes to `key`.
    fn file_open(
        &mut self,
        kind: FileKind,
        path: &std::path::Path,
        flags: i32,
        mode: u32,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<(u16, u32)> {
        let fd_base = self.file_fd_base(kind);
        let files = self
            .file_table_mut(kind)
            .ok_or_else(|| kind.not_configured())?;
        // Convert the path before allocating, so a bad path holds no slot.
        let c_path = crate::fs::path_to_cstring(path)?;
        let file_index = files.allocate().ok_or_else(|| kind.table_full())?;
        let generation = files.get(file_index).map(|f| f.generation).unwrap_or(0);
        let fd_index = fd_base + file_index as u32;
        if let Some(f) = files.get_mut(file_index) {
            f.fd_index = fd_index;
        }

        let (slab_idx, ud) = match self.file_command(kind, file_index, crate::fs::FsOp::Open, key) {
            Ok(command) => command,
            Err(e) => {
                if let Some(files) = self.file_table_mut(kind) {
                    files.release(file_index);
                }
                return Err(e);
            }
        };
        // The slab entry owns the path until the completion.
        let path_ptr = match self
            .file_cmd_slab_mut(kind)
            .and_then(|slab| slab.get_mut(slab_idx))
        {
            Some(entry) => entry.path.insert(c_path).as_ptr(),
            None => unreachable!("command slot {slab_idx} was allocated above"),
        };

        match unsafe {
            self.ring
                .submit_openat(fd_index, path_ptr, flags, mode, ud.raw())
        } {
            Ok(()) => Ok((file_index, generation)),
            Err(e) => {
                if let Some(slab) = self.file_cmd_slab_mut(kind) {
                    slab.release(slab_idx);
                }
                if let Some(files) = self.file_table_mut(kind) {
                    files.release(file_index);
                }
                Err(e)
            }
        }
    }

    /// The registered buffer a disk operation's memory is in: `None` for
    /// [`RegionId::UNREGISTERED`](crate::buffer::fixed::RegionId::UNREGISTERED),
    /// otherwise the region's index once `ptr..ptr + len` is checked to lie
    /// inside it. A range outside the region it names is refused with
    /// `InvalidInput`, before a command slot is taken.
    fn fixed_buf_index(
        &self,
        region: crate::buffer::fixed::RegionId,
        ptr: *const u8,
        len: u32,
    ) -> io::Result<Option<u16>> {
        if region == crate::buffer::fixed::RegionId::UNREGISTERED {
            return Ok(None);
        }
        self.fixed_buffers
            .validate_region_ptr(region, ptr, len)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        Ok(Some(region.0))
    }

    /// Submit a read that completes to `key`. Returns its user_data, which a
    /// dropped future cancels.
    ///
    /// # Safety
    /// `buf` must point to valid, writable memory of at least `len` bytes
    /// that remains valid until the completion fires.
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
        let fd_index = self.validate_file(kind, index, generation)?;
        let buf_index = self.fixed_buf_index(region, buf, len)?;
        let (slab_idx, ud) = self.file_command(kind, index, crate::fs::FsOp::Read, key)?;
        let pushed = unsafe {
            self.ring
                .submit_direct_read(fd_index, buf, len, offset, buf_index, ud)
        };
        self.file_pushed(kind, index, slab_idx, pushed)?;
        Ok(ud.raw())
    }

    /// Submit a write that completes to `key`. Returns its user_data, which a
    /// dropped future cancels.
    ///
    /// # Safety
    /// `buf` must point to valid, readable memory of at least `len` bytes
    /// that remains valid until the completion fires.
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
        let fd_index = self.validate_file(kind, index, generation)?;
        let buf_index = self.fixed_buf_index(region, buf, len)?;
        let (slab_idx, ud) = self.file_command(kind, index, crate::fs::FsOp::Write, key)?;
        let pushed = unsafe {
            self.ring
                .submit_direct_write(fd_index, buf, len, offset, buf_index, ud)
        };
        self.file_pushed(kind, index, slab_idx, pushed)?;
        self.write_orders.begin_write(
            crate::disk_order::OrderKey {
                kind,
                index,
                generation,
            },
            key,
        );
        Ok(ud.raw())
    }

    /// Submit an fsync that completes to `key`.
    pub(crate) fn file_fsync(
        &mut self,
        kind: FileKind,
        index: u16,
        generation: u32,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        let fd_index = self.validate_file(kind, index, generation)?;
        let (slab_idx, ud) = self.file_command(kind, index, crate::fs::FsOp::Fsync, key)?;
        // Held until the writes submitted before it on the file complete
        // (#905); counted in flight either way, so a close waits for it.
        let order = crate::disk_order::OrderKey {
            kind,
            index,
            generation,
        };
        let pushed = match self.write_orders.sync(order, (fd_index, ud.raw())) {
            Some(_) => self.ring.submit_direct_fsync(fd_index, ud),
            None => Ok(()),
        };
        self.file_pushed(kind, index, slab_idx, pushed)
    }

    /// Close a file.
    ///
    /// The handle goes stale at once. The file's fixed-file slot is closed
    /// with `IORING_OP_CLOSE` once no read, write or fsync on it is in flight:
    /// at once, or by the last completion, because an operation pushed earlier
    /// in the same task poll may not be submitted until the loop flushes, and
    /// the kernel resolves its fixed file then (#859). The table slot is free
    /// when the close completes (`AsyncEventLoop::handle_file_close`), so no
    /// open installs into the slot before the close has run.
    pub(crate) fn file_close(
        &mut self,
        kind: FileKind,
        index: u16,
        generation: u32,
    ) -> io::Result<()> {
        let fd_index = self.validate_file(kind, index, generation)?;

        let Some(f) = self
            .file_table_mut(kind)
            .and_then(|files| files.get_mut(index))
        else {
            return Ok(());
        };
        f.closing = true;
        if f.in_flight == 0 {
            self.ring.submit_fixed_close(
                fd_index,
                crate::completion::UserData::encode(
                    crate::completion::OpTag::FileClose,
                    index as u32,
                    kind.file_close_payload(),
                ),
            );
        }
        Ok(())
    }

    /// Validate a file handle and return its fixed-file index.
    fn validate_file(&self, kind: FileKind, index: u16, generation: u32) -> io::Result<u32> {
        let files = self.file_table(kind).ok_or_else(|| kind.not_configured())?;
        let f = files.get(index).ok_or_else(|| kind.invalid_handle())?;
        if f.closing || f.generation != generation {
            return Err(kind.stale_handle());
        }
        Ok(f.fd_index)
    }

    /// Open `path` for direct I/O: `O_RDWR | O_DIRECT` and the flags of
    /// `options`.
    ///
    /// Returns `(file_index, generation)`; the open completes to `key`.
    pub(crate) fn direct_io_open(
        &mut self,
        path: &std::path::Path,
        options: crate::direct_io::DirectIoOpenOptions,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<(u16, u32)> {
        let flags = libc::O_RDWR | libc::O_DIRECT | options.extra_flags();
        self.file_open(FileKind::DirectIo, path, flags, 0, key)
    }

    // ── Filesystem I/O methods ─────────────────────────────────────────────

    /// Open a file asynchronously via io_uring.
    ///
    /// Returns `(file_index, generation)`; the open completes to `key`.
    pub(crate) fn fs_open(
        &mut self,
        path: &std::path::Path,
        flags: crate::fs::OpenFlags,
        mode: u32,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<(u16, u32)> {
        self.file_open(FileKind::Fs, path, flags.0, mode, key)
    }

    /// Submit a filesystem read; see [`file_read`](Self::file_read).
    ///
    /// # Safety
    /// As for [`file_read`](Self::file_read).
    #[cfg(test)]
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

    /// Submit a filesystem write; see [`file_write`](Self::file_write).
    ///
    /// # Safety
    /// As for [`file_write`](Self::file_write).
    #[cfg(test)]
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

    /// Submit an fsync for a filesystem file.
    #[cfg(test)]
    pub(crate) fn fs_fsync(
        &mut self,
        file: crate::fs::File,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        self.file_fsync(FileKind::Fs, file.index, file.generation, key)
    }

    /// Close a filesystem file; see [`file_close`](Self::file_close).
    #[cfg(test)]
    pub(crate) fn fs_close(&mut self, file: crate::fs::File) -> io::Result<()> {
        self.file_close(FileKind::Fs, file.index, file.generation)
    }

    /// Submit a statx via io_uring. With `nofollow`, a final symbolic link in
    /// `path` is not followed.
    ///
    /// The stat completes to `key`.
    pub(crate) fn fs_stat(
        &mut self,
        path: &std::path::Path,
        nofollow: bool,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        let c_path = crate::fs::path_to_cstring(path)?;

        let slab = self
            .fs_cmd_slab
            .as_mut()
            .ok_or_else(|| io::Error::other("filesystem I/O not configured"))?;
        let slab_idx = slab
            .allocate(0, crate::fs::FsOp::Statx, key)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "filesystem command slab exhausted",
                )
            })?;

        // The kernel writes into the slab entry's statx buffer; the slab
        // never moves an entry, so the pointer stays valid until the CQE.
        let statx_ptr = match slab.get_mut(slab_idx) {
            Some(entry) => {
                entry.path = Some(c_path);
                &mut entry.statx_buf as *mut libc::statx
            }
            None => unreachable!("the slab entry was just allocated"),
        };

        let path_ptr = self
            .fs_cmd_slab
            .as_ref()
            .unwrap()
            .get(slab_idx)
            .unwrap()
            .path
            .as_ref()
            .unwrap()
            .as_ptr();

        let op_id = self.disk_op_id(DiskIoKind::Fs, slab_idx);
        let ud = crate::completion::UserData::encode(crate::completion::OpTag::Fs, 0, op_id);
        if let Some(slab) = self.fs_cmd_slab.as_mut() {
            slab.set_user_data(slab_idx, ud.raw());
        }

        match unsafe {
            self.ring
                .submit_statx(path_ptr, statx_ptr, nofollow, ud.raw())
        } {
            Ok(()) => Ok(()),
            Err(e) => {
                if let Some(slab) = self.fs_cmd_slab.as_mut() {
                    slab.release(slab_idx);
                }
                Err(e)
            }
        }
    }

    /// Submit a renameat via io_uring.
    pub(crate) fn fs_rename(
        &mut self,
        from: &std::path::Path,
        to: &std::path::Path,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        let c_from = crate::fs::path_to_cstring(from)?;
        let c_to = crate::fs::path_to_cstring(to)?;

        let slab = self
            .fs_cmd_slab
            .as_mut()
            .ok_or_else(|| io::Error::other("filesystem I/O not configured"))?;
        let slab_idx = slab
            .allocate(0, crate::fs::FsOp::Rename, key)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "filesystem command slab exhausted",
                )
            })?;

        if let Some(entry) = slab.get_mut(slab_idx) {
            entry.path = Some(c_from);
            entry.path2 = Some(c_to);
        }

        let (old_ptr, new_ptr) = {
            let entry = self.fs_cmd_slab.as_ref().unwrap().get(slab_idx).unwrap();
            (
                entry.path.as_ref().unwrap().as_ptr(),
                entry.path2.as_ref().unwrap().as_ptr(),
            )
        };

        let op_id = self.disk_op_id(DiskIoKind::Fs, slab_idx);
        let ud = crate::completion::UserData::encode(crate::completion::OpTag::Fs, 0, op_id);
        if let Some(slab) = self.fs_cmd_slab.as_mut() {
            slab.set_user_data(slab_idx, ud.raw());
        }

        match unsafe { self.ring.submit_renameat(old_ptr, new_ptr, ud.raw()) } {
            Ok(()) => Ok(()),
            Err(e) => {
                if let Some(slab) = self.fs_cmd_slab.as_mut() {
                    slab.release(slab_idx);
                }
                Err(e)
            }
        }
    }

    /// Submit an unlinkat via io_uring.
    pub(crate) fn fs_unlink(
        &mut self,
        path: &std::path::Path,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        let c_path = crate::fs::path_to_cstring(path)?;

        let slab = self
            .fs_cmd_slab
            .as_mut()
            .ok_or_else(|| io::Error::other("filesystem I/O not configured"))?;
        let slab_idx = slab
            .allocate(0, crate::fs::FsOp::Unlink, key)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "filesystem command slab exhausted",
                )
            })?;

        if let Some(entry) = slab.get_mut(slab_idx) {
            entry.path = Some(c_path);
        }

        let path_ptr = self
            .fs_cmd_slab
            .as_ref()
            .unwrap()
            .get(slab_idx)
            .unwrap()
            .path
            .as_ref()
            .unwrap()
            .as_ptr();

        let op_id = self.disk_op_id(DiskIoKind::Fs, slab_idx);
        let ud = crate::completion::UserData::encode(crate::completion::OpTag::Fs, 0, op_id);
        if let Some(slab) = self.fs_cmd_slab.as_mut() {
            slab.set_user_data(slab_idx, ud.raw());
        }

        match unsafe { self.ring.submit_unlinkat(path_ptr, 0, ud.raw()) } {
            Ok(()) => Ok(()),
            Err(e) => {
                if let Some(slab) = self.fs_cmd_slab.as_mut() {
                    slab.release(slab_idx);
                }
                Err(e)
            }
        }
    }

    /// Submit a mkdirat via io_uring.
    pub(crate) fn fs_mkdir(
        &mut self,
        path: &std::path::Path,
        mode: u32,
        key: crate::runtime::DiskIoKey,
    ) -> io::Result<()> {
        let c_path = crate::fs::path_to_cstring(path)?;

        let slab = self
            .fs_cmd_slab
            .as_mut()
            .ok_or_else(|| io::Error::other("filesystem I/O not configured"))?;
        let slab_idx = slab
            .allocate(0, crate::fs::FsOp::Mkdir, key)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "filesystem command slab exhausted",
                )
            })?;

        if let Some(entry) = slab.get_mut(slab_idx) {
            entry.path = Some(c_path);
        }

        let path_ptr = self
            .fs_cmd_slab
            .as_ref()
            .unwrap()
            .get(slab_idx)
            .unwrap()
            .path
            .as_ref()
            .unwrap()
            .as_ptr();

        let op_id = self.disk_op_id(DiskIoKind::Fs, slab_idx);
        let ud = crate::completion::UserData::encode(crate::completion::OpTag::Fs, 0, op_id);
        if let Some(slab) = self.fs_cmd_slab.as_mut() {
            slab.set_user_data(slab_idx, ud.raw());
        }

        match unsafe { self.ring.submit_mkdirat(path_ptr, mode, ud.raw()) } {
            Ok(()) => Ok(()),
            Err(e) => {
                if let Some(slab) = self.fs_cmd_slab.as_mut() {
                    slab.release(slab_idx);
                }
                Err(e)
            }
        }
    }

    /// Arm a connect timeout on a connect a `start_connect*` has set up. Does
    /// not depend on the transport.
    ///
    /// `push_connect` calls this before pushing the Connect, so a push the
    /// ring refuses has its deadline (#528).
    ///
    /// The deadline goes into the worker's connect deadline heap, which bounds
    /// the worker's wait; nothing is submitted. A deadline past what `Instant`
    /// can hold is never reached and is not armed.
    #[cfg(has_io_uring)]
    pub(crate) fn arm_connect_timeout(&mut self, conn_index: u32, timeout_ms: u64) {
        let Some(deadline) =
            std::time::Instant::now().checked_add(std::time::Duration::from_millis(timeout_ms))
        else {
            return;
        };
        let Some(cs) = self.connections.get_mut(conn_index) else {
            return;
        };
        cs.connect_deadline = Some(deadline);
        let generation = cs.generation;
        self.connect_deadlines
            .arm(conn_index, generation, deadline, &*self.connections);
    }
}
