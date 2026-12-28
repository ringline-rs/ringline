use crate::guard::GuardBox;
use crate::runtime::send_completion::SendId;

pub(crate) const MAX_IOVECS: usize = 32;

/// Raised from 4 after rig measurement showed the guard-flush batching cap
/// costing ~17% on guarded-SET pipelines vs the copy path (each flush pays a
/// syscall + slab entry; deeper batches amortize it). 8 guards need 2*8+1 =
/// 17 iovecs, still well under MAX_IOVECS; the per-entry cost is 4 more
/// `Option<GuardBox>` slots (64 B).
pub(crate) const MAX_GUARDS: usize = 8;

/// The `SendCopyPool` slots a released slab entry held
/// ([`InFlightSendSlab::release`]): at most one copy slot of a `send_parts`
/// entry, or the slots of a coalesced run.
#[derive(Clone, Copy, Debug)]
pub struct PoolSlots {
    slots: [u16; MAX_IOVECS + 1],
    len: u8,
}

impl PoolSlots {
    const EMPTY: Self = PoolSlots {
        slots: [u16::MAX; MAX_IOVECS + 1],
        len: 0,
    };

    fn push(&mut self, slot: u16) {
        self.slots[self.len as usize] = slot;
        self.len += 1;
    }

    /// The slots, in the entry's order.
    #[cfg(test)]
    pub fn as_slice(&self) -> &[u16] {
        &self.slots[..self.len as usize]
    }
}

impl IntoIterator for PoolSlots {
    type Item = u16;
    type IntoIter = std::iter::Take<std::array::IntoIter<u16, { MAX_IOVECS + 1 }>>;

    fn into_iter(self) -> Self::IntoIter {
        self.slots.into_iter().take(self.len as usize)
    }
}

/// Slab for in-flight scatter-gather sends with zero-copy guards.
///
/// Each entry tracks iovecs (copy parts + guard parts), an msghdr for the kernel,
/// a pool slot for copied data, and the guards that keep registered memory alive
/// until ZC notifications arrive.
pub struct InFlightSendSlab {
    entries: Vec<InFlightSendEntry>,
    free_list: Vec<u16>,
    /// Entries in use by each connection, by connection index, as the
    /// generation the count belongs to and the count. Entries of an earlier
    /// occupant of the slot, which can wait for notifications after it closes,
    /// do not count against the next. Grows to the highest index seen.
    held: Vec<(u32, u16)>,
    /// Pool slots held by entries pushed as zero-copy runs of TLS ciphertext
    /// ([`note_run_pushed`](Self::note_run_pushed)), from the push to the
    /// release after the last notification.
    zc_slots: u32,
    /// The part of `zc_slots` whose operation has completed, so the entries
    /// wait only for notifications.
    zc_notif_slots: u32,
    /// Pool slots held by entries pushed as copying runs, from the push to
    /// the release at the operation's completion.
    copy_slots: u32,
}

/// How an entry's coalesced run was first pushed
/// ([`InFlightSendSlab::note_run_pushed`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RunKind {
    /// Not a run counted in the slab's run totals (a `send_parts` or forward
    /// entry, or a run not yet pushed).
    None,
    Copy,
    ZeroCopy,
}

struct InFlightSendEntry {
    iovecs: [libc::iovec; MAX_IOVECS],
    iov_count: u8,
    /// Index into iovecs where the next resubmit starts (advances on partial send).
    iov_start: u8,
    msghdr: libc::msghdr,
    /// SendCopyPool slot index. u16::MAX means no pool slot.
    pool_slot: u16,
    /// SendCopyPool slots backing a coalesced send, one per gathered
    /// message, released together when the entry is: at the operation CQE
    /// of a copying `sendmsg`, or once the notifications of a `SENDMSG_ZC`
    /// of TLS ciphertext land (`ConfigBuilder::tls_send_zc_threshold`).
    /// Empty for the ZC-guard path (which uses `pool_slot` + `guards`).
    pool_slots: [u16; MAX_IOVECS],
    pool_slot_count: u8,
    guards: [Option<GuardBox>; MAX_GUARDS],
    guard_count: u8,
    conn_index: u32,
    /// Connection generation at allocation time. Completion handlers compare
    /// this against the connection's current generation before touching
    /// per-connection state — a send CQE can outlive its connection slot.
    generation: u32,
    total_len: u32,
    /// The awaited sends this entry settles, in byte order, each with the
    /// length it reports on success and where its bytes end in the entry.
    ///
    /// Set by `allocate_coalesced` for every pool slot of the run that carried
    /// an id, which only a logical send's final slot does
    /// (`submit_next_queued_inner` lifts them, since the
    /// coalesced completion releases the slots), and by
    /// [`set_send_id`](InFlightSendSlab::set_send_id) for a zero-copy
    /// (`send_parts`, `forward_recv_buf`) entry, which carries at most one.
    sends: SendRun,
    /// Bytes of the entry the kernel has sent so far (`try_advance`).
    sent: u32,
    /// A `SendMsgZc` or plain `sendmsg` of this entry returned `-ENOMEM`: the
    /// rest of the entry is sent with plain `send`s, which pin no pages.
    plain_send: bool,
    /// The connection's socket refuses `SENDMSG_ZC` (a Unix-domain socket,
    /// #829): the entry is sent, and resent after a partial send, with a plain
    /// `sendmsg`.
    plain_msg: bool,
    /// The registered buffer every iovec of the entry lies in, when the entry
    /// is a zero-copy run of `SendCopyPool` slots sent as a fixed-buffer
    /// `SENDMSG_ZC` (RINGLINE-64), so the rest of a short send is resent
    /// naming it too; `u16::MAX` otherwise.
    fixed_buf: u16,
    /// One per main CQE with `IORING_CQE_F_MORE`, so a short send adds one.
    pending_notifs: u32,
    /// Notifications owed by main CQEs with `IORING_CQE_F_MORE` that sent
    /// nothing (`-EAGAIN`, for example). The kernel reports
    /// `IORING_NOTIF_USAGE_ZC_COPIED` on such a notification, so a copied
    /// report consumes one of these before it counts as a copy (#842).
    unsent_notifs: u32,
    awaiting_notifications: bool,
    in_use: bool,
    /// How the run was first pushed; counted in the slab's run totals until
    /// the entry is released.
    run_kind: RunKind,
    /// `monotonic_ns` at a zero-copy run's first push, then at its operation's
    /// completion; for `ringline/tls_zc_pool` `zc_op_ns` and `zc_notif_ns`.
    run_ns: u64,
}

impl InFlightSendSlab {
    /// Create a slab with `capacity` slots.
    pub fn new(capacity: u16) -> Self {
        let mut entries = Vec::with_capacity(capacity as usize);
        for _ in 0..capacity {
            entries.push(InFlightSendEntry {
                iovecs: [libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0,
                }; MAX_IOVECS],
                iov_count: 0,
                iov_start: 0,
                msghdr: unsafe { std::mem::zeroed() },
                pool_slot: u16::MAX,
                pool_slots: [u16::MAX; MAX_IOVECS],
                pool_slot_count: 0,
                guards: [const { None }; MAX_GUARDS],
                guard_count: 0,
                conn_index: 0,
                generation: 0,
                total_len: 0,
                sends: SendRun::EMPTY,
                sent: 0,
                plain_send: false,
                plain_msg: false,
                fixed_buf: u16::MAX,
                pending_notifs: 0,
                unsent_notifs: 0,
                awaiting_notifications: false,
                in_use: false,
                run_kind: RunKind::None,
                run_ns: 0,
            });
        }
        let free_list: Vec<u16> = (0..capacity).rev().collect();
        InFlightSendSlab {
            entries,
            free_list,
            held: Vec::new(),
            zc_slots: 0,
            zc_notif_slots: 0,
            copy_slots: 0,
        }
    }

    /// Whether [`allocate`](Self::allocate) would find a free entry.
    pub fn has_free(&self) -> bool {
        !self.free_list.is_empty()
    }

    /// Allocate a slot, store iovecs/guards, and return (slab_index, msghdr_ptr).
    /// Returns `None` if the slab is full.
    ///
    /// `iovecs_slice` must have length <= MAX_IOVECS.
    /// `guards` is an array of `Option<GuardBox>` to move into the entry.
    /// `guard_count` is the number of Some guards.
    #[allow(clippy::too_many_arguments)]
    pub fn allocate(
        &mut self,
        conn_index: u32,
        generation: u32,
        iovecs_slice: &[libc::iovec],
        pool_slot: u16,
        guards: [Option<GuardBox>; MAX_GUARDS],
        guard_count: u8,
        total_len: u32,
    ) -> Option<(u16, *const libc::msghdr)> {
        debug_assert!(iovecs_slice.len() <= MAX_IOVECS);
        let idx = self.free_list.pop()?;
        let entry = &mut self.entries[idx as usize];

        // Copy iovecs
        for (i, iov) in iovecs_slice.iter().enumerate() {
            entry.iovecs[i] = *iov;
        }
        entry.iov_count = iovecs_slice.len() as u8;
        entry.iov_start = 0;
        entry.pool_slot = pool_slot;
        entry.pool_slot_count = 0;
        entry.guards = guards;
        entry.guard_count = guard_count;
        entry.conn_index = conn_index;
        entry.generation = generation;
        entry.total_len = total_len;
        // A recycled entry must never name a dead operation; an awaited send
        // attaches its id afterwards (`set_send_id`).
        entry.sends.clear();
        entry.sent = 0;
        entry.plain_send = false;
        entry.plain_msg = false;
        entry.fixed_buf = u16::MAX;
        entry.pending_notifs = 0;
        entry.unsent_notifs = 0;
        entry.awaiting_notifications = false;
        entry.in_use = true;
        entry.run_kind = RunKind::None;

        // Build msghdr
        entry.msghdr = unsafe { std::mem::zeroed() };
        entry.msghdr.msg_iov = entry.iovecs.as_mut_ptr();
        entry.msghdr.msg_iovlen = entry.iov_count as _;

        let msghdr = &entry.msghdr as *const libc::msghdr;
        self.count_held(conn_index, generation);
        Some((idx, msghdr))
    }

    /// Allocate a slot for a coalesced send: one `sendmsg`, or `SENDMSG_ZC`
    /// for a run of TLS ciphertext at `tls_send_zc_threshold`, whose iovecs
    /// point into `pool_slots` (one per gathered message). No guards. The pool
    /// slots are released together with the entry
    /// ([`release`](Self::release)).
    /// `iovecs_slice` and `pool_slots` must be the same length and <= MAX_IOVECS.
    pub fn allocate_coalesced(
        &mut self,
        conn_index: u32,
        generation: u32,
        iovecs_slice: &[libc::iovec],
        pool_slots: &[u16],
        total_len: u32,
        sends: impl IntoIterator<Item = (SendId, u32, u32)>,
    ) -> Option<(u16, *const libc::msghdr)> {
        debug_assert!(iovecs_slice.len() <= MAX_IOVECS);
        debug_assert_eq!(iovecs_slice.len(), pool_slots.len());
        let idx = self.free_list.pop()?;
        let entry = &mut self.entries[idx as usize];

        for (i, iov) in iovecs_slice.iter().enumerate() {
            entry.iovecs[i] = *iov;
        }
        entry.iov_count = iovecs_slice.len() as u8;
        entry.iov_start = 0;
        entry.pool_slot = u16::MAX;
        for (i, &slot) in pool_slots.iter().enumerate() {
            entry.pool_slots[i] = slot;
        }
        entry.pool_slot_count = pool_slots.len() as u8;
        entry.guard_count = 0;
        entry.conn_index = conn_index;
        entry.generation = generation;
        entry.total_len = total_len;
        entry.sends.clear();
        for (id, len, end) in sends {
            entry.sends.push(id, len, end);
        }
        entry.sent = 0;
        entry.plain_send = false;
        entry.plain_msg = false;
        entry.fixed_buf = u16::MAX;
        entry.pending_notifs = 0;
        entry.unsent_notifs = 0;
        entry.awaiting_notifications = false;
        entry.in_use = true;
        entry.run_kind = RunKind::None;

        entry.msghdr = unsafe { std::mem::zeroed() };
        entry.msghdr.msg_iov = entry.iovecs.as_mut_ptr();
        entry.msghdr.msg_iovlen = entry.iov_count as _;

        let msghdr = &entry.msghdr as *const libc::msghdr;
        self.count_held(conn_index, generation);
        Some((idx, msghdr))
    }

    /// Advance past `bytes_sent` bytes in the iovec array.
    /// Returns `Some(msghdr_ptr)` if there are remaining bytes to send (partial resubmit).
    /// Returns `None` if all data has been sent.
    pub fn try_advance(&mut self, idx: u16, bytes_sent: u32) -> Option<*const libc::msghdr> {
        let entry = &mut self.entries[idx as usize];
        debug_assert!(entry.in_use);

        entry.sent = entry.sent.saturating_add(bytes_sent);
        let mut skip = bytes_sent as usize;
        let count = entry.iov_count as usize;
        let start = entry.iov_start as usize;
        let mut new_start = start;

        for (i, iov) in entry.iovecs.iter_mut().enumerate().take(count).skip(start) {
            if skip >= iov.iov_len {
                skip -= iov.iov_len;
                new_start = i + 1;
            } else {
                // Partial iovec — adjust in place
                iov.iov_base = (iov.iov_base as *mut u8).wrapping_add(skip) as *mut _;
                iov.iov_len -= skip;
                new_start = i;
                break;
            }
        }

        entry.iov_start = new_start as u8;

        if new_start >= count {
            return None; // Fully sent
        }

        // Rebuild msghdr for remaining iovecs
        entry.msghdr.msg_iov = entry.iovecs[new_start..].as_mut_ptr();
        entry.msghdr.msg_iovlen = (count - new_start) as _;

        Some(&entry.msghdr as *const libc::msghdr)
    }

    /// The first non-empty iovec of an entry that is not yet fully sent, as
    /// `(ptr, len)`, with `len` capped at `u32::MAX` (a send of fewer bytes is
    /// a partial write). `None` if no unsent iovec has any bytes.
    ///
    /// Zero-length iovecs are skipped: a `send` of 0 bytes completes with 0,
    /// which a completion handler reads as the end of the send.
    pub fn first_unsent(&self, idx: u16) -> Option<(*const u8, u32)> {
        let entry = &self.entries[idx as usize];
        debug_assert!(entry.in_use);
        entry.iovecs[entry.iov_start as usize..entry.iov_count as usize]
            .iter()
            .find(|iov| iov.iov_len > 0)
            .map(|iov| {
                (
                    iov.iov_base as *const u8,
                    iov.iov_len.min(u32::MAX as usize) as u32,
                )
            })
    }

    /// Send the rest of entry `idx` with plain `send`s instead of `SendMsgZc`.
    pub fn set_plain_send(&mut self, idx: u16) {
        self.entries[idx as usize].plain_send = true;
    }

    /// Whether the rest of entry `idx` is sent with plain `send`s
    /// ([`set_plain_send`](Self::set_plain_send)).
    pub fn plain_send(&self, idx: u16) -> bool {
        self.entries[idx as usize].plain_send
    }

    /// Send entry `idx`, and its rest after a partial send, with a plain
    /// `sendmsg` instead of `SendMsgZc`.
    pub fn set_plain_msg(&mut self, idx: u16) {
        self.entries[idx as usize].plain_msg = true;
    }

    /// Record that entry `idx` is sent, and its rest after a partial send is
    /// resent, as a `SENDMSG_ZC` naming registered buffer `buf_index`.
    pub fn set_fixed_buf(&mut self, idx: u16, buf_index: u16) {
        self.entries[idx as usize].fixed_buf = buf_index;
    }

    /// The registered buffer entry `idx` is sent from
    /// ([`set_fixed_buf`](Self::set_fixed_buf)), if any.
    pub fn fixed_buf(&self, idx: u16) -> Option<u16> {
        let b = self.entries[idx as usize].fixed_buf;
        (b != u16::MAX).then_some(b)
    }

    /// Whether entry `idx` is a coalesced run of pool slots with no guards:
    /// its bytes are in the `SendCopyPool`, so a plain `sendmsg` of its
    /// iovecs sends them in one call.
    pub fn is_pool_run(&self, idx: u16) -> bool {
        let entry = &self.entries[idx as usize];
        entry.pool_slot_count > 0 && entry.guard_count == 0
    }

    /// Whether entry `idx` is sent with a plain `sendmsg`
    /// ([`set_plain_msg`](Self::set_plain_msg)).
    pub fn plain_msg(&self, idx: u16) -> bool {
        self.entries[idx as usize].plain_msg
    }

    /// Get the msghdr pointer for a slab entry (for resubmission retries).
    pub fn msghdr_ptr(&self, idx: u16) -> *const libc::msghdr {
        &self.entries[idx as usize].msghdr as *const libc::msghdr
    }

    /// Increment pending notification count for an entry.
    pub fn inc_pending_notifs(&mut self, idx: u16) {
        self.entries[idx as usize].pending_notifs += 1;
    }

    /// Record that a main CQE of the entry carried `IORING_CQE_F_MORE` and
    /// sent nothing: its notification reports a copy that did not happen.
    pub fn note_unsent_notif(&mut self, idx: u16) {
        self.entries[idx as usize].unsent_notifs += 1;
    }

    /// For a notification that reports `IORING_NOTIF_USAGE_ZC_COPIED`:
    /// whether it is accounted for by a main CQE that sent nothing
    /// ([`note_unsent_notif`](Self::note_unsent_notif)), consuming one.
    pub fn take_unsent_notif(&mut self, idx: u16) -> bool {
        let entry = &mut self.entries[idx as usize];
        if entry.unsent_notifs > 0 {
            entry.unsent_notifs -= 1;
            true
        } else {
            false
        }
    }

    /// Decrement pending notification count. Returns the new count.
    pub fn dec_pending_notifs(&mut self, idx: u16) -> u32 {
        let entry = &mut self.entries[idx as usize];
        debug_assert!(
            entry.pending_notifs > 0,
            "notification underflow for slab entry {idx}"
        );
        entry.pending_notifs -= 1;
        entry.pending_notifs
    }

    /// Mark that the operation CQE has been received and we're waiting for notifications.
    pub fn mark_awaiting_notifications(&mut self, idx: u16) {
        let entry = &mut self.entries[idx as usize];
        if entry.run_kind == RunKind::ZeroCopy && !entry.awaiting_notifications {
            self.zc_notif_slots += entry.pool_slot_count as u32;
            let now = crate::recv::arrival::monotonic_ns();
            crate::metrics::TLS_ZC_POOL.increment(crate::metrics::tls_zc_pool::ZC_OP_DONE);
            crate::metrics::TLS_ZC_POOL.add(
                crate::metrics::tls_zc_pool::ZC_OP_NS,
                now.saturating_sub(entry.run_ns),
            );
            entry.run_ns = now;
        }
        entry.awaiting_notifications = true;
    }

    /// Count a coalesced run (`allocate_coalesced`) as pushed, as a
    /// zero-copy run or a copying one, in the slab's run totals
    /// ([`zc_slots`](Self::zc_slots), [`copy_slots`](Self::copy_slots))
    /// until its release. Called once, at the run's first push.
    pub fn note_run_pushed(&mut self, idx: u16, zero_copy: bool) {
        let entry = &mut self.entries[idx as usize];
        debug_assert_eq!(entry.run_kind, RunKind::None);
        let n = entry.pool_slot_count as u32;
        if zero_copy {
            entry.run_kind = RunKind::ZeroCopy;
            entry.run_ns = crate::recv::arrival::monotonic_ns();
            self.zc_slots += n;
        } else {
            entry.run_kind = RunKind::Copy;
            self.copy_slots += n;
        }
    }

    /// Pool slots held by zero-copy runs, from their push to their release.
    pub fn zc_slots(&self) -> usize {
        self.zc_slots as usize
    }

    /// The part of [`zc_slots`](Self::zc_slots) held by runs that wait only
    /// for notifications.
    pub fn zc_notif_slots(&self) -> usize {
        self.zc_notif_slots as usize
    }

    /// Pool slots held by copying runs, from their push to their release.
    pub fn copy_slots(&self) -> usize {
        self.copy_slots as usize
    }

    /// Check if this entry should be released (all notifications received after operation complete).
    pub fn should_release(&self, idx: u16) -> bool {
        let entry = &self.entries[idx as usize];
        entry.pending_notifs == 0 && entry.awaiting_notifications
    }

    /// Release a slab entry. Drops guards, pushes it to the free list, and
    /// returns every `SendCopyPool` slot it held: its `pool_slot` and the
    /// slots of a coalesced run. The caller returns them to the pool, except
    /// where the `BuiltSend`s still queued own them (a coalesced push the
    /// ring refused).
    #[must_use = "the entry's pool slots must be released, or deliberately kept"]
    pub fn release(&mut self, idx: u16) -> PoolSlots {
        let entry = &mut self.entries[idx as usize];
        debug_assert!(entry.in_use);

        let n = entry.pool_slot_count as u32;
        match entry.run_kind {
            RunKind::None => {}
            RunKind::Copy => self.copy_slots -= n,
            RunKind::ZeroCopy => {
                self.zc_slots -= n;
                if entry.awaiting_notifications {
                    self.zc_notif_slots -= n;
                    crate::metrics::TLS_ZC_POOL.increment(crate::metrics::tls_zc_pool::ZC_RELEASED);
                    crate::metrics::TLS_ZC_POOL.add(
                        crate::metrics::tls_zc_pool::ZC_NOTIF_NS,
                        crate::recv::arrival::monotonic_ns().saturating_sub(entry.run_ns),
                    );
                }
            }
        }
        entry.run_kind = RunKind::None;

        let mut slots = PoolSlots::EMPTY;
        if entry.pool_slot != u16::MAX {
            slots.push(entry.pool_slot);
        }
        for &slot in &entry.pool_slots[..entry.pool_slot_count as usize] {
            slots.push(slot);
        }
        if let Some((generation, held)) = self.held.get_mut(entry.conn_index as usize)
            && *generation == entry.generation
        {
            *held = held.saturating_sub(1);
        }

        // Drop all guards
        for g in entry.guards.iter_mut() {
            *g = None;
        }
        entry.guard_count = 0;
        entry.pool_slot = u16::MAX;
        entry.pool_slot_count = 0;
        // Cleared unconditionally so a recycled entry cannot name a dead
        // operation. A handler that means to settle its sends must call
        // `take_sends` *before* releasing; there is no
        // tripwire here (unlike `SendCopyPool::release`) because
        // `Driver::run_shutdown` releases slab entries with the executor
        // already going away, where a lost settle is correct.
        entry.sends.clear();
        entry.in_use = false;
        entry.awaiting_notifications = false;
        entry.pending_notifs = 0;
        entry.unsent_notifs = 0;

        self.free_list.push(idx);
        slots
    }

    /// Entries the connection holds, including those that wait for a
    /// zero-copy notification.
    pub fn held_by(&self, conn_index: u32, generation: u32) -> usize {
        match self.held.get(conn_index as usize) {
            Some(&(counted, held)) if counted == generation => held as usize,
            _ => 0,
        }
    }

    fn count_held(&mut self, conn_index: u32, generation: u32) {
        let index = conn_index as usize;
        if index >= self.held.len() {
            self.held.resize(index + 1, (0, 0));
        }
        let (counted, held) = &mut self.held[index];
        if *counted != generation {
            *counted = generation;
            *held = 0;
        }
        *held += 1;
    }

    /// Leak the entries, with the guards of those still in use. The kernel
    /// can read a guard's memory, which may be inside the guard where the
    /// entry stores it, until a notification that has not arrived, so
    /// neither the guards nor the entries may be dropped or freed. Called at
    /// worker exit, when the bound on waiting has run out; the slab holds no
    /// entries afterwards.
    pub fn leak_in_flight(&mut self) {
        std::mem::forget(std::mem::take(&mut self.entries));
        self.free_list.clear();
    }

    /// Whether more than half the entries are in use.
    pub fn over_half_used(&self) -> bool {
        self.free_list.len() * 2 < self.entries.len()
    }

    /// Whether a zero-copy send on the connection is refused: more than half
    /// the entries are in use and the connection holds at least `cap`
    /// (`ConfigBuilder::zero_copy_hold_cap`).
    pub fn zero_copy_over_cap(&self, conn_index: u32, generation: u32, cap: usize) -> bool {
        self.over_half_used() && self.held_by(conn_index, generation) >= cap
    }

    /// Get the total original send length for an entry.
    pub fn total_len(&self, idx: u16) -> u32 {
        self.entries[idx as usize].total_len
    }

    /// Point the entry's iovecs at its guards' bytes, read from each guard
    /// where the entry stores it: iovec `guard_iov[k]` for guard `k`, for
    /// each `k` whose `guard_iov[k]` is not `u8::MAX`. Returns the bytes the
    /// guards carry. Runs the guards' `as_bytes`, which can panic.
    ///
    /// The entries never move and the entry keeps the guards, unmoved,
    /// until [`release`](Self::release), so each slice stays valid while the
    /// kernel reads it.
    pub fn place_guards(&mut self, idx: u16, guard_iov: &[u8; MAX_GUARDS]) -> u64 {
        let entry = &mut self.entries[idx as usize];
        let mut total = 0u64;
        for (guard, &iov) in entry.guards.iter().zip(guard_iov) {
            if iov == u8::MAX {
                continue;
            }
            let bytes = guard
                .as_ref()
                .expect("a guard is stored for each placed iovec")
                .as_bytes();
            entry.iovecs[iov as usize] = libc::iovec {
                iov_base: bytes.as_ptr() as *mut _,
                iov_len: bytes.len(),
            };
            total += bytes.len() as u64;
        }
        total
    }

    /// The entry's guard `k`, if it holds one.
    pub fn guard(&self, idx: u16, k: usize) -> Option<&GuardBox> {
        self.entries[idx as usize].guards[k].as_ref()
    }

    /// The entry's iovec `i`.
    pub fn iovec(&self, idx: u16, i: usize) -> libc::iovec {
        self.entries[idx as usize].iovecs[i]
    }

    /// The entry's iovecs.
    #[cfg(uring_engine_only)]
    pub(crate) fn iovecs(&self, idx: u16) -> &[libc::iovec] {
        let entry = &self.entries[idx as usize];
        &entry.iovecs[..entry.iov_count as usize]
    }

    /// Set the entry's total send length, once its guards are placed.
    pub fn set_total_len(&mut self, idx: u16, total_len: u32) {
        self.entries[idx as usize].total_len = total_len;
    }

    /// Attach the awaited send `id` to this entry, which settles it with
    /// `len` on success.
    pub fn set_send_id(&mut self, idx: u16, id: SendId, len: u32) {
        let entry = &mut self.entries[idx as usize];
        debug_assert!(
            entry.sends.is_empty(),
            "slab entry {idx} already carries a send"
        );
        entry.sends.push(id, len, entry.total_len);
    }

    /// Take every awaited send this entry still carries, in byte order,
    /// each with its success length.
    ///
    /// Take-not-peek for the same reason as `SendCopyPool::take_send_id`: an
    /// id may be settled exactly once, and taking is what lets a handler
    /// release the entry afterwards without settling it twice.
    pub(crate) fn take_sends(&mut self, idx: u16) -> TakenSends {
        let sends = &mut self.entries[idx as usize].sends;
        let taken = TakenSends(*sends);
        sends.head = sends.count;
        taken
    }

    /// Take the awaited sends whose bytes the kernel has all sent
    /// (`try_advance`), in byte order, so they settle before the rest of the
    /// entry.
    pub(crate) fn take_sent_sends(&mut self, idx: u16) -> TakenSends {
        let entry = &mut self.entries[idx as usize];
        let mut taken = SendRun::EMPTY;
        while let Some((id, len, end)) = entry.sends.pop_front_if_ended(entry.sent) {
            taken.push(id, len, end);
        }
        TakenSends(taken)
    }

    /// Get the connection index for an entry.
    pub fn conn_index(&self, idx: u16) -> u32 {
        self.entries[idx as usize].conn_index
    }

    /// Connection generation recorded at allocation time.
    pub fn generation(&self, idx: u16) -> u32 {
        self.entries[idx as usize].generation
    }

    /// Check if an entry is in use.
    pub fn in_use(&self, idx: u16) -> bool {
        self.entries[idx as usize].in_use
    }

    /// Number of free slots.
    #[cfg(test)]
    pub fn free_count(&self) -> usize {
        self.free_list.len()
    }

    /// Whether any slab entry is still in use.
    pub fn has_in_flight(&self) -> bool {
        self.free_list.len() < self.entries.len()
    }
}

/// The awaited sends a slab entry settles, in byte order: each with its
/// success length and the offset in the entry where its bytes end.
#[derive(Clone, Copy)]
struct SendRun {
    sends: [Option<(SendId, u32, u32)>; MAX_IOVECS],
    head: u8,
    count: u8,
}

impl SendRun {
    const EMPTY: SendRun = SendRun {
        sends: [None; MAX_IOVECS],
        head: 0,
        count: 0,
    };

    fn push(&mut self, id: SendId, len: u32, end: u32) {
        assert!(
            (self.count as usize) < MAX_IOVECS,
            "too many sends in one entry"
        );
        self.sends[self.count as usize] = Some((id, len, end));
        self.count += 1;
    }

    /// Forget every send. Slots outside `[head, count)` are never read, so
    /// only the bounds are reset.
    fn clear(&mut self) {
        self.head = 0;
        self.count = 0;
    }

    fn is_empty(&self) -> bool {
        self.head == self.count
    }

    fn pop_front(&mut self) -> Option<(SendId, u32, u32)> {
        if self.is_empty() {
            return None;
        }
        let send = self.sends[self.head as usize].take();
        self.head += 1;
        send
    }

    fn pop_front_if_ended(&mut self, sent: u32) -> Option<(SendId, u32, u32)> {
        match self.sends.get(self.head as usize) {
            Some(Some((_, _, end))) if !self.is_empty() && *end <= sent => self.pop_front(),
            _ => None,
        }
    }
}

/// Awaited sends taken off a slab entry (`take_sends`, `take_sent_sends`):
/// each id with its success length, in byte order.
pub(crate) struct TakenSends(SendRun);

impl Iterator for TakenSends {
    type Item = (SendId, u32);

    fn next(&mut self) -> Option<(SendId, u32)> {
        self.0.pop_front().map(|(id, len, _)| (id, len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A zero-copy run's slots count in `zc_slots` from its push to its
    /// release, and in `zc_notif_slots` once its operation completes; a
    /// copying run's count in `copy_slots` until its release; an unpushed
    /// entry counts nowhere.
    #[test]
    fn run_slots_are_counted_from_push_to_release() {
        let mut slab = InFlightSendSlab::new(4);
        let iov = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 1,
        }; 3];
        let (zc, _) = slab
            .allocate_coalesced(0, 0, &iov, &[1, 2, 3], 3, [])
            .unwrap();
        let (copy, _) = slab
            .allocate_coalesced(1, 0, &iov[..2], &[4, 5], 2, [])
            .unwrap();
        let (refused, _) = slab
            .allocate_coalesced(2, 0, &iov[..2], &[6, 7], 2, [])
            .unwrap();
        assert_eq!((slab.zc_slots(), slab.copy_slots()), (0, 0));
        slab.note_run_pushed(zc, true);
        slab.note_run_pushed(copy, false);
        assert_eq!(
            (slab.zc_slots(), slab.zc_notif_slots(), slab.copy_slots()),
            (3, 0, 2)
        );
        slab.mark_awaiting_notifications(zc);
        slab.mark_awaiting_notifications(zc);
        assert_eq!(slab.zc_notif_slots(), 3, "counted once");
        let _ = slab.release(refused);
        let _ = slab.release(copy);
        assert_eq!((slab.zc_slots(), slab.copy_slots()), (3, 0));
        let _ = slab.release(zc);
        assert_eq!(
            (slab.zc_slots(), slab.zc_notif_slots(), slab.copy_slots()),
            (0, 0, 0)
        );
        // A recycled entry starts uncounted.
        let (again, _) = slab
            .allocate_coalesced(0, 1, &iov, &[1, 2, 3], 3, [])
            .unwrap();
        let _ = slab.release(again);
        assert_eq!(slab.zc_slots(), 0);
    }

    #[test]
    fn a_slots_next_occupant_does_not_inherit_its_entries() {
        let mut slab = InFlightSendSlab::new(4);
        let iov = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }];
        let held = |slab: &mut InFlightSendSlab, generation| {
            slab.allocate(
                0,
                generation,
                &iov,
                u16::MAX,
                [const { None }; MAX_GUARDS],
                0,
                4,
            )
            .expect("a free entry")
            .0
        };
        let old = held(&mut slab, 1);
        assert_eq!(slab.held_by(0, 1), 1);
        assert_eq!(slab.held_by(0, 2), 0);

        // The old occupant's entry is released after the next one starts.
        let new = held(&mut slab, 2);
        assert_eq!(slab.held_by(0, 2), 1);
        let _ = slab.release(old);
        assert_eq!(slab.held_by(0, 2), 1);
        let _ = slab.release(new);
        assert_eq!(slab.held_by(0, 2), 0);
    }

    #[test]
    fn over_half_used_on_an_odd_size() {
        let iov = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }];
        for (size, first_true) in [(1, 1), (3, 2), (5, 3)] {
            let mut slab = InFlightSendSlab::new(size);
            for used in 1..=size {
                slab.allocate(0, 0, &iov, u16::MAX, [const { None }; MAX_GUARDS], 0, 4)
                    .expect("a free entry");
                assert_eq!(
                    slab.over_half_used(),
                    used >= first_true,
                    "{used} of {size}"
                );
            }
        }
    }

    #[test]
    fn over_half_used_is_past_the_midpoint() {
        let mut slab = InFlightSendSlab::new(4);
        let iov = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }];
        for used in 1..=3 {
            slab.allocate(0, 0, &iov, u16::MAX, [const { None }; MAX_GUARDS], 0, 4)
                .expect("a free entry");
            assert_eq!(slab.over_half_used(), used == 3);
        }
    }
    use crate::buffer::fixed::RegionId;
    use crate::guard::SendGuard;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A recycled entry is sent zero-copy again: every allocate clears the
    /// `plain_send` an earlier occupant's `-ENOMEM` set, and the `plain_msg` an
    /// earlier occupant on a Unix connection set.
    #[test]
    fn every_allocate_clears_plain_send_and_plain_msg() {
        let iov = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 4,
        }];
        let mut slab = InFlightSendSlab::new(1);
        let mark_and_release = |slab: &mut InFlightSendSlab, idx: u16| {
            slab.set_plain_send(idx);
            slab.set_plain_msg(idx);
            let _ = slab.release(idx);
        };

        let (idx, _) = slab
            .allocate(0, 0, &iov, u16::MAX, [const { None }; MAX_GUARDS], 0, 4)
            .unwrap();
        assert!(!slab.plain_send(idx));
        mark_and_release(&mut slab, idx);

        let (idx, _) = slab
            .allocate(0, 0, &iov, u16::MAX, [const { None }; MAX_GUARDS], 0, 4)
            .unwrap();
        assert!(!slab.plain_send(idx), "allocate");
        assert!(!slab.plain_msg(idx), "allocate");
        mark_and_release(&mut slab, idx);

        let (idx, _) = slab.allocate_coalesced(0, 0, &iov, &[0], 4, []).unwrap();
        assert!(!slab.plain_send(idx), "allocate_coalesced");
        assert!(!slab.plain_msg(idx), "allocate_coalesced");
    }

    struct TestGuard {
        data: [u8; 10],
        region: RegionId,
        drop_counter: Arc<AtomicU32>,
    }

    impl SendGuard for TestGuard {
        fn as_bytes(&self) -> &[u8] {
            &self.data
        }
        fn region(&self) -> RegionId {
            self.region
        }
    }

    impl Drop for TestGuard {
        fn drop(&mut self) {
            self.drop_counter.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn first_unsent_skips_empty_iovecs() {
        let mut slab = InFlightSendSlab::new(4);
        let data = [7u8; 100];
        let iovecs = [
            libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            },
            libc::iovec {
                iov_base: data.as_ptr() as *mut _,
                iov_len: 100,
            },
        ];
        let guards: [Option<GuardBox>; MAX_GUARDS] = [const { None }; MAX_GUARDS];
        let (idx, _) = slab
            .allocate(1, 1, &iovecs, u16::MAX, guards, 0, 100)
            .unwrap();
        assert_eq!(slab.first_unsent(idx), Some((data.as_ptr(), 100)));

        assert!(slab.try_advance(idx, 100).is_none(), "fully sent");
        let guards: [Option<GuardBox>; MAX_GUARDS] = [const { None }; MAX_GUARDS];
        let empty = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }];
        let _ = slab.release(idx);
        let (idx, _) = slab.allocate(1, 1, &empty, u16::MAX, guards, 0, 0).unwrap();
        assert_eq!(slab.first_unsent(idx), None, "no bytes left to send");
    }

    #[test]
    fn allocate_and_release() {
        let mut slab = InFlightSendSlab::new(4);
        assert_eq!(slab.free_count(), 4);

        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards: [Option<GuardBox>; MAX_GUARDS] = [const { None }; MAX_GUARDS];
        let (idx, ptr) = slab
            .allocate(42, 7, &iovecs, u16::MAX, guards, 0, 100)
            .unwrap();
        assert_eq!(slab.free_count(), 3);
        assert!(!ptr.is_null());
        assert_eq!(slab.conn_index(idx), 42);
        assert_eq!(slab.total_len(idx), 100);

        let pool_slots = slab.release(idx);
        assert!(pool_slots.as_slice().is_empty());
        assert_eq!(slab.free_count(), 4);
    }

    /// A coalesced entry's release hands back every pool slot of the run, so
    /// an entry released at a zero-copy notification frees them all.
    #[test]
    fn release_returns_a_coalesced_runs_slots() {
        let mut slab = InFlightSendSlab::new(2);
        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 1,
        }; 3];
        let (idx, _) = slab
            .allocate_coalesced(0, 0, &iovecs, &[4, 9, 2], 3, std::iter::empty())
            .unwrap();
        assert_eq!(slab.release(idx).as_slice(), &[4, 9, 2]);
        assert_eq!(slab.free_count(), 2);
    }

    #[test]
    fn partial_advance() {
        let mut slab = InFlightSendSlab::new(4);

        let mut data1 = [1u8; 50];
        let mut data2 = [2u8; 30];
        let mut data3 = [3u8; 20];

        let iovecs = [
            libc::iovec {
                iov_base: data1.as_mut_ptr() as *mut _,
                iov_len: 50,
            },
            libc::iovec {
                iov_base: data2.as_mut_ptr() as *mut _,
                iov_len: 30,
            },
            libc::iovec {
                iov_base: data3.as_mut_ptr() as *mut _,
                iov_len: 20,
            },
        ];

        let guards: [Option<GuardBox>; MAX_GUARDS] = [const { None }; MAX_GUARDS];
        let (idx, _) = slab
            .allocate(0, 0, &iovecs, u16::MAX, guards, 0, 100)
            .unwrap();

        // Partial send: 50 bytes (entire first iovec)
        let result = slab.try_advance(idx, 50);
        assert!(result.is_some());

        // Partial send: 10 bytes (partial second iovec)
        let result = slab.try_advance(idx, 10);
        assert!(result.is_some());

        // Partial send: 20 + 20 = 40 bytes (rest of second + all of third)
        let result = slab.try_advance(idx, 40);
        assert!(result.is_none()); // Fully sent

        let _ = slab.release(idx);
    }

    #[test]
    fn notification_counting() {
        let mut slab = InFlightSendSlab::new(4);
        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards: [Option<GuardBox>; MAX_GUARDS] = [const { None }; MAX_GUARDS];
        let (idx, _) = slab
            .allocate(0, 0, &iovecs, u16::MAX, guards, 0, 100)
            .unwrap();

        slab.inc_pending_notifs(idx);
        slab.inc_pending_notifs(idx);
        assert!(!slab.should_release(idx));

        slab.mark_awaiting_notifications(idx);
        assert!(!slab.should_release(idx));

        assert_eq!(slab.dec_pending_notifs(idx), 1);
        assert!(!slab.should_release(idx));

        assert_eq!(slab.dec_pending_notifs(idx), 0);
        assert!(slab.should_release(idx));

        let _ = slab.release(idx);
    }

    #[test]
    fn multi_guard_drop() {
        let counter = Arc::new(AtomicU32::new(0));

        let mut slab = InFlightSendSlab::new(4);
        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 10,
        }];

        let g1 = GuardBox::new(TestGuard {
            data: [0; 10],
            region: RegionId(0),
            drop_counter: counter.clone(),
        });
        let g2 = GuardBox::new(TestGuard {
            data: [0; 10],
            region: RegionId(0),
            drop_counter: counter.clone(),
        });

        let mut guards: [Option<GuardBox>; MAX_GUARDS] = [const { None }; MAX_GUARDS];
        guards[0] = Some(g1);
        guards[1] = Some(g2);
        let (idx, _) = slab.allocate(0, 0, &iovecs, 5, guards, 2, 10).unwrap();

        assert_eq!(counter.load(Ordering::SeqCst), 0);
        let pool_slots = slab.release(idx);
        assert_eq!(pool_slots.as_slice(), &[5]);
        assert_eq!(counter.load(Ordering::SeqCst), 2);
    }

    /// `place_guards` reads each guard where the entry stores it, so a guard
    /// whose bytes are inside the guard value is sent from its stored copy,
    /// not from where it was before it was moved into the entry (F4).
    #[test]
    fn place_guards_reads_an_inline_guard_where_the_entry_stores_it() {
        let counter = Arc::new(AtomicU32::new(0));
        let mut slab = InFlightSendSlab::new(2);
        let copy = [0x11u8; 3];
        let iovecs = [
            libc::iovec {
                iov_base: copy.as_ptr() as *mut _,
                iov_len: copy.len(),
            },
            libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            },
        ];
        let mut guards: [Option<GuardBox>; MAX_GUARDS] = [const { None }; MAX_GUARDS];
        guards[0] = Some(GuardBox::new(TestGuard {
            data: [0xCD; 10],
            region: RegionId::UNREGISTERED,
            drop_counter: counter.clone(),
        }));
        let (idx, _) = slab
            .allocate(0, 0, &iovecs, u16::MAX, guards, 1, 0)
            .unwrap();
        let mut guard_iov = [u8::MAX; MAX_GUARDS];
        guard_iov[0] = 1;

        assert_eq!(slab.place_guards(idx, &guard_iov), 10);

        let stored = slab.guard(idx, 0).unwrap().as_bytes();
        let placed = slab.iovec(idx, 1);
        assert_eq!(placed.iov_base as *const u8, stored.as_ptr());
        assert_eq!(placed.iov_len, 10);
        // SAFETY: the iovec points at the stored guard, which the entry holds.
        let sent = unsafe { std::slice::from_raw_parts(placed.iov_base as *const u8, 10) };
        assert!(sent.iter().all(|&b| b == 0xCD));
        assert_eq!(slab.iovec(idx, 0).iov_base as *const u8, copy.as_ptr());
        let _ = slab.release(idx);
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn leak_in_flight_keeps_an_inline_guard_where_the_kernel_reads_it() {
        let counter = Arc::new(AtomicU32::new(0));
        let mut slab = InFlightSendSlab::new(2);
        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }];
        let mut guards: [Option<GuardBox>; MAX_GUARDS] = [const { None }; MAX_GUARDS];
        guards[0] = Some(GuardBox::new(TestGuard {
            data: [0xCD; 10],
            region: RegionId::UNREGISTERED,
            drop_counter: counter.clone(),
        }));
        let (idx, _) = slab
            .allocate(0, 0, &iovecs, u16::MAX, guards, 1, 0)
            .unwrap();
        let mut guard_iov = [u8::MAX; MAX_GUARDS];
        guard_iov[0] = 0;
        assert_eq!(slab.place_guards(idx, &guard_iov), 10);
        let placed = slab.iovec(idx, 0);

        slab.leak_in_flight();
        assert!(slab.entries.is_empty());
        assert!(!slab.has_in_flight());
        assert!(!slab.has_free());
        drop(slab);

        assert_eq!(counter.load(Ordering::SeqCst), 0);
        // SAFETY: `leak_in_flight` leaked the entry that stores the guard.
        let sent = unsafe { std::slice::from_raw_parts(placed.iov_base as *const u8, 10) };
        assert!(sent.iter().all(|&b| b == 0xCD));
    }

    /// A send that goes out in many short results owes one notification for
    /// each, past what a `u8` holds.
    #[test]
    fn notifications_count_past_255() {
        let mut slab = InFlightSendSlab::new(4);
        let iov = [libc::iovec {
            iov_base: std::ptr::dangling_mut(),
            iov_len: 100,
        }];
        let guards = [const { None }; MAX_GUARDS];
        let (idx, _) = slab.allocate(0, 0, &iov, u16::MAX, guards, 0, 100).unwrap();
        for _ in 0..300 {
            slab.inc_pending_notifs(idx);
        }
        slab.mark_awaiting_notifications(idx);
        assert_eq!(slab.dec_pending_notifs(idx), 299);
        assert!(!slab.should_release(idx));
    }

    /// Regression test for Z1: when no notification is expected (result == 0),
    /// mark_awaiting with pending_notifs == 0 should make should_release return true.
    #[test]
    fn zero_notifs_mark_awaiting_releases_immediately() {
        let mut slab = InFlightSendSlab::new(4);
        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards: [Option<GuardBox>; MAX_GUARDS] = [const { None }; MAX_GUARDS];
        let (idx, _) = slab
            .allocate(0, 0, &iovecs, u16::MAX, guards, 0, 100)
            .unwrap();

        // Simulate result == 0: no inc_pending_notifs, just mark_awaiting.
        slab.mark_awaiting_notifications(idx);

        // should_release should be true (pending_notifs == 0 && awaiting == true).
        assert!(
            slab.should_release(idx),
            "slab entry should be releasable when no notifications are pending"
        );

        let _ = slab.release(idx);
        assert_eq!(slab.free_count(), 4);
    }

    /// Regression test: shutdown handler must not call inc_pending_notifs
    /// when result <= 0 (no ZC notification will arrive). Doing so permanently
    /// leaks the slab entry because pending_notifs never returns to 0.
    #[test]
    fn error_result_without_inc_notifs_releases_immediately() {
        let mut slab = InFlightSendSlab::new(4);
        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards: [Option<GuardBox>; MAX_GUARDS] = [const { None }; MAX_GUARDS];
        let (idx, _) = slab
            .allocate(0, 0, &iovecs, u16::MAX, guards, 0, 100)
            .unwrap();

        // Simulate error result (result < 0): do NOT call inc_pending_notifs.
        // This is what the shutdown handler should do for error CQEs.
        slab.mark_awaiting_notifications(idx);
        assert!(
            slab.should_release(idx),
            "slab entry should be releasable on error (no notification expected)"
        );
        let _ = slab.release(idx);
        assert_eq!(slab.free_count(), 4);
    }

    /// Demonstrates the bug: if inc_pending_notifs IS called on an error
    /// result, the slab entry is permanently leaked.
    #[test]
    fn inc_notifs_on_error_prevents_release() {
        let mut slab = InFlightSendSlab::new(4);
        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 100,
        }];
        let guards: [Option<GuardBox>; MAX_GUARDS] = [const { None }; MAX_GUARDS];
        let (idx, _) = slab
            .allocate(0, 0, &iovecs, u16::MAX, guards, 0, 100)
            .unwrap();

        // Bug scenario: incorrectly calling inc_pending_notifs on error result.
        slab.inc_pending_notifs(idx);
        slab.mark_awaiting_notifications(idx);

        // should_release returns false — pending_notifs == 1, no notification
        // will ever arrive to decrement it. This is the leak.
        assert!(
            !slab.should_release(idx),
            "slab entry should NOT be releasable with pending notifications"
        );

        // Clean up: manually decrement so we don't leak in the test.
        slab.dec_pending_notifs(idx);
        assert!(slab.should_release(idx));
        let _ = slab.release(idx);
    }

    /// One entry reused more often than a run holds sends: each release
    /// forgets the run, so the next allocation starts empty and no push
    /// overflows it.
    #[test]
    fn a_reused_entry_starts_with_an_empty_run() {
        let mut slab = InFlightSendSlab::new(1);
        let mut completions = crate::runtime::send_completion::SendCompletions::new();
        let data = [0u8; 4];
        let iov = [libc::iovec {
            iov_base: data.as_ptr() as *mut libc::c_void,
            iov_len: 4,
        }];
        for round in 0..(MAX_IOVECS as u32 + 4) {
            let id = completions.register(0, round);
            let (idx, _) = slab
                .allocate_coalesced(0, 0, &iov, &[0], 4, [(id, 4, 4)])
                .expect("slab room");
            if round % 2 == 0 {
                let mut taken = slab.take_sends(idx);
                assert_eq!(taken.next(), Some((id, 4)));
                assert_eq!(taken.next(), None);
            }
            let _ = slab.release(idx);
        }
    }

    #[test]
    fn exhaust_slab() {
        let mut slab = InFlightSendSlab::new(1);
        let iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 10,
        }];
        let guards: [Option<GuardBox>; MAX_GUARDS] = [const { None }; MAX_GUARDS];
        let _ = slab
            .allocate(0, 0, &iovecs, u16::MAX, guards, 0, 10)
            .unwrap();

        let guards2: [Option<GuardBox>; MAX_GUARDS] = [const { None }; MAX_GUARDS];
        assert!(
            slab.allocate(0, 0, &iovecs, u16::MAX, guards2, 0, 10)
                .is_none()
        );
    }
}
