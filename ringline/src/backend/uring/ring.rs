use std::collections::VecDeque;
use std::io;
use std::os::fd::RawFd;

use crate::backend::ProvidedBufRing;
use crate::buffer::fixed::FixedBufferRegistry;
use crate::completion::{OpTag, UserData};
use crate::config::Config;
use crate::error::Error;
use crate::memlock::KernelVersion;
use crate::nvme::{NVME_URING_CMD_IO, NvmeUringCmd};

use super::engine::{ActiveEngine, Engine};
use super::sqe::{self, Link, Op, Sqe};

/// How long pushes stay refused before the worker logs one line at `warn`,
/// on the io_uring driver and on the portable driver's `UringBackend`.
pub(crate) const PUSH_RETRY_REPORT_AFTER: std::time::Duration = std::time::Duration::from_secs(1);

/// The first kernel that releases a socket removed from the fixed-file table
/// once that socket's own requests have completed. Earlier kernels release
/// removed files in order, so any earlier request on a registered file or
/// buffer, on any connection, holds the socket open (#581).
const FIXED_FILES_RELEASED_PER_FILE_SINCE: KernelVersion = KernelVersion {
    major: 6,
    minor: 13,
};

/// Whether a ring setup error is ENOMEM from `io_uring_setup` or from
/// registering the provided buffer ring.
///
/// On a kernel that charges rings (`crate::memlock`) both are charged to
/// RLIMIT_MEMLOCK, and a dropped ring's charge is released asynchronously, so
/// tests that set up rings in quick succession can fail this way until earlier
/// rings are freed (#589). The errors carry only a message, built by
/// `describe_ring_setup_failure` and `provided_ring_failure`, so this reads the
/// errno name from it.
#[cfg(test)]
pub(crate) fn is_memlock_enomem(err: &Error) -> bool {
    match err {
        Error::RingSetup(msg) => {
            msg.starts_with("io_uring_setup(2): ") && msg.contains(" (ENOMEM)")
        }
        Error::BufferRegistration(msg) => {
            msg.starts_with("provided buffer ring ") && msg.contains(" (ENOMEM)")
        }
        _ => false,
    }
}

/// The value of the `SO_LINGER` set by [`CloseLead::Abort`]. A static, so it
/// outlives the operation.
static ABORT_LINGER: libc::linger = libc::linger {
    l_onoff: 1,
    l_linger: 0,
};

/// The address of the disconnect `abort` submits: an `IORING_OP_CONNECT`
/// to `AF_UNSPEC`, which on TCP resets the socket and purges its write queue.
/// A static, so it outlives the operation.
static DISCONNECT_ADDR: libc::sockaddr = libc::sockaddr {
    sa_family: libc::AF_UNSPEC as libc::sa_family_t,
    sa_data: [0; 14],
};

/// What is hard-linked ahead of a connection's `Close`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloseLead {
    /// The `Close` alone. Only tests use it, as the control that shows a
    /// request in flight holding the socket open.
    #[cfg(test)]
    Nothing,
    /// `shutdown(SHUT_RDWR)`, before Linux 6.13. Requests on any connection
    /// can hold the socket open after the `Close`; the shutdown queues the
    /// FIN regardless, and ends this connection's own requests. It runs on
    /// the bounded io-wq pool (#581, #586).
    Shutdown,
    /// Cancel every request on the connection's fixed file. Used for every
    /// close from Linux 6.13: from 6.13 only this connection's requests hold
    /// the socket open, so the `Close` sends the FIN once they have ended, or
    /// an RST if received data is unread. Also used at worker exit on every
    /// kernel (`Driver::run_shutdown`). The cancel runs inline (#586).
    CancelAll,
    /// `SO_LINGER {on, 0}`, so the `Close` sends an RST and discards the data
    /// queued on the socket, whose zero-copy notifications then land at once.
    /// Used at worker exit for a peer that is not reading (#607). If the
    /// setsockopt fails, the hard link still runs the `Close`.
    Abort,
}

/// The [`CloseLead`] for a connection close on `kernel`: [`Shutdown`] before
/// Linux 6.13 or on a kernel whose version is unknown, [`CancelAll`] from
/// 6.13.
///
/// [`Shutdown`]: CloseLead::Shutdown
/// [`CancelAll`]: CloseLead::CancelAll
pub(crate) fn close_lead_for(kernel: Option<KernelVersion>) -> CloseLead {
    if kernel.is_none_or(|k| k < FIXED_FILES_RELEASED_PER_FILE_SINCE) {
        CloseLead::Shutdown
    } else {
        CloseLead::CancelAll
    }
}

/// The driver's submission interface: builds an [`Sqe`] for each operation
/// and pushes it to the engine.
pub struct Ring {
    pub(crate) engine: ActiveEngine,
    /// Disk-I/O operations (fs, direct I/O, NVMe) the ring refused, and
    /// those submitted while earlier ones were queued, in submission order.
    /// [`push_disk_sqe`](Self::push_disk_sqe) queues them and
    /// [`retry_disk_pushes`](Self::retry_disk_pushes) pushes them again after
    /// each wait. Each one's memory is held by its command
    /// slab entry or its caller's buffer contract, as for a pushed one.
    disk_retries: VecDeque<Sqe>,
    /// The user_data of queued disk-I/O operations that a cancel removed
    /// before they were pushed. The event loop completes each with
    /// `-ECANCELED` ([`take_cancelled_disk`](Self::take_cancelled_disk)).
    disk_cancelled: Vec<u64>,
    /// Test-only: the last operation pushed through `push_sqe`, so a test
    /// can check which operation a handler submitted.
    #[cfg(test)]
    pub(crate) last_pushed: Option<Sqe>,
    /// Test-only: the registered file index of the last drain `send`, which
    /// `last_pushed` does not show.
    #[cfg(test)]
    pub(crate) last_drain_index: Option<u32>,
    /// Test-only: the target user_data of every `Op::Cancel` pushed, in
    /// order, so a test can check what a handler cancelled.
    #[cfg(test)]
    pub(crate) pushed_cancels: Vec<u64>,
    /// Test-only: every connection `Close` pushed, in order: its connection
    /// index, and whether `abort`'s disconnect leads its chain.
    #[cfg(test)]
    pub(crate) pushed_closes: Vec<(u32, bool)>,
    /// Test-only: the connection index of every lone disconnect pushed.
    #[cfg(test)]
    pub(crate) pushed_lone_disconnects: Vec<u32>,
    /// Test-only: the connection index of every `Close` pushed behind a
    /// `CloseDrain` receive (`submit_close_draining`), in order.
    #[cfg(test)]
    pub(crate) pushed_close_drains: Vec<u32>,
    /// Test-only: every successful `register_files_update`, in order: its
    /// offset and its descriptors, so a test can check that a slot's fixed
    /// file was cleared (`-1`).
    #[cfg(test)]
    pub(crate) files_updates: std::sync::Mutex<Vec<(u32, Vec<RawFd>)>>,
}

impl Ring {
    /// Set up the engine for `config`.
    pub fn setup(config: &Config) -> Result<Self, Error> {
        Ok(Ring {
            engine: ActiveEngine::setup(config)?,
            disk_retries: VecDeque::new(),
            disk_cancelled: Vec::new(),
            #[cfg(test)]
            last_pushed: None,
            #[cfg(test)]
            last_drain_index: None,
            #[cfg(test)]
            pushed_cancels: Vec::new(),
            #[cfg(test)]
            pushed_closes: Vec::new(),
            #[cfg(test)]
            files_updates: std::sync::Mutex::new(Vec::new()),
            #[cfg(test)]
            pushed_lone_disconnects: Vec::new(),
            #[cfg(test)]
            pushed_close_drains: Vec::new(),
        })
    }

    /// What goes ahead of a connection's `Close` on the running kernel. See
    /// [`close_lead_for`].
    pub(crate) fn close_lead(&self) -> CloseLead {
        self.engine.close_lead()
    }

    /// See [`Engine::register_buffers`].
    pub fn register_buffers(&self, registry: &FixedBufferRegistry) -> Result<(), Error> {
        self.engine.register_buffers(registry)
    }

    /// See [`Engine::register_buffers_update_one`].
    ///
    /// # Safety
    ///
    /// As [`Engine::register_buffers_update_one`].
    pub unsafe fn register_buffers_update_one(
        &self,
        slot: u16,
        iov: libc::iovec,
    ) -> io::Result<()> {
        unsafe { self.engine.register_buffers_update_one(slot, iov) }
    }

    /// See [`Engine::register_files_sparse`].
    pub fn register_files_sparse(&self, count: u32) -> Result<(), Error> {
        self.engine.register_files_sparse(count)
    }

    /// See [`Engine::register_files_update`].
    pub fn register_files_update(&self, offset: u32, fds: &[RawFd]) -> io::Result<()> {
        self.engine.register_files_update(offset, fds)?;
        #[cfg(test)]
        self.files_updates
            .lock()
            .unwrap()
            .push((offset, fds.to_vec()));
        Ok(())
    }

    /// See [`Engine::register_buf_ring`].
    pub fn register_buf_ring(&mut self, provided: &ProvidedBufRing) -> Result<(), Error> {
        self.engine.register_buf_ring(provided)
    }

    /// See [`Engine::unregister_buf_ring`].
    pub fn unregister_buf_ring(&self, bgid: u16) -> io::Result<()> {
        self.engine.unregister_buf_ring(bgid)
    }

    /// See [`Engine::submit_and_wait`].
    pub fn submit_and_wait(&self, min_complete: u32) -> io::Result<()> {
        self.engine.submit_and_wait(min_complete)
    }

    /// See [`Engine::submit_and_wait_timeout`].
    pub fn submit_and_wait_timeout(
        &self,
        min_complete: u32,
        timeout: std::time::Duration,
    ) -> io::Result<()> {
        self.engine.submit_and_wait_timeout(min_complete, timeout)
    }

    /// See [`Engine::submit_and_get_events`].
    pub fn submit_and_get_events(&self) -> io::Result<()> {
        self.engine.submit_and_get_events()
    }

    /// See [`Engine::flush`].
    pub fn flush(&self) -> io::Result<()> {
        self.engine.flush()
    }

    /// See [`Engine::completion_pending`].
    pub fn completion_pending(&self) -> bool {
        self.engine.completion_pending()
    }

    /// See [`Engine::reap`].
    pub(crate) fn reap(&mut self, out: &mut Vec<(u64, i32, u32)>) {
        self.engine.reap(out);
    }

    /// See [`Engine::force_push_failures`].
    #[cfg(test)]
    pub(crate) fn force_push_failures(&mut self, count: usize) {
        self.engine.force_push_failures(count);
    }

    /// See [`Engine::force_chain_push_failures`].
    #[cfg(test)]
    pub(crate) fn force_chain_push_failures(&mut self, count: usize) {
        self.engine.force_chain_push_failures(count);
    }

    /// See [`Engine::force_enter_eagain`].
    #[cfg(test)]
    pub(crate) fn force_enter_eagain(&mut self, count: usize) {
        self.engine.force_enter_eagain(count);
    }

    /// See [`Engine::submit_refused`].
    pub(crate) fn submit_refused(&self) -> bool {
        self.engine.submit_refused()
    }

    /// Post a completion with `user_data` and `result`, as if an operation
    /// had completed. See [`Engine::inject`].
    #[cfg(test)]
    pub(crate) fn submit_nop_inject(&mut self, user_data: u64, result: i32) -> io::Result<()> {
        self.engine.inject(user_data, result, false)
    }

    /// As [`submit_nop_inject`](Self::submit_nop_inject), linked to the next
    /// entry pushed.
    #[cfg(test)]
    pub(crate) fn submit_nop_inject_linked(
        &mut self,
        user_data: u64,
        result: i32,
    ) -> io::Result<()> {
        self.engine.inject(user_data, result, true)
    }

    /// The calling thread's io-wq limits; see
    /// `engine::uring::UringEngine::iowq_max_workers`.
    #[cfg(all(test, uring_engine))]
    pub(crate) fn iowq_max_workers(&self) -> io::Result<[u32; 2]> {
        self.engine.iowq_max_workers()
    }

    /// Submit a direct receive: a one-shot recv of `len` bytes into `ptr`,
    /// the spare capacity of a connection's accumulator buffer held by
    /// `Driver::direct_recvs[slot]` until the CQE. `poll_first` sets
    /// `IORING_RECVSEND_POLL_FIRST` (`Op::Recv`). `dontwait` sets
    /// `MSG_DONTWAIT`: the receive completes with `-EAGAIN` at once if the
    /// socket has nothing queued, instead of waiting for bytes.
    pub fn submit_recv_direct(
        &mut self,
        conn_index: u32,
        ptr: *mut u8,
        len: u32,
        slot: u32,
        poll_first: bool,
        dontwait: bool,
    ) -> io::Result<()> {
        let user_data = UserData::encode(OpTag::RecvDirect, conn_index, slot);
        let entry = Sqe::new(
            Op::Recv {
                fd: sqe::Fd::Fixed(conn_index),
                buf: ptr,
                len,
                flags: if dontwait { libc::MSG_DONTWAIT } else { 0 },
                poll_first,
            },
            user_data.raw(),
        );
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// Submit a direct connection's hangup poll: a one-shot `POLL_ADD` for
    /// `POLLRDHUP` on its fixed file. `POLLERR` and `POLLHUP` are always
    /// reported, so it completes on a peer FIN, a reset or a socket error.
    pub fn submit_hangup_poll(&mut self, conn_index: u32, generation: u32) -> io::Result<()> {
        let user_data = UserData::encode(OpTag::HangupPoll, conn_index, generation);
        let entry = Sqe::new(
            Op::PollAdd {
                fd: sqe::Fd::Fixed(conn_index),
                mask: libc::POLLRDHUP as u32,
                multi: false,
            },
            user_data.raw(),
        );
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// Submit a direct connection's hangup peek: a non-blocking one-byte
    /// `recv` with `MSG_PEEK` into `buf`, which says whether bytes are queued
    /// ahead of the FIN (a positive result) or not (0 or an error), and
    /// consumes nothing.
    pub fn submit_hangup_peek(
        &mut self,
        conn_index: u32,
        generation: u32,
        buf: *mut u8,
    ) -> io::Result<()> {
        let user_data = UserData::encode(OpTag::HangupPeek, conn_index, generation);
        let entry = Sqe::new(
            Op::Recv {
                fd: sqe::Fd::Fixed(conn_index),
                buf,
                len: 1,
                flags: libc::MSG_PEEK | libc::MSG_DONTWAIT,
                poll_first: false,
            },
            user_data.raw(),
        );
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// Arm a multishot accept on a listener this worker owns (merged accept
    /// mode).
    ///
    /// The `conn_index` field of the user_data carries the **listener index**,
    /// not a connection: no slot exists until a CQE arrives. One CQE per
    /// accepted connection; `IORING_CQE_F_MORE` means the arm is still live,
    /// and its absence means re-arm.
    ///
    /// The listener fd is a plain fd, not a fixed-file index — listeners live
    /// outside the connection table, whose fixed slots are indexed by
    /// `conn_index`.
    ///
    /// No `sockaddr` comes back with a multishot accept (the kernel has
    /// nowhere per-completion to put it), so the caller must `getpeername(2)`
    /// on the accepted fd to learn the peer.
    pub fn submit_accept_multi(&mut self, listener_index: u32, listen_fd: RawFd) -> io::Result<()> {
        let user_data = UserData::encode(OpTag::AcceptMulti, listener_index, 0);
        // The same flags `accept_nonblock` passes to `accept4` on the pool
        // path. Multishot accept defaults to zero, so without this the merged
        // path is the one place in the runtime that hands out an fd which
        // survives `exec` and blocks on a direct read (#460).
        let entry = Sqe::new(
            Op::AcceptMulti {
                fd: sqe::Fd::Raw(listen_fd),
                flags: libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            },
            user_data.raw(),
        );
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// Submit a copied send. The data must be in a SendCopyPool slot.
    /// The pool slot index is stored in the payload for release on CQE.
    pub fn submit_send_copied(
        &mut self,
        conn_index: u32,
        generation: u32,
        ptr: *const u8,
        len: u32,
        pool_slot: u16,
    ) -> io::Result<()> {
        let user_data = UserData::encode(
            OpTag::Send,
            conn_index,
            UserData::send_payload(pool_slot, generation),
        );
        let entry = Sqe::new(
            Op::Send {
                fd: sqe::Fd::Fixed(conn_index),
                buf: ptr,
                len,
                flags: crate::completion::STREAM_SEND_FLAGS,
            },
            user_data.raw(),
        );
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// Submit a plain `sendmsg` of slab entry `slab_idx`, tagged `SendMsgZc`
    /// like the zero-copy form, for an entry marked `plain_msg` (#829).
    pub fn submit_send_msg(
        &mut self,
        conn_index: u32,
        msg: *const libc::msghdr,
        slab_idx: u16,
    ) -> io::Result<()> {
        let user_data = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
        let entry = Sqe::send_msg(conn_index, msg, user_data.raw());
        unsafe { self.push_sqe(&entry) }
    }

    /// Submit a SendMsgZc operation.
    /// The slab index is stored in the payload for lookup on CQE.
    pub fn submit_send_msg_zc(
        &mut self,
        conn_index: u32,
        msg: *const libc::msghdr,
        slab_idx: u16,
    ) -> io::Result<()> {
        let user_data = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
        let entry = Sqe::new(
            Op::SendMsgZc {
                flags: crate::completion::STREAM_SEND_FLAGS as u32,
                fd: sqe::Fd::Fixed(conn_index),
                msg,
            },
            user_data.raw(),
        );
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// Submit a SendMsgZc operation whose iovecs all lie inside registered
    /// buffer `buf_index` (`IORING_RECVSEND_FIXED_BUF`, Linux 6.15), tagged
    /// as [`submit_send_msg_zc`](Self::submit_send_msg_zc) is, so its
    /// completion is handled the same way.
    pub fn submit_send_msg_zc_fixed(
        &mut self,
        conn_index: u32,
        msg: *const libc::msghdr,
        buf_index: u16,
        slab_idx: u16,
    ) -> io::Result<()> {
        let user_data = UserData::encode(OpTag::SendMsgZc, conn_index, slab_idx as u32);
        let entry = Sqe::send_msg_zc_fixed(conn_index, msg, buf_index, user_data.raw());
        unsafe { self.push_sqe(&entry) }
    }

    /// Submit a coalesced copy send (plaintext or TLS ciphertext): one plain
    /// (non-ZC) `sendmsg` whose
    /// iovecs gather several queued sends. The slab index is in the payload.
    pub fn submit_send_msg_coalesced(
        &mut self,
        conn_index: u32,
        msg: *const libc::msghdr,
        slab_idx: u16,
    ) -> io::Result<()> {
        let user_data = UserData::encode(OpTag::SendMsgCoalesced, conn_index, slab_idx as u32);
        let entry = Sqe::new(
            Op::SendMsg {
                fd: sqe::Fd::Fixed(conn_index),
                msg,
                flags: crate::completion::STREAM_SEND_FLAGS as u32,
            },
            user_data.raw(),
        );
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// Submit a plain `send` of `len` bytes at `ptr` on a registered file, for
    /// a zero-copy entry that took `-ENOMEM` (#642). It carries `MSG_DONTWAIT`
    /// and pins no memory. `user_data` names the operation whose completion
    /// handler takes the result as a partial write.
    ///
    /// # Safety
    /// The `len` bytes at `ptr` must stay valid until the CQE arrives.
    pub unsafe fn submit_drain_send_fixed(
        &mut self,
        index: u32,
        ptr: *const u8,
        len: u32,
        user_data: UserData,
    ) -> io::Result<()> {
        let entry = Sqe::new(
            Op::Send {
                fd: sqe::Fd::Fixed(index),
                buf: ptr,
                len,
                flags: crate::completion::STREAM_SEND_FLAGS,
            },
            user_data.raw(),
        );
        #[cfg(test)]
        {
            self.last_drain_index = Some(index);
        }
        unsafe { self.push_sqe(&entry) }
    }

    /// Submit a TLS-internal send (handshake, alert, or a ciphertext chunk
    /// of an application send before its last). Uses OpTag::TlsSend: no
    /// send id is attached to such a slot, and `handle_send` completes it as
    /// it does a plain copy send.
    pub fn submit_tls_send(
        &mut self,
        conn_index: u32,
        generation: u32,
        ptr: *const u8,
        len: u32,
        pool_slot: u16,
    ) -> io::Result<()> {
        let user_data = UserData::encode(
            OpTag::TlsSend,
            conn_index,
            UserData::send_payload(pool_slot, generation),
        );
        let entry = Sqe::new(
            Op::Send {
                fd: sqe::Fd::Fixed(conn_index),
                buf: ptr,
                len,
                flags: crate::completion::STREAM_SEND_FLAGS,
            },
            user_data.raw(),
        );
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// Submit an eventfd read (8 bytes).
    pub fn submit_eventfd_read(&mut self, eventfd: RawFd, buf: *mut u8) -> io::Result<()> {
        let user_data = UserData::encode(OpTag::EventFdRead, 0, 0);
        let entry = Sqe::new(
            Op::Read {
                fd: sqe::Fd::Raw(eventfd),
                buf,
                len: 8,
                offset: 0,
            },
            user_data.raw(),
        );
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// Submit the `Close` of a connection's fixed (direct) descriptor,
    /// hard-linked behind `lead` unless it is `Nothing`. The payload carries
    /// the connection's generation, which `handle_close` checks against the
    /// slot's.
    pub fn submit_close(
        &mut self,
        conn_index: u32,
        generation: u32,
        lead: CloseLead,
    ) -> io::Result<()> {
        let close = Self::close_sqe(conn_index, generation);
        // A socket removed from the fixed-file table stays open until the
        // requests holding it complete: before Linux 6.13, earlier requests
        // on any registered file or buffer; from 6.13, this connection's own
        // requests. See `CloseLead`. The lead is hard-linked, so the Close
        // runs after it even when it fails. `Engine::push_pair` pushes both
        // together, so a submit cannot separate them. Config validation
        // guarantees an SQ of at least four entries.
        match self.close_lead_sqe(conn_index, lead) {
            None => unsafe { self.push_sqe(&close) }?,
            Some(first) => unsafe { self.engine.push_pair(&first, &close) }?,
        }
        #[cfg(test)]
        self.pushed_closes.push((conn_index, false));
        Ok(())
    }

    /// Submit the `Close` of a TLS connection whose read half is open:
    /// `lead`, a non-blocking `recv` of at most `len` bytes into `buf`
    /// (`OpTag::CloseDrain`), and the `Close`, hard-linked so each runs
    /// whatever the one before it returned, and pushed together through
    /// `Engine::push_chain`. The `recv` takes what the peer left queued
    /// (records, a close_notify), so the close finds no unread data and
    /// Linux sends a FIN, not an RST. The `recv` carries `MSG_DONTWAIT` and
    /// with nothing queued it completes at once rather than waiting: in the
    /// io_uring runs of the TLS integration tests, a server close with
    /// nothing queued reaches a client that waits for the FIN without
    /// sending, and the tests do not hang. The
    /// completion's result is not checked (`OpTag::CloseDrain` is ignored),
    /// so which error it returns was not measured. Before Linux 6.13 the lead is `shutdown(SHUT_RDWR)`, so the
    /// `recv` runs after it. On 6.12 this test in `tests/tls_unread.rs`
    /// passes with this chain and fails without the `recv`, so there the
    /// `recv` still takes the queued bytes:
    /// `unread_records_then_a_reply_and_a_return_end_in_a_fin`.
    ///
    /// # Safety
    /// `buf..buf + len` stays valid until the `recv` completes. Nothing may
    /// read it: concurrent drains write the same buffer.
    pub unsafe fn submit_close_draining(
        &mut self,
        conn_index: u32,
        generation: u32,
        lead: CloseLead,
        buf: *mut u8,
        len: u32,
    ) -> io::Result<()> {
        let recv = Sqe::new(
            Op::Recv {
                fd: sqe::Fd::Fixed(conn_index),
                buf,
                len,
                flags: libc::MSG_DONTWAIT,
                poll_first: false,
            },
            UserData::encode(OpTag::CloseDrain, conn_index, generation).raw(),
        )
        .link(Link::Hard);
        let close = Self::close_sqe(conn_index, generation);
        match self.close_lead_sqe(conn_index, lead) {
            None => unsafe { self.engine.push_pair(&recv, &close) }?,
            Some(lead) => unsafe { self.engine.push_chain(&[lead, recv, close]) }?,
        }
        #[cfg(test)]
        {
            self.pushed_closes.push((conn_index, false));
            self.pushed_close_drains.push(conn_index);
        }
        Ok(())
    }

    /// Submit `abort`'s `Close` of a TCP connection: the disconnect
    /// ([`disconnect_sqe`](Self::disconnect_sqe)), `lead` and the `Close`,
    /// hard-linked so each runs whatever the one before it returned, and
    /// pushed together through `Engine::push_chain`, which refuses a chain
    /// longer than the SQ. Config validation guarantees an SQ of at least
    /// four entries.
    pub fn submit_abort_close(
        &mut self,
        conn_index: u32,
        generation: u32,
        lead: CloseLead,
    ) -> io::Result<()> {
        let disconnect = Self::disconnect_sqe(conn_index, generation).link(Link::Hard);
        let close = Self::close_sqe(conn_index, generation);
        match self.close_lead_sqe(conn_index, lead) {
            None => unsafe { self.engine.push_pair(&disconnect, &close) }?,
            Some(lead) => unsafe { self.engine.push_chain(&[disconnect, lead, close]) }?,
        }
        #[cfg(test)]
        self.pushed_closes.push((conn_index, true));
        Ok(())
    }

    /// Submit `abort`'s disconnect on its own, for a connection whose
    /// `Close` waits for a `Shutdown` still in flight.
    pub fn submit_disconnect(&mut self, conn_index: u32, generation: u32) -> io::Result<()> {
        let disconnect = Self::disconnect_sqe(conn_index, generation);
        unsafe { self.push_sqe(&disconnect) }?;
        #[cfg(test)]
        self.pushed_lone_disconnects.push(conn_index);
        Ok(())
    }

    /// The `IORING_OP_CONNECT` to `AF_UNSPEC` on a connection's fixed file.
    /// On TCP, with the peer not reading, the probe measured the zero-copy
    /// notification landing at once on 6.8, 6.12 and 7.2, and the peer
    /// reading `ECONNRESET` (docs/journal/2026-11-abort-close.md); that the
    /// unsent data is dropped is inferred, not measured. Its completion
    /// (`OpTag::Disconnect`, payload the generation) is ignored, except that
    /// a lone one releases the hold on the `Close`.
    fn disconnect_sqe(conn_index: u32, generation: u32) -> Sqe {
        Sqe::new(
            Op::Connect {
                fd: sqe::Fd::Fixed(conn_index),
                addr: &raw const DISCONNECT_ADDR,
                addrlen: std::mem::size_of::<libc::sockaddr>() as libc::socklen_t,
            },
            UserData::encode(OpTag::Disconnect, conn_index, generation).raw(),
        )
    }

    /// The `Close` of a connection's fixed descriptor.
    fn close_sqe(conn_index: u32, generation: u32) -> Sqe {
        Sqe::new(
            Op::Close {
                fd: sqe::Fd::Fixed(conn_index),
            },
            UserData::encode(OpTag::Close, conn_index, generation).raw(),
        )
    }

    /// The SQE of `lead`, hard-linked to the next, or `None` for `Nothing`.
    fn close_lead_sqe(&self, conn_index: u32, lead: CloseLead) -> Option<Sqe> {
        let first = match lead {
            #[cfg(test)]
            CloseLead::Nothing => return None,
            CloseLead::Shutdown => Sqe::new(
                Op::Shutdown {
                    fd: sqe::Fd::Fixed(conn_index),
                    how: libc::SHUT_RDWR,
                },
                UserData::encode(OpTag::CloseShutdown, conn_index, 0).raw(),
            ),
            CloseLead::CancelAll => self.cancel_fd_all(conn_index),
            CloseLead::Abort => Sqe::new(
                Op::SetSockOpt {
                    fd: sqe::Fd::Fixed(conn_index),
                    level: libc::SOL_SOCKET as u32,
                    optname: libc::SO_LINGER as u32,
                    optval: (&raw const ABORT_LINGER).cast(),
                    optlen: std::mem::size_of::<libc::linger>() as u32,
                },
                UserData::encode(OpTag::CloseShutdown, conn_index, 0).raw(),
            ),
        };
        Some(first.link(Link::Hard))
    }

    /// Cancel every request on the connection, without closing it.
    pub fn submit_cancel_all(&mut self, conn_index: u32) -> io::Result<()> {
        let cancel = self.cancel_fd_all(conn_index);
        unsafe { self.push_sqe(&cancel) }
    }

    fn cancel_fd_all(&self, conn_index: u32) -> Sqe {
        Sqe::new(
            Op::CancelFdAll {
                fd: sqe::Fd::Fixed(conn_index),
            },
            UserData::encode(OpTag::CloseCancel, conn_index, 0).raw(),
        )
    }

    /// Submit an async connect for a direct file descriptor. The payload
    /// carries the connection's generation, which `handle_connect` checks
    /// against the slot's, and the cancel from `check_connect_deadlines` names.
    pub fn submit_connect(
        &mut self,
        conn_index: u32,
        generation: u32,
        addr: *const libc::sockaddr,
        addrlen: libc::socklen_t,
    ) -> io::Result<()> {
        let user_data = UserData::encode(OpTag::Connect, conn_index, generation);
        let entry = Sqe::new(
            Op::Connect {
                fd: sqe::Fd::Fixed(conn_index),
                addr,
                addrlen,
            },
            user_data.raw(),
        );
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// A real fd for the connection's socket, for a `SockOptFuture`
    /// (`send_buffer_size`, `set_max_pacing_rate`). The completion closes it.
    pub fn submit_sockopt_install(&mut self, conn_index: u32, generation: u32) -> io::Result<()> {
        let ud = UserData::encode(OpTag::SockOptInstall, conn_index, generation);
        let entry = Sqe::new(Op::FixedFdInstall { index: conn_index }, ud.raw());
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// Submit an async cancel targeting a specific user_data value.
    pub fn submit_async_cancel(
        &mut self,
        target_user_data: u64,
        conn_index: u32,
    ) -> io::Result<()> {
        // A disk-I/O operation still queued has nothing in the kernel to
        // cancel: drop it from the queue and record it in `disk_cancelled`,
        // which the event loop completes with `-ECANCELED`.
        if let Some(pos) = self
            .disk_retries
            .iter()
            .position(|sqe| sqe.user_data == target_user_data)
        {
            self.disk_retries.remove(pos);
            self.disk_cancelled.push(target_user_data);
            return Ok(());
        }
        let ud = UserData::encode(OpTag::Cancel, conn_index, 0);
        let entry = Sqe::new(
            Op::Cancel {
                target: target_user_data,
            },
            ud.raw(),
        );
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// Submit a shutdown(SHUT_WR) for a connection.
    pub fn submit_shutdown(&mut self, conn_index: u32, generation: u32) -> io::Result<()> {
        // The generation rides in the payload so the completion can reject a
        // CQE that outlived its connection slot (domain invariant 3). It used
        // to be a bare 0, and the completion was `{}`.
        let user_data = UserData::encode(OpTag::Shutdown, conn_index, generation);
        let entry = Sqe::new(
            Op::Shutdown {
                fd: sqe::Fd::Fixed(conn_index),
                how: libc::SHUT_WR,
            },
            user_data.raw(),
        );
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// Submit a multishot recvmsg for a UDP socket backed by a provided buffer ring.
    ///
    /// `msghdr` is used as a *template* by the kernel to decide how to lay out
    /// each datagram inside the ring buffer it picks (name / control / payload
    /// regions). It must remain valid for as long as the multishot is armed.
    /// Use [`crate::backend::uring::abi::RecvMsgOut::parse`] on the provided
    /// buffer each completion selects to extract the datagram.
    pub fn submit_recvmsg_multishot(
        &mut self,
        fd_index: u32,
        msghdr: *const libc::msghdr,
        bgid: u16,
        user_data: UserData,
    ) -> io::Result<()> {
        let entry = Sqe::new(
            Op::RecvMsgMulti {
                fd: sqe::Fd::Fixed(fd_index),
                msg: msghdr,
                buf_group: bgid,
            },
            user_data.raw(),
        );
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// Submit a sendmsg (copying) for a UDP socket with destination address.
    pub fn submit_sendmsg(
        &mut self,
        fd_index: u32,
        msghdr: *const libc::msghdr,
        user_data: UserData,
    ) -> io::Result<()> {
        let entry = Sqe::new(
            Op::SendMsg {
                fd: sqe::Fd::Fixed(fd_index),
                msg: msghdr,
                flags: 0,
            },
            user_data.raw(),
        );
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// Submit a single-shot Send for a connected UDP socket. The data lives
    /// in a `send_copy_pool` slot; the slot index is in the payload of
    /// `user_data` so the CQE handler can release it.
    pub fn submit_send_udp(
        &mut self,
        fd_index: u32,
        ptr: *const u8,
        len: u32,
        user_data: UserData,
    ) -> io::Result<()> {
        let entry = Sqe::new(
            Op::Send {
                fd: sqe::Fd::Fixed(fd_index),
                buf: ptr,
                len,
                flags: 0,
            },
            user_data.raw(),
        );
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// Submit a PollAdd for a raw file descriptor (e.g., pidfd for process exit).
    pub fn submit_poll_add(&mut self, fd: RawFd, mask: u32, ud: u64) -> io::Result<()> {
        let entry = Sqe::new(
            Op::PollAdd {
                fd: sqe::Fd::Raw(fd),
                mask,
                multi: false,
            },
            ud,
        );
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// Submit a `POLL_ADD` for `POLLOUT` on a connection whose send waits for
    /// room. `multi` keeps it armed, as `AsyncEventLoop::wait_for_room`
    /// describes.
    pub fn submit_send_pollout(
        &mut self,
        conn_index: u32,
        generation: u32,
        multi: bool,
    ) -> io::Result<()> {
        let user_data = UserData::encode(OpTag::SendPollOut, conn_index, generation);
        let entry = Sqe::new(
            Op::PollAdd {
                fd: sqe::Fd::Fixed(conn_index),
                mask: libc::POLLOUT as u32,
                multi,
            },
            user_data.raw(),
        );
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// Submit the one-shot `POLL_ADD` for `POLLOUT` that a
    /// `SendHalf::writable` future arms while the connection's
    /// [`submit_send_pollout`](Self::submit_send_pollout) poll is multishot
    /// (`OpTag::SendPollProbe`).
    pub fn submit_send_probe(&mut self, conn_index: u32, generation: u32) -> io::Result<()> {
        let user_data = UserData::encode(OpTag::SendPollProbe, conn_index, generation);
        let entry = Sqe::new(
            Op::PollAdd {
                fd: sqe::Fd::Fixed(conn_index),
                mask: libc::POLLOUT as u32,
                multi: false,
            },
            user_data.raw(),
        );
        unsafe {
            self.push_sqe(&entry)?;
        }
        Ok(())
    }

    /// Cancel the [`submit_send_probe`](Self::submit_send_probe) of
    /// `conn_index`, if it is still in the kernel.
    pub fn submit_cancel_send_probe(&mut self, conn_index: u32, generation: u32) -> io::Result<()> {
        let target = UserData::encode(OpTag::SendPollProbe, conn_index, generation);
        let ud = UserData::encode(OpTag::Cancel, conn_index, 0);
        let entry = Sqe::new(
            Op::Cancel {
                target: target.raw(),
            },
            ud.raw(),
        );
        unsafe { self.push_sqe(&entry) }
    }

    /// Cancel the armed [`submit_send_pollout`](Self::submit_send_pollout) of
    /// `conn_index`. A multishot poll holds the socket open past its `Close`.
    pub fn submit_cancel_send_pollout(
        &mut self,
        conn_index: u32,
        generation: u32,
    ) -> io::Result<()> {
        let target = UserData::encode(OpTag::SendPollOut, conn_index, generation);
        let ud = UserData::encode(OpTag::Cancel, conn_index, 0);
        let entry = Sqe::new(
            Op::Cancel {
                target: target.raw(),
            },
            ud.raw(),
        );
        unsafe { self.push_sqe(&entry) }
    }

    /// Push an operation to the submission queue.
    ///
    /// # Safety
    /// The operation's pointers must stay valid until its completion
    /// arrives, and for `SendMsgZc` until its notification.
    pub(crate) unsafe fn push_sqe(&mut self, sqe: &Sqe) -> io::Result<()> {
        unsafe {
            self.engine.push(sqe)?;
        }
        #[cfg(test)]
        {
            self.last_pushed = Some(*sqe);
            if let Op::Cancel { target } = sqe.op {
                self.pushed_cancels.push(target);
            }
        }
        Ok(())
    }

    /// Close fixed-file slot `fd_index` with `IORING_OP_CLOSE`: an fs file's
    /// or NVMe device's, which the caller keeps allocated in its table until
    /// the completion (tag `FileClose`), so no open installs into the slot
    /// before the close has run. Queued like a disk-I/O operation when the
    /// ring refuses it (`push_disk_sqe`).
    pub(crate) fn submit_fixed_close(&mut self, fd_index: u32, user_data: UserData) {
        let entry = Sqe::new(
            Op::Close {
                fd: sqe::Fd::Fixed(fd_index),
            },
            user_data.raw(),
        );
        // Safety: a close references no memory.
        unsafe { self.push_disk_sqe(&entry) };
    }

    /// Push a disk-I/O operation, or queue it if the ring refuses it: a full
    /// SQ whose inline submit fails, with any errno (for example `EINTR`,
    /// `EBUSY` or `EAGAIN`), delays the operation instead of failing it, with
    /// no cap on the attempts. While earlier operations are queued
    /// this one queues behind them. The event loop pushes the queue again
    /// after each wait (`retry_disk_pushes`), under the push-retry backoff
    /// (`Driver::push_retries_pending`).
    ///
    /// # Safety
    /// As [`push_sqe`](Self::push_sqe): the operation's memory must stay
    /// valid until its completion, which for a queued operation is later.
    unsafe fn push_disk_sqe(&mut self, sqe: &Sqe) {
        if !self.disk_retries.is_empty() || unsafe { self.push_sqe(sqe) }.is_err() {
            self.disk_retries.push_back(*sqe);
        }
    }

    /// Push the queued disk-I/O operations in order, stopping at the first
    /// the ring refuses again.
    pub(crate) fn retry_disk_pushes(&mut self) {
        while let Some(&sqe) = self.disk_retries.front() {
            // Safety: `push_disk_sqe`'s caller keeps the memory valid until
            // the completion.
            if unsafe { self.push_sqe(&sqe) }.is_err() {
                return;
            }
            self.disk_retries.pop_front();
        }
    }

    /// The number of disk-I/O operations queued for a retry.
    pub(crate) fn disk_retries_pending(&self) -> usize {
        self.disk_retries.len()
    }

    /// Take the user_data of the queued disk-I/O operations cancelled before
    /// their push, for the event loop to complete with `-ECANCELED`.
    pub(crate) fn take_cancelled_disk(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.disk_cancelled)
    }

    /// Submit an NVMe passthrough command via `IORING_OP_URING_CMD`, with
    /// `IORING_URING_CMD_FIXED` when the command's data is in registered
    /// buffer `buf_index`.
    ///
    /// The `fd_index` must be a fixed file table index pointing to an opened
    /// NVMe-generic character device (`/dev/ng<X>n<Y>`).
    ///
    /// # Safety
    /// The buffer referenced by `cmd.addr` / `cmd.data_len` must remain valid
    /// until the CQE arrives.
    pub unsafe fn submit_nvme_cmd(
        &mut self,
        fd_index: u32,
        cmd: &NvmeUringCmd,
        buf_index: Option<u16>,
        user_data: UserData,
    ) -> io::Result<()> {
        let cmd_bytes = cmd.to_bytes();
        let entry = Sqe::new(
            Op::UringCmd80 {
                fd: sqe::Fd::Fixed(fd_index),
                cmd_op: NVME_URING_CMD_IO,
                cmd: cmd_bytes,
                buf_index,
            },
            user_data.raw(),
        );
        unsafe { self.push_disk_sqe(&entry) };
        Ok(())
    }

    /// Submit a file read via `IORING_OP_READ`, or `IORING_OP_READ_FIXED`
    /// into registered buffer `buf_index`.
    ///
    /// The `fd_index` must be a fixed file table index pointing to an opened
    /// file.
    ///
    /// # Safety
    /// The buffer at `buf` with length `len` must remain valid and properly
    /// aligned until the CQE arrives. For `O_DIRECT`, the buffer address,
    /// length, and file offset must all be aligned to the logical block size.
    pub unsafe fn submit_direct_read(
        &mut self,
        fd_index: u32,
        buf: *mut u8,
        len: u32,
        offset: u64,
        buf_index: Option<u16>,
        user_data: UserData,
    ) -> io::Result<()> {
        let fd = sqe::Fd::Fixed(fd_index);
        let op = match buf_index {
            None => Op::Read {
                fd,
                buf,
                len,
                offset,
            },
            Some(buf_index) => Op::ReadFixed {
                fd,
                buf,
                len,
                offset,
                buf_index,
            },
        };
        let entry = Sqe::new(op, user_data.raw());
        unsafe { self.push_disk_sqe(&entry) };
        Ok(())
    }

    /// Submit a file write via `IORING_OP_WRITE`, or `IORING_OP_WRITE_FIXED`
    /// from registered buffer `buf_index`.
    ///
    /// The `fd_index` must be a fixed file table index pointing to an opened
    /// file.
    ///
    /// # Safety
    /// The buffer at `buf` with length `len` must remain valid and properly
    /// aligned until the CQE arrives. For `O_DIRECT`, the buffer address,
    /// length, and file offset must all be aligned to the logical block size.
    pub unsafe fn submit_direct_write(
        &mut self,
        fd_index: u32,
        buf: *const u8,
        len: u32,
        offset: u64,
        buf_index: Option<u16>,
        user_data: UserData,
    ) -> io::Result<()> {
        let fd = sqe::Fd::Fixed(fd_index);
        let op = match buf_index {
            None => Op::Write {
                fd,
                buf,
                len,
                offset,
            },
            Some(buf_index) => Op::WriteFixed {
                fd,
                buf,
                len,
                offset,
                buf_index,
            },
        };
        let entry = Sqe::new(op, user_data.raw());
        unsafe { self.push_disk_sqe(&entry) };
        Ok(())
    }

    /// Submit an fsync via `IORING_OP_FSYNC`.
    ///
    /// The `fd_index` must be a fixed file table index pointing to an opened file.
    pub fn submit_direct_fsync(&mut self, fd_index: u32, user_data: UserData) -> io::Result<()> {
        let entry = Sqe::new(
            Op::Fsync {
                fd: sqe::Fd::Fixed(fd_index),
            },
            user_data.raw(),
        );
        unsafe { self.push_disk_sqe(&entry) };
        Ok(())
    }

    // ── Filesystem I/O submission methods ──────────────────────────────

    /// Submit an openat via io_uring. The fd is installed directly into the
    /// fixed file table at `fd_index`.
    ///
    /// # Safety
    /// `pathname` must point to a valid null-terminated C string that remains
    /// valid until the CQE arrives.
    pub unsafe fn submit_openat(
        &mut self,
        fd_index: u32,
        pathname: *const libc::c_char,
        flags: i32,
        mode: u32,
        ud: u64,
    ) -> io::Result<()> {
        // `Sqe::encode` builds the destination slot again and relies on
        // this check.
        if fd_index > sqe::MAX_FILE_INDEX {
            return Err(io::Error::other("invalid fd_index for openat"));
        }
        let entry = Sqe::new(
            Op::OpenAt {
                path: pathname,
                flags,
                mode,
                file_index: fd_index,
            },
            ud,
        );
        unsafe { self.push_disk_sqe(&entry) };
        Ok(())
    }

    /// Submit a statx via io_uring. With `nofollow`, a final symbolic link in
    /// `pathname` is not followed.
    ///
    /// # Safety
    /// `pathname` must point to a valid null-terminated C string and `statxbuf`
    /// must point to valid memory, both remaining valid until the CQE arrives.
    pub unsafe fn submit_statx(
        &mut self,
        pathname: *const libc::c_char,
        statxbuf: *mut libc::statx,
        nofollow: bool,
        ud: u64,
    ) -> io::Result<()> {
        // STATX_BASIC_STATS = 0x7ff
        let entry = Sqe::new(
            Op::Statx {
                path: pathname,
                buf: statxbuf,
                nofollow,
            },
            ud,
        );
        unsafe { self.push_disk_sqe(&entry) };
        Ok(())
    }

    /// Submit a renameat via io_uring.
    ///
    /// # Safety
    /// `oldpath` and `newpath` must point to valid null-terminated C strings
    /// that remain valid until the CQE arrives.
    pub unsafe fn submit_renameat(
        &mut self,
        oldpath: *const libc::c_char,
        newpath: *const libc::c_char,
        ud: u64,
    ) -> io::Result<()> {
        let entry = Sqe::new(
            Op::RenameAt {
                old: oldpath,
                new: newpath,
            },
            ud,
        );
        unsafe { self.push_disk_sqe(&entry) };
        Ok(())
    }

    /// Submit an unlinkat via io_uring.
    ///
    /// # Safety
    /// `pathname` must point to a valid null-terminated C string that remains
    /// valid until the CQE arrives.
    pub unsafe fn submit_unlinkat(
        &mut self,
        pathname: *const libc::c_char,
        flags: i32,
        ud: u64,
    ) -> io::Result<()> {
        let entry = Sqe::new(
            Op::UnlinkAt {
                path: pathname,
                flags,
            },
            ud,
        );
        unsafe { self.push_disk_sqe(&entry) };
        Ok(())
    }

    /// Submit a mkdirat via io_uring.
    ///
    /// # Safety
    /// `pathname` must point to a valid null-terminated C string that remains
    /// valid until the CQE arrives.
    pub unsafe fn submit_mkdirat(
        &mut self,
        pathname: *const libc::c_char,
        mode: u32,
        ud: u64,
    ) -> io::Result<()> {
        let entry = Sqe::new(
            Op::MkDirAt {
                path: pathname,
                mode,
            },
            ud,
        );
        unsafe { self.push_disk_sqe(&entry) };
        Ok(())
    }
}

#[cfg(all(test, uring_engine))]
mod tests {
    use super::*;
    use crate::backend::uring::engine::uring::{
        IORING_REGISTER_PBUF_RING, IORING_UNREGISTER_PBUF_RING, PBUF_RESV_INVERTED_ON,
        pbuf_ring_register, provided_ring_failure, retry_with_resv_set,
    };
    use crate::config::ConfigBuilder;
    use crate::memlock::KernelVersion;

    fn ring_with(cap: Option<u32>) -> Ring {
        let mut builder = ConfigBuilder::new().workers(1).sq_entries(256);
        if let Some(cap) = cap {
            builder = builder.iowq_max_workers(cap);
        }
        let config = builder.build().expect("valid config");
        // Up to 50 retries, about 12.7 s with the ones setup makes itself, for
        // earlier rings' memlock charge to be released (#589).
        for _ in 0..50 {
            match Ring::setup(&config) {
                Err(e) if is_memlock_enomem(&e) => {
                    std::thread::sleep(std::time::Duration::from_millis(100))
                }
                result => return result.expect("ring"),
            }
        }
        Ring::setup(&config).expect("ring")
    }

    /// The Connect SQE's user_data carries the connection's generation.
    #[test]
    fn submit_connect_carries_the_generation() {
        let mut ring = ring_with(None);
        let addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        ring.submit_connect(
            3,
            7,
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
        .expect("push");
        let pushed = ring.last_pushed.expect("an SQE was pushed").user_data;
        assert_eq!(pushed, UserData::encode(OpTag::Connect, 3, 7).raw());
    }

    fn online_cpus() -> u32 {
        // SAFETY: sysconf has no preconditions.
        unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) as u32 }
    }

    /// The `resv[0]` retry (#626) runs only for `EINVAL` on 6.8.
    #[test]
    fn resv_retry_only_for_einval_on_6_8() {
        let k = |major, minor| Some(KernelVersion { major, minor });
        let einval = io::Error::from_raw_os_error(libc::EINVAL);
        let enomem = io::Error::from_raw_os_error(libc::ENOMEM);
        assert!(retry_with_resv_set(&einval, k(6, 8)));
        assert!(!retry_with_resv_set(&enomem, k(6, 8)));
        for kernel in [k(6, 1), k(6, 7), k(6, 9), k(6, 12), k(7, 1), None] {
            assert!(!retry_with_resv_set(&einval, kernel), "{kernel:?}");
        }
    }

    /// Two provided buffer rings register and unregister on the running
    /// kernel. On a kernel other than 6.8 the standard form is used
    /// throughout.
    #[test]
    fn provided_rings_register_and_unregister() {
        // Declared before the ring, so they are unmapped after it drops.
        let a = ProvidedBufRing::new(5, 8, 4096).expect("ring a");
        let b = ProvidedBufRing::new(6, 8, 4096).expect("ring b");
        let mut ring = ring_with(None);
        ring.register_buf_ring(&a).expect("register ring a");
        ring.register_buf_ring(&b).expect("register ring b");
        if KernelVersion::current() != Some(PBUF_RESV_INVERTED_ON) {
            assert!(!ring.engine.pbuf_resv_set());
        }
        ring.unregister_buf_ring(5).expect("unregister ring a");
        ring.unregister_buf_ring(6).expect("unregister ring b");
        // Unregistered, so the group can be registered again.
        ring.register_buf_ring(&a).expect("register ring a again");
        ring.unregister_buf_ring(5)
            .expect("unregister ring a again");
    }

    /// The raw `io_uring_register` call behind the `resv[0]` retry (#626)
    /// registers, unregisters and re-registers a ring, in whichever form the
    /// running kernel accepts: zeroed reserved words, or on a 6.8 kernel that
    /// refuses those, `resv[0]` set. Where zeroed words are accepted, a
    /// registration with `resv[0]` set is refused. A correct kernel refuses a
    /// nonzero word in any slot, so this cannot tell which slot `resv0` is
    /// written to; the size assertion on `BufReg` and its field order cover
    /// that. Unregistration is checked in the same form as registration,
    /// which is stricter than `unregister_buf_ring`'s fallback; Ubuntu
    /// 6.8.0-142 accepts `resv[0]` set for both.
    #[test]
    fn raw_pbuf_registration_round_trips() {
        // Declared before the ring, so it is unmapped after the ring drops.
        let provided = ProvidedBufRing::new(7, 8, 4096).expect("provided ring");
        let ring = ring_with(None);
        let fd = ring.engine.raw_fd();
        let (addr, entries) = (provided.ring_addr(), provided.ring_entries());
        // Safety: `provided` outlives the ring and so every registration.
        unsafe {
            let resv0 =
                match pbuf_ring_register(fd, IORING_REGISTER_PBUF_RING, addr, entries, 7, 0, 0) {
                    Ok(()) => 0,
                    Err(e) if retry_with_resv_set(&e, KernelVersion::current()) => {
                        pbuf_ring_register(fd, IORING_REGISTER_PBUF_RING, addr, entries, 7, 0, 1)
                            .expect("register with resv[0] set");
                        1
                    }
                    Err(e) => panic!("register: {e}"),
                };
            pbuf_ring_register(fd, IORING_UNREGISTER_PBUF_RING, 0, 0, 7, 0, resv0)
                .expect("unregister");
            pbuf_ring_register(fd, IORING_REGISTER_PBUF_RING, addr, entries, 7, 0, resv0)
                .expect("register again");
            if resv0 == 0 {
                assert_eq!(
                    pbuf_ring_register(fd, IORING_REGISTER_PBUF_RING, addr, entries, 8, 0, 1)
                        .map_err(|e| e.raw_os_error()),
                    Err(Some(libc::EINVAL))
                );
            }
            pbuf_ring_register(fd, IORING_UNREGISTER_PBUF_RING, 0, 0, 7, 0, resv0)
                .expect("unregister");
        }
    }

    /// The transient-ENOMEM check matches the messages ring setup and
    /// provided-ring registration build for that errno, and nothing else.
    #[test]
    fn is_memlock_enomem_reads_the_errno_from_the_message() {
        let probe = crate::error::RingSetupProbe::default();
        let enomem =
            Error::ring_setup_with_probe(io::Error::from_raw_os_error(libc::ENOMEM), 5, &probe);
        let eperm =
            Error::ring_setup_with_probe(io::Error::from_raw_os_error(libc::EPERM), 1, &probe);
        assert!(is_memlock_enomem(&enomem), "{enomem}");
        assert!(!is_memlock_enomem(&eperm), "{eperm}");
        assert!(!is_memlock_enomem(&Error::Io(
            io::Error::from_raw_os_error(libc::ENOMEM)
        )));
        let provided =
            |errno| provided_ring_failure(&io::Error::from_raw_os_error(errno), 0, 16, &probe);
        assert!(is_memlock_enomem(&provided(libc::ENOMEM)));
        assert!(!is_memlock_enomem(&provided(libc::EINVAL)));
    }

    /// The kernel's own bounded limit on this host.
    fn kernel_default() -> u32 {
        256.min(4 * online_cpus())
    }

    /// The default config leaves the kernel's limit.
    #[test]
    fn the_default_leaves_the_kernel_limit() {
        let ring = ring_with(None);
        assert_eq!(ring.iowq_max_workers().expect("query")[0], kernel_default());
    }

    #[test]
    fn a_configured_cap_reaches_the_kernel() {
        let ring = ring_with(Some(2));
        assert_eq!(ring.iowq_max_workers().expect("query")[0], 2);
    }

    /// A cap above the kernel's limit does not raise it.
    #[test]
    fn a_cap_above_the_kernel_limit_leaves_it() {
        let ring = ring_with(Some(100_000));
        assert_eq!(ring.iowq_max_workers().expect("query")[0], kernel_default());
    }

    /// A shutdown goes ahead of a close before 6.13 and on an unknown kernel,
    /// a cancel of the connection's requests from 6.13 (#586).
    #[test]
    fn a_close_leads_with_a_shutdown_before_6_13_and_a_cancel_after() {
        let k = |major, minor| Some(KernelVersion { major, minor });
        assert_eq!(close_lead_for(k(6, 1)), CloseLead::Shutdown);
        assert_eq!(close_lead_for(k(6, 12)), CloseLead::Shutdown);
        assert_eq!(close_lead_for(k(6, 13)), CloseLead::CancelAll);
        assert_eq!(close_lead_for(k(7, 1)), CloseLead::CancelAll);
        assert_eq!(close_lead_for(None), CloseLead::Shutdown);
    }

    /// The ring decides from the running kernel.
    #[test]
    fn the_ring_decides_the_close_lead_from_the_running_kernel() {
        let ring = ring_with(None);
        assert_eq!(ring.close_lead(), close_lead_for(KernelVersion::current()));
    }

    /// A cap of 0 registers nothing.
    #[test]
    fn a_zero_cap_leaves_the_kernel_default() {
        let ring = ring_with(Some(0));
        assert_eq!(ring.iowq_max_workers().expect("query")[0], kernel_default());
    }

    /// A failed linked entry cancels the rest of its chain and no further, on
    /// the kernel from Linux 6.10 and in `inject`'s model below it.
    #[test]
    fn an_injected_link_failure_cancels_the_rest_of_its_chain() {
        let mut ring = ring_with(None);
        ring.submit_nop_inject_linked(1, -libc::ECONNRESET).unwrap();
        ring.submit_nop_inject_linked(2, 7).unwrap();
        ring.submit_nop_inject(3, 7).unwrap();
        ring.submit_and_wait(3).unwrap();
        ring.submit_nop_inject(4, 7).unwrap();
        ring.submit_and_wait(1).unwrap();
        let mut completions = Vec::new();
        ring.reap(&mut completions);
        assert_eq!(
            completions,
            [
                (1, -libc::ECONNRESET, 0),
                (2, -libc::ECANCELED, 0),
                (3, -libc::ECANCELED, 0),
                (4, 7, 0),
            ]
        );
    }
}
