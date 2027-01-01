use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::os::fd::RawFd;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use crate::backend::uring::abi::cqueue;

use crate::accumulator::AccumulatorTable;
use crate::backend::ProvidedBufRing;
use crate::backend::Ring;
use crate::backend::udp_drain::{DrainAction, UDP_LOG_INTERVAL, UDP_RECV_RETRY, udp_drain_action};
use crate::buffer::fixed::FixedBufferRegistry;
use crate::buffer::send_copy::SendCopyPool;
use crate::buffer::send_slab::InFlightSendSlab;
use crate::completion::{OpTag, UserData};
use crate::config::Config;
use crate::connection::{ConnectionTable, Lifecycle, ReadHalf, WriteHalf};
use crate::handler::{BuiltSend, ConnSendState, Disconnect, DriverCtx, SendPoll, SendProbe};
use crate::metrics;
use crate::runtime::send_completion::SendId;

/// One in-flight UDP send slot. Owns the `sockaddr` + `iovec` + `msghdr`
/// triple referenced by a single `sendmsg` SQE; returned to the freelist
/// once the CQE arrives.
pub(crate) struct UdpSendSlot {
    pub send_addr: Box<libc::sockaddr_storage>,
    #[allow(dead_code)] // referenced via raw pointer in msghdr
    pub send_iov: Box<libc::iovec>,
    pub send_msghdr: Box<libc::msghdr>,
    /// Pinned per-slot scratch for `UDP_SEGMENT` cmsg. Sized to hold
    /// one `cmsghdr` + a `u16` segment size; only consulted when
    /// `send_to_gso` is used. Heap-stable so the kernel's view (via
    /// `msg_control`) stays valid until the CQE arrives.
    pub send_cmsg_buf: Box<[u8; UDP_GSO_CMSG_LEN]>,
    /// Whether a second send of this slot's datagram has been pushed, or
    /// queued on `udp_resend_retries`, after its send failed with an earlier
    /// datagram's `ECONNREFUSED` (`handle_send_msg_udp`). Cleared when `udp_send_to` takes the slot.
    pub resent: bool,
    /// Whether the datagram in this slot goes to the peer the socket is
    /// connected to. Set when `udp_send_to` takes the slot.
    pub to_connected_peer: bool,
    /// Buffer address and length of a `Send` (connected fast path) in
    /// flight on this slot, which a resend needs. The address is the copy
    /// pool slot, which stays held until the last attempt completes.
    pub fast_buf: (usize, u32),
}

/// Size of the per-slot control-message buffer used for
/// `UDP_SEGMENT` cmsgs. CMSG_SPACE(sizeof(u16)) on x86-64 is 24
/// (cmsghdr is 16 bytes, payload aligned to 8). 32 is comfortable
/// over-allocation that survives any reasonable cmsg layout change.
pub(crate) const UDP_GSO_CMSG_LEN: usize = 32;

/// Pack a UDP send slot index and copy-pool slot into a 32-bit CQE payload.
/// High 16 bits = send-slot index; low 16 bits = copy-pool slot.
#[inline]
pub(crate) fn encode_udp_send_payload(slot_idx: u16, pool_slot: u16) -> u32 {
    ((slot_idx as u32) << 16) | (pool_slot as u32)
}

/// Inverse of [`encode_udp_send_payload`]: returns `(slot_idx, pool_slot)`.
#[inline]
pub(crate) fn decode_udp_send_payload(payload: u32) -> (u16, u16) {
    ((payload >> 16) as u16, (payload & 0xFFFF) as u16)
}

/// Per-worker UDP socket state.
pub(crate) struct UdpSocketState {
    /// Fixed file table index for this socket.
    pub fd_index: u32,
    /// Bound address.
    #[allow(dead_code)] // stored for diagnostics
    pub local_addr: SocketAddr,
    /// If `Some`, the socket has been `connect(2)`ed to this peer at setup
    /// time, and a send to the peer without GSO segmentation uses the lighter
    /// `SendUdp` opcode instead of `SendMsgUdp`. Receives use `RecvMsgUdp`
    /// either way.
    pub connected_peer: Option<SocketAddr>,
    /// `msghdr` template used by `IORING_OP_RECVMSG_MULTISHOT`. The kernel
    /// reads its `msg_namelen`/`msg_controllen`/etc. to decide how to carve
    /// up each provided buffer into `[io_uring_recvmsg_out][name][control]
    /// [payload]`. `RecvMsgOut::parse` reads the same template on the CQE
    /// side. Must stay heap-stable for the lifetime of the multishot.
    pub recv_msghdr: Box<libc::msghdr>,
    /// Whether `UDP_GRO` was enabled on this socket. When true, each recvmsg
    /// delivery may carry a `UDP_GRO` control message whose value is the
    /// segment size used to split the coalesced payload back into datagrams.
    pub gro: bool,
    /// Multishot receives that ended in an errno other than 0, `ENOBUFS`
    /// or `ECANCELED` since the last datagram or the last delay
    /// (`on_udp_recv_ended`).
    pub recv_errors: u32,
    /// When to re-arm the receive after an error that delays it; `None`
    /// when it is armed or waits for buffers.
    pub rearm_at: Option<std::time::Instant>,
    /// When an error that delayed the receive was last logged.
    pub logged_at: Option<std::time::Instant>,
    /// Whether the socket's multishot receive is in the kernel: set when its
    /// push succeeds, cleared by a receive completion without
    /// `IORING_CQE_F_MORE` (`note_udp_recv_cqe`). `run_shutdown` waits for it
    /// to clear after cancelling the socket's requests.
    pub recv_armed: bool,
    /// The errno of the first send on this socket that failed in its
    /// completion since the last report. The next `send_to` returns it, and
    /// so does `UdpSendHalf::take_error`; both clear it.
    pub send_error: Option<i32>,
    // ── Send state: fixed-size ring of per-SQE slots + a stack-freelist ──
    pub send_slots: Box<[UdpSendSlot]>,
    pub send_freelist: Vec<u16>,
}

impl UdpSocketState {
    /// Sends in the kernel or waiting on `udp_resend_retries`: the send
    /// slots not on the freelist.
    pub(crate) fn sends_in_flight(&self) -> usize {
        self.send_slots.len() - self.send_freelist.len()
    }
}

/// The largest UDP payload a single datagram, or the whole of a GSO send, can
/// carry: the 16-bit length of an IPv4 packet less its 20-byte header and the
/// 8-byte UDP header, or of an IPv6 payload less the UDP header. The kernel
/// fails a longer send with `EMSGSIZE` (send(2)).
pub(crate) fn udp_max_payload(peer: &SocketAddr) -> usize {
    match peer {
        SocketAddr::V4(_) => 65_535 - 20 - 8,
        // A dual-stack socket sends to an IPv4-mapped peer over IPv4.
        SocketAddr::V6(a) if a.ip().to_ipv4_mapped().is_some() => 65_535 - 20 - 8,
        SocketAddr::V6(_) => 65_535 - 8,
    }
}

/// Set `SO_REUSEPORT` on `fd`.
pub(crate) fn set_reuseport(fd: libc::c_int) -> io::Result<()> {
    let optval: libc::c_int = 1;
    // SAFETY: `optval` outlives the call and the length is its size.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            &optval as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// An in-flight direct receive: the connection it was armed for and the
/// buffer the kernel writes into, behind its existing contents.
pub(crate) struct DirectRecv {
    pub(crate) conn_index: u32,
    pub(crate) generation: u32,
    pub(crate) buf: DirectRecvBuf,
}

/// The buffer a direct receive writes into.
pub(crate) enum DirectRecvBuf {
    /// A plaintext connection's accumulator buffer.
    Accumulator(bytes::BytesMut),
    /// A TLS connection's receive ([`tls_recv_arm`](crate::tls::tls_recv_arm)):
    /// the buffer it owns with the buffered engine, `None` with the
    /// unbuffered engine, which receives into the connection's own
    /// ciphertext buffer. If the connection's TLS state is dropped while the
    /// receive is in flight, that buffer's allocation is moved here
    /// ([`release_tls_state`](Driver::release_tls_state)).
    Tls(Option<Vec<u8>>),
}

/// A failed send's connection reading its socket before its read half ends
/// (`Driver::abort_drains`).
pub(crate) struct AbortDrain {
    pub(crate) generation: u32,
    /// The send's error, which the reader gets once the reading ends.
    pub(crate) err: io::Error,
    /// A `MSG_DONTWAIT` receive has been armed. Until one has, a failure of
    /// the receive in flight at the abort (after its cancel or a
    /// `POLL_FIRST` `-EAGAIN`) is followed by one; after, a failed receive
    /// ends the reading.
    pub(crate) dontwait_armed: bool,
    /// Bytes the reading may still take before it ends
    /// ([`ABORT_DRAIN_BUDGET`] at the abort).
    pub(crate) remaining: usize,
}

/// The most a failed send's reading of the socket takes before the read
/// half ends with the send's error. After a peer reset nothing more arrives,
/// so the reading ends within what the socket held; a peer that is still
/// sending would otherwise keep it going up to `recv_accumulator_max`.
pub(crate) const ABORT_DRAIN_BUDGET: usize = 1 << 20;

/// How long worker exit gives a peer to take the data of a zero-copy send
/// before it closes the connection with an RST (#607).
const ABORT_AFTER: std::time::Duration = std::time::Duration::from_secs(1);

/// The longest worker exit waits for connections to close, send slab entries
/// to be released and fs, direct I/O and NVMe commands to complete.
const SHUTDOWN_BOUND: std::time::Duration = std::time::Duration::from_secs(10);

impl Driver {
    /// Whether a connection that forwards its receive buffers should stop
    /// receiving: it holds `forward_hold_cap` send slab entries, and the slab
    /// is over half used. A connection alone on the worker can queue as much as
    /// half the slab, because a peer that writes a large batch before reading
    /// is not stuck, and holding it would stall both sides for good.
    pub(crate) fn forward_recv_over_cap(&self, conn_index: u32) -> bool {
        let generation = self.connections.generation(conn_index);
        self.send_slab.over_half_used()
            && self.send_slab.held_by(conn_index, generation) >= self.forward_hold_cap
    }

    /// Arm a direct receive on `conn_index` if it is a direct connection (a
    /// plaintext TCP or Unix connection) or a TLS connection, open, and has
    /// none in flight, and `forward_recv_over_cap` does not hold it. Called
    /// by a receive future that parks, after its parser has seen every buffered
    /// byte: the receive detaches the accumulator's buffer, so arming earlier
    /// would hide buffered bytes from the parser until more arrive. A TLS
    /// connection's receive writes up to `recv_direct_region` bytes of
    /// ciphertext where its TLS engine says
    /// ([`tls_recv_arm`](crate::tls::tls_recv_arm)); it is also armed during
    /// the handshake and after a hangup (see `rearms_after_completion`).
    ///
    /// `need` is the parser's `NeedAtLeast` value, if it returned one. When
    /// it is at least `recv_direct_region`, a plaintext connection's buffer is
    /// first grown to hold the rest of the message. A receive that returns
    /// less wakes the task like any other, and its parser sees the bytes so
    /// far.
    ///
    /// With the accumulator at `recv_accumulator_max`, or with a TLS engine
    /// that has no room for ciphertext, the connection is closed, as for an
    /// accumulator overflow, and this returns `true`: the caller wakes the
    /// task so its read resolves. A push the ring refuses is backpressure
    /// (Domain Invariant 7): the buffer goes back where it came from, the
    /// connection goes on `recv_arm_retries` with `need`, and this returns
    /// `false`, so a parked reader stays parked until `retry_recv_arms`
    /// arms the receive (#830).
    pub(crate) fn arm_direct_recv_or_close(
        &mut self,
        conn_index: u32,
        need: Option<usize>,
    ) -> bool {
        let Some(cs) = self.connections.get(conn_index) else {
            return false;
        };
        let tls = self.tls_table.as_ref().is_some_and(|t| t.has(conn_index));
        if !(cs.recv_direct || tls)
            || cs.recv_direct_armed
            || !matches!(cs.lifecycle, Lifecycle::Open)
            || cs.recv_finished()
        {
            return false;
        }
        // A peer that does not read keeps these slab entries. Receiving no more
        // closes its window, and `resume_forward_recvs` arms the receive when
        // that changes.
        let ci = conn_index as usize;
        if self.forwards_recv_buf[ci] && self.forward_recv_over_cap(conn_index) {
            if !self.forward_recv_held[ci] {
                self.forward_recv_held[ci] = true;
                self.forward_recv_held_conns.push(conn_index);
            }
            return false;
        }
        let generation = cs.generation;
        // After a receive that left the socket empty, the next one would
        // usually find it empty too: POLL_FIRST skips that attempt. A
        // Unix-domain connection always receives first:
        // `docs/recv-direct-design.md` says why `SOCK_NONEMPTY` cannot be
        // relied on for one.
        let poll_first = cs.recv_direct_drained
            && !matches!(cs.peer_addr, Some(crate::connection::PeerAddr::Unix(_)));
        let (buf, ptr, len, held, known) = if tls {
            let Some(target) = self
                .tls_table
                .as_mut()
                .and_then(|t| crate::tls::tls_recv_arm(t, conn_index, self.recv_direct_region))
            else {
                self.abort_recv(
                    conn_index,
                    io::Error::new(
                        io::ErrorKind::QuotaExceeded,
                        "TLS receive buffer full before the record was read",
                    ),
                );
                return true;
            };
            (
                DirectRecvBuf::Tls(target.buf),
                target.ptr,
                target.len,
                0,
                false,
            )
        } else {
            let Some((mut buf, len, known)) =
                self.accumulators
                    .detach_for_recv(conn_index, self.recv_direct_region, need)
            else {
                self.abort_recv(conn_index, crate::accumulator::recv_cap_exceeded());
                return true;
            };
            let held = buf.len();
            // SAFETY: `len` bytes are reserved behind the buffer's length.
            let ptr = unsafe { buf.as_mut_ptr().add(held) };
            (DirectRecvBuf::Accumulator(buf), ptr, len, held, known)
        };
        let slot = match self.direct_recv_free.pop() {
            Some(slot) => slot,
            None => {
                self.direct_recvs.push(None);
                (self.direct_recvs.len() - 1) as u32
            }
        };
        if self
            .ring
            .submit_recv_direct(conn_index, ptr, len as u32, slot, poll_first, false)
            .is_err()
        {
            metrics::RING.increment(metrics::ring::RECV_ARM_FAILURES);
            match buf {
                // SAFETY: nothing was submitted, so nothing was written.
                DirectRecvBuf::Accumulator(buf) => unsafe {
                    self.accumulators.attach_received(conn_index, buf, 0)
                },
                DirectRecvBuf::Tls(buf) => {
                    if let Some(t) = self.tls_table.as_mut() {
                        crate::tls::tls_recv_cancel(t, conn_index, buf);
                    }
                }
            }
            self.direct_recv_free.push(slot);
            self.queue_recv_arm_retry(conn_index, generation, need);
            return false;
        }
        self.direct_recvs[slot as usize] = Some(DirectRecv {
            conn_index,
            generation,
            buf,
        });
        if let Some(cs) = self.connections.get_mut(conn_index) {
            cs.recv_direct_armed = true;
            cs.recv_direct_held = held;
            cs.recv_direct_slot = slot;
        }
        metrics::RECV_DIRECT.increment(metrics::recv_direct::ARMED);
        if known {
            metrics::RECV_DIRECT.increment(metrics::recv_direct::KNOWN_LENGTH);
        }
        if poll_first {
            metrics::RECV_DIRECT.increment(metrics::recv_direct::POLL_FIRST);
        }
        false
    }

    /// Drop `conn_index`'s TLS state. If a receive into its ciphertext
    /// buffer is in flight, the buffer's allocation moves to the receive's
    /// `direct_recvs` entry first, so it is freed when the receive completes
    /// rather than while the kernel may still write into it.
    pub(crate) fn release_tls_state(&mut self, conn_index: u32) {
        let Some(tls_table) = self.tls_table.as_mut() else {
            return;
        };
        if let Some(allocation) = crate::tls::tls_take_recv_allocation(tls_table, conn_index) {
            let entry = self.connections.get(conn_index).and_then(|cs| {
                if !cs.recv_direct_armed {
                    return None;
                }
                self.direct_recvs
                    .get_mut(cs.recv_direct_slot as usize)?
                    .as_mut()
                    .filter(|e| e.conn_index == conn_index && e.generation == cs.generation)
            });
            match entry {
                Some(DirectRecv {
                    buf: DirectRecvBuf::Tls(slot @ None),
                    ..
                }) => *slot = Some(allocation),
                _ => {
                    // No entry to hold it: leak it rather than free memory a
                    // receive may write into.
                    debug_assert!(false, "a TLS receive in flight without its entry");
                    std::mem::forget(allocation);
                }
            }
        }
        tls_table.remove(conn_index);
    }

    /// Arm `conn_index`'s hangup poll (`OpTag::HangupPoll`) once it is
    /// open, on a direct or a TLS connection. Both arm a receive only when a
    /// read parks (a TLS connection once its handshake is done), so without
    /// the poll a peer FIN or reset is not seen until a receive completes, and
    /// while no read is parked none may be in flight. If the
    /// SQE cannot be pushed, the failure is counted in
    /// `ring::RECV_ARM_FAILURES` and the connection goes on
    /// `hangup_poll_retries`, so `retry_hangup_polls` submits the poll again.
    pub(crate) fn arm_hangup_poll(&mut self, conn_index: u32) {
        let Some(cs) = self.connections.get(conn_index) else {
            return;
        };
        let tls = self.tls_table.as_ref().is_some_and(|t| t.has(conn_index));
        if !(cs.recv_direct || tls) || cs.hangup_poll_armed || cs.recv_finished() {
            return;
        }
        let generation = cs.generation;
        if self
            .ring
            .submit_hangup_poll(conn_index, generation)
            .is_err()
        {
            metrics::RING.increment(metrics::ring::RECV_ARM_FAILURES);
            if let Some(cs) = self.connections.get_mut(conn_index)
                && !cs.hangup_poll_retry
            {
                cs.hangup_poll_retry = true;
                self.hangup_poll_retries.push((conn_index, generation));
            }
            return;
        }
        if let Some(cs) = self.connections.get_mut(conn_index) {
            cs.hangup_poll_armed = true;
            cs.hangup_poll_retry = false;
        }
    }

    /// Record that `conn_index`'s receive could not be pushed, for
    /// `retry_recv_arms` to arm with `need`. A connection already owed a
    /// retry keeps one entry, which takes the latest `need`.
    fn queue_recv_arm_retry(&mut self, conn_index: u32, generation: u32, need: Option<usize>) {
        let Some(cs) = self.connections.get_mut(conn_index) else {
            return;
        };
        if cs.recv_arm_retry {
            if let Some(entry) = self
                .recv_arm_retries
                .iter_mut()
                .find(|e| e.0 == conn_index && e.1 == generation)
            {
                entry.2 = need;
            }
            return;
        }
        cs.recv_arm_retry = true;
        self.recv_arm_retries.push((conn_index, generation, need));
    }

    /// Close `conn_index` because its receive cannot be armed, and record
    /// `err` on `recv_aborts` for its reader. `read` is set first, so the
    /// close reads as a failure and not as the peer's close.
    fn abort_recv(&mut self, conn_index: u32, err: io::Error) {
        let generation = self.connections.generation(conn_index);
        if let Some(cs) = self.connections.get_mut(conn_index) {
            cs.read = ReadHalf::Error;
        }
        self.recv_aborts.push_back((conn_index, generation, err));
        self.close_connection(conn_index);
    }

    /// Take the aborts recorded by [`arm_direct_recv_or_close`](Self::arm_direct_recv_or_close)
    /// since the last call, for the caller to hand to `Executor::fail_recv`.
    pub(crate) fn take_recv_aborts(&mut self) -> VecDeque<(u32, u32, io::Error)> {
        std::mem::take(&mut self.recv_aborts)
    }

    /// Whether `conn_index` is reading its socket after a send failed
    /// (`abort_drains`, `ConnectionState::abort_draining`).
    pub(crate) fn abort_drain_pending(&self, conn_index: u32) -> bool {
        self.connections
            .get(conn_index)
            .is_some_and(|cs| cs.abort_draining)
    }

    /// Start or continue reading `conn_index`'s socket after a send failed.
    /// A receive in flight, which may be waiting for bytes that never come,
    /// is cancelled; its completion returns whatever it read. With none in
    /// flight, a `MSG_DONTWAIT` receive into the accumulator returns what the
    /// socket has queued, or `-EAGAIN`.
    ///
    /// Returns `false`, having changed nothing, when no receive was
    /// cancelled or armed: the cancel or the receive could not be pushed, or
    /// the accumulator is at `recv_accumulator_max`. The caller then ends
    /// the read at once.
    pub(crate) fn begin_abort_drain(&mut self, conn_index: u32) -> bool {
        let Some(cs) = self.connections.get(conn_index) else {
            return false;
        };
        if !cs.recv_direct {
            return false;
        }
        let generation = cs.generation;
        if cs.recv_direct_armed {
            let target = UserData::encode(OpTag::RecvDirect, conn_index, cs.recv_direct_slot).raw();
            return self.ring.submit_async_cancel(target, conn_index).is_ok();
        }
        let Some((mut buf, len, _known)) =
            self.accumulators
                .detach_for_recv(conn_index, self.recv_direct_region, None)
        else {
            return false;
        };
        let held = buf.len();
        // SAFETY: `len` bytes are reserved behind the buffer's length.
        let ptr = unsafe { buf.as_mut_ptr().add(held) };
        let slot = match self.direct_recv_free.pop() {
            Some(slot) => slot,
            None => {
                self.direct_recvs.push(None);
                (self.direct_recvs.len() - 1) as u32
            }
        };
        if self
            .ring
            .submit_recv_direct(conn_index, ptr, len as u32, slot, false, true)
            .is_err()
        {
            metrics::RING.increment(metrics::ring::RECV_ARM_FAILURES);
            // SAFETY: nothing was submitted, so nothing was written.
            unsafe { self.accumulators.attach_received(conn_index, buf, 0) };
            self.direct_recv_free.push(slot);
            return false;
        }
        self.direct_recvs[slot as usize] = Some(DirectRecv {
            conn_index,
            generation,
            buf: DirectRecvBuf::Accumulator(buf),
        });
        if let Some(cs) = self.connections.get_mut(conn_index) {
            cs.recv_direct_armed = true;
            cs.recv_direct_held = held;
            cs.recv_direct_slot = slot;
        }
        metrics::RECV_DIRECT.increment(metrics::recv_direct::ARMED);
        true
    }

    /// Whether a TLS connection's receive that completed should be re-armed
    /// at once: during the handshake, and once its hangup poll has completed
    /// (the peer's FIN, a reset or a socket error has arrived), until the
    /// receive reads the end. Before the hangup an established connection's
    /// next parked read arms the receive, as on a plaintext connection, so
    /// nothing is decrypted that no task asked for and a task that does not
    /// read stops its peer. After it the receive reads to the end with no
    /// reader, so `peer_closed` turns true while the connection is idle
    /// (RINGLINE-57). False for a connection with no TLS state, such as one
    /// whose completion closed it.
    pub(crate) fn rearms_after_completion(&self, conn_index: u32) -> bool {
        let tls = self.tls_table.as_ref().is_some_and(|t| t.has(conn_index));
        if !tls {
            return false;
        }
        self.connections
            .get(conn_index)
            .is_some_and(|c| !c.established || c.hangup_seen)
    }

    /// Submit a hangup peek on `conn_index` (`OpTag::HangupPeek`) and record
    /// it as in flight. Returns whether it was pushed; a failure is counted
    /// in `ring::RECV_ARM_FAILURES`.
    pub(crate) fn submit_hangup_peek(&mut self, conn_index: u32) -> bool {
        let generation = self.connections.generation(conn_index);
        let buf = self.hangup_peek_buf.as_mut_ptr();
        if self
            .ring
            .submit_hangup_peek(conn_index, generation, buf)
            .is_err()
        {
            metrics::RING.increment(metrics::ring::RECV_ARM_FAILURES);
            return false;
        }
        if let Some(cs) = self.connections.get_mut(conn_index) {
            cs.hangup_peek_armed = true;
        }
        true
    }
}

/// How often the send backstop resubmits every send waiting for room
/// (`AsyncEventLoop::handle_send_backstop`).
pub(crate) const SEND_BACKSTOP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// How long a hangup poll waits to be armed again after its connection's
/// hangup peek returned `-EAGAIN` twice in a row
/// (`AsyncEventLoop::rearm_hangup_after_eagain`). It bounds how often a
/// socket whose `EPOLLERR` the peek cannot clear wakes the worker, and how
/// late a FIN on it is seen while no read parks. The value is a guess.
pub(crate) const HANGUP_REARM_DELAY: std::time::Duration = std::time::Duration::from_secs(1);

/// The first wait after a pushed retry the ring refused again: anything
/// `Driver::push_retries_pending` counts.
pub(crate) const PUSH_RETRY_BACKOFF_MIN: std::time::Duration = std::time::Duration::from_micros(50);

/// The longest wait between retries of a refused push. Each refused retry
/// doubles the wait up to this.
pub(crate) const PUSH_RETRY_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_millis(10);

pub(crate) use crate::backend::uring::ring::PUSH_RETRY_REPORT_AFTER;

/// The backoff between retries of the pushes the ring refused
/// (`Driver::after_push_retries`).
#[derive(Debug)]
pub(crate) struct PushRetryBackoff {
    /// When the next retry is due; part of `Driver::next_deadline`. `None`
    /// until a retry has been refused. The first refusal of a run is
    /// retried after a wait of zero if it was made while tasks ran, and 50 µs
    /// later if it was made in the completion drains, the retry drains or
    /// the wait (`after_push_retries` runs later in the same iteration).
    pub(crate) next_at: Option<std::time::Instant>,
    /// The wait after the next refused retry.
    pub(crate) delay: std::time::Duration,
    /// When retries started being refused in this run of refusals.
    pub(crate) since: Option<std::time::Instant>,
    /// Whether this run of refusals has been logged.
    pub(crate) reported: bool,
    /// What this worker has added to `metrics::RING_PUSH_RETRIES_PENDING`.
    pub(crate) published: i64,
}

impl Default for PushRetryBackoff {
    fn default() -> Self {
        Self {
            next_at: None,
            delay: PUSH_RETRY_BACKOFF_MIN,
            since: None,
            reported: false,
            published: 0,
        }
    }
}

/// An outbound connect with a timeout whose Connect is to be pushed again:
/// either the ring refused its push (`Ring::submit_connect` returned the
/// `io_uring_enter` error, Domain Invariant 7), or, for a Unix connect, the
/// kernel refused it with `EAGAIN` because the listener's backlog is full.
///
/// io_uring's `IORING_OP_CONNECT` to a full `AF_UNIX` backlog posts `-EAGAIN`
/// at once, and a freed backlog slot completes nothing, so there is no event
/// to wait on (L17.1 in `docs/journal/2026-11-send-recv-paradigms-audit.md`).
/// Either way the connect is pushed again on the schedule of the refused-push
/// backoff, `PUSH_RETRY_BACKOFF_MIN` doubling to `PUSH_RETRY_BACKOFF_MAX`,
/// kept per connect, until the push succeeds or the connect deadline passes.
/// It is not counted in `Driver::push_retries_pending`, so its schedule stays
/// its own: a backlog can stay full for the whole timeout.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ConnectRetry {
    pub(crate) conn_index: u32,
    pub(crate) generation: u32,
    /// When to push the Connect again; part of `Driver::next_deadline`.
    /// `None` while the pushed Connect is in the kernel. While `Some`, no
    /// Connect for this entry is in the kernel.
    pub(crate) next_at: Option<std::time::Instant>,
    /// The wait after the next refusal.
    pub(crate) delay: std::time::Duration,
}

/// The worker's `ConnectRetry` entries, at most one per connection slot.
///
/// The entries are indexed by `conn_index`, so scheduling a retry and
/// finding a connect's entry take no scan, and the entries waiting for their
/// next push are on a min-heap of `(next_at, conn_index, generation)`, so the
/// wait bound (`next_deadline`) and the due retries (`pop_due`) take no scan
/// either. A heap item is stale, and is dropped when it reaches the top, once
/// its slot's entry is gone, belongs to another generation, or has another
/// `next_at`; each item stands for one scheduled push, so the heap holds at
/// most one live item per entry and the stale ones are gone by the time they
/// would have come due.
#[derive(Debug)]
pub(crate) struct ConnectRetries {
    slots: Vec<Option<ConnectRetry>>,
    due: std::collections::BinaryHeap<std::cmp::Reverse<(std::time::Instant, u32, u32)>>,
    len: usize,
}

impl ConnectRetries {
    /// No entries, for a table of `max_connections` slots.
    pub(crate) fn new(max_connections: u32) -> Self {
        Self {
            slots: vec![None; max_connections as usize],
            due: std::collections::BinaryHeap::new(),
            len: 0,
        }
    }

    /// How many connects have an entry.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Whether no connect has an entry.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The one entry there is; panics unless there is exactly one.
    #[cfg(test)]
    pub(crate) fn only(&self) -> &ConnectRetry {
        assert_eq!(self.len, 1, "expected exactly one connect retry");
        self.slots.iter().flatten().next().expect("one entry")
    }

    /// `conn_index`'s entry, if it belongs to `generation`.
    pub(crate) fn get(&self, conn_index: u32, generation: u32) -> Option<&ConnectRetry> {
        self.slots
            .get(conn_index as usize)?
            .as_ref()
            .filter(|r| r.generation == generation)
    }

    /// Remove `conn_index`'s entry if it belongs to `generation`, returning
    /// it. A heap item for it goes stale.
    pub(crate) fn remove(&mut self, conn_index: u32, generation: u32) -> Option<ConnectRetry> {
        let slot = self.slots.get_mut(conn_index as usize)?;
        if slot.is_some_and(|r| r.generation == generation) {
            self.len -= 1;
            slot.take()
        } else {
            None
        }
    }

    /// Record that `conn_index`'s Connect is in the kernel again: its entry,
    /// if it belongs to `generation`, waits for no push.
    pub(crate) fn mark_pushed(&mut self, conn_index: u32, generation: u32) {
        if let Some(Some(r)) = self.slots.get_mut(conn_index as usize)
            && r.generation == generation
        {
            r.next_at = None;
        }
    }

    /// Schedule the next push of `conn_index`'s Connect, refused at `now`
    /// (by the ring, or by a full Unix backlog): after
    /// `PUSH_RETRY_BACKOFF_MIN` the first time, and after twice the previous
    /// wait, up to `PUSH_RETRY_BACKOFF_MAX`, each time after. An entry left
    /// by an earlier occupant of the slot is replaced.
    pub(crate) fn schedule(&mut self, conn_index: u32, generation: u32, now: std::time::Instant) {
        let slot = &mut self.slots[conn_index as usize];
        let entry = match slot {
            Some(r) if r.generation == generation => r,
            _ => {
                if slot.is_none() {
                    self.len += 1;
                }
                slot.insert(ConnectRetry {
                    conn_index,
                    generation,
                    next_at: None,
                    delay: PUSH_RETRY_BACKOFF_MIN,
                })
            }
        };
        let at = now + entry.delay;
        entry.next_at = Some(at);
        entry.delay = (entry.delay * 2).min(PUSH_RETRY_BACKOFF_MAX);
        self.due
            .push(std::cmp::Reverse((at, conn_index, generation)));
    }

    /// Whether a heap item still stands for its entry's scheduled push.
    fn is_live(&self, at: std::time::Instant, conn_index: u32, generation: u32) -> bool {
        self.get(conn_index, generation)
            .is_some_and(|r| r.next_at == Some(at))
    }

    /// Drop the stale items at the top of the heap.
    fn drop_stale(&mut self) {
        while let Some(&std::cmp::Reverse((at, ci, generation))) = self.due.peek() {
            if self.is_live(at, ci, generation) {
                return;
            }
            self.due.pop();
        }
    }

    /// The earliest scheduled push; part of `Driver::next_deadline`.
    pub(crate) fn next_deadline(&mut self) -> Option<std::time::Instant> {
        self.drop_stale();
        self.due.peek().map(|r| r.0.0)
    }

    /// Take the next entry whose push is due at `now`, earliest first. Its
    /// `next_at` stays set: the caller pushes it and calls `mark_pushed`,
    /// schedules it again, removes it, or puts it back with `put_back`.
    pub(crate) fn pop_due(&mut self, now: std::time::Instant) -> Option<ConnectRetry> {
        self.drop_stale();
        let &std::cmp::Reverse((at, ci, generation)) = self.due.peek()?;
        if at > now {
            return None;
        }
        self.due.pop();
        self.get(ci, generation).copied()
    }

    /// Put back on the heap an entry `pop_due` returned and the caller left
    /// scheduled, so it bounds the wait again.
    pub(crate) fn put_back(&mut self, entry: &ConnectRetry) {
        if let Some(at) = entry.next_at
            && self.is_live(at, entry.conn_index, entry.generation)
        {
            self.due
                .push(std::cmp::Reverse((at, entry.conn_index, entry.generation)));
        }
    }
}

/// A worker's multishot accept on one merged listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AcceptArm {
    /// No accept is armed: not yet, or the last one ended. The run loop arms
    /// it (`AsyncEventLoop::arm_merged_accepts`).
    Unarmed,
    /// An accept is armed and has not ended.
    Armed,
    /// The accept ended with an error that means the listener cannot accept
    /// again (shutdown took it out of the listening state); it is not re-armed.
    Stopped,
}

/// I/O driver encapsulating all infrastructure state (ring, buffers, connections).
///
/// `AsyncEventLoop` is composed of a `Driver` + handler + executor.
///
/// # Drop order
///
/// Fields drop in declaration order, and `ring` is declared first, so the
/// ring is closed before `udp_provided_bufs` and `send_slab` drop. Closing
/// the ring's fd does not wait for the kernel to finish with memory it
/// references, so the order alone does not make that memory safe to free.
/// `run_shutdown` does: it unregisters the UDP provided buffer rings, and
/// leaks the send slab's in-flight entries and the send pool's memory when
/// a slab entry is still in flight (its completion or zero-copy
/// notification has not arrived).
///
/// The `field_order_tests` module checks that `ring` is declared before
/// `udp_provided_bufs` and `send_slab`.
pub(crate) struct Driver {
    pub(crate) ring: Ring,
    pub(crate) connections: ConnectionTable,
    pub(crate) fixed_buffers: FixedBufferRegistry,
    /// Provided buffer rings backing UDP multishot recvmsg, one per socket and
    /// indexed like `udp_sockets`. A socket that runs out of buffers stops
    /// reading, and the others are unaffected.
    pub(crate) udp_provided_bufs: Vec<ProvidedBufRing>,
    /// `(udp_index, bid)` of buffers that have been consumed and need to be
    /// handed back to the kernel. Drained each loop pass.
    pub(crate) udp_pending_replenish: Vec<(u32, u16)>,
    /// Sockets to re-arm: their multishot ended with `ENOBUFS` and waits for a
    /// buffer, or an earlier re-arm could not be submitted.
    pub(crate) udp_awaiting_buffers: Vec<u32>,
    pub(crate) send_copy_pool: SendCopyPool,
    pub(crate) send_slab: InFlightSendSlab,
    pub(crate) accumulators: AccumulatorTable,
    /// Bytes already detached from the accumulator by a zero-copy
    /// `forward_recv_buf` during the current `with_data`, `with_data_result`
    /// or `try_with_data` closure. The delivery path subtracts this from what
    /// the closure reports consuming, because the forward already removed
    /// those bytes, and clears it (see `ConnCtx::forward_recv_buf`). Only a
    /// forward made inside the connection's own reader closure sets it, so it
    /// is zero outside one, unless that closure unwound. A close or abort
    /// inside the closure leaves it for the delivery path; `handle_close`
    /// clears it with the slot.
    pub(crate) forward_zc_consumed: Vec<u32>,
    /// Per-connection: the bytes the last whole-accumulator
    /// `forward_recv_buf` detached. The slice the reader closure was given
    /// points into them, and a forward that is copied (below
    /// `send_zc_threshold`, or encrypted on TLS) drops its guard before the
    /// closure returns. This handle keeps them allocated until a delivery
    /// path reads a non-zero `forward_zc_consumed` after the closure returns,
    /// or until `handle_close` releases the slot.
    pub(crate) forward_zc_held: Vec<Option<bytes::Bytes>>,
    /// Send slab entries a connection that forwards its receive buffers may
    /// hold before it stops receiving, once the slab is over half used. See
    /// `ConfigBuilder::forward_hold_cap`.
    pub(crate) forward_hold_cap: usize,
    /// Send slab entries a connection may hold before its zero-copy sends are
    /// refused, once the slab is over half used. See
    /// `ConfigBuilder::zero_copy_hold_cap`.
    pub(crate) zero_copy_hold_cap: usize,
    /// `ConfigBuilder::zero_copy_copied_fallback`: whether a copied report
    /// sets `ConnSendState::zc_copied` (#842).
    pub(crate) zero_copy_copied_fallback: bool,
    /// The smallest coalesced run of TLS ciphertext sent as `SENDMSG_ZC`; 0
    /// when off. `ConfigBuilder::tls_send_zc_threshold` (RINGLINE-62).
    pub(crate) tls_send_zc_threshold: u32,
    /// The registered buffer that holds the send pool, when TLS zero-copy
    /// runs name it (`ConfigBuilder::tls_send_zc_registered`, RINGLINE-64):
    /// the pool is registered and the probe passed a fixed `SENDMSG_ZC` for
    /// a region of its kind. `None` sends runs from plain iovecs.
    pub(crate) tls_zc_fixed_buf: Option<u16>,
    /// Per-connection: a `forward_recv_buf` of the whole accumulator has
    /// queued a send.
    pub(crate) forwards_recv_buf: Vec<bool>,
    /// Per-connection: `arm_direct_recv_or_close` found
    /// `forward_recv_over_cap` true and armed no receive, so the peer's window
    /// closes. `resume_forward_recvs` clears it.
    pub(crate) forward_recv_held: Vec<bool>,
    /// The connections with `forward_recv_held` set, rechecked each loop
    /// iteration.
    pub(crate) forward_recv_held_conns: Vec<u32>,
    /// Per-connection receive arrival log (`recv::arrival`).
    pub(crate) arrival: Vec<crate::recv::arrival::ArrivalLog>,
    /// The current completion batch, whose time the arrival logs record. A
    /// batch begins in `drain_completions` after each reap.
    pub(crate) recv_batch: crate::recv::arrival::BatchClock,
    /// Per connection index: is a [`RecvHalf`] out? Set when the connection is
    /// delivered and cleared when the half drops. The last half to go closes
    /// the connection (`release_half`).
    pub(crate) recv_half_taken: Vec<bool>,
    /// Per connection index: is a [`SendHalf`](crate::SendHalf) currently out?
    ///
    /// The write-side twin of `recv_half_taken`.
    pub(crate) send_half_taken: Vec<bool>,
    pub(crate) accept_rx: Option<crate::handoff::Receiver<crate::acceptor::AcceptedConn>>,
    /// Merged accept mode: every merged listener's sockets, `(listener index,
    /// sockets)`. This worker accepts on socket `worker_index` of each, and
    /// holds them open until it exits. Empty in pool mode.
    pub(crate) merged_listeners: Vec<(
        u32,
        std::sync::Arc<crate::listener_sockets::ListenerSockets>,
    )>,
    /// Goes true once `launch()` has called `listen(2)` on every merged socket.
    /// Arming an accept before that fails with `EINVAL`.
    pub(crate) merged_accept_live: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// The state of this worker's multishot accept on each merged listener,
    /// indexed as `merged_listeners`.
    pub(crate) merged_accept_arms: Vec<AcceptArm>,
    /// After an accept ended with an error that a re-arm at once would meet
    /// again (`AcceptErrorAction::Backoff`: a full fd table, no memory), no
    /// unarmed listener is armed before this instant. It bounds the worker's
    /// wait (`next_deadline`).
    pub(crate) merged_accept_retry_at: Option<std::time::Instant>,
    /// Test-only: how many multishot accepts this worker has pushed.
    #[cfg(test)]
    pub(crate) merged_accept_pushes: usize,
    /// This worker's index into `worker_loads` / `peer_accept`.
    pub(crate) worker_index: usize,
    /// Where this worker counts the connections it takes from its accept
    /// channel, and a merged worker counts those it hands to a peer.
    pub(crate) accept_state: Option<std::sync::Arc<crate::acceptor::AcceptState>>,
    /// Live connection count per worker, for accept-time placement.
    pub(crate) worker_loads: Option<std::sync::Arc<Vec<std::sync::atomic::AtomicU32>>>,
    /// Which workers are in the accept rotation; placement skips the rest.
    pub(crate) worker_accepting: Option<std::sync::Arc<Vec<std::sync::atomic::AtomicBool>>>,
    /// Every worker's accept channel and wake handle, for handing off a raw fd
    /// to a less-loaded peer.
    pub(crate) peer_accept: Vec<(
        crate::handoff::Sender<crate::acceptor::AcceptedConn>,
        crate::wakeup::WakeFd,
    )>,
    /// This worker's wake eventfd, read by the ring. Not owned: the worker's
    /// `WakeHandle` owns it, and `Config::wake_keep_alive` holds that handle
    /// until the worker exits.
    pub(crate) eventfd: RawFd,
    pub(crate) eventfd_buf: [u8; 8],
    /// Wake handle for cross-thread wakeup (wraps the eventfd).
    pub(crate) wake_handle: crate::wakeup::WakeFd,
    /// Deadline-based flush interval. None = disabled (SQPOLL or explicit 0).
    pub(crate) flush_interval: Option<Duration>,
    pub(crate) shutdown_flag: Arc<AtomicBool>,
    pub(crate) shutdown_local: bool,
    /// Handles task panics caught on this worker, under the runtime's policy.
    pub(crate) panic_reporter: crate::task_panic::PanicReporter,
    #[cfg(test)]
    pub(crate) test_fault: Option<std::sync::Arc<crate::config::TestFault>>,
    pub(crate) tls_table: Option<crate::tls::TlsTable>,
    /// Pre-allocated sockaddr storage for outbound connect SQEs.
    pub(crate) connect_addrs: Vec<libc::sockaddr_storage>,
    /// The length of each `connect_addrs` entry, set with it when the first
    /// Connect is pushed. `retry_connects` pushes the same address and length
    /// again: an abstract Unix name cannot be rebuilt from the connection's
    /// `peer_addr`.
    pub(crate) connect_addr_lens: Vec<libc::socklen_t>,
    /// Deadlines of outbound connects with a timeout.
    pub(crate) connect_deadlines: crate::backend::uring::connect_deadlines::ConnectDeadlines,
    /// Connect cancels for connects whose timeout fired, which the SQ had no
    /// room for: (conn_index, generation). Retried each iteration.
    pub(crate) pending_connect_cancels: Vec<(u32, u32)>,
    /// Connects with a timeout whose push the ring refused, or that a full
    /// Unix listener backlog refused with `EAGAIN`, pushed again until their
    /// connect deadline (`AsyncEventLoop::retry_connects`).
    pub(crate) connect_retries: ConnectRetries,
    /// Pre-allocated batch buffer for draining CQEs.
    /// Tuple: (user_data, result, flags).
    pub(crate) cqe_batch: Vec<(u64, i32, u32)>,
    /// How many of `cqe_batch`'s completions have been dispatched. After a
    /// panic in a handler, `run_shutdown` handles the ones after it, and when
    /// `run_shutdown` panics, `close_fds_in_unhandled_completions` closes the
    /// fds among them. What the panicking handler held, such as an accepted
    /// fd, is lost.
    pub(crate) cqe_cursor: usize,
    /// Per-worker channel for DNS resolve responses from the resolver pool.
    pub(crate) resolve_rx: Option<crossbeam_channel::Receiver<crate::resolver::ResolveResponse>>,
    /// Per-worker sender for resolve responses (cloned into each request).
    pub(crate) resolve_tx: Option<crossbeam_channel::Sender<crate::resolver::ResolveResponse>>,
    /// Shared resolver pool (for submitting requests).
    pub(crate) resolver: Option<std::sync::Arc<crate::resolver::ResolverPool>>,
    /// Per-worker channel for spawn responses from the spawner pool.
    pub(crate) spawn_rx: Option<crossbeam_channel::Receiver<crate::spawner::SpawnResponse>>,
    /// Per-worker sender for spawn responses (cloned into each request).
    pub(crate) spawn_tx: Option<crossbeam_channel::Sender<crate::spawner::SpawnResponse>>,
    /// Shared spawner pool (for submitting requests).
    pub(crate) spawner: Option<std::sync::Arc<crate::spawner::SpawnerPool>>,
    /// Per-worker channel for blocking responses from the blocking pool.
    pub(crate) blocking_rx: Option<crossbeam_channel::Receiver<crate::blocking::BlockingResponse>>,
    /// Per-worker sender for blocking responses (cloned into each request).
    pub(crate) blocking_tx: Option<crossbeam_channel::Sender<crate::blocking::BlockingResponse>>,
    /// Shared blocking pool (for submitting requests).
    pub(crate) blocking_pool: Option<std::sync::Arc<crate::blocking::BlockingPool>>,
    /// Region-registry control channel — drained each tick to apply
    /// dynamic fixed-buffer registrations from
    /// [`Runtime::register_region`](crate::Runtime::register_region).
    pub(crate) region_rx: crate::region_registry::RegionControlRx,
    /// Whether to set TCP_NODELAY on connections.
    pub(crate) tcp_nodelay: bool,
    /// Log event-loop diagnostics at shutdown, at `info` (Config::loop_diag).
    pub(crate) loop_diag: bool,
    /// Guard sends below this total length fall back to copy (0 = always ZC).
    pub(crate) send_zc_threshold: u32,
    /// [`ConfigBuilder::fixed_buffer_sends`](crate::ConfigBuilder::fixed_buffer_sends).
    /// A send uses a fixed buffer only once the kernel probe has also passed
    /// (`fixed_send::allowed`).
    pub(crate) fixed_buffer_sends: bool,
    /// Test-only: the probe's result as this driver reads it, in place of
    /// `fixed_send::allowed`.
    #[cfg(test)]
    pub(crate) probe_passed: Option<crate::backend::uring::fixed_send::Allowed>,
    /// Per-connection send queues for serializing sends (one in-flight at a time).
    pub(crate) send_queues: Vec<ConnSendState>,
    /// Connection indices that currently have a `close_notify_deadline`
    /// armed (TLS graceful-shutdown timeout). The event loop's
    /// `check_close_notify_deadlines` iterates this set instead of
    /// walking every entry in `send_queues`, which is critical for
    /// non-TLS workloads — without this, the per-iteration deadline
    /// scan dominates worker CPU at high request rates.
    pub(crate) close_notify_armed: Vec<u32>,
    /// Scratch for TLS output sends collected during CQE handling.
    pub(crate) tls_out_scratch: Vec<crate::handler::BuiltSend>,
    /// Scratch for TLS output collected during CQE handling that goes to the
    /// connection's sealed output (`crate::tls::backend_uring::TlsOutput::held`).
    pub(crate) tls_held_scratch: Vec<u8>,
    /// Connections whose sealed output was created or grew since the last
    /// [`sync_sealed`](Self::sync_sealed).
    pub(crate) sealed_dirty: Vec<u32>,
    /// Bytes held in sealed output across the worker's connections, bounded
    /// by the pool's total bytes plus exempt close output
    /// (`handler::hold_sealed`).
    pub(crate) sealed_bytes: usize,
    /// Sealed tickets whose output the driver placed or dropped outside the
    /// event loop's serve, for [`sync_sealed`](Self::sync_sealed) to remove.
    pub(crate) sealed_gone: Vec<crate::runtime::send_completion::SendId>,
    /// Closes that went ahead with a bare FIN while sealed output waited
    /// (`SendAdmissionCounters::bare_fin_closes`).
    pub(crate) bare_fin_closes: u64,
    /// Monotonic disk-I/O sequence (see DriverCtx::disk_op_id).
    pub(crate) next_disk_io_seq: u16,
    /// The fs writes in flight per file, and the fsyncs held
    /// until the writes submitted before them complete (#905): each held
    /// fsync's fixed file index and user_data.
    pub(crate) write_orders: crate::disk_order::WriteOrders<(u32, u64)>,
    /// Buffers of in-flight direct receives,
    /// indexed by the `RecvDirect` payload. An entry holds the accumulator
    /// buffer the kernel writes into and is removed only by that receive's
    /// completion, so the memory outlives the operation across close and
    /// slot reuse (Domain Invariant 1). `None` is a free index
    /// (`direct_recv_free`).
    pub(crate) direct_recvs: Vec<Option<DirectRecv>>,
    pub(crate) direct_recv_free: Vec<u32>,
    /// Destination of every hangup peek (`OpTag::HangupPeek`). The byte is
    /// never read; it only has to stay valid while a peek is in flight, which
    /// a buffer the driver owns does.
    pub(crate) hangup_peek_buf: Box<[u8; 1]>,
    /// Destination of every `CloseDrain` receive (`submit_committed_close`),
    /// `CLOSE_DRAIN_BYTES` long. Never read, so concurrent drains share it;
    /// each completes without waiting (`MSG_DONTWAIT`), and the driver owns
    /// it past every one.
    pub(crate) close_drain_buf: Box<[u8]>,
    /// `(conn_index, generation)` of direct connections that need another
    /// hangup peek once their bytes are read
    /// (`ConnectionState::hangup_recheck`). A connection goes on it when:
    ///
    /// - a hangup peek found bytes queued ahead of the end of the stream;
    /// - a hangup peek found the end with bytes buffered or a receive in
    ///   flight;
    /// - the hangup poll completed with a receive in flight;
    /// - the peek the hangup poll triggered could not be submitted.
    ///
    /// `recheck_hangups` peeks again once `hangup_recheck_due` is set and
    /// nothing is buffered or armed, so the end is seen even if no
    /// read parks after the bytes are consumed.
    pub(crate) hangup_rechecks: Vec<(u32, u32)>,
    /// `(conn_index, generation)` of direct connections whose hangup poll
    /// could not be submitted (`ConnectionState::hangup_poll_retry`).
    /// `retry_hangup_polls` submits it again and drops the entry once it is
    /// armed.
    pub(crate) hangup_poll_retries: Vec<(u32, u32)>,
    /// `(conn_index, generation)` of direct connections whose hangup peek
    /// returned `-EAGAIN` or `-EINTR` twice in a row
    /// (`AsyncEventLoop::rearm_hangup_after_eagain`). Their hangup poll is
    /// armed again at `hangup_rearm_at`. An entry may repeat; the second
    /// finds the poll armed and is dropped.
    pub(crate) hangup_rearms: Vec<(u32, u32)>,
    /// When `hangup_rearms` is armed: set `HANGUP_REARM_DELAY` ahead when an
    /// entry is added and none is set, and taken when it runs. It bounds the
    /// run loop's wait (`next_deadline`).
    pub(crate) hangup_rearm_at: Option<std::time::Instant>,
    /// `Config::recv_direct_region`.
    pub(crate) recv_direct_region: usize,
    /// `Config::defer_recv_arm`.
    pub(crate) defer_recv_arm: bool,
    /// Receives the ring refused to take, as `(conn_index, generation,
    /// need)` (`ConnectionState::recv_arm_retry`). `retry_recv_arms` arms
    /// them again after each wait, and the wait is bounded by the next retry
    /// (`push_retry`).
    pub(crate) recv_arm_retries: Vec<(u32, u32, Option<usize>)>,
    /// UDP sends to a connected peer that completed with an earlier
    /// datagram's `ECONNREFUSED` and whose second push the ring refused, by
    /// user_data. Each still holds its send slot and copy-pool slot.
    /// `retry_udp_resends` pushes them again after each wait, under the same
    /// backoff.
    pub(crate) udp_resend_retries: Vec<UserData>,
    /// The wait between retries of the entries on `recv_arm_retries`,
    /// `udp_resend_retries`, `pending_send_retries` and
    /// `pending_resubmit_retries`
    /// (`after_push_retries`).
    pub(crate) push_retry: PushRetryBackoff,
    /// Receives `park_recv` deferred under `defer_recv_arm`, as
    /// `(conn_index, generation, need)`. `arm_deferred_recvs` arms them before
    /// a wait that would block, or after the next wait.
    pub(crate) deferred_recv_arms: Vec<(u32, u32, Option<usize>)>,
    /// Arrival timestamp shared by all UDP datagrams queued in one CQE
    /// drain batch. One clock read per batch instead of one per datagram;
    /// precision loss is bounded by the drain duration (microseconds).
    pub(crate) udp_batch_recv_at: std::time::Instant,
    /// The tick interval (`ConfigBuilder::tick_timeout_us`), or `None` for
    /// 0: the wait is then bounded only by deadlines.
    pub(crate) tick_interval: Option<std::time::Duration>,
    /// When the next tick is due. The run loop's wait ends by then, and the
    /// iteration that finds it passed publishes the worker's load and sets
    /// the next one a `tick_interval` later.
    pub(crate) next_tick: Option<std::time::Instant>,
    /// Monotonic tick counter for backoff-based retry scheduling.
    pub(crate) tick_count: u64,
    /// Whether the eventfd read SQE is currently armed.
    pub(crate) eventfd_armed: bool,
    /// Send resubmissions the SQ had no room for: (conn_index, generation,
    /// user_data of the send). The user_data's tag says which kind: a copy
    /// send from a pool slot (`Send`, `TlsSend`), a coalesced `sendmsg`
    /// (`SendMsgCoalesced`), or a send slab entry (the zero-copy tags).
    /// Drained each iteration by `drain_resubmit_retries` until the push
    /// goes through.
    pub(crate) pending_resubmit_retries: Vec<(u32, u32, u64)>,
    /// `SendPollOut`s the SQ had no room for: (conn_index, generation, multi).
    /// Drained each tick.
    pub(crate) pending_send_pollout_retries: Vec<(u32, u32, bool)>,
    /// `SendPollProbe`s the SQ had no room for: (conn_index, generation).
    /// Drained each tick, with the `SendPollOut` retries.
    pub(crate) pending_send_probe_retries: Vec<(u32, u32)>,
    /// `SockOptFuture` installs the SQ had no room for:
    /// (conn_index, generation). Drained each tick, with the probe retries.
    pub(crate) pending_sockopt_installs: Vec<(u32, u32)>,
    /// (conn_index, generation) of connections whose close was requested
    /// while a `writable` future was registered on them. The event loop
    /// wakes those futures before it polls tasks (`wake_writable_on_close`):
    /// the close may not complete, as a drain to a peer that does not read,
    /// and its `Close` CQE removes the connection's own task.
    pub(crate) writable_close_wakes: Vec<(u32, u32)>,
    /// Connections with a send waiting for room, as (conn_index, generation),
    /// for `handle_send_backstop`. An entry leaves when the backstop finds nothing
    /// waiting.
    pub(crate) send_backstop_list: Vec<(u32, u32)>,
    /// Scratch swapped with `send_backstop_list` while the backstop walks it.
    pub(crate) send_backstop_scratch: Vec<(u32, u32)>,
    /// When the backstop next runs: set one `SEND_BACKSTOP_INTERVAL` ahead
    /// when `send_backstop_list` is non-empty and none is set, and taken when
    /// it runs. It bounds the run loop's wait (`next_deadline`).
    pub(crate) send_backstop_at: Option<std::time::Instant>,
    /// TLS handshakes in progress and their deadlines.
    pub(crate) handshake_deadlines: crate::tls::handshake_deadline::HandshakeDeadlines,
    /// Pending close retries: (conn_index, retries). Drained each tick.
    pub(crate) pending_close_retries: Vec<(u32, u8)>,
    /// `Shutdown` SQEs the ring refused: (conn_index, generation). The write
    /// half already reads `Shutdown` and `shutdown_inflight` is set, so the
    /// Close waits for the FIN; `drain_shutdown_retries` pushes each again
    /// on the close-retry backoff and drops one whose slot has been released
    /// (its generation changed): nothing waits on the flag for a released
    /// slot, and `reset_send_state` clears it at reactivation.
    pub(crate) pending_shutdown_retries: Vec<(u32, u32)>,
    /// `abort`'s lone disconnects the ring refused: (conn_index, generation).
    /// The connection's `disconnect` reads `Disconnect::Alone`, so the
    /// `Close` waits; `drain_disconnect_retries` pushes each again on the
    /// close-retry backoff and drops one whose slot has been released.
    pub(crate) pending_disconnect_retries: Vec<(u32, u32)>,
    /// Connections whose queued head send could not be pushed (SQ still
    /// full after submit): (conn_index, generation). Drained each iteration
    /// by `drain_send_retries` until the push goes through; the entry stays
    /// at the queue head with `in_flight = true` meanwhile, so stream order
    /// and the close deferral are preserved.
    pub(crate) pending_send_retries: Vec<(u32, u32)>,
    /// Awaited sends that no CQE will ever settle, in settle order and keyed
    /// by the id the submitting future holds. Drained by the event loop into
    /// `Executor::complete_send`; the driver never touches the `Executor`
    /// itself.
    ///
    /// The payload is an `io::Result`, as in mio's `settled_sends`, because
    /// what unites these entries is the missing completion, not a failure: a zero-length
    /// message (and a TLS one whose plaintext produced no record) queues no
    /// SQE at all and still has to resolve — with `Ok`, and with the same
    /// value mio reports for it.
    ///
    /// Two producers, and both exist because there is no CQE behind them.
    /// `DriverCtx::send_awaited`, `SendBuilder::submit_awaited` and
    /// `DriverCtx::send_bounded` settle here when they finish a send
    /// synchronously, for the same reason mio has a completion queue at all:
    /// a `DriverCtx` is a borrow of driver fields with no executor access.
    /// Teardown (`release_queued_sends`, via `drain_conn_send_queue`,
    /// `force_finalize_close` and `reset_send_state`) settles here because
    /// the `BuiltSend`s it destroys were never submitted.
    ///
    /// `run_shutdown` pushes here too, into a queue nobody will drain. That
    /// is correct: the executor is going away with the driver, exactly as
    /// mio's `Driver::drop` produces no completions.
    pub(crate) settled_sends: VecDeque<(SendId, io::Result<u32>)>,
    /// Connections `arm_direct_recv_or_close` closed because it could not arm
    /// their receive — no room under `recv_accumulator_max` or in the TLS
    /// engine's buffer — with the error the
    /// reader is owed, keyed by `(conn_index, generation)`. Drained by the
    /// caller into `Executor::fail_recv` before the woken reader is polled;
    /// the driver never touches the `Executor` itself.
    pub(crate) recv_aborts: VecDeque<(u32, u32, io::Error)>,
    /// Per connection index: a failed send whose connection's socket is
    /// read before its read half ends (`AsyncEventLoop::abort_connection`).
    /// The reader gets the error once the receive that reads the socket
    /// completes, and a Close the task requested meanwhile waits for it
    /// (`try_finalize_close`). An entry whose generation is not the
    /// connection's is stale.
    pub(crate) abort_drains: Vec<Option<AbortDrain>>,
    /// Per sink connection index: the source connection index and
    /// generation of a `forward_to_conn` sending into it. The forward may be
    /// parked on its source, so it is woken when a failed send or receive
    /// shuts the sink's write half
    /// (`AsyncEventLoop::shut_write_after_failure`) and when the sink closes
    /// (`handle_close`). An entry whose source generation is not the
    /// source's is stale.
    pub(crate) forward_feeder: Vec<Option<(u32, u32)>>,
    /// Set whenever a copy-pool slot goes back to the pool, so the event
    /// loop can call `Executor::wake_send_capacity` once per iteration
    /// instead of once per released slot. The event loop clears it.
    ///
    /// Mirrors mio's field of the same name, and the wake has the same
    /// placement — last in the run-loop body — for the same reason:
    /// `pending_finalize_closes` is drained after the final
    /// `drain_completions`, so a wake from inside the completion drain would
    /// leave teardown's released slots unsignalled until after a
    /// `submit_and_wait` that can block.
    pub(crate) capacity_released: bool,
    /// Keep each connection's `room_waited` and `send_waited`, and set
    /// `capacity_released` when a connection's sends go idle: the worker's
    /// order is `SendAdmissionOrder::Budget`, which reads them
    /// (`send_idle`). Off under `Strict`.
    pub(crate) track_room_waits: bool,
    /// Connections whose Close is owed to the event loop's end-of-iteration
    /// drain, which runs `try_finalize_close` for each. `close_connection`
    /// (read error, task exit, setup failure) registers a
    /// connection when it requests its close with nothing outstanding,
    /// `DriverCtx::close` whenever it requests one, and
    /// `defer_finalize_close` registers it from the completion that drains
    /// its sends or `Shutdown`. The drain runs
    /// after `poll_ready_tasks`, so a task woken in the same iteration is
    /// polled, and a send it queues drains, before the Close is committed
    /// (#371).
    pub(crate) pending_finalize_closes: Vec<u32>,
    /// Connections whose close `finalize_pending_closes` holds because a
    /// bounded send the connection's task left waiting at its return is
    /// still in the admission FIFO (`AsyncEventLoop::close_held_for_waiting_send`).
    /// Checked at the end of every iteration, not on `pending_finalize_closes`,
    /// which would keep the worker from blocking while the send waits. An
    /// entry leaves once the send has left the FIFO (admitted, cancelled or
    /// failed), and the close is then registered for the drain again.
    pub(crate) closes_held_for_sends: Vec<u32>,
    /// Scratch buffers swapped with the corresponding `pending_*_retries`
    /// queue at drain time so the per-tick drain reuses a single allocation
    /// across ticks (the primary queue is left empty for in-iteration
    /// re-enqueues; `drain(..)` on the scratch keeps its capacity).
    pub(crate) resubmit_retry_scratch: Vec<(u32, u32, u64)>,
    pub(crate) send_retry_scratch: Vec<(u32, u32)>,
    /// Per-worker UDP socket state.
    pub(crate) udp_sockets: Vec<UdpSocketState>,
    /// NVMe device tracking table. `None` when NVMe is not configured.
    pub(crate) nvme_devices: Option<crate::nvme::NvmeDeviceTable>,
    /// NVMe command slab for tracking in-flight commands. `None` when NVMe is not configured.
    pub(crate) nvme_cmd_slab: Option<crate::nvme::NvmeCmdSlab>,
    /// Base offset in the fixed file table for NVMe device fds.
    /// NVMe devices are registered at `nvme_fd_base + device_index`.
    pub(crate) nvme_fd_base: u32,
    /// Filesystem file tracking table. `None` when fs is not configured.
    pub(crate) fs_files: Option<crate::fs::FsFileTable>,
    /// Filesystem command slab for tracking in-flight commands. `None` when not configured.
    pub(crate) fs_cmd_slab: Option<crate::fs::FsCmdSlab>,
    /// Base offset in the fixed file table for filesystem file fds.
    pub(crate) fs_fd_base: u32,
    /// Direct I/O file table, in the same form as `fs_files`. `None` when
    /// direct I/O is not configured.
    pub(crate) direct_io_files: Option<crate::fs::FsFileTable>,
    /// Direct I/O command slab. `None` when direct I/O is not configured.
    pub(crate) direct_io_cmd_slab: Option<crate::fs::FsCmdSlab>,
    /// Base offset in the fixed file table for direct I/O file fds, after
    /// the filesystem range.
    pub(crate) direct_io_fd_base: u32,
    /// Set by [`run_shutdown`](Self::run_shutdown) when its drain ended, at
    /// the bound or on a ring error, with an fs, direct I/O or NVMe command
    /// still in flight. The kernel can still use the command's buffer or statx
    /// box, so the worker leaks its event loop instead of dropping it (#824).
    pub(crate) disk_io_outstanding: bool,
}

impl Driver {
    /// Create a new driver for a worker thread.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        config: &Config,
        accept_rx: Option<crate::handoff::Receiver<crate::acceptor::AcceptedConn>>,
        eventfd: RawFd,
        shutdown_flag: Arc<AtomicBool>,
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
    ) -> Result<Self, crate::error::Error> {
        config.validate()?;
        let mut ring = Ring::setup(config)?;

        let mut fixed_buffers =
            FixedBufferRegistry::new(&config.registered_regions, config.max_registered_regions);

        // With `tls_send_zc_registered` in effect (launch turned it off unless
        // the probe passed a fixed `SENDMSG_ZC` for the pool's kind of
        // memory), the pool takes one registered buffer past the regions'
        // slots (RINGLINE-64). On base pages it is advised `MADV_NOHUGEPAGE`
        // before anything touches it; on huge pages it is mapped 2 MiB-aligned,
        // advised `MADV_HUGEPAGE` and prefaulted. Registered only if smaps then
        // shows it in the kind of memory the probe passed.
        let mut tls_zc_fixed_buf = None;
        let mut send_copy_pool;
        if config.registers_send_pool() {
            let huge = config.tls_send_zc_pool_huge_pages;
            send_copy_pool = if huge {
                SendCopyPool::new_huge(config.send_copy_count, config.send_copy_slot_size)
            } else {
                SendCopyPool::new(config.send_copy_count, config.send_copy_slot_size)
            };
            let mut region = send_copy_pool.registration_region(huge);
            if huge || config.prefault_buffers {
                send_copy_pool.prefault();
            }
            let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap_or_default();
            region.base_pages =
                crate::backend::uring::fixed_send::in_base_pages_by(&smaps, &region);
            let anon_huge_kib =
                crate::smaps::anon_huge_kib_in(&smaps, region.ptr() as usize, region.len());
            let modes = crate::backend::uring::fixed_send::allowed().for_region(region.base_pages);
            let names = if !modes.multi {
                format!(
                    "no: the probe did not pass a fixed SENDMSG_ZC for {} ({}); the pool is not \
                     registered and runs are sent from plain iovecs",
                    if region.base_pages {
                        "base pages"
                    } else {
                        "memory not in base pages"
                    },
                    crate::backend::uring::fixed_send::describe(
                        &crate::backend::uring::fixed_send::probe_once()
                            .for_region(region.base_pages)
                    )
                )
            } else {
                let slot = fixed_buffers.push_send_pool(&region);
                tls_zc_fixed_buf = Some(slot);
                format!("yes, registered buffer {slot}")
            };
            let line = format!(
                "send pool for TLS zero-copy runs: {} bytes, {} requested, base_pages={}, \
                 AnonHugePages={anon_huge_kib} kB; runs name the pool: {names}",
                region.len(),
                if huge { "huge pages" } else { "base pages" },
                region.base_pages,
            );
            if modes.multi {
                log::info!("{line}");
            } else {
                log::warn!("{line}");
            }
        } else {
            send_copy_pool = SendCopyPool::new(config.send_copy_count, config.send_copy_slot_size);
            if config.prefault_buffers {
                send_copy_pool.prefault();
            } else {
                send_copy_pool.no_huge_pages();
            }
        }

        let udp_count = config.udp_bind.len() as u32;
        let udp_provided_bufs = (0..udp_count)
            .map(|i| {
                ProvidedBufRing::new(
                    config.udp_recv_buffer.bgid + i as u16,
                    config.udp_recv_buffer.ring_size,
                    config.udp_recv_buffer.buffer_size,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let nvme_max = config
            .nvme
            .as_ref()
            .map(|n| n.max_devices as u32)
            .unwrap_or(0);
        let fs_max = config.fs.as_ref().map(|f| f.max_files as u32).unwrap_or(0);

        // Register resources with the kernel
        ring.register_buffers(&fixed_buffers)?;
        ring.register_files_sparse(config.max_connections + config.extra_fixed_file_slots())?;
        for udp_bufs in &udp_provided_bufs {
            ring.register_buf_ring(udp_bufs)?;
        }

        let connections = ConnectionTable::new(config.max_connections);
        if config.send_admission_order.lets_pass() {
            send_copy_pool.track_passing();
        }
        let send_slab = InFlightSendSlab::new(config.send_slab_slots);
        let mut accumulators = AccumulatorTable::new_with_max(
            config.max_connections,
            config.recv_accumulator_capacity,
            config.recv_accumulator_max,
        );
        accumulators.set_direct_pool_max(config.recv_direct_pool_max);

        // Deadline flush: disabled when SQPOLL (kernel polls SQ) or interval is 0.
        let flush_interval = if config.sqpoll || config.flush_interval_us == 0 {
            None
        } else {
            Some(Duration::from_micros(config.flush_interval_us))
        };

        let tls_table = {
            // Any per-listener config counts: a process can terminate TLS on
            // one listener with no process-wide config set at all, and without
            // this the table would not exist for it to use.
            let has_server =
                config.tls.is_some() || config.listener_tls.iter().any(|t| t.is_some());
            let has_client = config.tls_client.is_some();
            if has_server || has_client {
                Some(crate::tls::TlsTable::with_listener_configs(
                    config.max_connections,
                    config.tls.as_ref().map(|tc| tc.rustls_config().clone()),
                    config
                        .tls_client
                        .as_ref()
                        .map(|tc| tc.rustls_config().clone()),
                    config
                        .listener_tls
                        .iter()
                        .map(|slot| slot.as_ref().map(|tc| tc.rustls_config().clone()))
                        .collect(),
                ))
            } else {
                None
            }
        };

        let mut connect_addrs = Vec::with_capacity(config.max_connections as usize);
        connect_addrs.resize(config.max_connections as usize, unsafe {
            std::mem::zeroed()
        });

        let connect_addr_lens = vec![0; config.max_connections as usize];

        let mut send_queues = Vec::with_capacity(config.max_connections as usize);
        for _ in 0..config.max_connections {
            send_queues.push(ConnSendState::new());
        }

        // Set up UDP sockets.
        let mut udp_sockets = Vec::with_capacity(config.udp_bind.len());
        for (udp_idx, bind_addr) in config.udp_bind.iter().enumerate() {
            let fd_index = config.max_connections + udp_idx as u32;
            let connect_peer = config.udp_connect_peers.get(udp_idx).copied().flatten();
            let state = Self::setup_udp_socket(
                &ring,
                *bind_addr,
                connect_peer,
                fd_index,
                config.udp_send_slots,
                config.udp_gro,
                config.take_udp_reserved(udp_idx),
            )?;
            udp_sockets.push(state);
        }

        let mut driver = Driver {
            ring,
            connections,
            fixed_buffers,
            udp_provided_bufs,
            udp_pending_replenish: Vec::new(),
            udp_awaiting_buffers: Vec::new(),
            send_copy_pool,
            send_slab,
            accumulators,
            forward_zc_consumed: vec![0; config.max_connections as usize],
            forward_zc_held: vec![None; config.max_connections as usize],
            forward_hold_cap: config.forward_hold_cap,
            zero_copy_hold_cap: config.zero_copy_hold_cap,
            zero_copy_copied_fallback: config.zero_copy_copied_fallback,
            tls_send_zc_threshold: config.tls_send_zc_threshold,
            tls_zc_fixed_buf,
            forwards_recv_buf: vec![false; config.max_connections as usize],
            forward_recv_held: vec![false; config.max_connections as usize],
            forward_recv_held_conns: Vec::new(),
            arrival: (0..config.max_connections)
                .map(|_| crate::recv::arrival::ArrivalLog::default())
                .collect(),
            recv_batch: crate::recv::arrival::BatchClock::new(),
            recv_half_taken: vec![false; config.max_connections as usize],
            send_half_taken: vec![false; config.max_connections as usize],
            accept_rx,
            merged_listeners: config.merged_listeners.clone(),
            merged_accept_live: config.merged_accept_live.clone(),
            merged_accept_arms: vec![AcceptArm::Unarmed; config.merged_listeners.len()],
            merged_accept_retry_at: None,
            #[cfg(test)]
            merged_accept_pushes: 0,
            worker_index: config.worker_index,
            worker_loads: config.worker_loads.clone(),
            accept_state: config.accept_state.clone(),
            worker_accepting: config.worker_accepting.clone(),
            peer_accept: config.peer_accept.clone(),
            eventfd,
            eventfd_buf: [0u8; 8],
            wake_handle: crate::wakeup::WakeFd::from_raw_fd(eventfd),
            flush_interval,
            #[cfg(test)]
            test_fault: config.test_fault.clone(),
            panic_reporter: crate::task_panic::PanicReporter::new(
                config.task_panic_policy,
                shutdown_flag.clone(),
                config.runtime_shutdown.clone(),
            ),
            shutdown_flag,
            shutdown_local: false,
            tls_table,
            connect_addrs,
            connect_addr_lens,
            connect_deadlines: crate::backend::uring::connect_deadlines::ConnectDeadlines::new(),
            pending_connect_cancels: Vec::new(),
            connect_retries: ConnectRetries::new(config.max_connections),
            cqe_batch: Vec::with_capacity(config.sq_entries as usize * 4),
            cqe_cursor: 0,
            tcp_nodelay: config.tcp_nodelay,
            loop_diag: config.loop_diag,
            send_zc_threshold: config.send_zc_threshold,
            fixed_buffer_sends: config.fixed_buffer_sends,
            #[cfg(test)]
            probe_passed: None,
            send_queues,
            close_notify_armed: Vec::new(),
            tls_out_scratch: Vec::new(),
            tls_held_scratch: Vec::new(),
            sealed_dirty: Vec::new(),
            sealed_bytes: 0,
            sealed_gone: Vec::new(),
            bare_fin_closes: 0,
            next_disk_io_seq: 0,
            write_orders: crate::disk_order::WriteOrders::default(),
            direct_recvs: Vec::new(),
            direct_recv_free: Vec::new(),
            hangup_peek_buf: Box::new([0]),
            close_drain_buf: vec![0; crate::backend::CLOSE_DRAIN_BYTES].into_boxed_slice(),
            hangup_rechecks: Vec::new(),
            hangup_poll_retries: Vec::new(),
            hangup_rearms: Vec::new(),
            hangup_rearm_at: None,
            recv_direct_region: config.recv_direct_region,
            defer_recv_arm: config.defer_recv_arm,
            deferred_recv_arms: Vec::new(),
            recv_arm_retries: Vec::new(),
            udp_resend_retries: Vec::new(),
            push_retry: PushRetryBackoff::default(),
            udp_batch_recv_at: std::time::Instant::now(),
            tick_interval: (config.tick_timeout_us > 0)
                .then(|| std::time::Duration::from_micros(config.tick_timeout_us)),
            next_tick: (config.tick_timeout_us > 0).then(|| {
                std::time::Instant::now() + std::time::Duration::from_micros(config.tick_timeout_us)
            }),
            tick_count: 0,
            eventfd_armed: false,
            pending_resubmit_retries: Vec::new(),
            pending_send_pollout_retries: Vec::new(),
            pending_send_probe_retries: Vec::new(),
            pending_sockopt_installs: Vec::new(),
            writable_close_wakes: Vec::new(),
            send_backstop_list: Vec::new(),
            send_backstop_scratch: Vec::new(),
            send_backstop_at: None,
            handshake_deadlines: crate::tls::handshake_deadline::HandshakeDeadlines::new(
                config.tls_handshake_timeout,
                config.max_connections,
            ),
            pending_close_retries: Vec::new(),
            pending_shutdown_retries: Vec::new(),
            pending_disconnect_retries: Vec::new(),
            pending_send_retries: Vec::new(),
            settled_sends: VecDeque::new(),
            recv_aborts: VecDeque::new(),
            abort_drains: (0..config.max_connections).map(|_| None).collect(),
            forward_feeder: vec![None; config.max_connections as usize],
            capacity_released: false,
            track_room_waits: config.send_admission_order.lets_pass(),
            pending_finalize_closes: Vec::new(),
            closes_held_for_sends: Vec::new(),
            resubmit_retry_scratch: Vec::new(),
            send_retry_scratch: Vec::new(),
            udp_sockets,
            nvme_devices: config
                .nvme
                .as_ref()
                .map(|n| crate::nvme::NvmeDeviceTable::new(n.max_devices)),
            nvme_cmd_slab: config
                .nvme
                .as_ref()
                .map(|n| crate::nvme::NvmeCmdSlab::new(n.max_commands_in_flight)),
            nvme_fd_base: config.max_connections + udp_count,
            fs_files: config
                .fs
                .as_ref()
                .map(|f| crate::fs::FsFileTable::new(f.max_files)),
            fs_cmd_slab: config
                .fs
                .as_ref()
                .map(|f| crate::fs::FsCmdSlab::new(f.max_commands_in_flight)),
            fs_fd_base: config.max_connections + udp_count + nvme_max,
            direct_io_files: config
                .direct_io
                .as_ref()
                .map(|d| crate::fs::FsFileTable::new(d.max_files)),
            direct_io_cmd_slab: config
                .direct_io
                .as_ref()
                .map(|d| crate::fs::FsCmdSlab::new(d.max_commands_in_flight)),
            direct_io_fd_base: config.max_connections + udp_count + nvme_max + fs_max,
            disk_io_outstanding: false,
            resolve_rx,
            resolve_tx,
            resolver,
            spawn_rx,
            spawn_tx,
            spawner,
            blocking_rx,
            blocking_tx,
            blocking_pool,
            region_rx,
        };

        // Arm multishot recvmsg for each UDP socket against its buffer
        // group. One SQE per socket stays live in the kernel and fans out a
        // CQE per datagram until the socket's buffer ring is exhausted.
        // Connected sockets use `RecvMsgUdp` too: a plain multishot `RECV`
        // carries no `UDP_GRO` control message and no `MSG_TRUNC` flag, and
        // completes an empty datagram with 0, which ends the multishot (F9).
        for udp_idx in 0..driver.udp_sockets.len() {
            let udp_bgid = driver.udp_provided_bufs[udp_idx].bgid();
            let fd_index = driver.udp_sockets[udp_idx].fd_index;
            let ud = UserData::encode(OpTag::RecvMsgUdp, udp_idx as u32, 0);
            let msghdr_ptr = &*driver.udp_sockets[udp_idx].recv_msghdr as *const libc::msghdr;
            let result = driver
                .ring
                .submit_recvmsg_multishot(fd_index, msghdr_ptr, udp_bgid, ud);
            result.map_err(|e| {
                crate::error::Error::RingSetup(format!(
                    "failed to submit initial UDP multishot recv: {e}"
                ))
            })?;
            driver.udp_sockets[udp_idx].recv_armed = true;
        }

        Ok(driver)
    }

    /// Which guard-only sends from one registered region use its buffer:
    /// none with the setting off, otherwise those the kernel probe passed.
    fn fixed_buffer_sends_now(&self) -> crate::backend::uring::fixed_send::Allowed {
        if !self.fixed_buffer_sends {
            return Default::default();
        }
        #[cfg(test)]
        if let Some(passed) = self.probe_passed {
            return passed;
        }
        crate::backend::uring::fixed_send::allowed()
    }

    /// Construct a [`DriverCtx`] by borrowing driver fields.
    ///
    /// Borrows `self` mutably, so callers cannot access individual driver
    /// fields while the returned `DriverCtx` is live. For cases requiring
    /// simultaneous access to specific fields (e.g., accumulators + ctx),
    /// construct `DriverCtx` inline with explicit field borrows.
    pub(crate) fn make_ctx(&mut self) -> DriverCtx<'_> {
        let fixed_buffer_sends = self.fixed_buffer_sends_now();
        DriverCtx {
            core: crate::driver_ops::DriverCore {
                connections: &mut self.connections,
                send_copy_pool: &mut self.send_copy_pool,
                tls_table: match self.tls_table {
                    Some(ref mut t) => t as *mut crate::tls::TlsTable,
                    None => std::ptr::null_mut(),
                },
                shutdown_requested: &mut self.shutdown_local,
                tcp_nodelay: self.tcp_nodelay,
                send_queues: &mut self.send_queues,
                fs_files: &mut self.fs_files,
                direct_io_files: &mut self.direct_io_files,
                settled_sends: &mut self.settled_sends,
                capacity_released: &mut self.capacity_released,
                ticket_waiting: false,
            },
            ring: &mut self.ring,
            fixed_buffers: &mut self.fixed_buffers,
            send_slab: &mut self.send_slab,
            connect_addrs: &mut self.connect_addrs,
            connect_addr_lens: &mut self.connect_addr_lens,
            send_zc_threshold: self.send_zc_threshold,
            fixed_buffer_sends,
            zero_copy_hold_cap: self.zero_copy_hold_cap,
            tls_send_zc_threshold: self.tls_send_zc_threshold,
            tls_zc_fixed_buf: self.tls_zc_fixed_buf,
            connect_deadlines: &mut self.connect_deadlines,
            connect_retries: &mut self.connect_retries,
            close_notify_armed: &mut self.close_notify_armed,
            nvme_devices: &mut self.nvme_devices,
            nvme_cmd_slab: &mut self.nvme_cmd_slab,
            nvme_fd_base: self.nvme_fd_base,
            fs_cmd_slab: &mut self.fs_cmd_slab,
            fs_fd_base: self.fs_fd_base,
            direct_io_cmd_slab: &mut self.direct_io_cmd_slab,
            direct_io_fd_base: self.direct_io_fd_base,
            pending_finalize_closes: &mut self.pending_finalize_closes,
            pending_shutdown_retries: &mut self.pending_shutdown_retries,
            pending_send_retries: &mut self.pending_send_retries,
            next_disk_io_seq: &mut self.next_disk_io_seq,
            write_orders: &mut self.write_orders,
            parts_id_carried: false,
            sealed_dirty: &mut self.sealed_dirty,
            sealed_bytes: &mut self.sealed_bytes,
        }
    }

    /// Reset per-connection send state for a (re)activated slot.
    ///
    /// A previous occupant's close can leave `in_flight`/`close_pending` set:
    /// its final send CQE can arrive after the slot was released, and the
    /// CQE's identity check correctly refuses to touch the slot's state —
    /// so nothing else clears it. Without this reset the next occupant's
    /// first send parks behind a completion that will never come.
    pub(crate) fn reset_send_state(&mut self, conn_index: u32) {
        self.forwards_recv_buf[conn_index as usize] = false;
        self.forward_recv_held[conn_index as usize] = false;
        let state = &mut self.send_queues[conn_index as usize];
        // Queued-but-unsubmitted sends from the previous occupant hold
        // pool/slab resources; no SQE was submitted for them, so no CQE
        // will release them — do it here.
        let had_queue = !state.queue.is_empty();
        let settles = Self::release_queued_sends(
            &mut state.queue,
            &mut self.send_slab,
            &mut self.send_copy_pool,
        );
        state.in_flight = false;
        state.parked = false;
        state.close_pending = false;
        state.close_submitted = false;
        // Defensive: the close now waits on this, so a slot should never be
        // reactivated with a Shutdown still outstanding. If the gate ever leaks,
        // the next occupant must not inherit the block.
        state.shutdown_inflight = false;
        if let Some(sealed) = state.sealed.take() {
            self.sealed_bytes -= sealed.bytes.len();
        }
        state.aborted = false;
        state.app_closed = false;
        state.task_returned = false;
        state.disconnect = Disconnect::None;
        state.waiting_send = None;
        state.send_poll = SendPoll::None;
        state.pollout_seen = false;
        state.resubmitted_on_pollout = false;
        state.on_send_backstop = false;
        state.writable_task = None;
        state.writable_event = None;
        state.writable_blocked = false;
        state.resubmit_queued = false;
        state.send_probe = SendProbe::None;
        state.sockopt_task = None;
        state.sockopt_req = None;
        state.sockopt_result = None;
        state.zc_copied = false;
        state.zc_copied_reported = false;
        if self.track_room_waits {
            state.room_waited = false;
            state.send_waited = false;
        }
        self.disarm_close_notify_deadline(conn_index);
        // A previous occupant's awaited send can still be sitting in the
        // queue here (its close abandoned the drain); the new occupant must
        // not inherit it, and its caller is still waiting.
        self.fail_send_ids(settles, had_queue);
    }

    /// Clear both half flags for a slot being recycled.
    ///
    /// A half dropped with the task at `handle_close` clears its own flag
    /// (`release_half`, under `with_driver_state`). An occupant that died
    /// without dropping a half, one whose `on_accept` panicked while building
    /// the future, leaves its flags set, and since the flags are indexed by
    /// slot rather than by generation, the next occupant would inherit them.
    ///
    /// Clearing here, at the recycle point, makes that impossible regardless of
    /// how the previous occupant died.
    pub(crate) fn clear_conn_claims(&mut self, conn_index: u32) {
        let idx = conn_index as usize;
        if let Some(taken) = self.recv_half_taken.get_mut(idx) {
            *taken = false;
        }
        if let Some(taken) = self.send_half_taken.get_mut(idx) {
            *taken = false;
        }
    }

    /// The worker's earliest deadline, other than its timers and tick: the
    /// deadline at the front of the handshake queue (possibly a handshake
    /// that has since completed; the wait then ends early), the earliest
    /// close deadline (`close_notify_deadline`) of a connection still
    /// waiting for its sends to drain, the next run of the send backstop, the
    /// deferred hangup poll re-arms (`hangup_rearm_at`), the earliest connect
    /// deadline, the end of a merged accept's backoff
    /// (`merged_accept_retry_at`), the next retry of a refused push
    /// (`push_retry`: the next retry, or now until a retry has been
    /// refused), the next push of a connect whose push the ring refused or
    /// that a full Unix backlog refused (`connect_retries`), and the earliest
    /// delayed UDP re-arm after a receive error (`next_udp_rearm`).
    /// Takes `&mut self` to drop connect deadlines that are no longer live.
    pub(crate) fn next_deadline(&mut self) -> Option<std::time::Instant> {
        let push_retry = (self.push_retries_pending() > 0).then(|| {
            self.push_retry
                .next_at
                .unwrap_or_else(std::time::Instant::now)
        });
        let close = self
            .close_notify_armed
            .iter()
            .filter_map(|&i| {
                let state = &self.send_queues[i as usize];
                state.close_pending.then_some(state.close_notify_deadline)?
            })
            .min();
        let unix_connect = self.connect_retries.next_deadline();
        [
            self.handshake_deadlines.next_deadline(),
            close,
            self.send_backstop_at,
            self.hangup_rearm_at,
            self.connect_deadlines.next_deadline(&self.connections),
            self.merged_accept_retry_at,
            push_retry,
            unix_connect,
            self.next_udp_rearm(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// What the ring refused and the run loop retries under the push-retry
    /// backoff: the entries on `recv_arm_retries`, `udp_resend_retries`,
    /// `pending_send_retries` and `pending_resubmit_retries`, the hangup polls
    /// on `hangup_poll_retries`, a submit the kernel refused with SQEs left
    /// queued (`Ring::submit_refused`), an unarmed merged accept whose arm is
    /// due (`merged_accept_due`), the UDP sockets whose re-arm is due
    /// (`udp_rearms_due`), and the disk-I/O commands queued on the ring
    /// (`Ring::disk_retries_pending`).
    pub(crate) fn push_retries_pending(&self) -> usize {
        self.recv_arm_retries.len()
            + self.udp_resend_retries.len()
            + self.pending_send_retries.len()
            + self.pending_resubmit_retries.len()
            + self.hangup_poll_retries.len()
            + usize::from(self.ring.submit_refused())
            + usize::from(self.merged_accept_due())
            + self.udp_rearms_due()
            + self.ring.disk_retries_pending()
    }

    /// Schedule the next push of `conn_index`'s Connect; see
    /// [`ConnectRetries::schedule`].
    pub(crate) fn schedule_connect_retry(
        &mut self,
        conn_index: u32,
        generation: u32,
        now: std::time::Instant,
    ) {
        self.connect_retries.schedule(conn_index, generation, now);
    }

    /// Park a zero-copy slab entry's resubmission, as a refused push does.
    #[cfg(test)]
    pub(crate) fn push_zc_retry(&mut self, conn_index: u32, generation: u32, slab_idx: u16) {
        let ud = UserData::encode(OpTag::SendMsgZc, conn_index, u32::from(slab_idx));
        self.pending_resubmit_retries
            .push((conn_index, generation, ud.raw()));
    }

    /// Park a coalesced `sendmsg`'s resubmission, as a refused push does.
    #[cfg(test)]
    pub(crate) fn push_coalesced_retry(&mut self, conn_index: u32, generation: u32, slab_idx: u16) {
        let ud = UserData::encode(OpTag::SendMsgCoalesced, conn_index, u32::from(slab_idx));
        self.pending_resubmit_retries
            .push((conn_index, generation, ud.raw()));
    }

    /// Park a copy send's resubmission, as a refused push does.
    #[cfg(test)]
    pub(crate) fn push_copy_retry(
        &mut self,
        conn_index: u32,
        generation: u32,
        pool_slot: u16,
        op: OpTag,
    ) {
        let ud = UserData::encode(
            op,
            conn_index,
            UserData::send_payload(pool_slot, generation),
        );
        self.pending_resubmit_retries
            .push((conn_index, generation, ud.raw()));
    }

    /// The parked zero-copy resubmissions, as (conn_index, generation, slab).
    #[cfg(test)]
    pub(crate) fn zc_retries(&self) -> Vec<(u32, u32, u16)> {
        self.pending_resubmit_retries
            .iter()
            .filter(|(_, _, raw)| {
                !matches!(
                    UserData(*raw).tag(),
                    Some(OpTag::Send | OpTag::TlsSend | OpTag::SendMsgCoalesced)
                )
            })
            .map(|&(c, g, raw)| (c, g, UserData(raw).payload() as u16))
            .collect()
    }

    /// The parked coalesced resubmissions, as (conn_index, generation, slab).
    #[cfg(test)]
    pub(crate) fn coalesced_retries(&self) -> Vec<(u32, u32, u16)> {
        self.pending_resubmit_retries
            .iter()
            .filter(|(_, _, raw)| UserData(*raw).tag() == Some(OpTag::SendMsgCoalesced))
            .map(|&(c, g, raw)| (c, g, UserData(raw).payload() as u16))
            .collect()
    }

    /// The parked copy resubmissions, as (conn_index, generation, slot, tag).
    #[cfg(test)]
    pub(crate) fn copy_retries(&self) -> Vec<(u32, u32, u16, OpTag)> {
        self.pending_resubmit_retries
            .iter()
            .filter_map(|&(c, g, raw)| {
                let ud = UserData(raw);
                match ud.tag() {
                    Some(tag @ (OpTag::Send | OpTag::TlsSend)) => {
                        Some((c, g, UserData::send_payload_slot(ud.payload()), tag))
                    }
                    _ => None,
                }
            })
            .collect()
    }

    /// After the retry drains have run: with nothing left on the retry
    /// lists, reset the backoff; otherwise the ring refused a retry again,
    /// so set the next retry `delay` from `now`, double `delay` up to
    /// `PUSH_RETRY_BACKOFF_MAX`, and count the wait. The worker blocks until
    /// a completion arrives or the retry is due, and the drains run again
    /// after every wait, so a completion that frees room is followed by a
    /// retry at once. Publishes the count to
    /// `metrics::RING_PUSH_RETRIES_PENDING`, and once pushes have been
    /// refused for `PUSH_RETRY_REPORT_AFTER`, logs one line at `warn`.
    pub(crate) fn after_push_retries(&mut self, now: std::time::Instant) {
        let pending = self.push_retries_pending();
        let delta = pending as i64 - self.push_retry.published;
        if delta != 0 {
            metrics::RING_PUSH_RETRIES_PENDING.add(delta);
            self.push_retry.published = pending as i64;
        }
        if pending == 0 {
            let published = self.push_retry.published;
            self.push_retry = PushRetryBackoff {
                published,
                ..PushRetryBackoff::default()
            };
            return;
        }
        let backoff = &mut self.push_retry;
        backoff.next_at = Some(now + backoff.delay);
        backoff.delay = (backoff.delay * 2).min(PUSH_RETRY_BACKOFF_MAX);
        metrics::RING.increment(metrics::ring::PUSH_RETRY_WAITS);
        let since = *backoff.since.get_or_insert(now);
        if !backoff.reported && now.duration_since(since) >= PUSH_RETRY_REPORT_AFTER {
            backoff.reported = true;
            log::warn!(
                "worker {}: the ring has refused submissions for {:.1} s, \
                 {pending} still owed; retrying with waits of up to {} ms \
                 (ringline/ring/push_retries_pending, ringline/ring \
                 op=push_retry_waits)",
                self.worker_index,
                now.duration_since(since).as_secs_f64(),
                PUSH_RETRY_BACKOFF_MAX.as_millis(),
            );
        }
    }

    /// Withdraw this worker's share of `metrics::RING_PUSH_RETRIES_PENDING`,
    /// at worker exit.
    pub(crate) fn unpublish_push_retries(&mut self) {
        if self.push_retry.published != 0 {
            metrics::RING_PUSH_RETRIES_PENDING.sub(self.push_retry.published);
            self.push_retry.published = 0;
        }
    }

    /// Whether a merged listener's accept is unarmed and may be armed now:
    /// the listeners are listening, no backoff is pending, and shutdown has
    /// not begun. While this holds the arm counts as a pending push retry
    /// (`push_retries_pending`), retried at the start of each iteration and
    /// bounding the wait by the backoff.
    pub(crate) fn merged_accept_due(&self) -> bool {
        self.merged_accept_arms.contains(&AcceptArm::Unarmed)
            && self.merged_accept_retry_at.is_none()
            && self
                .merged_accept_live
                .as_ref()
                .is_some_and(|live| live.load(std::sync::atomic::Ordering::Acquire))
            && !self
                .shutdown_flag
                .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Request the close of `conn_index`: mark it `Closing`, set
    /// `close_pending`, and leave its send queue to drain through
    /// `submit_next_queued`. The send handlers register the connection for
    /// the end-of-iteration drain (`defer_finalize_close`); with nothing
    /// queued or in flight, this method registers it itself. The drain's
    /// `try_finalize_close` commits the Close once no send or
    /// `Shutdown` is outstanding.
    pub(crate) fn close_connection(&mut self, conn_index: u32) {
        // A split bounded send between pieces: shut the write half first, so
        // that no later send follows the queued prefix of its message
        // (`ConnSendState::truncate_split_open`).
        let generation = self.connections.generation(conn_index);
        if self.send_queues[conn_index as usize].truncate_split_open(generation) {
            crate::driver_ops::DriverOps::shutdown_write(
                &mut self.make_ctx(),
                crate::handler::ConnId::new(conn_index, generation),
            );
        }
        let established = if let Some(conn) = self.connections.get_mut(conn_index) {
            if conn.close_requested() {
                return; // already closing — avoid double Close SQE
            }
            conn.lifecycle = Lifecycle::Closing;
            conn.established
        } else {
            return;
        };
        // Every close request except `abort`, which wakes the future itself,
        // comes through here, an error's or a peer's as much as the
        // handler's: a `writable` future waiting on it, blocked or armed, is
        // woken and fails.
        if self.send_queues[conn_index as usize]
            .writable_task
            .is_some()
        {
            let generation = self.connections.generation(conn_index);
            self.writable_close_wakes.push((conn_index, generation));
        }
        // The queue is neither released nor submitted here: entries not yet
        // submitted carry bytes the peer is owed, and io_uring does not
        // order independent SQEs (Domain Invariant 2), so they go out one
        // at a time through `submit_next_queued`.
        //
        // Before its handshake (or connect) completes, a connection drains its
        // queue, so the peer receives the rest of the handshake flight and any
        // alert, but only until the close deadline: a peer that stopped
        // reading would otherwise hold the slot while the flight waits for
        // room. `check_close_notify_deadlines` then force-finalizes it.
        if !established {
            self.send_queues[conn_index as usize].close_notify_deadline =
                Some(std::time::Instant::now() + crate::handler::CLOSE_NOTIFY_TIMEOUT);
            if !self.close_notify_armed.contains(&conn_index) {
                self.close_notify_armed.push(conn_index);
            }
        }
        let state = &mut self.send_queues[conn_index as usize];
        state.close_pending = true;
        if state.in_flight {
            // Something is in-flight; wait for its CQE to drain the queue.
            return;
        }
        // Nothing in-flight but queue has items — start the serialized drain:
        // submit only the queue head (submit_next_queued coalesces a safe
        // run) and let each CQE pull the next entry. Pushing the whole queue
        // as parallel SQEs here would let the kernel reorder them (Domain
        // Invariant 2).
        if !state.queue.is_empty() {
            state.in_flight = true;
            // A `false` here means the head was parked (SQ still full):
            // it stays queued with `in_flight = true`, `drain_send_retries`
            // re-pushes it, and `close_pending` keeps the Close deferred
            // behind it until it drains.
            self.submit_next_queued(conn_index);
        } else {
            // Nothing queued: do NOT finalize here. Committing the Close SQE
            // inside this call ran before the task was polled, so a task
            // that read EOF and then sent a response found the Close already
            // committed and its send refused (#371). Hand the finalize to the
            // event loop's end-of-iteration drain — the same path an explicit
            // `DriverCtx::close` takes — so the task gets its poll window and
            // a send queued in it drains under `close_pending` first.
            if !self.pending_finalize_closes.contains(&conn_index) {
                self.pending_finalize_closes.push(conn_index);
            }
        }
    }

    /// Bytes the connection holds that no consumer has taken: the
    /// accumulator and the bytes in the buffer a direct receive holds
    /// (`recv_direct_held`).
    ///
    /// The arrival log takes the first unread stream offset as
    /// `delivered - recv_buffered`.
    pub(crate) fn recv_buffered(&self, conn_index: u32) -> usize {
        self.accumulators.len(conn_index)
            + self
                .connections
                .get(conn_index)
                .map_or(0, |c| c.recv_direct_held)
    }

    /// Bytes a consumer can take now: the accumulator, without the bytes an
    /// in-flight receive holds (`recv_direct_held`).
    pub(crate) fn recv_readable(&self, conn_index: u32) -> usize {
        self.accumulators.len(conn_index)
    }

    /// Record `n` bytes delivered to the connection in the current batch.
    /// Runs before the bytes are placed anywhere.
    pub(crate) fn record_arrival(&mut self, conn_index: u32, n: usize) {
        if n == 0 {
            return;
        }
        self.arrival_trim_if_due(conn_index);
        self.arrival_add(conn_index, n);
    }

    /// Step 1 of a record: trim the arrival log if it is due, using the
    /// current `delivered` and `recv_buffered`.
    pub(crate) fn arrival_trim_if_due(&mut self, conn_index: u32) {
        if self.arrival[conn_index as usize].trim_due() {
            let unread = self.arrival[conn_index as usize]
                .delivered()
                .saturating_sub(self.recv_buffered(conn_index) as u64);
            self.arrival[conn_index as usize].trim(unread);
        }
    }

    /// Start recording a TLS feed: step 1 of a record, then the
    /// `recv_buffered` count the feed's plaintext is measured against.
    pub(crate) fn arrival_feed_start(&mut self, conn_index: u32) -> usize {
        self.arrival_trim_if_due(conn_index);
        self.recv_buffered(conn_index)
    }

    /// Finish recording a TLS feed: add the growth of `recv_buffered` since
    /// [`arrival_feed_start`](Self::arrival_feed_start) returned `before`,
    /// which is the plaintext the feed delivered.
    pub(crate) fn arrival_feed_end(&mut self, conn_index: u32, before: usize) {
        let plaintext = self.recv_buffered(conn_index).saturating_sub(before);
        self.arrival_add(conn_index, plaintext);
    }

    /// Step 2 of a record: add `n` bytes at the current batch's time.
    pub(crate) fn arrival_add(&mut self, conn_index: u32, n: usize) {
        self.arrival[conn_index as usize].add(n as u64, &mut self.recv_batch);
    }

    /// Disarm `conn_index`'s close_notify deadline: clear it and take the
    /// connection off `close_notify_armed`. `swap_remove` is O(n) over a set
    /// bounded by the concurrent TLS shutdowns.
    pub(crate) fn disarm_close_notify_deadline(&mut self, conn_index: u32) {
        self.send_queues[conn_index as usize].close_notify_deadline = None;
        if let Some(pos) = self
            .close_notify_armed
            .iter()
            .position(|&i| i == conn_index)
        {
            self.close_notify_armed.swap_remove(pos);
        }
    }

    /// Submit the deferred `Close` SQE once every pending send and
    /// `Shutdown` for this connection has finished.
    ///
    /// Called from the event loop's end-of-iteration drain of
    /// `pending_finalize_closes` and from `force_finalize_close`.
    /// The send and `Shutdown` completion handlers do not call this:
    /// they call `defer_finalize_close`, so that when the last gating CQE
    /// lands in the same batch as a read error, the Close is committed after
    /// the task woken by the error has been polled.
    pub(crate) fn try_finalize_close(&mut self, conn_index: u32) {
        // A failed send's connection reads its socket before it closes;
        // `finish_abort_drain` puts it on `pending_finalize_closes` when the
        // reading ends.
        if self.abort_drain_pending(conn_index) {
            return;
        }
        let state = &self.send_queues[conn_index as usize];
        let sends_drained = !state.in_flight && state.queue.is_empty();
        // A `Shutdown` SQE still in the kernel names this slot as
        // `Fixed(conn_index)`. `Close` frees the slot for the next accept to
        // register, so submitting it now lets the FIN land on that next
        // connection instead — a live peer, cleanly half-closed, whose next send
        // fails `EPIPE`. `handle_shutdown` registers the connection for the
        // drain once the CQE clears the flag.
        let shutdown_drained = !state.shutdown_inflight;
        // `abort`'s lone disconnect names the slot the same way, and must run
        // before the `Close`: `handle_disconnect` registers the connection
        // for the drain once its CQE lands.
        let disconnect_drained = state.disconnect != Disconnect::Alone;
        if !(state.close_pending && sends_drained && shutdown_drained && disconnect_drained) {
            return;
        }
        // Sealed output the pool had no slots for, the close_notify among it,
        // goes out now if it can; its completion registers the connection
        // for the drain again, and the Close is committed then.
        if self.place_sealed_at_close(conn_index) {
            return;
        }
        let st = &mut self.send_queues[conn_index as usize];
        st.close_pending = false;
        // From here the Close is committed (submitted below, or queued for
        // retry): late CQEs must not push new SQEs for this connection.
        st.close_submitted = true;
        // Clear the deadline so the slot's next occupant doesn't inherit it.
        self.disarm_close_notify_deadline(conn_index);
        if self.submit_committed_close(conn_index).is_err() {
            crate::metrics::RING.increment(crate::metrics::ring::CLOSE_SUBMIT_FAILURES);
            // Queue this connection for retry on a later tick. (An earlier
            // version rebuilt the whole retry vec here — aging every other
            // entry toward discard and never enqueueing the connection whose
            // close just failed, leaking its fd and slot permanently.)
            self.pending_close_retries.push((conn_index, 0));
        }
    }

    /// Arm the connection's `SendPollOut`, one shot or multishot, or queue
    /// it on `pending_send_pollout_retries` if the SQ is full. See
    /// `AsyncEventLoop::wait_for_room`.
    pub(crate) fn arm_send_poll(&mut self, conn_index: u32, multi: bool) {
        let generation = self.connections.generation(conn_index);
        let armed = self.ring.submit_send_pollout(conn_index, generation, multi);
        let state = &mut self.send_queues[conn_index as usize];
        state.send_poll = match (armed.is_ok(), multi) {
            (true, true) => SendPoll::Multi,
            (true, false) => SendPoll::OneShot,
            (false, _) => {
                self.pending_send_pollout_retries
                    .push((conn_index, generation, multi));
                SendPoll::Pending
            }
        };
    }

    /// Arm the connection's `SendPollProbe` for a `writable` future, or
    /// queue it on `pending_send_probe_retries` if the SQ is full. Nothing
    /// is armed while one is armed or queued.
    pub(crate) fn arm_send_probe(&mut self, conn_index: u32) {
        if self.send_queues[conn_index as usize].send_probe != SendProbe::None {
            return;
        }
        let generation = self.connections.generation(conn_index);
        let armed = self.ring.submit_send_probe(conn_index, generation);
        self.send_queues[conn_index as usize].send_probe = if armed.is_ok() {
            SendProbe::Armed
        } else {
            self.pending_send_probe_retries
                .push((conn_index, generation));
            SendProbe::Pending
        };
    }

    /// Submit the `FixedFdInstall` of a `SockOptFuture` on
    /// `conn_index`, or queue it on `pending_sockopt_installs` if the SQ is
    /// full: a full SQ is backpressure, not the future's error.
    pub(crate) fn submit_sockopt_install(&mut self, conn_index: u32) {
        let generation = self.connections.generation(conn_index);
        if self
            .ring
            .submit_sockopt_install(conn_index, generation)
            .is_err()
        {
            self.pending_sockopt_installs.push((conn_index, generation));
        }
    }

    /// Submit the `Close` of a connection whose close is committed, after
    /// cancelling its `SendPollOut` and any `SendPollProbe`: a poll holds the
    /// socket open past the `Close`, and a multishot one outlives a shutdown
    /// lead. After `abort` on a TCP connection (`Disconnect::WithClose`) the
    /// disconnect, the lead and the `Close` go as one chain. On an error the
    /// caller retries this, chain included; a cancel that went through is not
    /// repeated.
    pub(crate) fn submit_committed_close(&mut self, conn_index: u32) -> io::Result<()> {
        let generation = self.connections.generation(conn_index);
        let state = &mut self.send_queues[conn_index as usize];
        if matches!(state.send_poll, SendPoll::OneShot | SendPoll::Multi) {
            self.ring
                .submit_cancel_send_pollout(conn_index, generation)?;
        }
        state.send_poll = SendPoll::None;
        // A `writable` probe completes at once on a half-closed peer, but
        // on a multishot armed for an `EAGAIN` after a `POLLOUT` it can stay
        // in the kernel until the socket is writable, holding the socket as
        // the poll does.
        if state.send_probe == SendProbe::Armed {
            self.ring.submit_cancel_send_probe(conn_index, generation)?;
        }
        self.send_queues[conn_index as usize].send_probe = SendProbe::None;
        let state = &mut self.send_queues[conn_index as usize];
        let with_disconnect = state.disconnect == Disconnect::WithClose;
        let lead = self.ring.close_lead();
        if with_disconnect {
            self.ring.submit_abort_close(conn_index, generation, lead)?;
            self.send_queues[conn_index as usize].disconnect = Disconnect::None;
            return Ok(());
        }
        if self.close_drains(conn_index) {
            let buf = self.close_drain_buf.as_mut_ptr();
            let len = self.close_drain_buf.len() as u32;
            // SAFETY: `close_drain_buf` is the driver's and never read; the
            // receive completes without waiting.
            return unsafe {
                self.ring
                    .submit_close_draining(conn_index, generation, lead, buf, len)
            };
        }
        self.ring.submit_close(conn_index, generation, lead)
    }

    /// Whether `conn_index`'s `Close` goes behind a `CloseDrain` receive
    /// (`Ring::submit_close_draining`): an established TLS connection whose
    /// read half is open. Until the peer's FIN arrives a TLS connection
    /// receives only for a parked read, so records, a close_notify, tickets
    /// or a KeyUpdate can be queued unread when its task returns
    /// (RINGLINE-57). An `abort` closes
    /// through `submit_abort_close`, whose reset discards them anyway.
    fn close_drains(&self, conn_index: u32) -> bool {
        self.tls_table.as_ref().is_some_and(|t| t.has(conn_index))
            && self.connections.get(conn_index).is_some_and(|c| {
                c.established && matches!(c.read, crate::connection::ReadHalf::Open)
            })
    }

    /// `abort`: close `conn_index` now, failing its queued sends and
    /// releasing their pool slots and slab entries, without the
    /// close_notify. Returns `false`, having done nothing, when the
    /// connection is gone, was aborted already, or its `Close` is committed.
    ///
    /// The caller (`ConnCtx::abort`) has failed the reader and the sends
    /// waiting for capacity or in flight. Here, as `close_connection` and
    /// `force_finalize_close` do: the connection is marked closing, its queued
    /// sends are failed and released, and its sealed output is dropped.
    /// On TCP the `Close` is preceded by a disconnect
    /// (`Ring::submit_abort_close`), which resets the socket and purges its
    /// write queue, so the zero-copy notifications of the sends the kernel
    /// holds land and release their slab entries without waiting for the fixed
    /// file's release (before Linux 6.13, the end of older requests on any
    /// connection). A send still in the kernel completes (with an error or a
    /// short count) and releases its own slot or slab entry.
    ///
    /// The `Close` is committed here, pushed or queued for retry as the whole
    /// chain, except while a `Shutdown` from `shutdown_write` is in flight:
    /// the `Close` frees the slot that `Shutdown` names (#518). Then the
    /// disconnect goes alone (`Disconnect::Alone`), and the `Shutdown`'s and
    /// the disconnect's completions let `try_finalize_close` commit the lead
    /// and the `Close`. Nothing is queued ahead of either, so the drain
    /// sends nothing.
    pub(crate) fn abort(&mut self, conn_index: u32) -> bool {
        let ci = conn_index as usize;
        let Some(conn) = self.connections.get_mut(conn_index) else {
            return false;
        };
        let generation = conn.generation;
        let state = &self.send_queues[ci];
        if state.aborted || state.close_submitted {
            return false;
        }
        conn.lifecycle = Lifecycle::Closing;
        // An abort ends a failed send's reading of the socket: the Close is
        // committed below, so no receive may follow it, and the reader gets
        // the abort's error, not the send's. A drain receive that completes
        // later is stale.
        conn.abort_draining = false;
        self.abort_drains[ci] = None;
        self.send_queues[ci].aborted = true;
        // No close_notify follows an abort, so dropping the sealed output
        // is not counted as a bare-FIN close.
        if self.take_sealed(conn_index).is_some_and(|s| s.close_notify) {
            self.drop_retained_close_notify_flag(conn_index);
        }
        let state = &mut self.send_queues[ci];
        let had_queue = !state.queue.is_empty();
        let settles = Self::release_queued_sends(
            &mut state.queue,
            &mut self.send_slab,
            &mut self.send_copy_pool,
        );
        state.in_flight = false;
        state.parked = false;
        // A pending write shutdown is never issued: its queue is gone. One
        // in flight, or on `pending_shutdown_retries`, stays recorded.
        if let Some(cs) = self.connections.get_mut(conn_index)
            && matches!(cs.write, WriteHalf::ShutdownPending)
        {
            cs.write = WriteHalf::Open;
        }
        self.fail_send_ids(settles, had_queue);
        self.disarm_close_notify_deadline(conn_index);
        let tcp = !self.conn_peer_is_unix(conn_index);
        let state = &mut self.send_queues[ci];
        if state.shutdown_inflight {
            // An open connection has no close pending yet; the `Shutdown`'s
            // completion reaches `try_finalize_close` through it.
            state.close_pending = true;
            if tcp {
                state.disconnect = Disconnect::Alone;
                if self.ring.submit_disconnect(conn_index, generation).is_err() {
                    self.pending_disconnect_retries
                        .push((conn_index, generation));
                }
            }
            return true;
        }
        // Committed from here, as in `try_finalize_close`: late CQEs must not
        // push new SQEs for this connection.
        state.close_pending = false;
        state.close_submitted = true;
        if tcp {
            state.disconnect = Disconnect::WithClose;
        }
        if self.submit_committed_close(conn_index).is_err() {
            crate::metrics::RING.increment(crate::metrics::ring::CLOSE_SUBMIT_FAILURES);
            self.pending_close_retries.push((conn_index, 0));
        }
        true
    }

    /// Register a connection whose close is pending on
    /// `pending_finalize_closes`, so the event loop's end-of-iteration drain
    /// runs `try_finalize_close` for it after this iteration's task poll.
    /// Called from the completion handlers once the queue state has been
    /// updated. Does nothing for a connection whose close is not pending or
    /// is already committed.
    pub(crate) fn defer_finalize_close(&mut self, conn_index: u32) {
        if !self.send_queues[conn_index as usize].close_pending {
            return;
        }
        if !self.pending_finalize_closes.contains(&conn_index) {
            self.pending_finalize_closes.push(conn_index);
        }
    }

    /// Force a deferred close whose drain will never finish (close_notify
    /// deadline elapsed — the peer stopped reading, so the queued/in-flight
    /// sends are stuck). Deliberately abandons outstanding work: queued
    /// (never-submitted) sends are released here; the in-flight send
    /// SQEs are left to the kernel. The Close does not cancel them; the
    /// `CloseLead` linked ahead of it ends them (a shutdown before Linux
    /// 6.13, a cancel from 6.13). Their CQEs (`-ECANCELED`, `EPIPE`, or a
    /// partial count) usually land before the Close CQE. They then find
    /// `close_submitted` set, release their slot or slab entry, and fail
    /// their send without pushing an SQE. A CQE that lands after the Close CQE
    /// fails the generation check and releases only its own slot. The next
    /// occupant is protected by `reset_send_state` at reactivation. A send
    /// waiting for room has only its poll in the kernel: `try_finalize_close`
    /// cancels that, and the poll's CQE or `handle_close` fails the send. A
    /// `Shutdown` in the kernel, or parked on `pending_shutdown_retries`,
    /// still holds the Close until its CQE lands; `handle_shutdown` then
    /// registers the connection for the end-of-iteration drain, which
    /// commits it. The deadline is disarmed here, so this runs once per
    /// close.
    pub(crate) fn force_finalize_close(&mut self, conn_index: u32) {
        // The drain is stuck, so sealed output would stall the same way:
        // drop it with the queued sends.
        self.drop_sealed(conn_index);
        let state = &mut self.send_queues[conn_index as usize];
        let had_queue = !state.queue.is_empty();
        let settles = Self::release_queued_sends(
            &mut state.queue,
            &mut self.send_slab,
            &mut self.send_copy_pool,
        );
        state.in_flight = false;
        state.parked = false;
        // The sends a `ShutdownPending` waited behind were released above,
        // so no `Shutdown` will be issued for it (`submit_next_queued`
        // issues a pending one when the queue empties, and a late send CQE
        // can reach it after the Close). A `Shutdown` already in the kernel,
        // or parked on `pending_shutdown_retries`, stays recorded:
        // `try_finalize_close` waits for its CQE, and a repeat
        // `shutdown_write` must not submit a second one.
        if let Some(cs) = self.connections.get_mut(conn_index)
            && matches!(cs.write, WriteHalf::ShutdownPending)
        {
            cs.write = WriteHalf::Open;
        }
        self.fail_send_ids(settles, had_queue);
        // Disarm whether or not the Close commits now: the queue is
        // abandoned, and if a `Shutdown` holds the Close its CQE commits it.
        self.disarm_close_notify_deadline(conn_index);
        self.try_finalize_close(conn_index);
    }

    /// Submit the next queued send for a connection to the ring.
    ///
    /// Returns `true` if an SQE was pushed (the entries it covers are popped
    /// only then). Returns `false` with an empty queue when the connection
    /// went idle: `in_flight` is cleared and a deferred shutdown/close fires.
    /// Returns `false` with a non-empty queue when the head could not be
    /// pushed (SQ still full after submit): the entry is *parked* — it stays
    /// at the queue head, `in_flight` stays `true`, and the connection is on
    /// `pending_send_retries` for `drain_send_retries` to re-push next
    /// iteration, and each iteration after until the ring takes it. Nothing
    /// is dropped or released on that path (Domain Invariant 7).
    pub(crate) fn submit_next_queued(&mut self, conn_index: u32) -> bool {
        // Clear the finished send's wait state.
        let state = &mut self.send_queues[conn_index as usize];
        state.pollout_seen = false;
        state.resubmitted_on_pollout = false;
        self.submit_next_queued_inner(conn_index)
    }

    /// A completion on `conn_index` settled one or more awaited sends, which
    /// ends them whatever number of SQEs carried their chunks. Call it once
    /// per completion, not once per send it settles: the sends of one
    /// completion waited or not together, and a second call would clear
    /// what the first recorded. Under `SendAdmissionOrder::Budget`, whether
    /// any SQE since the previous call waited for room becomes the
    /// connection's `room_waited`, and the next send starts with none. A
    /// send without an id (a TLS handshake record or close_notify) ends
    /// nothing here: a wait of its carries to the next completion that does,
    /// and the `room_waited` that `wait_for_room` set stays meanwhile.
    pub(crate) fn end_logical_send(&mut self, conn_index: u32) {
        if self.track_room_waits {
            let state = &mut self.send_queues[conn_index as usize];
            state.room_waited = std::mem::take(&mut state.send_waited);
        }
    }

    /// Whether `conn_index` has no send queued or in flight and its most recent
    /// send did not wait for room in the socket: the condition
    /// `SendAdmissionOrder::Budget` puts on the connection of a send that
    /// passes a waiting head. Meaningful only while `track_room_waits` is set.
    pub(crate) fn send_idle(&self, conn_index: u32) -> bool {
        let state = &self.send_queues[conn_index as usize];
        state.queue.is_empty() && !state.in_flight && !state.room_waited
    }

    /// Whether the connection is Unix-domain. The kernel refuses `SENDMSG_ZC`
    /// on a Unix socket with `EOPNOTSUPP` (#829).
    pub(crate) fn conn_peer_is_unix(&self, conn_index: u32) -> bool {
        conn_is_unix(self.connections.get(conn_index))
    }

    /// Record that the kernel copied a zero-copy send on `conn_index`
    /// (`IORING_NOTIF_USAGE_ZC_COPIED`), whose generation the caller has
    /// checked; counted once per connection in `ringline/pool`
    /// `send_zc_copied` (#842). Sets `zc_copied` only while
    /// `zero_copy_copied_fallback` is on.
    pub(crate) fn note_zc_copied(&mut self, conn_index: u32) {
        let state = &mut self.send_queues[conn_index as usize];
        if !state.zc_copied_reported {
            state.zc_copied_reported = true;
            metrics::POOL.increment(metrics::pool::SEND_ZC_COPIED);
        }
        if self.zero_copy_copied_fallback {
            state.zc_copied = true;
        }
    }

    /// [`submit_next_queued`](Self::submit_next_queued) without clearing the
    /// finished send's wait state, for `drain_send_retries`, which re-pushes
    /// a parked head and has no finished send.
    pub(crate) fn submit_next_queued_inner(&mut self, conn_index: u32) -> bool {
        let ci = conn_index as usize;

        let generation = self.connections.generation(conn_index);
        let zc_min = tls_zc_min(
            self.tls_send_zc_threshold,
            self.tls_table.as_ref().is_some_and(|t| t.has(conn_index)),
            self.conn_peer_is_unix(conn_index) || self.send_queues[ci].zc_copied,
            || {
                self.send_slab
                    .zero_copy_over_cap(conn_index, generation, self.zero_copy_hold_cap)
            },
        );
        if let Some(pushed) = submit_coalesced_run(
            RunParts {
                ring: &mut self.ring,
                send_slab: &mut self.send_slab,
                send_copy_pool: &mut self.send_copy_pool,
                send_queues: &mut self.send_queues,
                pending_send_retries: &mut self.pending_send_retries,
                zc_min,
                zc_fixed_buf: self.tls_zc_fixed_buf,
            },
            conn_index,
            generation,
        ) {
            return pushed;
        }

        let state = &mut self.send_queues[ci];
        if !state.queue.is_empty() {
            // Peek, don't pop: on a push failure the entry must stay at the
            // head so the retry re-pushes the same bytes in the same order.
            let pushed = {
                let front = &state.queue[0];
                unsafe { self.ring.push_sqe(&front.entry) }
            };
            return match pushed {
                Ok(()) => {
                    state.queue.pop_front();
                    state.parked = false;
                    true
                }
                Err(_) => {
                    // SQ still full after submit: park at the head. Nothing
                    // is released and `in_flight` stays true; see
                    // `drain_send_retries` for the retry.
                    state.parked = true;
                    let generation = self.connections.generation(conn_index);
                    self.pending_send_retries.push((conn_index, generation));
                    false
                }
            };
        }

        // Queue empty: the connection is idle.
        state.in_flight = false;
        state.parked = false;
        // Under `SendAdmissionOrder::Budget` a waiter on this connection may
        // now pass a waiting head; the end-of-iteration capacity wake looks
        // for it.
        if self.track_room_waits {
            self.capacity_released = true;
        }
        // Submit a deferred shutdown_write now that the queue is drained,
        // unless sealed output still waits: its sends, once served, come
        // back here.
        if self.send_queues[conn_index as usize].sealed.is_none()
            && let Some(cs) = self.connections.get_mut(conn_index)
            && matches!(cs.write, WriteHalf::ShutdownPending)
        {
            let generation = cs.generation;
            cs.write = WriteHalf::Shutdown;
            // The slot must now outlive the SQE, pushed or parked: see
            // `shutdown_inflight`.
            self.send_queues[conn_index as usize].shutdown_inflight = true;
            if self.ring.submit_shutdown(conn_index, generation).is_err() {
                // Refused (ring backpressure): parked, and pushed again by
                // `drain_shutdown_retries`, as a refused send or Close is.
                self.pending_shutdown_retries.push((conn_index, generation));
            }
        }
        // Register a deferred close now that nothing is in flight and the
        // queue is empty. The ZC completion path reaches here without a
        // `defer_finalize_close` call of its own, so without this a
        // close_pending connection would leak its fd and slot.
        self.defer_finalize_close(conn_index);
        false
    }

    /// Submit a built send SQE, or queue it if a send is already in flight.
    ///
    /// This is the Driver-level equivalent of `DriverCtx::submit_or_queue`,
    /// used by `queue_built_sends`, and carries the same contract:
    /// infallible, the entry is committed to the connection's stream on
    /// return. If the push fails (SQ still full after submit) the entry is
    /// parked at the head of the (empty) queue with `in_flight = true` and
    /// the connection is registered on `pending_send_retries`;
    /// `drain_send_retries` re-pushes it.
    pub(crate) fn submit_or_queue_send(
        &mut self,
        conn_index: u32,
        built: crate::handler::BuiltSend,
    ) {
        // A non-empty queue implies `in_flight`, which `submit_next_queued`
        // relies on.
        let state = &mut self.send_queues[conn_index as usize];
        if state.in_flight {
            state.queue.push_back(built);
            state.in_flight = true;
            return;
        }
        match unsafe { self.ring.push_sqe(&built.entry) } {
            Ok(()) => {
                state.in_flight = true;
            }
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

    /// Close a connection the application asked to close (`ConnCtx::close`, or
    /// its task finishing). A TLS connection first queues its close_notify, so
    /// the peer can tell the close from a truncation. A close the backend makes
    /// after a receive error, a reset or a failed send CQE goes through
    /// [`close_connection`](Self::close_connection) and sends no alert; an
    /// encryption failure closes through `DriverCtx::close`, which queues one
    /// while the write half is open.
    pub(crate) fn close_connection_graceful(&mut self, conn_index: u32) {
        // A split bounded send between pieces: shut the write half first, so
        // no close_notify follows the queued prefix of its message.
        let generation = self.connections.generation(conn_index);
        if self.send_queues[conn_index as usize].truncate_split_open(generation) {
            crate::driver_ops::DriverOps::shutdown_write(
                &mut self.make_ctx(),
                crate::handler::ConnId::new(conn_index, generation),
            );
        }
        if self
            .connections
            .get(conn_index)
            .is_some_and(|c| !c.close_requested())
        {
            self.queue_tls_close_notify(conn_index);
        }
        self.close_connection(conn_index);
    }

    /// Queue a TLS connection's close_notify alert through its send queue, so
    /// it goes out after any queued sends and ahead of the FIN. No deadline is
    /// armed: the queue drains however long the peer takes, as for a plaintext
    /// connection. Does nothing for a plaintext connection, or one whose write
    /// side is shut down or has a shutdown pending behind its queued sends.
    fn queue_tls_close_notify(&mut self, conn_index: u32) {
        if self
            .connections
            .get(conn_index)
            .is_some_and(|c| !matches!(c.write, crate::connection::WriteHalf::Open))
        {
            return;
        }
        let generation = self.connections.generation(conn_index);
        let mut sends = Vec::new();
        let mut held = Vec::new();
        let hold = self.sealed_waiting(conn_index);
        match self.tls_table.as_mut() {
            Some(tls) if tls.has(conn_index) => tls.send_close_notify_queued(
                conn_index,
                generation,
                &mut self.send_copy_pool,
                &mut crate::tls::backend_uring::TlsOutput {
                    sends: &mut sends,
                    held: &mut held,
                    hold,
                },
            ),
            _ => return,
        }
        if !sends.is_empty() {
            self.queue_built_sends(conn_index, &mut sends);
        }
        // Output the pool had no slots for, or that follows sealed output
        // already waiting, waits behind it; `try_finalize_close` places or
        // drops what is left once this connection's own sends have drained.
        // It ends in the alert when the engine queued one.
        let alert = self
            .tls_table
            .as_ref()
            .is_some_and(|t| t.close_notify_sent(conn_index));
        if !held.is_empty() && !self.hold_sealed(conn_index, &held, alert, false) && alert {
            self.drop_retained_close_notify_flag(conn_index);
        }
    }

    /// Whether `conn_index` has sealed output waiting.
    pub(crate) fn sealed_waiting(&self, conn_index: u32) -> bool {
        self.send_queues
            .get(conn_index as usize)
            .is_some_and(|s| s.sealed.is_some())
    }

    /// Append `bytes`, TLS output the pool had no slots for or that queues
    /// behind output already waiting, to the connection's sealed output,
    /// creating it if there is none, and record the change for
    /// [`sync_sealed`](Self::sync_sealed). Returns `false`, holding nothing,
    /// when the output would need more slots than the pool has, or would be
    /// over the connection's or the worker's bound
    /// ([`hold_sealed`](crate::handler::hold_sealed)).
    pub(crate) fn hold_sealed(
        &mut self,
        conn_index: u32,
        bytes: &[u8],
        close_notify: bool,
        receive: bool,
    ) -> bool {
        crate::handler::hold_sealed(
            &mut self.send_queues[conn_index as usize],
            &self.send_copy_pool,
            &mut self.sealed_dirty,
            &mut self.sealed_bytes,
            conn_index,
            bytes,
            close_notify,
            receive,
        )
    }

    /// Take the connection's sealed output, recording its ticket for
    /// [`sync_sealed`](Self::sync_sealed) to remove.
    pub(crate) fn take_sealed(&mut self, conn_index: u32) -> Option<crate::handler::SealedOutput> {
        let sealed = self.send_queues[conn_index as usize].sealed.take()?;
        self.sealed_bytes -= sealed.bytes.len();
        if let Some(ticket) = sealed.ticket {
            self.sealed_gone.push(ticket);
        }
        Some(sealed)
    }

    /// Drop the connection's sealed output at a close that goes ahead
    /// without it: the peer reads a bare FIN. Counted in `bare_fin_closes`,
    /// and, when the output held the close_notify, in
    /// `pool::CLOSE_NOTIFY_DROPPED`, clearing the connection's sent flag.
    pub(crate) fn drop_sealed(&mut self, conn_index: u32) {
        let Some(sealed) = self.take_sealed(conn_index) else {
            return;
        };
        self.bare_fin_closes += 1;
        if sealed.close_notify {
            self.drop_retained_close_notify_flag(conn_index);
        }
    }

    /// Queue the connection's sealed output as sends, all of it or none.
    /// Returns `true` when it was queued; the caller removes its ticket.
    pub(crate) fn serve_sealed(&mut self, conn_index: u32) -> bool {
        let Some(sealed) = self.send_queues[conn_index as usize].sealed.as_ref() else {
            return false;
        };
        let generation = self.connections.generation(conn_index);
        let mut sends = std::mem::take(&mut self.tls_out_scratch);
        let placed = match self.tls_table.as_mut() {
            Some(tls) => tls.place_sealed(
                conn_index,
                generation,
                &mut self.send_copy_pool,
                &sealed.bytes,
                &mut sends,
            ),
            None => false,
        };
        if placed {
            self.sealed_bytes -= sealed.bytes.len();
            self.send_queues[conn_index as usize].sealed = None;
            self.queue_built_sends(conn_index, &mut sends);
        }
        self.tls_out_scratch = sends;
        placed
    }

    /// Bring the executor's sealed tickets up to date with the connections'
    /// sealed output: remove the tickets on `sealed_gone`, push a ticket for
    /// new output and set what grown output needs.
    pub(crate) fn sync_sealed(&mut self, executor: &mut crate::runtime::Executor) {
        for ticket in self.sealed_gone.drain(..) {
            executor.remove_sealed_ticket(ticket);
        }
        if self.sealed_dirty.is_empty() {
            return;
        }
        let slot_size = self.send_copy_pool.slot_size() as usize;
        let mut dirty = std::mem::take(&mut self.sealed_dirty);
        for conn_index in dirty.drain(..) {
            let generation = self.connections.generation(conn_index);
            let Some(sealed) = self.send_queues[conn_index as usize].sealed.as_mut() else {
                continue;
            };
            sealed.dirty = false;
            let need = sealed.bytes.len().div_ceil(slot_size);
            match sealed.ticket {
                Some(ticket) => executor.set_sealed_need(ticket, need),
                None => {
                    sealed.ticket = Some(executor.push_sealed_ticket(
                        conn_index,
                        generation,
                        need,
                        sealed.receive,
                    ));
                }
            }
        }
        self.sealed_dirty = dirty;
    }

    /// Place the connection's sealed output, the close_notify included,
    /// now that the connection's own sends have drained, whatever its place
    /// in the admission queue. Returns `true` when it was queued, so the
    /// Close must wait for its completion. When the pool has no slots for it
    /// the output is dropped ([`drop_sealed`](Self::drop_sealed)) and the
    /// Close goes ahead behind a bare FIN.
    fn place_sealed_at_close(&mut self, conn_index: u32) -> bool {
        let Some(sealed) = self.send_queues[conn_index as usize].sealed.as_ref() else {
            return false;
        };
        let ticket = sealed.ticket;
        if self.serve_sealed(conn_index) {
            if let Some(ticket) = ticket {
                self.sealed_gone.push(ticket);
            }
            return true;
        }
        self.drop_sealed(conn_index);
        false
    }

    /// Count a dropped close_notify and clear the connection's sent flag.
    fn drop_retained_close_notify_flag(&mut self, conn_index: u32) {
        crate::metrics::POOL.increment(crate::metrics::pool::CLOSE_NOTIFY_DROPPED);
        if let Some(tls) = self.tls_table.as_mut() {
            tls.close_notify_dropped(conn_index);
        }
    }

    /// Queue a batch of built sends in order through the per-connection
    /// send queue. Infallible: `submit_or_queue_send` parks under SQ
    /// pressure rather than failing, so every entry is committed in order
    /// and nothing needs releasing here. `sends` is drained, not consumed,
    /// so the caller can keep the `Vec`'s allocation as scratch.
    pub(crate) fn queue_built_sends(
        &mut self,
        conn_index: u32,
        sends: &mut Vec<crate::handler::BuiltSend>,
    ) {
        for built in sends.drain(..) {
            self.submit_or_queue_send(conn_index, built);
        }
    }

    /// Drain and release all queued sends for a connection.
    pub(crate) fn drain_conn_send_queue(&mut self, conn_index: u32) {
        let state = &mut self.send_queues[conn_index as usize];
        let had_queue = !state.queue.is_empty();
        let settles = Self::release_queued_sends(
            &mut state.queue,
            &mut self.send_slab,
            &mut self.send_copy_pool,
        );
        state.in_flight = false;
        state.parked = false;
        // Fail the awaited sends the drained entries carried.
        self.fail_send_ids(settles, had_queue);
        // The queue is now empty and nothing is in flight: register a
        // deferred close, if one is pending, for the end-of-iteration drain,
        // so the connection does not leak. Worker exit clears
        // `close_pending` before calling this and submits its own Close.
        self.defer_finalize_close(conn_index);
    }

    /// Release all entries from a send queue, returning the awaited sends
    /// they were carrying.
    ///
    /// A queued entry was never submitted, so nothing will ever complete it:
    /// if its pool slot or slab entry carries an awaited send, that send has
    /// to be failed or its caller's future hangs — and
    /// `SendCopyPool::release` debug-asserts rather than let the id be
    /// dropped silently. The ids are *returned*
    /// instead of pushed, so the three callers can put them on
    /// `Driver::settled_sends` themselves: every caller already
    /// holds `&mut self` while this takes three disjoint field borrows, and
    /// threading a failures queue and an error constructor through a fifth
    /// `&mut` parameter is the change with the most call-site risk and the
    /// least visibility. `#[must_use]` is what keeps a caller from quietly
    /// dropping them.
    ///
    /// The returned `Vec` does not allocate unless an awaited send was
    /// actually queued, so the common teardown (and `reset_send_state`, run
    /// on every slot reactivation) pays nothing.
    #[must_use = "queued awaited sends must be failed onto Driver::settled_sends"]
    pub(crate) fn release_queued_sends(
        queue: &mut VecDeque<BuiltSend>,
        send_slab: &mut InFlightSendSlab,
        send_copy_pool: &mut SendCopyPool,
    ) -> Vec<SendId> {
        let mut ids = Vec::new();
        for built in queue.drain(..) {
            if built.pool_slot == u16::MAX && built.slab_idx == u16::MAX {
                continue;
            }
            // Take before releasing: `release` asserts the slot is clean,
            // and the slab clears its id silently. A queued slab entry is an
            // awaited zero-copy batch; a pool slot is any other awaited send.
            // (A coalesced slab entry is never queued: it is built at submit
            // time and the run it covers is popped on success.)
            if built.slab_idx != u16::MAX {
                ids.extend(send_slab.take_sends(built.slab_idx).map(|(id, _)| id));
            }
            if built.pool_slot != u16::MAX
                && let Some((id, _logical_len)) = send_copy_pool.take_send_id(built.pool_slot)
            {
                ids.push(id);
            }
            Self::release_built_resources(
                send_slab,
                send_copy_pool,
                built.pool_slot,
                built.slab_idx,
            );
        }
        ids
    }

    /// Record every send in `ids` as aborted and, when `released_capacity`,
    /// note that slots went back to the pool.
    ///
    /// The tail of each `release_queued_sends` call site, which passes
    /// whether the queue had entries: an unawaited entry holds a slot and
    /// carries no id, so an empty `ids` does not mean no slot was released.
    /// A queue of guard-only zero-copy entries sets the flag without
    /// returning a pool slot. `ConnectionAborted` is the failure every
    /// teardown reports: the send was accepted, never reached the wire, and
    /// its connection is going away.
    fn fail_send_ids(&mut self, ids: Vec<SendId>, released_capacity: bool) {
        for id in ids {
            self.settled_sends.push_back((
                id,
                Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "connection closed before the send reached the wire",
                )),
            ));
        }
        if released_capacity {
            self.capacity_released = true;
        }
    }

    /// Release pool slot and/or slab entry for a single BuiltSend.
    pub(crate) fn release_built_resources(
        send_slab: &mut InFlightSendSlab,
        send_copy_pool: &mut SendCopyPool,
        pool_slot: u16,
        slab_idx: u16,
    ) {
        if slab_idx != u16::MAX {
            for ps in send_slab.release(slab_idx) {
                send_copy_pool.release(ps);
            }
        } else if pool_slot != u16::MAX {
            send_copy_pool.release(pool_slot);
        }
    }

    /// Create a UDP socket, bind with SO_REUSEPORT, register in fixed file
    /// table. `reserved` is a socket `launch` already bound to `bind_addr`; it
    /// is used instead of creating and binding one.
    #[allow(clippy::too_many_arguments)]
    fn setup_udp_socket(
        ring: &Ring,
        bind_addr: SocketAddr,
        connect_peer: Option<SocketAddr>,
        fd_index: u32,
        send_slots: u16,
        udp_gro: bool,
        reserved: Option<std::os::fd::OwnedFd>,
    ) -> Result<UdpSocketState, crate::error::Error> {
        let domain = if bind_addr.is_ipv4() {
            libc::AF_INET
        } else {
            libc::AF_INET6
        };

        let bound = reserved.is_some();
        let fd = match reserved {
            Some(fd) => {
                use std::os::fd::IntoRawFd;
                let fd = fd.into_raw_fd();
                let flags = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
                if flags < 0
                    || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
                {
                    let err = std::io::Error::last_os_error();
                    unsafe { libc::close(fd) };
                    return Err(crate::error::Error::Io(err));
                }
                fd
            }
            None => unsafe {
                libc::socket(
                    domain,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            },
        };
        if fd < 0 {
            return Err(crate::error::Error::Io(std::io::Error::last_os_error()));
        }

        // SO_REUSEPORT lets every worker bind the same port. A zero port
        // reaches a worker only when each worker should get its own port, and
        // with the option set Linux's free-port search can return a port
        // another SO_REUSEPORT socket already holds, so it is left off then.
        // A reserved socket already has it.
        // A failure is returned, as on the mio backend: without the option a
        // second worker's bind of the port fails with `EADDRINUSE`.
        if !bound
            && bind_addr.port() != 0
            && let Err(err) = set_reuseport(fd)
        {
            unsafe { libc::close(fd) };
            return Err(crate::error::Error::Io(err));
        }

        // Enable UDP GRO. Opt-in, so a failure is hard rather than silent —
        // the caller has deliberately enlarged recv buffers expecting
        // coalescing, and quietly running without it would mislead.
        if udp_gro {
            let on: libc::c_int = 1;
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_UDP,
                    crate::backend::udp_gro::UDP_GRO,
                    &on as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(crate::error::Error::Io(err));
            }
        }

        // Bind.
        if !bound {
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let addr_len = crate::backend::socket_addr_to_sockaddr(bind_addr, &mut storage);
            let ret =
                unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, addr_len) };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                unsafe {
                    libc::close(fd);
                }
                return Err(crate::error::Error::Io(err));
            }
        }

        // If a peer was supplied, connect(2) the socket before registering
        // the fd. The kernel filters incoming datagrams to this peer, and a
        // send to it without GSO uses `SendUdp` (`use_send_fast_path`).
        if let Some(peer) = connect_peer {
            let mut peer_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let peer_len = crate::backend::socket_addr_to_sockaddr(peer, &mut peer_storage);
            let ret = unsafe {
                libc::connect(
                    fd,
                    &peer_storage as *const _ as *const libc::sockaddr,
                    peer_len,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                unsafe {
                    libc::close(fd);
                }
                return Err(crate::error::Error::Io(err));
            }
        }

        // Register in the fixed file table, then close the original fd.
        ring.register_files_update(fd_index, &[fd])?;
        unsafe {
            libc::close(fd);
        }

        // Build the msghdr *template* for multishot recvmsg. The kernel only
        // reads `msg_namelen` / `msg_controllen` / `msg_iovlen` from this;
        // the actual name/control/payload land inside a buffer from the
        // provided buffer ring (laid out as `io_uring_recvmsg_out` + name +
        // control + payload). No iov is needed for multishot.
        let mut recv_msghdr: Box<libc::msghdr> = Box::new(unsafe { std::mem::zeroed() });
        recv_msghdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as u32;
        // When GRO is on, reserve control space so the kernel can attach the
        // UDP_GRO cmsg (segment size) inside each provided buffer. The kernel
        // reads this length off the template; `rearm_udp_recvmsg` only resets
        // `msg_namelen`, so this reservation survives re-arming. 0 keeps the
        // control region inert for non-GRO sockets.
        recv_msghdr.msg_controllen = if udp_gro {
            crate::backend::udp_gro::UDP_GRO_CMSG_LEN
        } else {
            0
        };
        recv_msghdr.msg_iov = std::ptr::null_mut();
        recv_msghdr.msg_iovlen = 0;

        // Allocate send slot ring. Each slot owns its own (addr, iov, msghdr)
        // so multiple sendmsg SQEs can be in-flight concurrently.
        let mut slots: Vec<UdpSendSlot> = Vec::with_capacity(send_slots as usize);
        for _ in 0..send_slots {
            let mut send_addr: Box<libc::sockaddr_storage> =
                Box::new(unsafe { std::mem::zeroed() });
            let mut send_iov = Box::new(libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            });
            let mut send_msghdr: Box<libc::msghdr> = Box::new(unsafe { std::mem::zeroed() });
            let mut send_cmsg_buf: Box<[u8; UDP_GSO_CMSG_LEN]> = Box::new([0u8; UDP_GSO_CMSG_LEN]);

            send_msghdr.msg_name = &mut *send_addr as *mut _ as *mut libc::c_void;
            send_msghdr.msg_iov = &mut *send_iov as *mut libc::iovec;
            send_msghdr.msg_iovlen = 1;
            // `msg_control` always points at our pinned cmsg buffer;
            // `msg_controllen = 0` for non-GSO sends keeps it inert.
            send_msghdr.msg_control = send_cmsg_buf.as_mut_ptr() as *mut libc::c_void;
            send_msghdr.msg_controllen = 0;

            slots.push(UdpSendSlot {
                send_addr,
                send_iov,
                send_msghdr,
                send_cmsg_buf,
                resent: false,
                to_connected_peer: false,
                fast_buf: (0, 0),
            });
        }
        let send_slots_box = slots.into_boxed_slice();
        // Freelist is a LIFO stack of free slot indices (reverse order so slot 0 is popped first).
        let send_freelist: Vec<u16> = (0..send_slots).rev().collect();

        Ok(UdpSocketState {
            fd_index,
            local_addr: bind_addr,
            connected_peer: connect_peer,
            recv_msghdr,
            gro: udp_gro,
            send_slots: send_slots_box,
            send_freelist,
            recv_errors: 0,
            rearm_at: None,
            logged_at: None,
            recv_armed: false,
            send_error: None,
        })
    }

    /// Send a UDP datagram via the copy pool.
    ///
    /// Allocates one of the socket's pre-allocated send slots (bounded by
    /// `Config::udp_send_slots`) and submits a `sendmsg` SQE. Multiple sends
    /// can be in flight concurrently; returns `PoolExhausted` when no free
    /// send slot or copy-pool slot is available.
    ///
    /// An error an earlier send on the socket completed with
    /// (`UdpSocketState::send_error`) is returned first, and this datagram is
    /// not sent. `DATAGRAMS_SENT` is counted when a send completes without
    /// error (`handle_send_msg_udp`).
    ///
    /// When `gso_segment_size` is `Some(s)`, attaches a `UDP_SEGMENT`
    /// control message: the kernel splits `data` into back-to-back
    /// `s`-byte datagrams and emits each as a separate UDP packet from
    /// the *same* `sendmsg` call. This is Linux's GSO offload — one
    /// syscall, N datagrams. The pool slot still holds `data` end-to-
    /// end, so the per-datagram cost is just an iovec entry plus
    /// kernel-side segmentation work.
    pub(crate) fn udp_send_to(
        &mut self,
        udp_index: u32,
        peer: SocketAddr,
        data: &[u8],
        gso_segment_size: Option<u16>,
    ) -> Result<(), crate::error::UdpSendError> {
        let idx = udp_index as usize;
        if idx >= self.udp_sockets.len() {
            return Err(crate::error::UdpSendError::Io(std::io::Error::other(
                "invalid UDP socket index",
            )));
        }

        if let Some(err) = self.take_udp_send_error(udp_index) {
            return Err(crate::error::UdpSendError::Io(err));
        }

        // A payload longer than a UDP datagram can carry fails in the kernel
        // with `EMSGSIZE`; return it now rather than from a later call.
        if data.len() > udp_max_payload(&peer) {
            return Err(crate::error::UdpSendError::Io(
                std::io::Error::from_raw_os_error(libc::EMSGSIZE),
            ));
        }

        // Reject oversize datagrams up front with a non-retryable error so
        // callers don't burn cycles awaiting `send_ready` on data that will
        // never fit. `send_copy_pool::copy_in` would also fail here, but it
        // collapses size and exhaustion into a single `None` — losing the
        // distinction the API needs.
        let slot_size = self.send_copy_pool.slot_size() as usize;
        if data.len() > slot_size {
            return Err(crate::error::UdpSendError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "datagram size {} exceeds send_copy_slot_size {}",
                    data.len(),
                    slot_size
                ),
            )));
        }
        if let Some(seg) = gso_segment_size
            && (seg == 0 || (seg as usize) > data.len())
        {
            return Err(crate::error::UdpSendError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "GSO segment size {} invalid for {}-byte buffer",
                    seg,
                    data.len()
                ),
            )));
        }

        let slot_idx = self.udp_sockets[idx]
            .send_freelist
            .pop()
            .ok_or(crate::error::UdpSendError::PoolExhausted)?;

        // A datagram belongs to no connection.
        let owner = crate::buffer::send_copy::SlotOwner::NONE;
        let (pool_slot, ptr, len) = match self.send_copy_pool.copy_in(owner, data) {
            Some(v) => v,
            None => {
                // Return the send slot to the freelist before reporting exhaustion.
                self.udp_sockets[idx].send_freelist.push(slot_idx);
                return Err(crate::error::UdpSendError::PoolExhausted);
            }
        };

        let fd_index = self.udp_sockets[idx].fd_index;
        let to_connected_peer = self.udp_sockets[idx]
            .connected_peer
            .is_some_and(|p| p == peer);
        let slot = &mut self.udp_sockets[idx].send_slots[slot_idx as usize];
        slot.resent = false;
        slot.to_connected_peer = to_connected_peer;

        // Fast path: if the socket is connect(2)ed to this peer and there is
        // no GSO segmenting, skip msghdr setup and submit the lighter `Send`
        // opcode. The kernel uses the socket's connected peer and the SQE
        // carries no sockaddr / iovec / cmsg. Saves a kernel msghdr
        // copy_from_user per send.
        let use_send_fast_path = gso_segment_size.is_none() && to_connected_peer;

        if use_send_fast_path {
            let payload = encode_udp_send_payload(slot_idx, pool_slot);
            let ud = UserData::encode(OpTag::SendUdp, udp_index, payload);
            self.udp_sockets[idx].send_slots[slot_idx as usize].fast_buf = (ptr as usize, len);
            return match self.ring.submit_send_udp(fd_index, ptr, len, ud) {
                Ok(()) => Ok(()),
                Err(_) => {
                    self.send_copy_pool.release(pool_slot);
                    self.udp_sockets[idx].send_freelist.push(slot_idx);
                    Err(crate::error::UdpSendError::SubmissionQueueFull)
                }
            };
        }

        let slot = &mut self.udp_sockets[idx].send_slots[slot_idx as usize];
        let addr_len = crate::backend::socket_addr_to_sockaddr(peer, &mut slot.send_addr);
        slot.send_iov.iov_base = ptr as *mut libc::c_void;
        slot.send_iov.iov_len = len as usize;
        slot.send_msghdr.msg_namelen = addr_len;

        // Wire up (or tear down) the `UDP_SEGMENT` control message in
        // the pinned per-slot cmsg buffer. We do not touch
        // `slot.send_cmsg_buf` for non-GSO sends — `msg_controllen = 0`
        // tells the kernel to ignore it.
        if let Some(seg_size) = gso_segment_size {
            let cmsg_total = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as u32) };
            debug_assert!(
                (cmsg_total as usize) <= UDP_GSO_CMSG_LEN,
                "UDP_GSO_CMSG_LEN too small for cmsg_space"
            );
            let buf = slot.send_cmsg_buf.as_mut_ptr();
            // SAFETY: `slot.send_cmsg_buf` is pinned in the slot
            // (Box-allocated, lives until the slot is dropped). We
            // populate exactly the bytes the kernel will read.
            unsafe {
                std::ptr::write_bytes(buf, 0, UDP_GSO_CMSG_LEN);
                slot.send_msghdr.msg_control = buf as *mut libc::c_void;
                slot.send_msghdr.msg_controllen = cmsg_total as _;
                let cmsg = libc::CMSG_FIRSTHDR(&*slot.send_msghdr);
                (*cmsg).cmsg_level = libc::IPPROTO_UDP;
                (*cmsg).cmsg_type = libc::UDP_SEGMENT;
                (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as u32) as _;
                let data_ptr = libc::CMSG_DATA(cmsg) as *mut u16;
                std::ptr::write_unaligned(data_ptr, seg_size);
            }
        } else {
            slot.send_msghdr.msg_controllen = 0;
        }

        let msghdr_ptr = &*slot.send_msghdr as *const libc::msghdr;
        let payload = encode_udp_send_payload(slot_idx, pool_slot);
        let ud = UserData::encode(OpTag::SendMsgUdp, udp_index, payload);

        match self.ring.submit_sendmsg(fd_index, msghdr_ptr, ud) {
            Ok(()) => Ok(()),
            Err(_) => {
                self.send_copy_pool.release(pool_slot);
                self.udp_sockets[idx].send_freelist.push(slot_idx);
                Err(crate::error::UdpSendError::SubmissionQueueFull)
            }
        }
    }

    /// Push the send `ud` (a `SendUdp` or `SendMsgUdp` user_data) again from
    /// its send slot, which still holds the datagram and its copy-pool slot.
    /// Returns whether the ring took it.
    pub(crate) fn push_udp_send(&mut self, ud: UserData) -> bool {
        let udp_index = ud.conn_index();
        let (slot_idx, _) = decode_udp_send_payload(ud.payload());
        let Some(sock) = self.udp_sockets.get(udp_index as usize) else {
            return true;
        };
        let Some(slot) = sock.send_slots.get(slot_idx as usize) else {
            return true;
        };
        let fd_index = sock.fd_index;
        if ud.tag() == Some(OpTag::SendUdp) {
            let (ptr, len) = slot.fast_buf;
            self.ring
                .submit_send_udp(fd_index, ptr as *const u8, len, ud)
                .is_ok()
        } else {
            let msghdr = &*slot.send_msghdr as *const libc::msghdr;
            self.ring.submit_sendmsg(fd_index, msghdr, ud).is_ok()
        }
    }

    /// Handle the end of a socket's UDP multishot. `ENOBUFS` waits for a buffer,
    /// because a re-arm on an empty ring returns `ENOBUFS` at once. `ECANCELED`
    /// is a quiet teardown during shutdown. An errno of 0, which a multishot
    /// `recvmsg` does not produce on mainline, re-arms at once. Any other errno goes
    /// through [`udp_drain_action`], as the mio backend's receive errors do: a
    /// one-shot ICMP errno or `EINTR` re-arms at once, since datagrams may be
    /// queued behind it, and anything else, or an end that follows
    /// [`MAX_DRAIN_ERRORS`] ends in a row with no datagram between them,
    /// re-arms after [`UDP_RECV_RETRY`] (`rearm_delayed_udp`). A persistent errno
    /// such as `EINVAL` would otherwise fail every re-arm and spin the worker.
    /// The socket is never stopped for good.
    pub(crate) fn on_udp_recv_ended(&mut self, udp_index: u32, errno: i32) {
        match errno {
            libc::ECANCELED => {}
            // A multishot `recvmsg` completes even an empty datagram with the
            // header length added (`handle_recv_msg_udp`), so a 0 is not
            // expected. It carries no error, so re-arm at once.
            0 => {
                if let Some(sock) = self.udp_sockets.get_mut(udp_index as usize) {
                    sock.recv_errors = 0;
                }
                self.rearm_udp_recvmsg(udp_index);
            }
            libc::ENOBUFS => {
                crate::metrics::POOL.increment(crate::metrics::pool::BUFFER_RING_EMPTY);
                self.udp_awaiting_buffers.push(udp_index);
            }
            _ => {
                let idx = udp_index as usize;
                if idx >= self.udp_sockets.len() {
                    return;
                }
                let e = io::Error::from_raw_os_error(errno);
                let errors = self.udp_sockets[idx].recv_errors;
                match udp_drain_action(&e, errors) {
                    DrainAction::Retry | DrainAction::Skip => {
                        self.udp_sockets[idx].recv_errors = errors + 1;
                        self.rearm_udp_recvmsg(udp_index);
                    }
                    DrainAction::Stop => {
                        let now = std::time::Instant::now();
                        let sock = &mut self.udp_sockets[idx];
                        sock.recv_errors = 0;
                        sock.rearm_at = Some(now + UDP_RECV_RETRY);
                        let log = sock.logged_at.is_none_or(|at| now >= at + UDP_LOG_INTERVAL);
                        if log {
                            sock.logged_at = Some(now);
                            log::warn!(
                                "udp socket {udp_index}: receive ended, next receive in {} ms: {e}",
                                UDP_RECV_RETRY.as_millis()
                            );
                        }
                        crate::metrics::UDP.increment(crate::metrics::udp::RECV_DELAYED);
                    }
                }
            }
        }
    }

    /// Re-arm the sockets whose delay after an error (`on_udp_recv_ended`)
    /// has passed.
    pub(crate) fn rearm_delayed_udp(&mut self) {
        if self.udp_sockets.iter().all(|u| u.rearm_at.is_none()) {
            return;
        }
        let now = std::time::Instant::now();
        for idx in 0..self.udp_sockets.len() {
            if self.udp_sockets[idx].rearm_at.is_some_and(|at| at <= now) {
                self.udp_sockets[idx].rearm_at = None;
                self.rearm_udp_recvmsg(idx as u32);
            }
        }
    }

    /// The earliest time a delayed UDP re-arm is due; bounds the worker's wait.
    pub(crate) fn next_udp_rearm(&self) -> Option<std::time::Instant> {
        self.udp_sockets.iter().filter_map(|u| u.rearm_at).min()
    }

    /// Return consumed buffers to their rings, and re-arm the sockets that were
    /// waiting for one.
    pub(crate) fn return_udp_buffers(&mut self) {
        for (udp_index, bid) in self.udp_pending_replenish.drain(..) {
            self.udp_provided_bufs[udp_index as usize].replenish_batch(&[bid]);
        }
        let mut awaiting = std::mem::take(&mut self.udp_awaiting_buffers);
        awaiting.retain(|&udp_index| {
            let free = self.udp_provided_bufs[udp_index as usize].free() > 0;
            if free {
                self.rearm_udp_recvmsg(udp_index);
            }
            !free
        });
        awaiting.append(&mut self.udp_awaiting_buffers);
        self.udp_awaiting_buffers = awaiting;
    }

    /// Whether a socket is left to re-arm with a buffer free for it: its re-arm
    /// failed in `return_udp_buffers`, and it is retried under the push-retry
    /// backoff (`udp_rearms_due`).
    #[cfg(test)]
    pub(crate) fn udp_rearm_due(&self) -> bool {
        self.udp_rearms_due() > 0
    }

    /// The UDP sockets in `udp_awaiting_buffers` whose ring has a free
    /// buffer, so their re-arm is due: one the ring refused.
    pub(crate) fn udp_rearms_due(&self) -> usize {
        self.udp_awaiting_buffers
            .iter()
            .filter(|&&udp_index| self.udp_provided_bufs[udp_index as usize].free() > 0)
            .count()
    }

    /// Re-arm the UDP multishot recvmsg for a socket. A submission that fails
    /// stays in `udp_awaiting_buffers`, for `return_udp_buffers` to retry once
    /// the ring has a free buffer.
    pub(crate) fn rearm_udp_recvmsg(&mut self, udp_index: u32) {
        let idx = udp_index as usize;
        if idx >= self.udp_sockets.len() {
            return;
        }
        let bgid = self.udp_provided_bufs[idx].bgid();
        // Reset msg_namelen in case the kernel cleared it during teardown.
        self.udp_sockets[idx].recv_msghdr.msg_namelen =
            std::mem::size_of::<libc::sockaddr_storage>() as u32;
        let fd_index = self.udp_sockets[idx].fd_index;
        let ud = UserData::encode(OpTag::RecvMsgUdp, udp_index, 0);
        let msghdr_ptr = &*self.udp_sockets[idx].recv_msghdr as *const libc::msghdr;
        let result = self
            .ring
            .submit_recvmsg_multishot(fd_index, msghdr_ptr, bgid, ud);
        // A refused push is counted in `ring::SQE_SUBMIT_FAILURES` by the
        // engine.
        if result.is_err() {
            self.udp_awaiting_buffers.push(udp_index);
        } else {
            self.udp_sockets[idx].recv_armed = true;
        }
    }

    /// Record a completion of socket `udp_index`'s multishot receive: one
    /// without `IORING_CQE_F_MORE` ends it.
    pub(crate) fn note_udp_recv_cqe(&mut self, udp_index: u32, flags: u32) {
        if !cqueue::more(flags)
            && let Some(sock) = self.udp_sockets.get_mut(udp_index as usize)
        {
            sock.recv_armed = false;
        }
    }

    /// Record the errno of a UDP send that failed in its completion, unless
    /// an earlier failure on the socket has not been reported yet.
    pub(crate) fn store_udp_send_error(&mut self, udp_index: u32, errno: i32) {
        if let Some(sock) = self.udp_sockets.get_mut(udp_index as usize)
            && sock.send_error.is_none()
        {
            sock.send_error = Some(errno);
        }
    }

    /// Take the error `store_udp_send_error` recorded on socket `udp_index`.
    pub(crate) fn take_udp_send_error(&mut self, udp_index: u32) -> Option<io::Error> {
        self.udp_sockets
            .get_mut(udp_index as usize)?
            .send_error
            .take()
            .map(io::Error::from_raw_os_error)
    }

    /// At shutdown, release a send's pool slot, settling any awaited send it
    /// carries as aborted.
    fn release_slot_at_shutdown(&mut self, pool_slot: u16) {
        if !self.send_copy_pool.in_use(pool_slot) {
            return;
        }
        // Take the id before releasing: `release` debug-asserts on a slot that
        // still names a live operation. The record goes on a queue nobody will
        // drain: the executor is going away with the driver, so there is no
        // future left to resolve.
        if let Some((id, _logical_len)) = self.send_copy_pool.take_send_id(pool_slot) {
            self.settled_sends.push_back((
                id,
                Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "worker shut down before the send completed",
                )),
            ));
        }
        self.send_copy_pool.release(pool_slot);
    }

    /// Release a zero-copy entry with no operation in the kernel at worker
    /// exit, once any notification its earlier operations owe has landed.
    fn release_zc_at_shutdown(&mut self, slab_idx: u16) {
        if !self.send_slab.in_use(slab_idx) {
            return;
        }
        self.send_slab.mark_awaiting_notifications(slab_idx);
        if self.send_slab.should_release(slab_idx) {
            for pool_slot in self.send_slab.release(slab_idx) {
                self.send_copy_pool.release(pool_slot);
            }
        }
    }

    /// At shutdown, release a coalesced copy send's slab entry and its pool
    /// slots, settling any awaited send it carries as aborted.
    fn release_coalesced_at_shutdown(&mut self, slab_idx: u16) {
        if !self.send_slab.in_use(slab_idx) {
            return;
        }
        for (id, _logical_len) in self.send_slab.take_sends(slab_idx) {
            self.settled_sends.push_back((
                id,
                Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "worker shut down before the send completed",
                )),
            ));
        }
        for slot in self.send_slab.release(slab_idx) {
            self.send_copy_pool.release(slot);
        }
    }

    /// Handle one completion in `run_shutdown`.
    pub(crate) fn handle_shutdown_cqe(&mut self, user_data_raw: u64, result: i32, flags: u32) {
        let ud = UserData(user_data_raw);
        let Some(tag) = ud.tag() else {
            return;
        };
        match tag {
            OpTag::Send | OpTag::TlsSend => {
                self.release_slot_at_shutdown(UserData::send_payload_slot(ud.payload()));
            }
            // Nothing is resubmitted at shutdown, so a partial
            // completion releases too.
            OpTag::SendMsgCoalesced => {
                self.release_coalesced_at_shutdown(ud.payload() as u16);
            }
            // A drain is a plain `send` on the same entry: its CQE
            // carries no notification flags, so it releases like a
            // main CQE that has no notification to wait for.
            OpTag::SendMsgZc | OpTag::SendMsgZcDrain => {
                let slab_idx = ud.payload() as u16;
                if !self.send_slab.in_use(slab_idx) {
                    return;
                }
                if cqueue::notif(flags) {
                    self.send_slab.dec_pending_notifs(slab_idx);
                    if self.send_slab.should_release(slab_idx) {
                        for pool_slot in self.send_slab.release(slab_idx) {
                            self.send_copy_pool.release(pool_slot);
                        }
                    }
                } else {
                    // A notification follows exactly when the main CQE
                    // carries IORING_CQE_F_MORE, error and zero results
                    // included (#487).
                    if cqueue::more(flags) {
                        self.send_slab.inc_pending_notifs(slab_idx);
                    }
                    self.send_slab.mark_awaiting_notifications(slab_idx);
                    if self.send_slab.should_release(slab_idx) {
                        for pool_slot in self.send_slab.release(slab_idx) {
                            self.send_copy_pool.release(pool_slot);
                        }
                    }
                }
            }
            // The cancel lead ended the receive; the kernel is done
            // with the buffer. If the connection is still this
            // generation and has TLS state, end the receive in that
            // state (`tls_recv_cancel`), so the Close's
            // `release_tls_state` finds none in flight. Otherwise the
            // entry's buffer is freed here.
            OpTag::RecvDirect => {
                let slot = ud.payload() as usize;
                let Some(entry) = self.direct_recvs.get_mut(slot).and_then(Option::take) else {
                    return;
                };
                self.direct_recv_free.push(slot as u32);
                if let Some(cs) = self.connections.get_mut(entry.conn_index)
                    && cs.generation == entry.generation
                {
                    cs.recv_direct_armed = false;
                    if let DirectRecvBuf::Tls(buf) = entry.buf
                        && let Some(t) = self.tls_table.as_mut()
                        && t.has(entry.conn_index)
                    {
                        crate::tls::tls_recv_cancel(t, entry.conn_index, buf);
                    }
                }
            }
            OpTag::Close => {
                let conn_index = ud.conn_index();
                // Both counters follow `established`, as in `handle_close`.
                let was_established = self
                    .connections
                    .get(conn_index)
                    .is_some_and(|c| c.established);
                self.release_tls_state(conn_index);
                self.clear_conn_claims(conn_index);
                self.connections.release(conn_index);
                if was_established {
                    metrics::CONNECTIONS.increment(metrics::conn::CLOSED);
                    metrics::CONNECTIONS_ACTIVE.decrement();
                }
            }
            // A disk command's completion: the kernel is done with its
            // memory. No task is polled again, so nothing is delivered.
            OpTag::Fs => {
                let slab_idx = ud.payload() as u16;
                if let Some(slab) = self.fs_cmd_slab.as_mut()
                    && slab.in_use(slab_idx)
                {
                    slab.release(slab_idx);
                }
            }
            OpTag::DirectIo => {
                let slab_idx = ud.payload() as u16;
                if let Some(slab) = self.direct_io_cmd_slab.as_mut()
                    && slab.in_use(slab_idx)
                {
                    slab.release(slab_idx);
                }
            }
            OpTag::NvmeCmd => {
                let slab_idx = ud.payload() as u16;
                if let Some(slab) = self.nvme_cmd_slab.as_mut()
                    && slab.in_use(slab_idx)
                {
                    slab.release(slab_idx);
                }
            }
            // Nothing is sent again at shutdown, so a send that failed with
            // `ECONNREFUSED` releases too.
            OpTag::SendUdp | OpTag::SendMsgUdp => self.release_udp_send_at_shutdown(ud),
            // The datagram's provided buffer goes back with the ring, which
            // is unregistered below.
            OpTag::RecvMsgUdp => self.note_udp_recv_cqe(ud.conn_index(), flags),
            // Merged accept: nothing will serve the connection. Without
            // `IORING_CQE_F_MORE` the accept has ended; nothing re-arms it at
            // shutdown.
            OpTag::AcceptMulti => {
                if result >= 0 {
                    // Safety: the completion installed this fd and nothing
                    // else has read the completion.
                    unsafe {
                        libc::close(result);
                    }
                }
                if !cqueue::more(flags) {
                    let listener_index = ud.conn_index();
                    if let Some(i) = self
                        .merged_listeners
                        .iter()
                        .position(|&(index, _)| index == listener_index)
                    {
                        self.merged_accept_arms[i] = AcceptArm::Stopped;
                    }
                }
            }
            // a `SockOptFuture`'s install: the result is a second reference
            // to the connection's socket, and nothing reads it now.
            OpTag::SockOptInstall if result >= 0 => unsafe {
                libc::close(result);
            },
            _ => {}
        }
    }

    /// At shutdown, return a UDP send's socket send slot and copy-pool slot:
    /// its operation has completed, or it waits on `udp_resend_retries` and
    /// has nothing in the kernel.
    fn release_udp_send_at_shutdown(&mut self, ud: UserData) {
        let (slot_idx, pool_slot) = decode_udp_send_payload(ud.payload());
        let Some(sock) = self.udp_sockets.get_mut(ud.conn_index() as usize) else {
            return;
        };
        if (slot_idx as usize) >= sock.send_slots.len() || sock.send_freelist.contains(&slot_idx) {
            return;
        }
        sock.send_freelist.push(slot_idx);
        if self.send_copy_pool.in_use(pool_slot) {
            self.send_copy_pool.release(pool_slot);
        }
    }

    /// Whether a UDP socket has a send or its multishot receive in the
    /// kernel. Each names memory this driver owns: the send slot's `msghdr`
    /// and copy-pool slot, the receive's `msghdr` and provided buffers.
    fn udp_ops_in_flight(&self) -> bool {
        self.udp_sockets
            .iter()
            .any(|s| s.sends_in_flight() > 0 || s.recv_armed)
    }

    /// Close the connections queued for this worker. Dropping a receiver
    /// drops what is queued, and a peer's next send fails with
    /// `Disconnected` (`crate::handoff`).
    fn close_queued_connections(&mut self) {
        drop(self.accept_rx.take());
    }

    /// Close the fds delivered by completions this worker has not handled:
    /// the fd of an accepted connection (`AcceptMulti`) and the fd of a
    /// `SockOptFuture` install (`SockOptInstall`, a second reference to
    /// the connection's socket), which the kernel installed in this process
    /// when the operation completed. Reads the batch from its cursor and
    /// reaps the completions in the ring's queue, and handles nothing else.
    /// For a worker that leaks this driver after a panic in its drain:
    /// closing the ring leaves such an fd open, with nothing to serve or
    /// close its connection.
    pub(crate) fn close_fds_in_unhandled_completions(&mut self) {
        let cursor = self.cqe_cursor.min(self.cqe_batch.len());
        let mut batch = std::mem::take(&mut self.cqe_batch);
        batch.drain(..cursor);
        self.ring.reap(&mut batch);
        for (user_data_raw, result, _) in batch {
            if result >= 0
                && matches!(
                    UserData(user_data_raw).tag(),
                    Some(OpTag::AcceptMulti | OpTag::SockOptInstall)
                )
            {
                // Safety: the completion installed this fd and no handler
                // has read the completion.
                unsafe {
                    libc::close(result);
                }
            }
        }
    }

    /// Release what other threads wait on, for a worker that leaks this driver.
    pub(crate) fn release_shared(&mut self) {
        self.close_queued_connections();
        let (_, closed) = crossbeam_channel::bounded(0);
        let region_rx = std::mem::replace(&mut self.region_rx, closed);
        // Each queued message holds an ack sender its registrar waits on.
        region_rx.try_iter().for_each(drop);
        self.merged_listeners.clear();
        self.merged_accept_arms.clear();
    }

    /// The user_data of every fs, direct I/O and NVMe command in flight.
    fn disk_command_user_data(&self) -> Vec<u64> {
        let mut uds = Vec::new();
        if let Some(s) = self.fs_cmd_slab.as_ref() {
            uds.extend(s.in_flight_user_data());
        }
        if let Some(s) = self.direct_io_cmd_slab.as_ref() {
            uds.extend(s.in_flight_user_data());
        }
        if let Some(s) = self.nvme_cmd_slab.as_ref() {
            uds.extend(s.in_flight_user_data());
        }
        uds
    }

    /// Whether an fs, direct I/O or NVMe command has not completed. Its
    /// operation can still read or write memory this worker owns.
    fn disk_commands_in_flight(&self) -> bool {
        self.fs_cmd_slab.as_ref().is_some_and(|s| s.has_in_flight())
            || self
                .direct_io_cmd_slab
                .as_ref()
                .is_some_and(|s| s.has_in_flight())
            || self
                .nvme_cmd_slab
                .as_ref()
                .is_some_and(|s| s.has_in_flight())
    }

    /// `run_shutdown`'s `Close` of a connection `abort` asked to reset: the
    /// disconnect, a cancel of its requests and the `Close`.
    fn submit_shutdown_abort_close(&mut self, conn_index: u32) -> io::Result<()> {
        let generation = self.connections.generation(conn_index);
        self.ring
            .submit_abort_close(conn_index, generation, super::ring::CloseLead::CancelAll)?;
        self.send_queues[conn_index as usize].disconnect = Disconnect::None;
        Ok(())
    }

    /// Shutdown: close all connections and drain remaining CQEs. The eventfd
    /// is closed by `WakeHandle`, not here.
    pub(crate) fn run_shutdown(&mut self) {
        // Close connections still queued for this worker.
        self.close_queued_connections();
        self.unpublish_push_retries();

        // 1. Release entries parked on a retry list: their submit found the
        //    SQ full, so no operation is in flight and no CQE will release
        //    them. A zero-copy entry still waits for any notification its
        //    earlier operations owe.
        for (_, _, raw) in std::mem::take(&mut self.pending_resubmit_retries) {
            let ud = UserData(raw);
            match ud.tag() {
                // A pool slot holds no kernel reference once its send is
                // off the ring.
                Some(OpTag::Send | OpTag::TlsSend) => {}
                Some(OpTag::SendMsgCoalesced) => {
                    self.release_coalesced_at_shutdown(ud.payload() as u16)
                }
                _ => self.release_zc_at_shutdown(ud.payload() as u16),
            }
        }
        // A parked `Shutdown` has nothing in the kernel either, and the
        // Close below ends the socket.
        self.pending_shutdown_retries.clear();
        // A UDP resend the ring refused has nothing in the kernel either.
        for ud in std::mem::take(&mut self.udp_resend_retries) {
            self.release_udp_send_at_shutdown(ud);
        }
        // A UDP re-arm that waits has nothing in the kernel, and none is made
        // at shutdown.
        self.udp_awaiting_buffers.clear();
        for sock in &mut self.udp_sockets {
            sock.rearm_at = None;
        }
        // A send waiting for room has nothing in the kernel either.
        let max = self.connections.max_slots();
        for i in 0..max {
            let Some(raw) = self.send_queues[i as usize].waiting_send.take() else {
                continue;
            };
            let ud = UserData(raw);
            match ud.tag() {
                Some(OpTag::Send | OpTag::TlsSend) => {
                    self.release_slot_at_shutdown(UserData::send_payload_slot(ud.payload()));
                }
                Some(OpTag::SendMsgCoalesced) => {
                    self.release_coalesced_at_shutdown(ud.payload() as u16);
                }
                _ => self.release_zc_at_shutdown(ud.payload() as u16),
            }
        }

        // 2. Close all active connections and drain their send queues.
        let mut holding_sends = Vec::new();
        let mut cancels_to_retry = Vec::new();
        for i in 0..max {
            if self.connections.get(i).is_some() {
                // Clear a deferred close so draining does not submit it with
                // a shutdown; the Close below replaces it.
                self.send_queues[i as usize].close_pending = false;
                self.drain_conn_send_queue(i);
                // Cancel the connection's requests ahead of the Close. A
                // send waiting for a peer that does not read would otherwise
                // never complete, and the loop below would wait out its full
                // bound for it. `IORING_ASYNC_CANCEL_FD_FIXED` is in Linux
                // 6.0, below the 6.8 io_uring minimum. No shutdown: each peer
                // gets a FIN once the socket is released, or an RST if
                // received data was unread.
                //
                // A connection still holding slab entries stays open for now.
                // A zero-copy entry waits for the peer to take its data, and
                // once the socket is closed nothing can give up on that.
                let generation = self.connections.generation(i);
                if self.send_slab.held_by(i, generation) > 0 {
                    if self.ring.submit_cancel_all(i).is_err() {
                        cancels_to_retry.push(i);
                    }
                    holding_sends.push(i);
                } else if self.send_queues[i as usize].disconnect != Disconnect::None {
                    // `abort`'s disconnect is still owed: its chain is on
                    // `pending_close_retries`, or a lone disconnect is in
                    // the kernel or on `pending_disconnect_retries`. Close
                    // behind a disconnect, so the peer is reset. A connection
                    // holding slab entries is closed in the loop below: behind
                    // the disconnect once they are released, or with the
                    // `Abort` lead after `ABORT_AFTER`.
                    if self.submit_shutdown_abort_close(i).is_err() {
                        holding_sends.push(i);
                    }
                } else if self
                    .ring
                    .submit_close(i, generation, super::ring::CloseLead::CancelAll)
                    .is_err()
                {
                    // The push was refused (the SQ still full after a
                    // submit, or the submit failed). The loop below submits
                    // this connection's Close with the same lead, since it
                    // holds no slab entry, and tries again on a refusal.
                    holding_sends.push(i);
                }
            }
        }

        // Cancel every request on each UDP socket's fixed file: its multishot
        // receive, which otherwise stays armed, and any send waiting for room
        // in the socket's send buffer. The loop below waits for their
        // completions, since the requests name memory this driver owns.
        let mut udp_cancels_to_retry: Vec<u32> = Vec::new();
        for sock in &self.udp_sockets {
            if (sock.recv_armed || sock.sends_in_flight() > 0)
                && self.ring.submit_cancel_all(sock.fd_index).is_err()
            {
                udp_cancels_to_retry.push(sock.fd_index);
            }
        }

        // Cancel this worker's multishot accept on each merged listener. When
        // this worker exits while others keep running, its socket stays
        // listening (`worker_exited` and `worker_stopped` shut the merged
        // sockets down only when no worker is left), and an accept left armed
        // posts a completion, carrying an fd the kernel has installed in this
        // process, for each connection it takes. In a full shutdown `SHUT_RD`
        // ends the accept and the cancel finds nothing. The loop below waits
        // for each accept's last completion (no `IORING_CQE_F_MORE`), so none
        // can arrive after the final reap.
        let mut accept_cancels_to_retry: Vec<u64> = Vec::new();
        for (arm, &(listener_index, _)) in
            self.merged_accept_arms.iter().zip(&self.merged_listeners)
        {
            if *arm != AcceptArm::Armed {
                continue;
            }
            let ud = UserData::encode(OpTag::AcceptMulti, listener_index, 0).raw();
            if self.ring.submit_async_cancel(ud, listener_index).is_err() {
                accept_cancels_to_retry.push(ud);
            }
        }

        // Cancel every fs, direct I/O and NVMe command. A read or write
        // waiting for a pipe or FIFO to become ready ends at once and
        // transfers nothing. An operation already in progress, on io-wq or in
        // the device (`O_DIRECT`, NVMe), completes in its own time and the
        // loop below waits for it.
        let mut disk_cancels_to_retry: Vec<u64> = Vec::new();
        // An fsync held behind earlier writes (#905) is in nothing a cancel
        // reaches: complete it here, as a cancel would.
        for (_, ud) in self.write_orders.drain_held() {
            self.handle_shutdown_cqe(ud, -libc::ECANCELED, 0);
        }
        #[cfg(test)]
        let keep_disk_commands = self.test_fault.as_ref().is_some_and(|f| {
            f.keep_disk_commands_at_exit
                .load(std::sync::atomic::Ordering::Acquire)
        });
        #[cfg(not(test))]
        let keep_disk_commands = false;
        if !keep_disk_commands {
            for ud in self.disk_command_user_data() {
                if self.ring.submit_async_cancel(ud, 0).is_err() {
                    disk_cancels_to_retry.push(ud);
                }
            }
        }

        // 3. Submit + drain loop until every connection's Close has
        //    completed, every slab entry is released and every fs, direct I/O and NVMe
        //    command has completed, for at most `SHUTDOWN_BOUND`.
        //    Each wait ends after at most 100 ms, so a pass never blocks
        //    indefinitely. A pass ends at any CQE, so neither the pass count
        //    nor one timeout per pass measures time.
        //
        //    A zero-copy entry is released only once its notifications land,
        //    and the kernel posts those when the peer has acknowledged the data
        //    and the kernel has freed it. A connection whose entries are not
        //    released within `ABORT_AFTER` is closed with an RST, whether its
        //    peer stopped reading or is reading slowly. The RST discards the
        //    queued data, so the notifications land. Such an entry holds the
        //    loop for its whole bound when its connection had closed before
        //    exit began, so nothing can abort it. Its guards and the send pool's
        //    memory are then leaked, because the kernel can still read them.
        let started = std::time::Instant::now();
        // A panic in a handler left these undispatched.
        // In place, with the cursor kept up to date: a panic here leaves
        // the rest of the tail for `close_fds_in_unhandled_completions`.
        let cursor = self.cqe_cursor.min(self.cqe_batch.len());
        for i in cursor..self.cqe_batch.len() {
            let (user_data_raw, result, flags) = self.cqe_batch[i];
            self.cqe_cursor = i + 1;
            self.handle_shutdown_cqe(user_data_raw, result, flags);
        }
        while started.elapsed() < SHUTDOWN_BOUND {
            // A disk command the ring refused before exit is pushed now, and
            // one the cancels above removed from the queue completes here.
            self.ring.retry_disk_pushes();
            for ud in self.ring.take_cancelled_disk() {
                self.handle_shutdown_cqe(ud, -libc::ECANCELED, 0);
            }
            for i in std::mem::take(&mut cancels_to_retry) {
                if self.ring.submit_cancel_all(i).is_err() {
                    cancels_to_retry.push(i);
                }
            }
            for i in std::mem::take(&mut udp_cancels_to_retry) {
                if self.ring.submit_cancel_all(i).is_err() {
                    udp_cancels_to_retry.push(i);
                }
            }
            for ud in std::mem::take(&mut accept_cancels_to_retry) {
                let listener_index = UserData(ud).conn_index();
                if self.ring.submit_async_cancel(ud, listener_index).is_err() {
                    accept_cancels_to_retry.push(ud);
                }
            }
            // A cancel for a command that has completed since finds nothing.
            for ud in std::mem::take(&mut disk_cancels_to_retry) {
                if self.ring.submit_async_cancel(ud, 0).is_err() {
                    disk_cancels_to_retry.push(ud);
                }
            }
            for i in std::mem::take(&mut holding_sends) {
                let held = self.send_slab.held_by(i, self.connections.generation(i)) > 0;
                if !held && self.send_queues[i as usize].disconnect != Disconnect::None {
                    if self.submit_shutdown_abort_close(i).is_err() {
                        holding_sends.push(i);
                    }
                    continue;
                }
                let lead = match (held, started.elapsed() >= ABORT_AFTER) {
                    (false, _) => super::ring::CloseLead::CancelAll,
                    (true, true) => super::ring::CloseLead::Abort,
                    (true, false) => {
                        holding_sends.push(i);
                        continue;
                    }
                };
                // A full SQ tries again next round.
                let generation = self.connections.generation(i);
                if self.ring.submit_close(i, generation, lead).is_err() {
                    holding_sends.push(i);
                }
            }
            if self.connections.active_count() == 0
                && !self.send_slab.has_in_flight()
                && self.direct_recvs.iter().all(Option::is_none)
                && !self.disk_commands_in_flight()
                && !self.udp_ops_in_flight()
                && !self.merged_accept_arms.contains(&AcceptArm::Armed)
            {
                break;
            }
            if self
                .ring
                .submit_and_wait_timeout(1, std::time::Duration::from_millis(100))
                .is_err()
            {
                break;
            }

            self.cqe_batch.clear();
            self.cqe_cursor = 0;
            self.ring.reap(&mut self.cqe_batch);

            for i in 0..self.cqe_batch.len() {
                let (user_data_raw, result, flags) = self.cqe_batch[i];
                self.cqe_cursor = i + 1;
                self.handle_shutdown_cqe(user_data_raw, result, flags);
            }
        }

        // The loop can end with completions in the CQ that it has not
        // reaped: at the bound, on a ring error, or at the quiet check, which
        // runs before the pass's wait and so reads nothing posted since the
        // last reap (by a submit the pushes above made, with SQPOLL by the
        // kernel at any time, or by the run loop after its last reap). One of
        // them can carry an fd the kernel installed in this process (a
        // merged accept, a `SockOptFuture` install), which dropping the
        // ring leaves open. Reap them without entering the kernel, which
        // would submit what is still queued.
        self.cqe_batch.clear();
        self.cqe_cursor = 0;
        self.ring.reap(&mut self.cqe_batch);
        for i in 0..self.cqe_batch.len() {
            let (user_data_raw, result, flags) = self.cqe_batch[i];
            self.cqe_cursor = i + 1;
            self.handle_shutdown_cqe(user_data_raw, result, flags);
        }

        if self.send_slab.has_in_flight() {
            self.send_slab.leak_in_flight();
            self.send_copy_pool.leak_backing();
        }
        // A UDP operation still in the kernel when the bound ran out can read
        // or write the copy pool, its socket's `msghdr`s and its provided
        // buffers after this driver is gone, so they are leaked.
        let udp_leak = self.udp_ops_in_flight();
        if udp_leak {
            self.send_copy_pool.leak_backing();
        }
        // The memory of a disk command still in flight is spread over this
        // driver (the statx box) and the executor (the buffer a read or
        // write future owns, or parked when it was dropped), so the worker
        // leaks the whole event loop rather than this one entry.
        self.disk_io_outstanding = self.disk_commands_in_flight();

        // 4. Unregister the UDP provided buffer rings before Driver is dropped
        // (which munmaps the ring memory). Unregistering releases the
        // kernel's pin on the ring pages.
        // A ring whose receive is still armed stays registered and is leaked
        // below.
        for (udp_bufs, sock) in self.udp_provided_bufs.iter().zip(&self.udp_sockets) {
            if sock.recv_armed {
                continue;
            }
            if self.ring.unregister_buf_ring(udp_bufs.bgid()).is_err() {
                crate::metrics::RING.increment(crate::metrics::ring::SQE_SUBMIT_FAILURES);
            }
        }
        if udp_leak {
            std::mem::forget(std::mem::take(&mut self.udp_provided_bufs));
            std::mem::forget(std::mem::take(&mut self.udp_sockets));
        }

        // The eventfd is owned by `WakeHandle` (`WakeFdInner` closes it when
        // the last clone drops), so don't close it here: a double-close would
        // race against fd-number reuse.
    }
}

/// The driver state that [`submit_coalesced_run`] reads and changes,
/// borrowed from the `Driver` or from a `DriverCtx`.
pub(crate) struct RunParts<'a> {
    pub(crate) ring: &'a mut crate::backend::Ring,
    pub(crate) send_slab: &'a mut crate::buffer::send_slab::InFlightSendSlab,
    pub(crate) send_copy_pool: &'a mut crate::buffer::send_copy::SendCopyPool,
    pub(crate) send_queues: &'a mut [crate::handler::ConnSendState],
    pub(crate) pending_send_retries: &'a mut Vec<(u32, u32)>,
    /// The smallest run sent as `SENDMSG_ZC` on this connection; 0 sends
    /// every run with a copying `sendmsg`. From [`tls_zc_min`].
    pub(crate) zc_min: u32,
    /// The registered buffer holding the send pool, which a zero-copy run
    /// names (`Driver::tls_zc_fixed_buf`); `None` sends it from plain iovecs.
    pub(crate) zc_fixed_buf: Option<u16>,
}

/// Whether a connection's peer is a Unix-domain socket. The one test every
/// path that picks `SENDMSG_ZC` uses.
pub(crate) fn conn_is_unix(c: Option<&crate::connection::ConnectionState>) -> bool {
    c.is_some_and(|c| matches!(c.peer_addr, Some(crate::connection::PeerAddr::Unix(_))))
}

/// The `zc_min` of a run on a connection (`RunParts::zc_min`): the TLS
/// zero-copy threshold for a TLS connection that is not Unix-domain, whose
/// zero-copy sends the kernel has not copied (`ConnSendState::zc_copied`;
/// `no_zc` carries both), and is not at `zero_copy_hold_cap`, and 0
/// otherwise. A Unix socket refuses `SENDMSG_ZC` (#829), and a send the
/// kernel copies costs a pin and a notification for nothing (#842). At the cap a run goes out as a copying `sendmsg`,
/// whose entry is released at its CQE, since the ciphertext is already in
/// the pool and nothing needs refusing. A run that passes this still goes
/// out copying when the pool rule refuses it ([`zc_pool_allows`]).
pub(crate) fn tls_zc_min(
    threshold: u32,
    is_tls: bool,
    no_zc: bool,
    over_cap: impl FnOnce() -> bool,
) -> u32 {
    if threshold == 0 || !is_tls || no_zc || over_cap() {
        0
    } else {
        threshold
    }
}

/// Whether a run of `run_slots` pool slots that qualifies for zero-copy may
/// go out as `SENDMSG_ZC`, so that zero-copy runs awaiting notifications
/// cannot take the pool from the worker's other sends: the slots held by
/// zero-copy runs, with this run's, must not exceed half the pool
/// (RINGLINE-65). Counts the check in `ringline/tls_zc_pool`.
pub(crate) fn zc_pool_allows(
    pool: &crate::buffer::send_copy::SendCopyPool,
    slab: &crate::buffer::send_slab::InFlightSendSlab,
    run_slots: usize,
) -> bool {
    use crate::metrics::{TLS_ZC_POOL, tls_zc_pool as m};
    let allowed = (slab.zc_slots() + run_slots) * 2 <= pool.slot_count();
    let used = (pool.slot_count() - pool.free_count()) as u64;
    let zc = slab.zc_slots() as u64;
    let notif = slab.zc_notif_slots() as u64;
    let copy = slab.copy_slots() as u64;
    TLS_ZC_POOL.increment(m::CHECKED);
    TLS_ZC_POOL.add(m::USED_AT_CHECK, used);
    TLS_ZC_POOL.add(m::ZC_AT_CHECK, zc);
    TLS_ZC_POOL.add(m::ZC_NOTIF_AT_CHECK, notif);
    TLS_ZC_POOL.add(m::COPY_RUN_AT_CHECK, copy);
    if !allowed {
        TLS_ZC_POOL.increment(m::REFUSED);
        TLS_ZC_POOL.add(m::USED_AT_REFUSAL, used);
        TLS_ZC_POOL.add(m::ZC_AT_REFUSAL, zc);
        TLS_ZC_POOL.add(m::ZC_NOTIF_AT_REFUSAL, notif);
        TLS_ZC_POOL.add(m::COPY_RUN_AT_REFUSAL, copy);
        TLS_ZC_POOL.add(m::RESERVED_AT_REFUSAL, pool.reserved() as u64);
    }
    allowed
}

/// Submit the run of consecutive copy sends at the head of `conn_index`'s
/// send queue as one `sendmsg`, or as one `SENDMSG_ZC` when the run holds
/// at least `p.zc_min` bytes and `zc_min` is not 0. The zero-copy form is
/// tagged `SendMsgZc` and its entry, with the run's pool slots, is released
/// once its notifications land (`handle_send_msg_zc`). Returns `None` when the head is not a run
/// of at least two or the send slab is full, with nothing changed, and the
/// caller submits the head alone. Returns `Some(true)` when the run was
/// pushed and popped off the queue, and `Some(false)` when the SQ was full:
/// the run stays queued, parked, and on `pending_send_retries`.
pub(crate) fn submit_coalesced_run(
    p: RunParts<'_>,
    conn_index: u32,
    generation: u32,
) -> Option<bool> {
    use crate::buffer::send_slab::MAX_IOVECS;

    let ci = conn_index as usize;
    // Coalesce a run of consecutive copy sends (pool_slot set, no ZC
    // slab), plaintext or TLS ciphertext, at the front of the queue into a
    // single `sendmsg`, so more than one queued send is pipelined per CQE
    // round-trip (#628). Order is preserved (one SQE; iovec order = FIFO
    // queue order), which keeps TLS records in sequence. ZC-guard sends
    // and recv-buffer forwards are not coalescable and fall through to the
    // single-submit path below. A run can span several logical sends: the
    // slab entry records each one's id and where its bytes end, and the
    // completion settles each with its own result.
    let coalescable =
        |b: &crate::handler::BuiltSend| b.pool_slot != u16::MAX && b.slab_idx == u16::MAX;
    let n = p.send_queues[ci]
        .queue
        .iter()
        .take(MAX_IOVECS)
        .take_while(|b| coalescable(b))
        .count();
    if n >= 2 {
        let mut pool_slots = [u16::MAX; MAX_IOVECS];
        {
            let q = &p.send_queues[ci].queue;
            for (i, slot) in pool_slots.iter_mut().enumerate().take(n) {
                *slot = q[i].pool_slot;
            }
        }
        let mut iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; MAX_IOVECS];
        let mut total: u32 = 0;
        // The awaited sends the run settles, lifted off the final slots
        // that carry them (see below), each with where its bytes end in
        // the run, and the slot each came from.
        let mut sends = [None; MAX_IOVECS];
        let mut send_count = 0;
        for i in 0..n {
            let (ptr, len) = p.send_copy_pool.current_ptr_remaining(pool_slots[i]);
            iovecs[i] = libc::iovec {
                iov_base: ptr as *mut libc::c_void,
                iov_len: len as usize,
            };
            total += len;
            if let Some((id, logical_len)) = p.send_copy_pool.take_send_id(pool_slots[i]) {
                sends[send_count] = Some((pool_slots[i], id, logical_len, total));
                send_count += 1;
            }
        }
        // Put every lifted id back on its slot, for the paths that leave
        // the run queued and still owning its slots.
        let restore = |pool: &mut crate::buffer::send_copy::SendCopyPool| {
            for &(slot, id, logical_len, _) in sends[..send_count].iter().flatten() {
                pool.set_send_id(slot, id, logical_len);
            }
        };
        // The coalesced completion releases every pool slot in the run, so
        // an id cannot stay on the final slot that carried it; it
        // moves onto the slab entry, which outlives them. Taken, not
        // peeked: leaving a copy behind would let both the slab entry and
        // the slot claim the same operation, and `SendCopyPool::release`
        // would then trip on the slot the handler is about to free.
        // Both failure paths below put the ids back (`restore`), because
        // they leave the run queued and still owning its slots.
        //
        // Only commit to coalescing if the slab has room; otherwise fall
        // through to single-submit (nothing popped yet).
        if let Some((slab_idx, msg_ptr)) = p.send_slab.allocate_coalesced(
            conn_index,
            generation,
            &iovecs[..n],
            &pool_slots[..n],
            total,
            sends[..send_count]
                .iter()
                .flatten()
                .map(|&(_, id, logical_len, end)| (id, logical_len, end)),
        ) {
            let zero_copy = p.zc_min != 0
                && total >= p.zc_min
                && zc_pool_allows(p.send_copy_pool, p.send_slab, n);
            let pushed = if zero_copy {
                match p.zc_fixed_buf {
                    // Every iovec is a pool slot, inside the pool's buffer, so
                    // the kernel takes the pages from the registration. The
                    // entry records the buffer so a short send's rest is
                    // resent naming it (`resubmit_send`).
                    Some(buf_index) => {
                        p.send_slab.set_fixed_buf(slab_idx, buf_index);
                        p.ring
                            .submit_send_msg_zc_fixed(conn_index, msg_ptr, buf_index, slab_idx)
                    }
                    None => p.ring.submit_send_msg_zc(conn_index, msg_ptr, slab_idx),
                }
            } else {
                p.ring
                    .submit_send_msg_coalesced(conn_index, msg_ptr, slab_idx)
            };
            match pushed {
                Ok(()) => {
                    p.send_slab.note_run_pushed(slab_idx, zero_copy);
                    if zero_copy {
                        crate::metrics::RING.increment(crate::metrics::ring::TLS_SEND_ZC);
                        if p.zc_fixed_buf.is_some() {
                            crate::metrics::RING.increment(crate::metrics::ring::TLS_SEND_ZC_FIXED);
                        }
                    }
                    // Pushed: the slab entry now owns the run's pool
                    // slots (released by the coalesced completion).
                    for _ in 0..n {
                        p.send_queues[ci].queue.pop_front();
                    }
                    p.send_queues[ci].parked = false;
                    return Some(true);
                }
                Err(_) => {
                    // SQ still full after submit. `allocate_coalesced`
                    // only *recorded* the pool slots in the slab entry;
                    // the `BuiltSend`s still at the queue head own them.
                    // Release just the slab entry and park: the run stays
                    // queued in order, `in_flight` stays true, and
                    // `drain_send_retries` re-pushes next iteration.
                    // The lifted send id goes back on its slot
                    // for the same reason — the retry re-lifts it, and
                    // if teardown gets there first the slot is what
                    // teardown reads.
                    // The queued `BuiltSend`s still own the slots.
                    let _queued = p.send_slab.release(slab_idx);
                    restore(p.send_copy_pool);
                    p.send_queues[ci].parked = true;
                    p.pending_send_retries.push((conn_index, generation));
                    return Some(false);
                }
            }
        }
        // slab full → fall through to single-submit. Nothing was popped
        // and the run still owns its slots, so the lifted ids go back
        // where the single-submit path (and teardown) will find them.
        restore(p.send_copy_pool);
    }
    None
}

#[cfg(test)]
mod field_order_tests {
    //! Drop-order proof for the kernel/DMA fields of `Driver`.
    //!
    //! Rust drops struct fields in declaration order, so `ring` (declared
    //! first) drops first. We can't directly observe `Driver` dropping (it
    //! owns a real `io_uring`), but we can verify the property in a mirror
    //! struct with the same field ordering and `Drop`-instrumented stand-ins.
    use std::cell::RefCell;
    use std::sync::Mutex;

    static DROP_ORDER: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

    struct DropMarker(&'static str);
    impl Drop for DropMarker {
        fn drop(&mut self) {
            DROP_ORDER.lock().unwrap().push(self.0);
        }
    }

    /// Mirrors the head of `Driver`'s field declaration order. If a future
    /// edit moves `ring` out of first position, the order recorded here
    /// will diverge from `["ring", "udp_provided_bufs", "send_slab"]` and the
    /// test will fail loudly.
    #[allow(dead_code)]
    struct DriverFieldOrderMirror {
        ring: DropMarker,
        // `connections`, `fixed_buffers` etc. interleave here in the real
        // struct; only the kernel-DMA-sensitive ones matter for this test.
        udp_provided_bufs: DropMarker,
        send_slab: DropMarker,
    }

    #[test]
    fn ring_drops_before_buffer_pools() {
        // Reset.
        DROP_ORDER.lock().unwrap().clear();

        // Sanity: if someone re-orders the mirror to put ring last, this
        // test will catch it.
        let _ = RefCell::new(()); // silence stray-lifetime lints
        {
            let _m = DriverFieldOrderMirror {
                ring: DropMarker("ring"),
                udp_provided_bufs: DropMarker("udp_provided_bufs"),
                send_slab: DropMarker("send_slab"),
            };
        } // drop runs here

        let order = DROP_ORDER.lock().unwrap().clone();
        assert_eq!(
            order,
            vec!["ring", "udp_provided_bufs", "send_slab"],
            "DriverFieldOrderMirror dropped in the wrong order — \
             reorder the fields to match `Driver`'s declaration, with \
             `ring` declared first so it drops first",
        );

        // The real assertion: in the *real* Driver, `ring` must be
        // declared before the DMA-sensitive fields.
        let src = include_str!("driver.rs");
        let ring_pos = src
            .find("pub(crate) ring: Ring,")
            .expect("Driver::ring field signature not found — was it renamed?");
        let provided_pos = src
            .find("pub(crate) udp_provided_bufs: Vec<ProvidedBufRing>,")
            .expect("Driver::udp_provided_bufs field signature not found");
        let send_slab_pos = src
            .find("pub(crate) send_slab: InFlightSendSlab,")
            .expect("Driver::send_slab field signature not found");
        assert!(
            ring_pos < provided_pos,
            "Driver::ring must be declared before Driver::udp_provided_bufs \
             so the ring is closed before the buffer rings drop",
        );
        assert!(
            ring_pos < send_slab_pos,
            "Driver::ring must be declared before Driver::send_slab \
             so the ring is closed before the slab drops",
        );
    }
}

#[cfg(test)]
mod udp_socket_tests {
    use super::*;

    /// `set_reuseport` reports a failed `setsockopt`: on a pipe, which is not
    /// a socket, `ENOTSOCK`. `setup_udp_socket` returns that error.
    #[test]
    fn set_reuseport_reports_a_failure() {
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let err = set_reuseport(fds[0]).expect_err("a pipe takes no SO_REUSEPORT");
        assert_eq!(err.raw_os_error(), Some(libc::ENOTSOCK));
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        set_reuseport(std::os::fd::AsRawFd::as_raw_fd(&sock)).expect("a UDP socket takes it");
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    /// The UDP payload bound `send_to` refuses beyond with `EMSGSIZE`.
    #[test]
    fn udp_max_payload_by_family() {
        assert_eq!(udp_max_payload(&"127.0.0.1:1".parse().unwrap()), 65_507);
        assert_eq!(udp_max_payload(&"[::1]:1".parse().unwrap()), 65_527);
        assert_eq!(
            udp_max_payload(&"[::ffff:127.0.0.1]:1".parse().unwrap()),
            65_507
        );
    }
}

#[cfg(test)]
mod connect_retry_tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// Due entries come out earliest first, and only once due; one the
    /// caller marks pushed leaves the wait bound.
    #[test]
    fn due_entries_come_out_earliest_first() {
        let mut r = ConnectRetries::new(8);
        let t0 = Instant::now();
        r.schedule(3, 1, t0 + Duration::from_millis(2));
        r.schedule(5, 1, t0);
        r.schedule(1, 1, t0 + Duration::from_millis(1));
        assert_eq!(r.len(), 3);
        assert_eq!(r.next_deadline(), Some(t0 + PUSH_RETRY_BACKOFF_MIN));
        assert!(r.pop_due(t0).is_none(), "nothing is due yet");
        let late = t0 + Duration::from_secs(1);
        let order: Vec<u32> = std::iter::from_fn(|| {
            let e = r.pop_due(late)?;
            r.mark_pushed(e.conn_index, e.generation);
            Some(e.conn_index)
        })
        .collect();
        assert_eq!(order, [5, 1, 3]);
        assert_eq!(r.len(), 3, "pushed entries keep their backoff");
        assert_eq!(r.next_deadline(), None, "no push is scheduled");
    }

    /// A retry scheduled again keeps doubling its wait, and its earlier heap
    /// item is stale: the entry comes out once, at its latest time.
    #[test]
    fn rescheduling_doubles_the_wait_and_leaves_one_live_item() {
        let mut r = ConnectRetries::new(4);
        let t0 = Instant::now();
        r.schedule(2, 7, t0);
        let first = r.get(2, 7).unwrap().next_at.unwrap();
        assert_eq!(first, t0 + PUSH_RETRY_BACKOFF_MIN);
        r.schedule(2, 7, t0);
        let second = r.get(2, 7).unwrap().next_at.unwrap();
        assert_eq!(second, t0 + 2 * PUSH_RETRY_BACKOFF_MIN);
        assert_eq!(r.len(), 1);
        assert_eq!(r.next_deadline(), Some(second), "the first item is stale");
        let late = t0 + Duration::from_secs(1);
        assert_eq!(r.pop_due(late).unwrap().next_at, Some(second));
        assert!(r.pop_due(late).is_none());
        for _ in 0..16 {
            r.schedule(2, 7, t0);
        }
        assert_eq!(r.get(2, 7).unwrap().delay, PUSH_RETRY_BACKOFF_MAX);
    }

    /// An entry is found, removed and replaced only under its generation: a
    /// later occupant of the slot starts a fresh backoff, and the earlier
    /// occupant's heap item does not come due for it.
    #[test]
    fn entries_are_kept_per_generation() {
        let mut r = ConnectRetries::new(4);
        let t0 = Instant::now();
        r.schedule(1, 1, t0);
        r.schedule(1, 1, t0);
        assert!(r.get(1, 2).is_none());
        assert!(r.remove(1, 2).is_none());
        assert_eq!(r.len(), 1);
        r.schedule(1, 2, t0 + Duration::from_millis(5));
        assert_eq!(r.len(), 1, "the earlier occupant's entry is replaced");
        let e = *r.get(1, 2).unwrap();
        assert_eq!(e.delay, 2 * PUSH_RETRY_BACKOFF_MIN, "a fresh backoff");
        let late = t0 + Duration::from_secs(1);
        let popped = r.pop_due(late).unwrap();
        assert_eq!((popped.generation, popped.next_at), (2, e.next_at));
        assert!(r.pop_due(late).is_none());
        assert_eq!(r.remove(1, 2).map(|e| e.generation), Some(2));
        assert!(r.is_empty());
        assert_eq!(r.next_deadline(), None);
    }

    /// An entry put back after `pop_due` bounds the wait again; one removed
    /// in between is not put back.
    #[test]
    fn put_back_restores_only_a_live_entry() {
        let mut r = ConnectRetries::new(4);
        let t0 = Instant::now();
        r.schedule(0, 1, t0);
        r.schedule(3, 1, t0);
        let late = t0 + Duration::from_secs(1);
        let a = r.pop_due(late).unwrap();
        let b = r.pop_due(late).unwrap();
        assert_eq!(r.next_deadline(), None);
        r.remove(b.conn_index, b.generation);
        r.put_back(&a);
        r.put_back(&b);
        assert_eq!(r.next_deadline(), a.next_at);
        assert_eq!(r.pop_due(late).map(|e| e.conn_index), Some(a.conn_index));
        assert!(r.pop_due(late).is_none());
    }
}
