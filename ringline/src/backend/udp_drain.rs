//! What a UDP socket does after a receive fails, shared by both backends.
//!
//! The mio backend applies it to a failed `recvfrom`; the io_uring backend
//! applies it to the end of a multishot receive.

use std::io;

/// How long a UDP socket waits before its next receive after an error for
/// which [`udp_drain_action`] returns `Stop`, or (mio) after the backend
/// refused the receive. A receive armed at once would make the failing call
/// again on every pass of the loop.
pub(crate) const UDP_RECV_RETRY: std::time::Duration = std::time::Duration::from_millis(10);

/// The shortest interval between two logged receive failures of one UDP
/// socket.
pub(crate) const UDP_LOG_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// What a UDP socket does after a receive fails.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DrainAction {
    /// Arm the next receive after [`UDP_RECV_RETRY`].
    Stop,
    /// Arm the next receive at once: the call was interrupted before it
    /// took anything.
    Retry,
    /// Arm the next receive at once: the error reports an earlier event,
    /// not the state of the socket, and datagrams may be queued behind it.
    Skip,
}

/// Decides what a UDP socket does after a receive fails with `e`.
///
/// A connected UDP socket reports a hard ICMP error once, on the next
/// receive, and that receive takes no datagram (Linux clears the socket error as it
/// reports it), so the errnos Linux reports for an ICMP error on a connected
/// socket arm the next receive at once: `ECONNREFUSED` (port unreachable),
/// `EHOSTUNREACH`, `ENETUNREACH`, `ENOPROTOOPT` (protocol unreachable),
/// `EHOSTDOWN`, `ENONET` (Linux and Hermit), `EPROTO` (parameter problem),
/// `EMSGSIZE` (fragmentation needed, with path MTU discovery on) and
/// `EACCES` (IPv6 administratively prohibited). `EINTR` is retried. Any
/// other error delays the next receive: arming it at once after a
/// persistent error such as `ENOMEM` would spin the worker.
///
/// `errors` counts the errors the socket has read since its last datagram
/// or its last delay after a `Stop` error. When it is [`MAX_DRAIN_ERRORS`]
/// or more, the next receive is delayed whatever the error: each one-shot
/// ICMP error needs its own ICMP message, so a longer run is an error the
/// socket returns on every call, such as the `EACCES` a security module
/// that denies the read returns from `security_socket_recvmsg`.
pub(crate) fn udp_drain_action(e: &io::Error, errors: u32) -> DrainAction {
    if e.kind() == io::ErrorKind::WouldBlock || errors >= MAX_DRAIN_ERRORS {
        return DrainAction::Stop;
    }
    if e.kind() == io::ErrorKind::Interrupted {
        return DrainAction::Retry;
    }
    match e.raw_os_error() {
        Some(errno) if is_icmp_error(errno) => DrainAction::Skip,
        _ => DrainAction::Stop,
    }
}

/// Receive errors in a row, with no datagram or delay after a `Stop` error
/// between them, before the next error delays the receive; see
/// [`udp_drain_action`].
pub(crate) const MAX_DRAIN_ERRORS: u32 = 16;

/// Whether `errno` is one a connected UDP socket reports for a hard ICMP
/// error; see [`udp_drain_action`].
pub(crate) fn is_icmp_error(errno: i32) -> bool {
    #[cfg(any(target_os = "linux", target_os = "hermit"))]
    if errno == libc::ENONET {
        return true;
    }
    matches!(
        errno,
        libc::ECONNREFUSED
            | libc::EHOSTUNREACH
            | libc::ENETUNREACH
            | libc::ENOPROTOOPT
            | libc::EHOSTDOWN
            | libc::EPROTO
            | libc::EMSGSIZE
            | libc::EACCES
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_drain_action_by_errno() {
        let os = |c: i32| io::Error::from_raw_os_error(c);
        let udp_drain_action0 = |e: &io::Error| udp_drain_action(e, 0);
        assert_eq!(udp_drain_action0(&os(libc::EWOULDBLOCK)), DrainAction::Stop);
        assert_eq!(udp_drain_action0(&os(libc::EINTR)), DrainAction::Retry);
        for c in [
            libc::ECONNREFUSED,
            libc::EHOSTUNREACH,
            libc::ENETUNREACH,
            libc::ENOPROTOOPT,
            libc::EHOSTDOWN,
            libc::EPROTO,
            libc::EMSGSIZE,
            libc::EACCES,
        ] {
            assert_eq!(udp_drain_action0(&os(c)), DrainAction::Skip, "errno {c}");
        }
        #[cfg(target_os = "linux")]
        assert_eq!(udp_drain_action0(&os(libc::ENONET)), DrainAction::Skip);
        // Persistent errors must stop the drain, not spin it.
        for c in [libc::EBADF, libc::ENOTSOCK, libc::ENOMEM, libc::EINVAL] {
            assert_eq!(udp_drain_action0(&os(c)), DrainAction::Stop, "errno {c}");
        }
        // A run of errors with no datagram between them ends the drain,
        // whatever the errno: one the socket returns on every call would
        // otherwise spin it.
        let refused = os(libc::EACCES);
        assert_eq!(
            udp_drain_action(&refused, MAX_DRAIN_ERRORS - 1),
            DrainAction::Skip
        );
        assert_eq!(
            udp_drain_action(&refused, MAX_DRAIN_ERRORS),
            DrainAction::Stop
        );
        assert_eq!(
            udp_drain_action(&os(libc::EINTR), MAX_DRAIN_ERRORS),
            DrainAction::Stop
        );
    }
}
