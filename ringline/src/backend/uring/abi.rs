//! The parts of the io_uring kernel ABI the driver reads and writes: the
//! flags on a completion and the layout of a multishot `recvmsg` buffer.
//!
//! Outside `engine/uring.rs`, only tests use the `io_uring` crate;
//! the tests here check these definitions against it.

/// The flags a completion carries (`IORING_CQE_F_*`).
pub(crate) mod cqueue {
    const F_BUFFER: u32 = 1 << 0;
    const F_MORE: u32 = 1 << 1;
    const F_SOCK_NONEMPTY: u32 = 1 << 2;
    const F_NOTIF: u32 = 1 << 3;
    const BUFFER_SHIFT: u32 = 16;

    /// The provided buffer the completion consumed, if any.
    pub(crate) fn buffer_select(flags: u32) -> Option<u16> {
        if flags & F_BUFFER != 0 {
            Some((flags >> BUFFER_SHIFT) as u16)
        } else {
            None
        }
    }

    /// More completions follow for this request (a multishot is still
    /// armed, or a zero-copy send's notification is still to come).
    pub(crate) fn more(flags: u32) -> bool {
        flags & F_MORE != 0
    }

    /// The completion is a zero-copy send's notification.
    pub(crate) fn notif(flags: u32) -> bool {
        flags & F_NOTIF != 0
    }

    /// The socket still had data queued after this receive completed
    /// (`IORING_CQE_F_SOCK_NONEMPTY`).
    pub(crate) fn sock_nonempty(flags: u32) -> bool {
        flags & F_SOCK_NONEMPTY != 0
    }

    /// `IORING_NOTIF_USAGE_ZC_COPIED`: set in the `res` of a zero-copy
    /// send's notification, for a send submitted with
    /// [`SEND_ZC_REPORT_USAGE`](super::SEND_ZC_REPORT_USAGE), when the
    /// submission did not send from its pages. On Linux 6.12 and 7.3 every
    /// loopback send reported it (`experiments/zc-loopback-ab.toml`'s probe).
    /// On 6.12 so did a `SEND_ZC` that returned `-EAGAIN` having sent nothing
    /// (`probe-eagain` in `experiments/zc-loopback-bench.rs`, run by
    /// `experiments/zc-copied-fallback-verify.toml`, #842).
    const NOTIF_USAGE_ZC_COPIED: u32 = 1 << 31;

    /// Whether a notification's `result` carries
    /// `IORING_NOTIF_USAGE_ZC_COPIED`. Meaningful only on a notification
    /// (`notif(flags)`); the caller tells a copy from a submission that sent
    /// nothing.
    pub(crate) fn zc_copied(result: i32) -> bool {
        result as u32 & NOTIF_USAGE_ZC_COPIED != 0
    }
}

/// `IORING_SEND_ZC_REPORT_USAGE`, in the `ioprio` of a `SEND_ZC` or
/// `SENDMSG_ZC`: the notification's `res` carries
/// `IORING_NOTIF_USAGE_ZC_COPIED` when the submission did not send from its
/// pages. The engine sets it on every zero-copy send.
pub(crate) const SEND_ZC_REPORT_USAGE: u16 = 1 << 3;

/// `struct io_uring_recvmsg_out`, at the start of each buffer a multishot
/// `recvmsg` fills.
#[derive(Clone, Copy)]
#[repr(C)]
struct RecvMsgHeader {
    namelen: u32,
    controllen: u32,
    payloadlen: u32,
    flags: u32,
}

/// One datagram in a multishot `recvmsg` buffer. The buffer holds the
/// header, then `msg_namelen` bytes for the name, then `msg_controllen`
/// bytes for control data, then the payload.
pub(crate) struct RecvMsgOut<'buf> {
    header: RecvMsgHeader,
    name_field_len: usize,
    name_data: &'buf [u8],
    control_data: &'buf [u8],
    payload_data: &'buf [u8],
}

impl<'buf> RecvMsgOut<'buf> {
    const DATA_START: usize = std::mem::size_of::<RecvMsgHeader>();

    /// Split `buffer` as the kernel laid it out for an arm whose template
    /// was `msghdr` (only its `msg_namelen` and `msg_controllen` matter).
    /// Fails when `buffer` is shorter than the header and the two fields.
    pub(crate) fn parse(buffer: &'buf [u8], msghdr: &libc::msghdr) -> Result<Self, ()> {
        let name_field_len = msghdr.msg_namelen as usize;
        // `msg_controllen` is `size_t` on glibc and Android, and `socklen_t`
        // on musl and the BSDs (macOS included).
        #[allow(clippy::unnecessary_cast)]
        let control_field_len = msghdr.msg_controllen as usize;
        if Self::DATA_START
            .checked_add(name_field_len)
            .and_then(|n| n.checked_add(control_field_len))
            .is_none_or(|header_len| buffer.len() < header_len)
        {
            return Err(());
        }
        // Safety: the length check above covers the header.
        let header = unsafe { buffer.as_ptr().cast::<RecvMsgHeader>().read_unaligned() };

        // The header gives the full lengths; the name and control data may
        // have been truncated to their fields, and the payload to the rest of
        // the buffer.
        let name_start = Self::DATA_START;
        let name_end = name_start + (header.namelen as usize).min(name_field_len);
        let control_start = name_start + name_field_len;
        let control_end = control_start + (header.controllen as usize).min(control_field_len);
        let payload_start = control_start + control_field_len;
        let payload_end =
            payload_start + (header.payloadlen as usize).min(buffer.len() - payload_start);
        Ok(RecvMsgOut {
            header,
            name_field_len,
            name_data: &buffer[name_start..name_end],
            control_data: &buffer[control_start..control_end],
            payload_data: &buffer[payload_start..payload_end],
        })
    }

    /// The sender's name did not fit its field.
    pub(crate) fn is_name_data_truncated(&self) -> bool {
        self.header.namelen as usize > self.name_field_len
    }

    pub(crate) fn name_data(&self) -> &'buf [u8] {
        self.name_data
    }

    /// The control data did not fit its field (`MSG_CTRUNC`).
    pub(crate) fn is_control_data_truncated(&self) -> bool {
        self.header.flags & libc::MSG_CTRUNC as u32 != 0
    }

    pub(crate) fn control_data(&self) -> &'buf [u8] {
        self.control_data
    }

    /// The payload did not fit the buffer (`MSG_TRUNC`).
    pub(crate) fn is_payload_truncated(&self) -> bool {
        self.header.flags & libc::MSG_TRUNC as u32 != 0
    }

    pub(crate) fn payload_data(&self) -> &'buf [u8] {
        self.payload_data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cqe_flags_read_like_the_io_uring_crate() {
        let samples = [
            0u32,
            1,
            2,
            3,
            4,
            8,
            9,
            10,
            11,
            0x10,
            0x14,
            0x0007_0001,
            0xffff_0003,
            0x1234_000b,
            u32::MAX,
        ];
        for f in samples {
            assert_eq!(
                cqueue::buffer_select(f),
                io_uring::cqueue::buffer_select(f),
                "{f:#x}"
            );
            assert_eq!(cqueue::more(f), io_uring::cqueue::more(f), "{f:#x}");
            assert_eq!(cqueue::notif(f), io_uring::cqueue::notif(f), "{f:#x}");
            assert_eq!(
                cqueue::sock_nonempty(f),
                io_uring::cqueue::sock_nonempty(f),
                "{f:#x}"
            );
        }
    }

    /// The zero-copy usage report's flag and result bit match the kernel
    /// headers' values as the `io_uring` crate carries them.
    #[test]
    fn zc_usage_report_matches_io_uring_crate() {
        // The crate keeps its `sys` module private; these are its values of
        // `IORING_SEND_ZC_REPORT_USAGE` and `IORING_NOTIF_USAGE_ZC_COPIED`.
        assert_eq!(super::SEND_ZC_REPORT_USAGE, 8);
        assert!(cqueue::zc_copied(i32::MIN));
        assert!(cqueue::zc_copied(0x8000_0000_u32 as i32));
        assert!(!cqueue::zc_copied(0));
        assert!(!cqueue::zc_copied(0x7fff_ffff));
    }

    const NAME_FIELD: usize = 16;
    const CONTROL_FIELD: usize = 32;

    fn buffer(
        name: &[u8],
        namelen: u32,
        control: &[u8],
        controllen: u32,
        payload: &[u8],
        payloadlen: u32,
        flags: u32,
    ) -> Vec<u8> {
        let mut b = Vec::new();
        for v in [namelen, controllen, payloadlen, flags] {
            b.extend_from_slice(&v.to_ne_bytes());
        }
        let mut field = |data: &[u8], len: usize| {
            let mut f = data.to_vec();
            f.resize(len, 0xee);
            b.extend_from_slice(&f);
        };
        field(name, NAME_FIELD);
        field(control, CONTROL_FIELD);
        b.extend_from_slice(payload);
        b
    }

    #[test]
    fn recvmsg_out_splits_like_the_io_uring_crate() {
        let mut msghdr: libc::msghdr = unsafe { std::mem::zeroed() };
        msghdr.msg_namelen = NAME_FIELD as u32;
        msghdr.msg_controllen = CONTROL_FIELD as _;
        let cases = [
            buffer(b"name", 4, b"ctl", 3, b"payload", 7, 0),
            // Name and control truncated to their fields.
            buffer(&[1; 16], 28, &[2; 32], 64, b"p", 1, libc::MSG_CTRUNC as u32),
            // Payload longer than the buffer holds.
            buffer(b"", 0, b"", 0, b"abc", 4096, libc::MSG_TRUNC as u32),
            // A name exactly filling its field is not truncated.
            buffer(&[1; NAME_FIELD], NAME_FIELD as u32, b"", 0, b"p", 1, 0),
            // Control data longer than its field, without MSG_CTRUNC:
            // truncation is read from the flag.
            buffer(b"", 0, &[2; CONTROL_FIELD], 64, b"p", 1, 0),
            // Empty payload.
            buffer(b"n", 1, b"", 0, b"", 0, 0),
            // Too short for the fields.
            vec![0u8; 20],
        ];
        for (i, b) in cases.iter().enumerate() {
            let ours = RecvMsgOut::parse(b, &msghdr);
            let theirs = io_uring::types::RecvMsgOut::parse(b, &msghdr);
            match (ours, theirs) {
                (Ok(o), Ok(t)) => {
                    assert_eq!(o.name_data(), t.name_data(), "case {i}");
                    assert_eq!(o.control_data(), t.control_data(), "case {i}");
                    assert_eq!(o.payload_data(), t.payload_data(), "case {i}");
                    assert_eq!(
                        o.is_name_data_truncated(),
                        t.is_name_data_truncated(),
                        "case {i}"
                    );
                    assert_eq!(
                        o.is_control_data_truncated(),
                        t.is_control_data_truncated(),
                        "case {i}"
                    );
                    assert_eq!(
                        o.is_payload_truncated(),
                        t.is_payload_truncated(),
                        "case {i}"
                    );
                }
                (Err(()), Err(())) => {}
                (o, t) => panic!("case {i}: ours ok={} theirs ok={}", o.is_ok(), t.is_ok()),
            }
        }
    }
}
