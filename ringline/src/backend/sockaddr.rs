//! Portable sockaddr conversion helpers shared across backends.

use std::net::SocketAddr;

/// Convert a libc sockaddr_storage to a std SocketAddr.
pub(crate) fn sockaddr_to_socket_addr(
    addr: &libc::sockaddr_storage,
    len: u32,
) -> Option<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
    match addr.ss_family as libc::c_int {
        libc::AF_INET if len >= std::mem::size_of::<libc::sockaddr_in>() as u32 => {
            let sa = unsafe { &*(addr as *const _ as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
            let port = u16::from_be(sa.sin_port);
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 if len >= std::mem::size_of::<libc::sockaddr_in6>() as u32 => {
            let sa = unsafe { &*(addr as *const _ as *const libc::sockaddr_in6) };
            let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
            let port = u16::from_be(sa.sin6_port);
            Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                sa.sin6_flowinfo,
                sa.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// Convert a libc sockaddr_storage to a `PeerAddr` (TCP or Unix).
pub(crate) fn sockaddr_to_peer_addr(
    addr: &libc::sockaddr_storage,
    len: u32,
) -> Option<crate::connection::PeerAddr> {
    match addr.ss_family as libc::c_int {
        libc::AF_INET | libc::AF_INET6 => {
            sockaddr_to_socket_addr(addr, len).map(crate::connection::PeerAddr::Tcp)
        }
        crate::sys::AF_UNIX => {
            let sa = unsafe { &*(addr as *const _ as *const crate::sys::sockaddr_un) };
            let path_offset = memoffset(sa);
            let path_len = (len as usize).saturating_sub(path_offset);
            if path_len == 0 {
                Some(crate::connection::PeerAddr::Unix(std::path::PathBuf::new()))
            } else {
                #[allow(clippy::unnecessary_cast)]
                let bytes: &[u8] = unsafe {
                    std::slice::from_raw_parts(sa.sun_path.as_ptr() as *const u8, path_len)
                };
                let end = bytes.iter().position(|&b| b == 0).unwrap_or(path_len);
                let path = unix_path_from_bytes(&bytes[..end]);
                Some(crate::connection::PeerAddr::Unix(path))
            }
        }
        _ => None,
    }
}

/// Offset of `sun_path` within `sockaddr_un`.
fn memoffset(sa: &crate::sys::sockaddr_un) -> usize {
    let base = sa as *const _ as usize;
    let path = sa.sun_path.as_ptr() as usize;
    path - base
}

/// Write a Unix socket path into a sockaddr_storage, return the address length.
///
/// A path with a NUL at any position but the first is `InvalidInput`. A
/// leading NUL is an abstract-namespace name, which only Linux supports; its
/// length covers exactly the leading NUL and the bytes after it.
pub(crate) fn unix_path_to_sockaddr(
    path: &std::path::Path,
    storage: &mut libc::sockaddr_storage,
) -> std::io::Result<u32> {
    let sa = storage as *mut _ as *mut crate::sys::sockaddr_un;
    let path_bytes = path.as_os_str().as_encoded_bytes();
    let max_len = std::mem::size_of_val(unsafe { &(*sa).sun_path }) - 1;
    // The kernel reads a path up to its first NUL, so `foo\0bar` would bind
    // or connect at `foo`. A leading NUL is a Linux abstract-namespace name
    // and is passed through.
    if path_bytes.iter().skip(1).any(|&b| b == 0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "unix socket path contains a NUL byte after its first byte",
        ));
    }
    if path_bytes.len() > max_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "unix socket path is {} bytes; the limit is {max_len}",
                path_bytes.len()
            ),
        ));
    }
    unsafe {
        std::ptr::write_bytes(
            storage as *mut _ as *mut u8,
            0,
            std::mem::size_of::<libc::sockaddr_storage>(),
        );
    }
    unsafe {
        (*sa).sun_family = crate::sys::AF_UNIX as libc::sa_family_t;
    }
    let copy_len = path_bytes.len();
    #[allow(clippy::unnecessary_cast)]
    unsafe {
        std::ptr::copy_nonoverlapping(
            path_bytes.as_ptr(),
            (*sa).sun_path.as_mut_ptr() as *mut u8,
            copy_len,
        );
    }
    let sa_ref = unsafe { &*sa };
    let offset = memoffset(sa_ref);
    // A path's length counts its terminating NUL. An abstract name's does
    // not: every byte inside the length is part of the name, so counting one
    // more would bind or connect at the name plus a trailing NUL.
    let terminator = usize::from(path_bytes.first() != Some(&0));
    Ok((offset + copy_len + terminator) as u32)
}

/// Convert raw path bytes from a `sockaddr_un::sun_path` to a `PathBuf`.
///
/// On Unix the bytes are kept as they are, through `OsStr`. Hermit has no
/// Unix-domain sockets (`sys::AF_UNIX`), so the Hermit version is never
/// called and only has to compile.
#[cfg(unix)]
fn unix_path_from_bytes(bytes: &[u8]) -> std::path::PathBuf {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::OsStr::from_bytes(bytes).to_os_string().into()
}

#[cfg(not(unix))]
fn unix_path_from_bytes(bytes: &[u8]) -> std::path::PathBuf {
    std::str::from_utf8(bytes).unwrap_or("").into()
}

/// Write a SocketAddr into a sockaddr_storage, return the address length.
pub(crate) fn socket_addr_to_sockaddr(
    addr: SocketAddr,
    storage: &mut libc::sockaddr_storage,
) -> u32 {
    unsafe {
        std::ptr::write_bytes(
            storage as *mut _ as *mut u8,
            0,
            std::mem::size_of::<libc::sockaddr_storage>(),
        );
    }
    match addr {
        SocketAddr::V4(v4) => {
            let sa = storage as *mut _ as *mut libc::sockaddr_in;
            unsafe {
                (*sa).sin_family = libc::AF_INET as libc::sa_family_t;
                (*sa).sin_port = v4.port().to_be();
                (*sa).sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            }
            std::mem::size_of::<libc::sockaddr_in>() as u32
        }
        SocketAddr::V6(v6) => {
            let sa = storage as *mut _ as *mut libc::sockaddr_in6;
            unsafe {
                (*sa).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                (*sa).sin6_port = v6.port().to_be();
                (*sa).sin6_flowinfo = v6.flowinfo();
                (*sa).sin6_addr.s6_addr = v6.ip().octets();
                (*sa).sin6_scope_id = v6.scope_id();
            }
            std::mem::size_of::<libc::sockaddr_in6>() as u32
        }
    }
}

/// The peer address of a connected socket, via `getpeername(2)`.
///
/// Multishot accept returns no `sockaddr` — the kernel has nowhere
/// per-completion to put one — so merged accept mode asks for it here instead
/// of getting it free with the completion, as `accept4(2)` does.
#[cfg(has_io_uring)]
pub(crate) fn getpeername_peer_addr(fd: std::os::fd::RawFd) -> Option<crate::connection::PeerAddr> {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let ret =
        unsafe { libc::getpeername(fd, &mut storage as *mut _ as *mut libc::sockaddr, &mut len) };
    if ret < 0 {
        return None;
    }
    sockaddr_to_peer_addr(&storage, len)
}

#[cfg(test)]
mod unix_path_tests {
    use super::*;
    use std::path::Path;

    fn max_path_len() -> usize {
        let sa: crate::sys::sockaddr_un = unsafe { std::mem::zeroed() };
        std::mem::size_of_val(&sa.sun_path) - 1
    }

    /// A peer path that is not valid UTF-8 comes back from
    /// `sockaddr_to_peer_addr` byte for byte, not as an empty path.
    #[cfg(unix)]
    #[test]
    fn unix_peer_path_keeps_non_utf8_bytes() {
        use std::os::unix::ffi::OsStrExt;
        let raw: &[u8] = b"/tmp/ringline-\xff\xfe.sock";
        let path = Path::new(std::ffi::OsStr::from_bytes(raw));
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let len = unix_path_to_sockaddr(path, &mut storage).unwrap();
        match sockaddr_to_peer_addr(&storage, len) {
            Some(crate::connection::PeerAddr::Unix(p)) => {
                assert_eq!(p.as_os_str().as_bytes(), raw)
            }
            other => panic!("unexpected peer address: {other:?}"),
        }
    }

    #[test]
    fn unix_path_that_fits_is_written_whole() {
        let name = "a".repeat(max_path_len());
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let len = unix_path_to_sockaddr(Path::new(&name), &mut storage).unwrap();
        let sa = &storage as *const _ as *const crate::sys::sockaddr_un;
        let base = sa as usize;
        let path_off = unsafe { (*sa).sun_path.as_ptr() as usize } - base;
        assert_eq!(len as usize, path_off + name.len() + 1);
    }

    #[test]
    fn unix_path_too_long_is_invalid_input() {
        let name = "a".repeat(max_path_len() + 1);
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let err = unix_path_to_sockaddr(Path::new(&name), &mut storage).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[cfg(unix)]
    #[test]
    fn unix_path_with_interior_nul_is_invalid_input() {
        use std::os::unix::ffi::OsStrExt;
        for raw in [&b"foo\0bar"[..], b"foo\0", b"\0foo\0bar"] {
            let path = Path::new(std::ffi::OsStr::from_bytes(raw));
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let err = unix_path_to_sockaddr(path, &mut storage).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{raw:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_path_with_leading_nul_is_accepted() {
        use std::os::unix::ffi::OsStrExt;
        let raw = b"\0ringline-abstract";
        let path = Path::new(std::ffi::OsStr::from_bytes(raw));
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let len = unix_path_to_sockaddr(path, &mut storage).unwrap() as usize;
        let offset = std::mem::offset_of!(crate::sys::sockaddr_un, sun_path);
        // No trailing NUL is counted: the abstract name is exactly the bytes
        // after the leading NUL.
        assert_eq!(len, offset + raw.len());
    }

    #[test]
    fn unix_path_length_counts_its_terminating_nul() {
        let path = Path::new("/tmp/ringline.sock");
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let len = unix_path_to_sockaddr(path, &mut storage).unwrap() as usize;
        let offset = std::mem::offset_of!(crate::sys::sockaddr_un, sun_path);
        assert_eq!(len, offset + "/tmp/ringline.sock".len() + 1);
    }
}
