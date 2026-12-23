//! `launch()` applies `ConfigBuilder::tcp_nodelay` to accepted connections,
//! from listeners the runtime creates and from `bind_fd` sockets.

#![allow(clippy::manual_async_fn)]

mod common;

use std::future::Future;
use std::io::Read;
use std::net::{SocketAddr, TcpStream};
use std::os::fd::RawFd;
use std::time::Duration;

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, ParseResult, RinglineBuilder};

/// Sends one byte, then holds the connection until the peer closes it.
struct Greet;

impl AsyncEventHandler for Greet {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let (mut tx, mut rx) = conn.split();
            let _ = tx.send(b"!");
            while rx.with_data(|d| ParseResult::Consumed(d.len())).await != 0 {}
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Greet
    }
}

fn config(nodelay: bool) -> ConfigBuilder {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(16)
        .send_pool(16, 16384)
        .blocking_threads(0)
        .resolver_threads(0)
        .spawner_threads(0)
        .tcp_nodelay(nodelay)
}

/// An integer socket option, or `None` when `fd` is not an open socket that
/// has it.
fn option(fd: RawFd, level: libc::c_int, name: libc::c_int) -> Option<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `value` and `len` are valid for the call; a closed `fd` fails it.
    let rc = unsafe { libc::getsockopt(fd, level, name, (&raw mut value).cast(), &mut len) };
    (rc == 0).then_some(value)
}

fn nodelay(fd: RawFd) -> bool {
    option(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY).expect("TCP_NODELAY") != 0
}

type NameCall =
    unsafe extern "C" fn(RawFd, *mut libc::sockaddr, *mut libc::socklen_t) -> libc::c_int;

/// The IPv4 address `call` (`getsockname` or `getpeername`) gives for `fd`.
fn v4_name(fd: RawFd, call: NameCall) -> Option<SocketAddr> {
    // SAFETY: all-zero is a valid `sockaddr_storage`.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: `storage` and `len` are valid for the call; a closed `fd` fails it.
    let rc = unsafe { call(fd, (&raw mut storage).cast(), &mut len) };
    if rc != 0 || i32::from(storage.ss_family) != libc::AF_INET {
        return None;
    }
    // SAFETY: the family says the storage holds a `sockaddr_in`.
    let v4 = unsafe { &*(&raw const storage).cast::<libc::sockaddr_in>() };
    let ip = std::net::Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr));
    Some(SocketAddr::from((ip, u16::from_be(v4.sin_port))))
}

/// This process's descriptors for which `call` gives `addr`.
fn sockets_named(addr: SocketAddr, call: NameCall) -> Vec<RawFd> {
    (0..1024)
        .filter(|&fd| v4_name(fd, call) == Some(addr))
        .collect()
}

/// Connect, and return once the handler has the connection.
fn greeted(addr: SocketAddr) -> TcpStream {
    let mut client = TcpStream::connect(addr).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    client.read_exact(&mut [0u8; 1]).expect("greeting");
    client
}

/// The option on the server's end of a real connection. Only `MioBackend`
/// keeps that end as a process descriptor; the io_uring builds hold it in the
/// ring's fixed file table.
#[cfg(not(any(has_io_uring, uring_engine_only)))]
#[test]
fn an_accepted_connection_has_tcp_nodelay_as_configured() {
    use std::net::TcpListener;
    use std::os::fd::AsRawFd;

    let check = |builder: RinglineBuilder, expected: bool, case: &str| {
        let (runtime, handles) = builder.launch::<Greet>().expect("launch");
        let client = greeted(runtime.bound_addr().expect("bound address"));
        let accepted = sockets_named(client.local_addr().expect("address"), libc::getpeername);
        assert_eq!(accepted.len(), 1, "{case}: the server's descriptor");
        assert_eq!(nodelay(accepted[0]), expected, "{case}");
        drop(client);
        runtime.shutdown();
        common::join_workers(&runtime, handles);
    };
    for on in [false, true] {
        let config = || config(on).build().expect("valid config");
        check(
            RinglineBuilder::new(config()).bind("127.0.0.1:0".parse().unwrap()),
            on,
            &format!("bind, tcp_nodelay({on})"),
        );
        // The caller's socket has the opposite value.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let value = libc::c_int::from(!on);
        // SAFETY: `value` is valid for the call.
        let rc = unsafe {
            libc::setsockopt(
                listener.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_NODELAY,
                (&raw const value).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
        check(
            RinglineBuilder::new(config()).bind_fd(listener.into()),
            on,
            &format!("bind_fd, tcp_nodelay({on})"),
        );
    }
}

/// On Linux an accepted socket takes the option from its listener, so
/// `launch()` must set it on every listening socket it creates.
#[cfg(target_os = "linux")]
fn check_listeners(builder: ConfigBuilder, on: bool, case: &str) {
    let (runtime, handles) = RinglineBuilder::new(builder.build().expect("valid config"))
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Greet>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    let client = greeted(addr);
    let listeners: Vec<RawFd> = sockets_named(addr, libc::getsockname)
        .into_iter()
        .filter(|&fd| option(fd, libc::SOL_SOCKET, libc::SO_ACCEPTCONN) == Some(1))
        .collect();
    assert!(!listeners.is_empty(), "{case}: no listening descriptor");
    for fd in listeners {
        assert_eq!(nodelay(fd), on, "{case}, tcp_nodelay({on})");
    }
    drop(client);
    runtime.shutdown();
    common::join_workers(&runtime, handles);
}

#[cfg(target_os = "linux")]
#[test]
fn a_created_listener_has_tcp_nodelay_as_configured() {
    for on in [false, true] {
        check_listeners(config(on), on, "pool");
    }
}

#[cfg(all(target_os = "linux", feature = "unstable-accept"))]
#[test]
fn a_merged_mode_listener_has_tcp_nodelay_as_configured() {
    for on in [false, true] {
        let builder = config(on).accept_mode(ringline::AcceptMode::Merged);
        check_listeners(builder, on, "merged");
    }
}
