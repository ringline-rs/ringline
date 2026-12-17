#![allow(clippy::manual_async_fn)]
#![cfg(target_os = "linux")]
//! Connected UDP sockets with `udp_gro(true)` must preserve `UDP_GRO` segment
//! boundaries when receiving GSO-coalesced datagrams through `with_datagram`,
//! delivering each segment (including a shorter trailing segment) as its own
//! datagram.

use std::future::Future;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, RinglineBuilder};

mod common;

static CONNECTED_GRO_PEER: Mutex<Option<SocketAddr>> = Mutex::new(None);
static CONNECTED_GRO_RECEIVED: Mutex<Vec<(Vec<u8>, SocketAddr)>> = Mutex::new(Vec::new());

struct ConnectedGroWithDatagramRecorder;

impl AsyncEventHandler for ConnectedGroWithDatagramRecorder {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }

    fn create_for_worker(_id: usize) -> Self {
        ConnectedGroWithDatagramRecorder
    }

    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async move {
            let peer = CONNECTED_GRO_PEER
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .expect("peer address");
            let _ = udp.send_to(peer, b"ready");
            loop {
                udp.with_datagram(|data, from| {
                    CONNECTED_GRO_RECEIVED
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((data.to_vec(), from));
                })
                .await;
            }
        }))
    }
}

fn send_gso(sock: &UdpSocket, to: SocketAddr, data: &[u8], seg: u16) {
    let SocketAddr::V4(to) = to else {
        panic!("IPv4 only");
    };
    // SAFETY: plain data.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_port = to.port().to_be();
    addr.sin_addr.s_addr = u32::from_ne_bytes(to.ip().octets());
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as u32) } as usize;
    let mut control = vec![0u8; space];
    // SAFETY: plain data, filled below.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&raw mut addr).cast();
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = space as _;
    // SAFETY: `msg` names `control`, which holds one cmsg of `space` bytes.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_UDP;
        (*cmsg).cmsg_type = libc::UDP_SEGMENT;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>(), seg);
    }
    // SAFETY: every pointer in `msg` is valid for the call.
    let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, 0) };
    assert_eq!(
        n,
        data.len() as isize,
        "sendmsg: {}",
        std::io::Error::last_os_error()
    );
}

/// On a connected UDP socket with `udp_gro(true)`, a GSO send of three full
/// segments plus a shorter trailing segment arrives through `with_datagram` as
/// four distinct datagrams carrying the peer's address, preserving segment
/// boundaries instead of delivering one coalesced blob.
#[test]
fn udp_connected_gro_delivers_each_gso_segment_with_with_datagram() {
    CONNECTED_GRO_RECEIVED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let peer_addr = peer.local_addr().unwrap();
    *CONNECTED_GRO_PEER.lock().unwrap_or_else(|e| e.into_inner()) = Some(peer_addr);

    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(16)
        .send_pool(64, 16384)
        .standalone_task_capacity(16)
        .tick_timeout_us(5_000)
        .udp_gro(true)
        .udp_recv_buffer(8, 66_048)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind_udp_connected("127.0.0.1:0".parse().unwrap(), peer_addr)
        .launch::<ConnectedGroWithDatagramRecorder>()
        .expect("launch");

    let mut buf = [0u8; 64];
    let (_, server) = peer.recv_from(&mut buf).expect("ready greeting");

    // 3 full 100-byte segments + 1 trailing 50-byte segment = 350 bytes.
    let mut data = Vec::with_capacity(350);
    data.extend_from_slice(&[b'a'; 100]);
    data.extend_from_slice(&[b'b'; 100]);
    data.extend_from_slice(&[b'c'; 100]);
    data.extend_from_slice(&[b'd'; 50]);
    send_gso(&peer, server, &data, 100);

    let mut received = Vec::new();
    for _ in 0..500 {
        received = CONNECTED_GRO_RECEIVED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if received.len() >= 4 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    runtime.shutdown();
    common::join_workers(&runtime, handles);

    assert_eq!(
        received,
        vec![
            (vec![b'a'; 100], peer_addr),
            (vec![b'b'; 100], peer_addr),
            (vec![b'c'; 100], peer_addr),
            (vec![b'd'; 50], peer_addr),
        ],
        "the GSO send did not arrive as four distinct datagrams on the connected GRO socket"
    );
}
