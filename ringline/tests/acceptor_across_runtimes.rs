//! A stopped runtime's acceptor must not touch a listening socket that
//! opened after the runtime's shutdown.
//!
//! The shutdown used to close the listening descriptor from the caller's
//! thread while the acceptor thread, between two `accept` calls, still had
//! the number. A socket opened next could take the number, and the
//! acceptor then accepted that socket's connection and closed it.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, RinglineBuilder, ShutdownHandle};

/// The tests open and close listening sockets and count on descriptor
/// numbers being reused, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

struct Handler;

/// When set, the next accepted connection asks its worker to shut down.
static STOP_FROM_HANDLER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

impl AsyncEventHandler for Handler {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            if STOP_FROM_HANDLER.load(std::sync::atomic::Ordering::SeqCst) {
                conn.request_shutdown();
            }
            let _ = conn.send_nowait(b"ok");
            std::future::pending::<()>().await;
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

type Handles = Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>;

fn launch(addr: SocketAddr) -> (ShutdownHandle, Handles) {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(16, 1024)
        .max_connections(64)
        .send_pool(16, 16384)
        .timer_slots(8)
        .build()
        .expect("valid config");
    RinglineBuilder::new(config)
        .bind(addr)
        .launch::<Handler>()
        .expect("launch")
}

fn join(handles: Handles) {
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
}

/// Accept one connection on a non-blocking `listener` within 10 s.
fn accept_within(listener: &TcpListener) -> Option<TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        match listener.accept() {
            Ok((stream, _)) => return Some(stream),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("accept: {e}"),
        }
    }
    None
}

/// Shut a runtime down while its acceptor is busy with a burst of
/// connections, open a listener of our own at once, and check that a
/// connection to it reaches it.
#[test]
fn a_stopped_runtimes_acceptor_does_not_take_a_later_listeners_connection() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for round in 0..200 {
        let (runtime, handles) = launch("127.0.0.1:0".parse().unwrap());
        let addr = runtime.bound_addr().expect("bound address");

        // Keep the acceptor between accepts while shutdown runs.
        let burst = std::thread::spawn(move || {
            let mut clients = Vec::new();
            for _ in 0..16 {
                match TcpStream::connect(addr) {
                    Ok(c) => clients.push(c),
                    Err(_) => break,
                }
            }
            clients
        });
        std::thread::sleep(Duration::from_micros(200));
        runtime.shutdown();

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("set_nonblocking");
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).expect("connect");
        let mut served = accept_within(&listener)
            .unwrap_or_else(|| panic!("round {round}: our listener lost its connection"));
        served.write_all(b"hi").expect("write");
        let mut reply = [0u8; 2];
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        client
            .read_exact(&mut reply)
            .unwrap_or_else(|e| panic!("round {round}: our connection was closed: {e}"));
        assert_eq!(&reply, b"hi");

        drop(burst.join().expect("burst thread"));
        drop(runtime);
        join(handles);
    }
}

/// The port is free for another socket as soon as `shutdown` returns, before
/// the workers are joined.
#[test]
fn the_port_is_free_when_shutdown_returns() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for _ in 0..20 {
        let (runtime, handles) = launch("127.0.0.1:0".parse().unwrap());
        let addr = runtime.bound_addr().expect("bound address");
        runtime.shutdown();
        let listener = TcpListener::bind(addr).expect("port still held after shutdown");
        drop(listener);
        drop(runtime);
        join(handles);
    }
}

/// A runtime can bind the address of one stopped just before, with and
/// without joining the first one's workers, and serves its connections.
#[test]
fn a_runtime_can_bind_the_address_of_one_just_stopped() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (first, mut pending) = launch("127.0.0.1:0".parse().unwrap());
    let addr = first.bound_addr().expect("bound address");
    let mut runtime = first;
    for round in 0..20 {
        let mut client = TcpStream::connect(addr).expect("connect");
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut reply = [0u8; 2];
        client
            .read_exact(&mut reply)
            .unwrap_or_else(|e| panic!("round {round}: no reply: {e}"));
        assert_eq!(&reply, b"ok");
        drop(client);

        runtime.shutdown();
        let joined = round % 2 == 0;
        if joined {
            join(std::mem::take(&mut pending));
        }
        let (next, handles) = launch(addr);
        drop(std::mem::replace(&mut runtime, next));
        if !joined {
            join(std::mem::take(&mut pending));
        }
        pending = handles;
    }
    runtime.shutdown();
    join(pending);
}

/// When the workers stop on a handler's `request_shutdown`, the acceptor
/// closes the listening socket, and the port is free while the handle is
/// still held.
#[test]
fn the_port_is_free_after_a_handler_stops_the_runtime() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    STOP_FROM_HANDLER.store(true, std::sync::atomic::Ordering::SeqCst);
    let (runtime, handles) = launch("127.0.0.1:0".parse().unwrap());
    let addr = runtime.bound_addr().expect("bound address");
    let client = TcpStream::connect(addr).expect("connect");
    join(handles);
    STOP_FROM_HANDLER.store(false, std::sync::atomic::Ordering::SeqCst);
    drop(client);
    // The acceptor sees its worker gone at the next connection it takes.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match TcpListener::bind(addr) {
            Ok(_) => break,
            Err(_) if Instant::now() < deadline => {
                let _ = TcpStream::connect(addr);
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("port still held with the handle alive: {e}"),
        }
    }
    drop(runtime);
}
