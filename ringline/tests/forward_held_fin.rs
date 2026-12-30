#![allow(clippy::manual_async_fn)]
//! A `forward_held` echo must send back everything the peer sent before its
//! FIN, byte for byte (RINGLINE-189).
//!
//! On io_uring the peer's FIN started the close at once, and the close gave
//! the received buffers that were held but not yet forwarded back to the
//! ring. The task's next `forward_held` found nothing held and returned 0, a
//! normal end: the echo came back short, often empty, and nothing said so.
//!
//! The client here writes its data and shuts down its write half right after,
//! reading all along on another thread.
//!
//! `RINGLINE_FIN_RUNS` sets the runs per size (default 20; 5 for 8 MiB).

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::time::Duration;

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, RinglineBuilder};

fn pattern(i: usize) -> u8 {
    (i.wrapping_mul(7).wrapping_add(13) % 251) as u8
}

fn body(len: usize) -> Vec<u8> {
    (0..len).map(pattern).collect()
}

fn runs(default: usize) -> usize {
    std::env::var("RINGLINE_FIN_RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn config(max_connections: u32) -> ConfigBuilder {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(64, 16 * 1024)
        .max_connections(max_connections)
}

/// The echo loop: wait for data, forward what is held, stop at 0.
async fn echo(conn: ConnCtx, pause: Option<Duration>) {
    conn.enable_recv_forward();
    loop {
        conn.recv_ready().await;
        if let Some(pause) = pause {
            // Busy with something else when the FIN arrives.
            ringline::sleep(pause).await;
        }
        let n = match conn.forward_held() {
            Ok(f) => f.await.unwrap_or(0),
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
    }
}

struct Echo;
impl AsyncEventHandler for Echo {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        echo(conn, None)
    }
    fn create_for_worker(_id: usize) -> Self {
        Echo
    }
}

/// Sleeps before each `forward_held`, so the FIN lands between two calls.
struct PausingEcho;
impl AsyncEventHandler for PausingEcho {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        echo(conn, Some(Duration::from_millis(5)))
    }
    fn create_for_worker(_id: usize) -> Self {
        PausingEcho
    }
}

/// Writes `data`, shuts down the write half at once, and reads to the end
/// on another thread. Returns what came back.
fn echo_once(addr: SocketAddr, data: &[u8]) -> Vec<u8> {
    echo_try(addr, data).expect("echo")
}

fn echo_try(addr: SocketAddr, data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut reader = stream.try_clone()?;
    let want = data.len();
    let read = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let mut got = Vec::with_capacity(want);
        // Ends at the server's FIN; a timeout is an error.
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) => {
                    return Err(std::io::Error::new(
                        e.kind(),
                        format!("read at {}: {e}", got.len()),
                    ));
                }
            }
        }
        Ok(got)
    });
    let wrote = stream
        .write_all(data)
        .and_then(|()| stream.shutdown(Shutdown::Write));
    let got = read.join().unwrap()?;
    wrote?;
    Ok(got)
}

/// Closes `stream` with a reset (`SO_LINGER` 0).
fn reset(stream: TcpStream) {
    use std::os::fd::AsRawFd;
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `linger` is valid for the call and the fd is open.
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    // macOS refuses the option once the server has closed the connection, as
    // it does when it has no slot free.
    if cfg!(target_os = "linux") {
        assert_eq!(rc, 0, "SO_LINGER");
    }
    drop(stream);
}

fn check(got: &[u8], want: &[u8], run: usize) {
    assert_eq!(
        got.len(),
        want.len(),
        "run {run}: {} of {} bytes echoed",
        got.len(),
        want.len()
    );
    let first_bad = (0..got.len()).find(|&i| got[i] != want[i]);
    assert_eq!(first_bad, None, "run {run}: the echo differs");
}

fn echo_case<H: AsyncEventHandler>(len: usize, runs: usize) {
    let (runtime, handles) = RinglineBuilder::new(config(16).build().expect("config"))
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<H>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    let data = body(len);
    for run in 0..runs {
        let got = echo_once(addr, &data);
        check(&got, &data, run);
    }
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

#[test]
fn forward_held_echoes_5_bytes_before_a_fin() {
    echo_case::<Echo>(5, runs(20));
}

#[test]
fn forward_held_echoes_100_kb_before_a_fin() {
    echo_case::<Echo>(100_000, runs(20));
}

#[test]
fn forward_held_echoes_8_mib_before_a_fin() {
    echo_case::<Echo>(8 * 1024 * 1024, runs(5));
}

#[test]
fn forward_held_echoes_what_arrives_while_the_task_is_busy() {
    echo_case::<PausingEcho>(5, runs(20));
    echo_case::<PausingEcho>(100_000, runs(20));
}

/// 1,000 echoes against 4 connection slots and 16 receive buffers, then
/// resets: a slot or a buffer that is not given back stalls a later run.
#[test]
fn forward_held_fin_and_reset_leak_no_slot_or_buffer() {
    let config = config(4).recv_buffer(16, 4096).build().expect("config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Echo>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    let small = body(5);
    // More than the 16 buffers hold, so the hold is full at the FIN.
    let large = body(100_000);
    for run in 0..1000 {
        let data = if run % 10 == 9 { &large } else { &small };
        let got = echo_once(addr, data);
        check(&got, data, run);
    }
    // A reset in place of the FIN: the held buffers go back to the ring, and
    // the slot is freed.
    for _ in 0..50 {
        let mut stream = TcpStream::connect(addr).expect("connect");
        stream.write_all(&large).ok();
        reset(stream);
    }
    // The reset connections' slots come free as their closes complete; until
    // then a new connection finds every slot taken and is refused.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while echo_try(addr, &small).ok().as_deref() != Some(&small[..]) {
        assert!(
            std::time::Instant::now() < deadline,
            "no slot came free after the resets"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    for run in 0..20 {
        let got = echo_once(addr, &large);
        check(&got, &large, run);
    }
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

/// `forward_to` a socket, the source's FIN right after its data: the sink
/// gets all of it.
#[cfg(has_io_uring)]
mod forward_to {
    use super::*;
    use std::net::TcpListener;
    use std::os::fd::AsFd;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SINK: Mutex<Option<SocketAddr>> = Mutex::new(None);
    static LEN: AtomicUsize = AtomicUsize::new(0);

    struct ForwardToSocket;
    impl AsyncEventHandler for ForwardToSocket {
        fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
            async move {
                let addr = SINK.lock().unwrap().unwrap();
                let sink = TcpStream::connect(addr).expect("sink");
                sink.set_nonblocking(true).unwrap();
                let fd = ringline::SinkFd::socket(sink.as_fd());
                let r = conn.forward_to(&fd, LEN.load(Ordering::SeqCst)).await;
                if r.is_err() {
                    eprintln!("forward_to: {r:?}");
                }
            }
        }
        fn create_for_worker(_id: usize) -> Self {
            ForwardToSocket
        }
    }

    /// The next connection to `listener`, or a panic after 30 s.
    fn accept(listener: &TcpListener, run: usize) -> TcpStream {
        listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            match listener.accept() {
                Ok((sink, _)) => {
                    sink.set_nonblocking(false).unwrap();
                    return sink;
                }
                Err(e) => assert!(
                    std::time::Instant::now() < deadline,
                    "run {run}: the source's task never connected to the sink: {e}"
                ),
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// One runtime for every length: a runtime launched after another one in
    /// the same process has shut down can lose its first connection to the
    /// first one's acceptor thread.
    fn case(lens: &[usize], runs: usize) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        *SINK.lock().unwrap() = Some(listener.local_addr().unwrap());
        let (runtime, handles) = RinglineBuilder::new(config(16).build().expect("config"))
            .bind("127.0.0.1:0".parse().unwrap())
            .launch::<ForwardToSocket>()
            .expect("launch");
        let addr = runtime.bound_addr().expect("bound address");
        for &len in lens {
            LEN.store(len, Ordering::SeqCst);
            let data = body(len);
            for run in 0..runs {
                let mut source = TcpStream::connect(addr).expect("connect");
                source.write_all(&data).expect("write");
                source.shutdown(Shutdown::Write).expect("shutdown");
                let mut sink = accept(&listener, run);
                sink.set_read_timeout(Some(Duration::from_secs(30)))
                    .unwrap();
                let mut got = Vec::new();
                let _ = sink.read_to_end(&mut got);
                check(&got, &data, run);
                drop(source);
            }
        }
        runtime.shutdown();
        for h in handles {
            h.join().unwrap().unwrap();
        }
    }

    #[test]
    fn forward_to_forwards_everything_before_a_fin() {
        case(&[5, 100_000], runs(20));
    }
}
