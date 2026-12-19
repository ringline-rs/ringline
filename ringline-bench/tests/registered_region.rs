//! `bench-server --registered-region` on each build: both io_uring builds
//! start and answer a request from the registered region; a mio build
//! refuses the mode at start. Also the address `bench-server` prints.

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const SERVER: &str = env!("CARGO_BIN_EXE_bench-server");

/// How long the server may take to become ready, and to exit after SIGTERM.
const LIMIT: Duration = Duration::from_secs(30);

/// `bench-server` arguments for a one-worker echo server on a loopback port
/// the kernel chooses.
fn echo_server() -> Command {
    let mut cmd = Command::new(SERVER);
    cmd.args(["--runtime", "ringline", "--addr", "127.0.0.1:0"])
        .args(["--workers", "1", "--echo-mode", "copy"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    cmd
}

/// [`echo_server`] that answers with `msg_size` bytes from a registered
/// region, in two guard parts.
fn region_server(msg_size: usize) -> Command {
    let mut cmd = echo_server();
    cmd.args(["--registered-region", "--region-pages", "base"])
        .args(["--region-parts", "2", "--send-pool-slots", "64"])
        .arg("--msg-size")
        .arg(msg_size.to_string());
    cmd
}

/// A running `bench-server`, killed and reaped on drop.
struct Server {
    child: Child,
    /// The address from the `bound` line.
    addr: SocketAddr,
}

impl Server {
    /// Starts `cmd` and waits for its `ready` line. Panics with the server's
    /// stderr when the line does not come within [`LIMIT`].
    fn start(mut cmd: Command) -> Self {
        let mut child = cmd.spawn().expect("spawn bench-server");
        let stderr = child.stderr.take().expect("stderr is piped");
        let mut server = Server {
            child,
            addr: SocketAddr::from(([0, 0, 0, 0], 0)),
        };
        // The thread reads until the server exits, so the server never
        // writes to a full or closed pipe.
        let (tx, rx) = mpsc::channel::<String>();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { break };
                eprintln!("{line}");
                let _ = tx.send(line);
            }
        });
        let deadline = Instant::now() + LIMIT;
        let mut log = Vec::new();
        let mut bound = None;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let Ok(line) = rx.recv_timeout(left) else {
                panic!("bench-server did not become ready; stderr:\n{log:#?}");
            };
            if let Some(addr) = line.strip_prefix("bench-server: bound ") {
                bound = Some(addr.parse().expect("the bound line holds an address"));
            }
            let ready = line.starts_with("bench-server: ready");
            log.push(line);
            if ready {
                break;
            }
        }
        server.addr = bound.expect("a bound line before the ready line");
        server
    }

    /// Sends SIGTERM and returns the exit status. Panics when the server has
    /// not exited within [`LIMIT`].
    fn terminate(mut self) -> ExitStatus {
        // SAFETY: `kill(2)` on the child's pid, which nothing has reaped.
        unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM) };
        let deadline = Instant::now() + LIMIT;
        loop {
            if let Some(status) = self.child.try_wait().expect("wait for bench-server") {
                return status;
            }
            assert!(Instant::now() < deadline, "bench-server did not exit");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Both io_uring builds start the server, and one request gets one reply
/// whose bytes are the region's pattern. The reply is longer than the default
/// `send_zc_threshold` (4096 bytes), so it is not copied into the send pool.
#[cfg(any(has_io_uring, uring_engine_only))]
#[test]
fn registered_region_serves_a_request_on_io_uring_builds() {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    const MSG: usize = 16384;
    let server = Server::start(region_server(MSG));
    let mut conn = TcpStream::connect(server.addr).expect("connect to bench-server");
    conn.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");
    conn.write_all(&[7u8; MSG]).expect("send one request");
    let mut reply = vec![0u8; MSG];
    conn.read_exact(&mut reply).expect("read one reply");
    let want: Vec<u8> = (0..MSG).map(|i| (i % 251) as u8).collect();
    assert!(reply == want, "the reply is not the region's pattern");
    drop(conn);
    let status = server.terminate();
    assert!(status.success(), "bench-server exited with {status}");
}

/// A mio build refuses `--registered-region` at start with exit status 2.
#[cfg(not(any(has_io_uring, uring_engine_only)))]
#[test]
fn registered_region_is_refused_on_mio() {
    let out = region_server(16384).output().expect("run bench-server");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr:\n{stderr}");
    assert!(
        stderr.contains("--registered-region needs the io_uring backend"),
        "stderr:\n{stderr}"
    );
}

/// `bench-server` prints the address its listener bound, which a port-0
/// `--addr` needs, and exits cleanly on a SIGTERM sent at its ready line.
#[test]
fn echo_server_prints_its_bound_address() {
    let server = Server::start(echo_server());
    assert_ne!(server.addr.port(), 0);
    let status = server.terminate();
    assert!(status.success(), "bench-server exited with {status}");
}
