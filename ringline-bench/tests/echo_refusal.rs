//! `bench-server --echo-mode copy|forward` answers every request when the
//! send pool and send slab are far smaller than the number of connections
//! with a reply in flight (RINGLINE-149). Before the fix, a refused `send` or
//! `forward_recv_buf` left the request in the accumulator and sent nothing,
//! so a closed-loop client that waits for its reply waited forever.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const SERVER: &str = env!("CARGO_BIN_EXE_bench-server");

/// How long the server may take to become ready, to answer, and to exit.
const LIMIT: Duration = Duration::from_secs(30);

const MSG: usize = 256;
const CONNS: usize = 256;
const ROUNDS: usize = 4;

/// A running `bench-server`, killed and reaped on drop.
struct Server {
    child: Child,
    addr: SocketAddr,
    lines: mpsc::Receiver<String>,
}

impl Server {
    /// A one-worker echo server with two send-pool slots and two send slab
    /// entries, so that most of the replies to [`CONNS`] requests arriving
    /// together are refused at first. A launch that fails with `ENOMEM`
    /// (ring setup, when other processes of the user hold most of its
    /// `RLIMIT_MEMLOCK`) is retried, up to 50 times.
    fn start(mode: &str) -> Self {
        for _ in 0..50 {
            if let Some(server) = Self::try_start(mode) {
                return server;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        panic!("bench-server failed to launch with ENOMEM 50 times");
    }

    /// [`start`](Self::start) once: `None` when the launch failed with
    /// `ENOMEM`.
    fn try_start(mode: &str) -> Option<Self> {
        let mut child = Command::new(SERVER)
            .args(["--runtime", "ringline", "--addr", "127.0.0.1:0"])
            .args(["--workers", "1", "--echo-mode", mode])
            .args(["--msg-size", &MSG.to_string()])
            .args(["--send-pool-slots", "2", "--send-slab-slots", "2"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn bench-server");
        let stderr = child.stderr.take().expect("stderr is piped");
        let (tx, lines) = mpsc::channel::<String>();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { break };
                eprintln!("{line}");
                let _ = tx.send(line);
            }
        });
        let mut server = Server {
            child,
            addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            lines,
        };
        let deadline = Instant::now() + LIMIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match server.lines.recv_timeout(left) {
                Ok(line) => {
                    if let Some(addr) = line.strip_prefix("bench-server: bound ") {
                        server.addr = addr.parse().expect("the bound line holds an address");
                    }
                    if line.starts_with("bench-server: ready") {
                        return Some(server);
                    }
                    if line.contains("failed to launch") && line.contains("ENOMEM") {
                        return None;
                    }
                }
                Err(e) => panic!("bench-server did not become ready: {e}"),
            }
        }
    }

    /// Waits for a stderr line `want` accepts, recording the bound address
    /// on the way. Panics after [`LIMIT`].
    fn wait_for(&mut self, want: impl Fn(&str) -> bool) -> String {
        let deadline = Instant::now() + LIMIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = self
                .lines
                .recv_timeout(left)
                .expect("bench-server printed the expected line in time");
            if let Some(addr) = line.strip_prefix("bench-server: bound ") {
                self.addr = addr.parse().expect("the bound line holds an address");
            }
            if want(&line) {
                return line;
            }
        }
    }

    /// Sends SIGTERM and returns the shutdown summary line of the echo
    /// handlers.
    fn terminate(mut self) -> String {
        // SAFETY: `kill(2)` on the child's pid, which nothing has reaped.
        unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM) };
        self.wait_for(|l| l.starts_with("bench-server: echo_refused="))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Runs [`ROUNDS`] closed-loop rounds over [`CONNS`] connections: every
/// connection sends one request, then every connection reads its reply.
/// Returns the summary line; panics naming how many connections went
/// unanswered.
fn every_request_is_answered(mode: &str) -> String {
    let server = Server::start(mode);
    let conns: Vec<TcpStream> = (0..CONNS)
        .map(|_| {
            let c = TcpStream::connect(server.addr).expect("connect to bench-server");
            c.set_nodelay(true).expect("set TCP_NODELAY");
            c
        })
        .collect();
    let request = [7u8; MSG];
    for round in 0..ROUNDS {
        for mut c in &conns {
            c.write_all(&request).expect("send a request");
        }
        // One deadline for the round, so a round with many unanswered
        // connections fails in seconds, not in one timeout per connection.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut unanswered = 0;
        for mut c in &conns {
            let left = deadline.saturating_duration_since(Instant::now());
            c.set_read_timeout(Some(left.max(Duration::from_millis(10))))
                .expect("set read timeout");
            let mut reply = [0u8; MSG];
            match c.read_exact(&mut reply) {
                Ok(()) => assert_eq!(reply, request, "the reply echoes the request"),
                Err(_) => unanswered += 1,
            }
        }
        assert_eq!(
            unanswered, 0,
            "{mode}: {unanswered} of {CONNS} connections got no reply in round {round}"
        );
    }
    drop(conns);
    server.terminate()
}

/// One test for both arms: each server's ring charges `RLIMIT_MEMLOCK`, so
/// two at once in parallel test processes can fail to launch at a small limit.
#[test]
fn echo_answers_every_request_past_send_capacity() {
    for mode in ["copy", "forward"] {
        let summary = every_request_is_answered(mode);
        assert!(summary.contains("echo_send_failed=0"), "{mode}: {summary}");
        // On the io_uring builds the pool and slab refuse most of the
        // replies at first, so the test exercises the resend. On mio a plain
        // send takes no pool slot and is never refused.
        #[cfg(any(has_io_uring, uring_engine_only))]
        assert!(
            !summary.contains("echo_refused=0 "),
            "{mode}: nothing was refused, so the resend was not exercised: {summary}"
        );
    }
}
