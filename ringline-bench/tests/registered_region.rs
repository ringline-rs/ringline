//! `bench-server --registered-region` on each build: both io_uring builds
//! start and answer a request from the registered region; a mio build
//! refuses the mode at start.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

const SERVER: &str = env!("CARGO_BIN_EXE_bench-server");

/// `bench-server` arguments for a one-worker registered-region echo server
/// on a loopback port the kernel chooses, with `msg_size`-byte replies.
fn region_server(msg_size: usize) -> Command {
    let mut cmd = Command::new(SERVER);
    cmd.args([
        "--runtime",
        "ringline",
        "--addr",
        "127.0.0.1:0",
        "--workers",
        "1",
        "--echo-mode",
        "copy",
        "--registered-region",
        "--region-pages",
        "base",
        "--region-parts",
        "2",
        "--send-pool-slots",
        "64",
    ])
    .arg("--msg-size")
    .arg(msg_size.to_string())
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
    cmd
}

/// Both io_uring builds start the server, and one request gets one reply
/// whose bytes are the region's pattern.
#[cfg(any(has_io_uring, uring_engine_only))]
#[test]
fn registered_region_serves_a_request_on_io_uring_builds() {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::sync::mpsc;
    use std::time::Duration;

    const MSG: usize = 512;
    let mut child = region_server(MSG).spawn().expect("spawn bench-server");
    let stderr = child.stderr.take().expect("stderr is piped");

    // Read stderr on a thread so the test can time out, and keep draining it
    // so the server never blocks on a full pipe.
    let (tx, rx) = mpsc::channel::<String>();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { break };
            eprintln!("{line}");
            let _ = tx.send(line);
        }
    });

    let mut addr: Option<SocketAddr> = None;
    let mut log = Vec::new();
    let ready = loop {
        match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(line) => {
                if let Some(a) = line.strip_prefix("bench-server: bound ") {
                    addr = Some(a.parse().expect("the bound line holds an address"));
                }
                let ready = line.starts_with("bench-server: ready");
                log.push(line);
                if ready {
                    break true;
                }
            }
            Err(_) => break false,
        }
    };
    if !ready {
        let _ = child.kill();
        let status = child.wait().expect("wait for bench-server");
        panic!("bench-server did not become ready ({status}); stderr:\n{log:#?}");
    }
    let addr = addr.expect("bench-server printed its bound address before ready");

    let mut conn = TcpStream::connect(addr).expect("connect to bench-server");
    conn.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");
    conn.write_all(&[7u8; MSG]).expect("send one request");
    let mut reply = vec![0u8; MSG];
    conn.read_exact(&mut reply).expect("read one reply");
    let want: Vec<u8> = (0..MSG).map(|i| (i % 251) as u8).collect();
    assert_eq!(reply, want, "the reply is the region's pattern");
    drop(conn);

    // SAFETY: `kill(2)` on the child's pid, which `wait` has not reaped.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let status = child.wait().expect("wait for bench-server");
    reader.join().expect("stderr reader");
    assert!(status.success(), "bench-server exited with {status}");
}

/// A mio build refuses `--registered-region` at start with exit status 2.
#[cfg(not(any(has_io_uring, uring_engine_only)))]
#[test]
fn registered_region_is_refused_on_mio() {
    let out = region_server(512).output().expect("run bench-server");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr:\n{stderr}");
    assert!(
        stderr.contains("--registered-region needs the io_uring backend"),
        "stderr:\n{stderr}"
    );
}

/// `bench-server` prints the address its listener bound, which a port-0
/// `--addr` needs.
#[test]
fn echo_server_prints_its_bound_address() {
    let mut child = Command::new(SERVER)
        .args([
            "--runtime",
            "ringline",
            "--addr",
            "127.0.0.1:0",
            "--workers",
            "1",
            "--echo-mode",
            "copy",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bench-server");
    let stderr = child.stderr.take().expect("stderr is piped");
    let mut bound = None;
    let mut lines = BufReader::new(stderr).lines();
    for line in lines.by_ref() {
        let line = line.expect("read stderr");
        if let Some(a) = line.strip_prefix("bench-server: bound ") {
            bound = Some(a.parse::<std::net::SocketAddr>().expect("an address"));
        }
        if line.starts_with("bench-server: ready") {
            break;
        }
    }
    // Keep reading so the server's shutdown lines do not hit a closed pipe.
    let drain = std::thread::spawn(move || lines.for_each(drop));
    // SAFETY: `kill(2)` on the child's pid, which `wait` has not reaped.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let status = child.wait().expect("wait for bench-server");
    drain.join().expect("stderr reader");
    assert!(status.success(), "bench-server exited with {status}");
    let bound = bound.expect("a bound line before ready");
    assert_ne!(bound.port(), 0);
}
