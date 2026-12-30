#![allow(clippy::manual_async_fn)]
//! A peer that shuts down its write half and keeps reading must still get
//! the whole of a large guarded send, and the send behind it.
//!
//! The peer reads the start of the body, shuts down its write half, waits,
//! then reads on. The body is far larger than the socket buffers, so the
//! send waits for room after the peer's FIN has arrived; on this line the
//! FIN starts a close that waits for the queued sends. On io_uring
//! the `SendMsgZc` then completed with `-EAGAIN`, which ended the
//! connection with the rest of the body unsent: 3,777,024 of 6,291,456
//! bytes arrived (RINGLINE-180).

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Mutex;
use std::time::Duration;

use ringline::{
    AsyncEventHandler, ConfigBuilder, ConnCtx, GuardBox, ParseResult, RegionId, RinglineBuilder,
    SendGuard,
};

const GUARD_LEN: usize = 6 * 1024 * 1024;
const AFTER: &[u8] = b"after the guarded body";

fn pattern(i: usize) -> u8 {
    (i.wrapping_mul(7).wrapping_add(13) % 251) as u8
}

struct VecGuard(Vec<u8>);

impl SendGuard for VecGuard {
    fn as_ptr_len(&self) -> (*const u8, u32) {
        (self.0.as_ptr(), self.0.len() as u32)
    }
    fn region(&self) -> RegionId {
        RegionId::UNREGISTERED
    }
}

/// What the server's task saw, for the assertion message.
static RESULTS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Waits for one byte, sends the guarded body and then a plain send, and
/// returns once the plain send completes, which closes the connection.
struct GuardThenSend;

impl AsyncEventHandler for GuardThenSend {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            if conn
                .with_data(|data| ParseResult::Consumed(data.len()))
                .await
                == 0
            {
                return;
            }
            let body = GuardBox::new(VecGuard((0..GUARD_LEN).map(pattern).collect()));
            let r = conn.send_parts().build(|b| b.guard(body).submit());
            RESULTS.lock().unwrap().push(format!("guarded: {r:?}"));
            let r = match conn.send(AFTER) {
                Ok(f) => f.await.map(|_| ()),
                Err(e) => Err(e),
            };
            RESULTS.lock().unwrap().push(format!("send: {r:?}"));
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        GuardThenSend
    }
}

#[test]
fn a_half_closed_peer_gets_the_whole_guarded_send() {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(16, 4096)
        .max_connections(16)
        .send_pool(16, 16384)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<GuardThenSend>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    let mut stream = TcpStream::connect(addr).expect("connect");
    stream.write_all(b"x").unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    // Take the start of the body so the send is under way, then shut down
    // the write half while the rest is still to be sent.
    let mut got = vec![0u8; GUARD_LEN + AFTER.len()];
    let head = 64 * 1024;
    let mut read = stream.read_exact(&mut got[..head]).map(|()| head);
    if read.is_ok() {
        stream.shutdown(Shutdown::Write).unwrap();
        // Let the send fill the socket buffers and wait for room, with the
        // FIN already received, before reading on.
        std::thread::sleep(Duration::from_millis(200));
        read = read_full(&mut stream, &mut got[head..]).map(|n| head + n);
    }
    // After the last byte the connection closes. (On mio a connection the
    // peer closed first is not closed when its task ends, RINGLINE-177, so
    // only io_uring checks for the end.)
    let end = if cfg!(has_io_uring) && read.is_ok() {
        let mut one = [0u8; 1];
        Some(stream.read(&mut one))
    } else {
        None
    };
    let results = RESULTS.lock().unwrap().clone();

    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }

    let n = read.unwrap_or_else(|e| panic!("read: {e}; server saw {results:?}"));
    assert_eq!(
        n,
        GUARD_LEN + AFTER.len(),
        "bytes received; server saw {results:?}"
    );
    let first_bad = (0..GUARD_LEN).find(|&i| got[i] != pattern(i));
    assert_eq!(first_bad, None, "guarded body differs; {results:?}");
    assert_eq!(&got[GUARD_LEN..], AFTER, "{results:?}");
    if let Some(end) = end {
        assert_eq!(
            end.expect("read the end"),
            0,
            "the connection closes after the send"
        );
    }
}

/// Reads until `buf` is full or the stream ends, returning the count.
fn read_full(stream: &mut TcpStream, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match stream.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}
