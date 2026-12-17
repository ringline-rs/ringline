//! Unix-domain socket addresses for outbound connects (RINGLINE-31):
//! `connect_unix` refuses a path containing a NUL byte, as std does, and on
//! Linux `connect_unix_abstract` reaches a listener bound to an abstract name.
//! The listener side is in `echo.rs` (`bind_unix_rejects_a_nul`,
//! `bind_unix_abstract_*`).

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Mutex;

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, RinglineBuilder};

mod common;

fn launch<H: AsyncEventHandler>() {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(16)
        .build()
        .expect("config");
    let (runtime, handles) = RinglineBuilder::new(config).launch::<H>().expect("launch");
    common::join_workers(&runtime, handles);
}

/// The error kinds `connect_unix` resolved with, one per path in
/// `NUL_PATHS`; `None` for a connect that succeeded.
static NUL_KINDS: Mutex<Option<Vec<Option<io::ErrorKind>>>> = Mutex::new(None);

/// An interior NUL, which the kernel would cut the path short at, a leading
/// one, which on Linux would select an abstract name, and an empty path,
/// whose address would be the abstract name of zero bytes.
const NUL_PATHS: [&[u8]; 3] = [b"/tmp/ringline-nul\0tail", b"\0ringline-nul", b""];

struct NulConnector;

impl AsyncEventHandler for NulConnector {
    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            use std::os::unix::ffi::OsStrExt;
            let mut kinds = Vec::new();
            for raw in NUL_PATHS {
                let path = std::path::Path::new(std::ffi::OsStr::from_bytes(raw));
                let kind = match ringline::connect_unix(path).await {
                    Ok(_) => None,
                    Err(e) => Some(e.kind()),
                };
                kinds.push(kind);
            }
            *NUL_KINDS.lock().unwrap() = Some(kinds);
            let _ = ringline::request_shutdown();
        }))
    }

    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn create_for_worker(_id: usize) -> Self {
        NulConnector
    }
}

/// `connect_unix` resolves `InvalidInput` for a path with a NUL at any
/// position, and for an empty path, on both backends.
#[test]
fn connect_unix_rejects_a_nul() {
    launch::<NulConnector>();
    let kinds = NUL_KINDS
        .lock()
        .unwrap()
        .take()
        .expect("on_start did not run");
    assert_eq!(
        kinds,
        vec![Some(io::ErrorKind::InvalidInput); NUL_PATHS.len()]
    );
}

#[cfg(unix)]
mod path_connect {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::time::Duration;

    use ringline::{ParseResult, PeerAddr};

    static PATH: Mutex<Option<PathBuf>> = Mutex::new(None);
    static RESULT: Mutex<Option<Result<(), String>>> = Mutex::new(None);

    struct PathConnector;

    impl AsyncEventHandler for PathConnector {
        fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
            Some(Box::pin(async {
                let path = PATH.lock().unwrap().clone().unwrap();
                let r = async {
                    let mut conn = ringline::connect_unix(&path)
                        .timeout(Duration::from_secs(2))
                        .await
                        .map_err(|e| format!("connect_unix: {e}"))?;
                    match conn.peer_addr() {
                        Some(PeerAddr::Unix(p)) if p == path => {}
                        other => return Err(format!("peer_addr: {other:?}")),
                    }
                    conn.send(b"ping")
                        .map_err(|e| format!("send: {e}"))?
                        .await
                        .map_err(|e| format!("send await: {e}"))?;
                    let mut got = Vec::new();
                    while got.len() < 4 {
                        let n = ringline::timeout(
                            Duration::from_secs(2),
                            conn.with_data(|b| {
                                got.extend_from_slice(b);
                                ParseResult::Consumed(b.len())
                            }),
                        )
                        .await
                        .map_err(|_| "with_data did not resolve".to_string())?;
                        if n == 0 {
                            break;
                        }
                    }
                    if got != b"pong" {
                        return Err(format!("read {got:?}"));
                    }
                    Ok(())
                }
                .await;
                *RESULT.lock().unwrap() = Some(r);
                let _ = ringline::request_shutdown();
            }))
        }

        fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
            async {}
        }

        fn create_for_worker(_id: usize) -> Self {
            PathConnector
        }
    }

    /// `connect_unix` reaches a std Unix listener at a filesystem path,
    /// reports `PeerAddr::Unix(path)`, and exchanges bytes in both directions
    /// on both backends.
    #[test]
    fn connect_unix_reaches_a_std_listener() {
        let dir =
            std::env::temp_dir().join(format!("ringline-unix-connect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sock");
        let listener = UnixListener::bind(&path).unwrap();
        *PATH.lock().unwrap() = Some(path);
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"ping");
            s.write_all(b"pong").unwrap();
            let mut sink = [0u8; 1];
            let _ = s.read(&mut sink);
        });
        launch::<PathConnector>();
        let r = RESULT.lock().unwrap().take().expect("on_start did not run");
        assert_eq!(r, Ok(()));
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(target_os = "linux")]
mod abstract_name {
    use super::*;
    use std::io::Write;
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener};
    use std::time::Duration;

    use ringline::{ParseResult, PeerAddr};

    static NAME: Mutex<Option<Vec<u8>>> = Mutex::new(None);
    static RESULT: Mutex<Option<Result<(), String>>> = Mutex::new(None);

    struct AbstractConnector;

    impl AsyncEventHandler for AbstractConnector {
        fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
            Some(Box::pin(async {
                let name = NAME.lock().unwrap().clone().unwrap();
                let r = async {
                    let mut conn = ringline::connect_unix_abstract(&name)
                        .timeout(Duration::from_secs(2))
                        .await
                        .map_err(|e| format!("connect_unix_abstract: {e}"))?;
                    match conn.peer_addr() {
                        Some(PeerAddr::Unix(p)) if p.as_os_str().is_empty() => {}
                        other => return Err(format!("peer_addr: {other:?}")),
                    }
                    let mut got = Vec::new();
                    while got.len() < 5 {
                        let n = ringline::timeout(
                            Duration::from_secs(2),
                            conn.with_data(|b| {
                                got.extend_from_slice(b);
                                ParseResult::Consumed(b.len())
                            }),
                        )
                        .await
                        .map_err(|_| "with_data did not resolve".to_string())?;
                        if n == 0 {
                            break;
                        }
                    }
                    if got != b"hello" {
                        return Err(format!("read {got:?}"));
                    }
                    Ok(())
                }
                .await;
                *RESULT.lock().unwrap() = Some(r);
                let _ = ringline::request_shutdown();
            }))
        }

        fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
            async {}
        }

        fn create_for_worker(_id: usize) -> Self {
            AbstractConnector
        }
    }

    /// `connect_unix_abstract` reaches a std listener bound with
    /// `SocketAddr::from_abstract_name` of the same bytes, with no trailing
    /// NUL, and reads what it sends. The name contains a NUL byte, which an
    /// abstract name may.
    #[test]
    fn connect_unix_abstract_reaches_a_std_listener() {
        let mut name = format!("ringline-abstract-connect-{}", std::process::id()).into_bytes();
        name.extend_from_slice(b"\0x");
        let addr = SocketAddr::from_abstract_name(&name).unwrap();
        let listener = UnixListener::bind_addr(&addr).unwrap();
        *NAME.lock().unwrap() = Some(name);
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.write_all(b"hello").unwrap();
            // Held until the client has read, then closed.
            let mut sink = [0u8; 1];
            let _ = std::io::Read::read(&mut s, &mut sink);
        });
        launch::<AbstractConnector>();
        let r = RESULT.lock().unwrap().take().expect("on_start did not run");
        assert_eq!(r, Ok(()));
        server.join().unwrap();
    }
}
