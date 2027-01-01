use std::future::Future;
use std::pin::Pin;

use crate::runtime::io::{Connection, UdpSocket};

/// Trait for async connection handlers.
///
/// Consumers implement this trait to handle connections using `async fn` code
/// instead of push-based
/// callbacks. Each accepted connection gets a long-lived async task that runs
/// for the connection's lifetime.
///
/// # Example
///
/// ```no_run
/// use std::future::Future;
/// use ringline::{AsyncEventHandler, Connection, ParseResult};
///
/// struct EchoHandler;
///
/// impl AsyncEventHandler for EchoHandler {
///     fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
///         async move {
///             let (mut tx, mut rx) = conn.split();
///             loop {
///                 let n = rx.with_data(|data| {
///                     // Echo back everything received.
///                     let _ = tx.send(data);
///                     ringline::ParseResult::Consumed(data.len())
///                 }).await;
///                 if n == 0 {
///                     break;
///                 }
///             }
///         }
///     }
///
///     fn create_for_worker(worker_id: usize) -> Self {
///         EchoHandler
///     }
/// }
/// ```
///
/// Each worker creates its handler on its own thread with
/// [`create_for_worker`](Self::create_for_worker), and the handler stays on
/// that thread, so it need not be `Send`. It can keep worker-local values in
/// its fields, such as an `Rc` or a [`File`](crate::fs::File):
///
/// ```no_run
/// use std::cell::Cell;
/// use std::future::Future;
/// use std::rc::Rc;
/// use ringline::{AsyncEventHandler, Connection};
///
/// struct Handler {
///     log: Rc<Cell<Option<ringline::fs::File>>>,
/// }
///
/// impl AsyncEventHandler for Handler {
///     fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
///         let log = self.log.clone();
///         async move {
///             let _file = log.get();
///         }
///     }
///
///     fn create_for_worker(_worker_id: usize) -> Self {
///         Handler {
///             log: Rc::new(Cell::new(None)),
///         }
///     }
/// }
/// ```
pub trait AsyncEventHandler: 'static {
    /// Handle an accepted connection. When the returned future completes, the
    /// connection is closed, even if a half moved to a spawned task.
    ///
    /// The close is graceful: sends accepted before the return, from this
    /// task or another, are written to the socket in order ahead of the end
    /// (on TLS, ahead of the close_notify the return queues), unless the
    /// connection fails or is aborted first. The peer can still lose the
    /// tail of them when this end closes with input no task has read, since
    /// Linux then sends a reset in place of the FIN. Sends a spawned task
    /// starts after the return are refused, so a task that keeps sending
    /// cannot hold the close open: [`SendHalf::send`](crate::SendHalf::send),
    /// [`send_parts`](crate::SendHalf::send_parts) (`build`, `submit_batch`)
    /// and [`forward_recv_buf`](crate::SendHalf::forward_recv_buf) fail with
    /// `NotConnected`, and so do
    /// [`send_admitted`](crate::SendHalf::send_admitted),
    /// [`send_backpressured`](crate::SendHalf::send_backpressured) and
    /// `submit_batch_admitted` until the connection is released, after which
    /// they fail with `ConnectionAborted`. A
    /// [`forward_to_conn`](crate::RecvHalf::forward_to_conn) into the
    /// connection fails with `EPIPE`.
    ///
    /// A bounded send already waiting for send-pool capacity at the return
    /// keeps its place, and is sent only if capacity comes before the close
    /// is finalized; otherwise it fails with `ConnectionAborted`. The close
    /// does not wait for it. If a split send has queued some of its pieces
    /// and not all, it and every bounded send waiting behind it fail with
    /// `BrokenPipe`, and the peer sees the message truncated. On TLS a
    /// waiting send fails with `NotConnected`, since it would follow the
    /// close_notify. A panic closes without a close_notify and fails the
    /// waiting bounded sends with `NotConnected`.
    ///
    /// To have a spawned task's sends go out, keep this future running
    /// until that task is done.
    ///
    /// Dropping the [`Connection`] also closes it, and the task then ends when
    /// the close completes. An unused `_conn` parameter is not captured by an
    /// `async move` block, so it drops when this method returns. To keep the
    /// connection open for the task's life, bind it inside the block:
    /// `let _conn = conn;`.
    ///
    /// The handler is given an owned [`Connection`], not a `Copy` handle: one
    /// task owns one connection, and the read side cannot be aliased. Call
    /// [`Connection::split`] when a send has to happen while a read borrow is
    /// live (an echo writing from inside its own `with_data` closure).
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static;

    /// Periodic tick (synchronous). Called on each event loop iteration.
    ///
    /// Runs on the worker, so the free functions such as
    /// [`spawn`](crate::spawn) and [`request_shutdown`](crate::request_shutdown)
    /// work here. It does not run in a task, so a future made here has to go to
    /// [`spawn`](crate::spawn) to be polled.
    fn on_tick(&mut self) {}

    /// Handle a bound UDP socket. Called once per UDP socket during startup.
    ///
    /// Return `Some(future)` to spawn a standalone task that handles datagrams
    /// for this socket. The future typically loops on [`UdpSocket::recv_from()`].
    /// Return `None` to ignore this UDP socket.
    fn on_udp_bind(&self, _udp: UdpSocket) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        None
    }

    /// Called in the loop iteration after the worker is woken from another
    /// thread. The sources include a
    /// [`WakeHandle::wake`](crate::WakeHandle::wake), the acceptor handing
    /// over a connection, a response from the resolver, spawner or
    /// `spawn_blocking` pool, a runtime `Waker` woken on another thread,
    /// `Runtime::shutdown`, a region registration, and on mio outside the
    /// `ringline_uring_backend` build a disk-I/O pool completion (on io_uring
    /// file operations complete on the ring and wake nothing). A call does
    /// not say which source woke the worker. Several wakes before the
    /// iteration run it once, and an iteration without a wake does not run
    /// it. On the Ringkern build
    /// (Hermit with `ringkern-backend`), whose wait does not report a wake,
    /// it runs on every loop iteration.
    /// Synchronous, and has the same rules as [`Self::on_tick`].
    fn on_notify(&mut self) {}

    /// Async entry point called once during worker startup.
    ///
    /// Return `Some(future)` to spawn a standalone task on this worker. This
    /// is useful for client-only applications (no `.bind()`) that need to
    /// initiate outbound connections via [`connect()`](crate::connect).
    ///
    /// The task is spawned before the event loop's first iteration and then
    /// runs concurrently with everything else on the worker, including
    /// accepting connections. It is not a readiness gate: a listener that was
    /// not deferred starts serving as soon as `launch()` reaches it, whether or
    /// not this future has finished. To hold a port until the server can
    /// serve, bind it with
    /// [`RinglineBuilder::defer_listen`](crate::RinglineBuilder::defer_listen)
    /// and call [`begin_listening()`](crate::begin_listening) from here.
    ///
    /// The future can call [`request_shutdown()`](crate::request_shutdown) to
    /// stop the worker when done. Return `None` (the default) to skip.
    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        None
    }

    /// Create per-worker instance.
    fn create_for_worker(worker_id: usize) -> Self
    where
        Self: Sized;
}
