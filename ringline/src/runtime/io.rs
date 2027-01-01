use std::cell::{Cell, RefCell};
use std::fmt;
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::pin::Pin;
use std::ptr::NonNull;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;

use crate::backend::ActiveDriver;
pub use crate::backend::ForwardFuture;
use crate::driver_ops::{DriverIo, DriverOps, SockOptReq};
use crate::error::TimerExhausted;
use crate::handler::ConnId;
use crate::runtime::send_completion::{Admit, PoolView, SendAdmissionOrder, SendId};
use crate::runtime::task::TaskId;
use crate::runtime::waker::{STANDALONE_BIT, pending};
use crate::runtime::{CURRENT_TASK_ID, Executor, IoResult};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

/// Result of a parse closure passed to [`Connection::with_data`] or
/// [`Connection::with_bytes`].
///
/// When the closure returns `NeedMore` or `Consumed(0)`, the future parks and
/// retries when more data arrives. `Consumed(0)` on a non-empty buffer is
/// treated identically to `NeedMore`. At end of stream the closure is shown
/// what is buffered; if it consumes nothing, the future resolves with `0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseResult {
    /// The closure consumed `n` bytes from the buffer.
    ///
    /// `Consumed(0)` on non-empty data is treated as "need more data" — the
    /// future will park and retry when additional bytes arrive.
    ///
    /// An `n` larger than the bytes the closure was shown counts as all of
    /// them: the reader consumes and returns the length shown. The empty
    /// call made at end of stream shows nothing, so the reader returns `0`
    /// whatever `n` is.
    Consumed(usize),
    /// The closure needs more data before it can make progress.
    NeedMore,
    /// The closure needs at least `additional` more bytes beyond what it
    /// was shown (e.g. a length-prefixed protocol that has parsed its
    /// header). Parks exactly like [`NeedMore`](Self::NeedMore), but the
    /// runtime reserves recv-accumulator capacity for the announced
    /// remainder up front — one right-sized allocation instead of the
    /// doubling-regrowth cascade (~2× the payload in extra memcpy for a
    /// multi-MB message arriving in chunks).
    ///
    /// `with_data` and `with_bytes` only reserve with `additional`, so an
    /// `additional` that is too large costs memory. The reservation is at
    /// most [`recv_accumulator_max`](crate::ConfigBuilder::recv_accumulator_max)
    /// less the bytes buffered. With that cap disabled (`usize::MAX`) it is
    /// not bounded: an `additional` above `isize::MAX` panics with a
    /// capacity overflow, and an allocation the allocator cannot satisfy
    /// aborts the process.
    NeedAtLeast(usize),
}

/// Driver + executor state pointer, set before polling each task.
///
/// Using `NonNull` instead of raw pointers provides better type safety:
/// 1. **Non-null guarantee**: `NonNull` is guaranteed non-null at runtime
///    (enforced in debug builds), catching bugs earlier
/// 2. **Zero overhead**: Same performance as raw pointers
/// 3. **Clear ownership**: The pointer is set before poll and cleared after,
///    in a single-threaded context (no concurrent access)
pub(crate) struct DriverState {
    pub(crate) driver: NonNull<ActiveDriver>,
    pub(crate) executor: NonNull<Executor>,
}

thread_local! {
    /// Thread-local storage for the current driver state.
    ///
    /// # Safety
    ///
    /// This is safe because:
    /// 1. Single-threaded: each worker thread has its own driver/executor.
    /// 2. Scoped: set before poll, cleared after poll. The pointer is only
    ///    dereferenced within a Future::poll call.
    /// 3. The pointed-to data lives on the worker thread's stack (in AsyncEventLoop::run).
    pub(crate) static CURRENT_DRIVER: Cell<Option<NonNull<DriverState>>> =
        const { Cell::new(None) };
}

/// Set the thread-local driver pointer before polling a task.
///
/// # Safety
///
/// The caller must ensure `state` points to valid `DriverState` on the
/// current thread's stack.
pub(crate) unsafe fn set_driver_state(state: &mut DriverState) {
    CURRENT_DRIVER.with(|c| c.set(Some(NonNull::from(state))));
}

/// Clear the thread-local driver pointer after polling a task.
pub(crate) fn clear_driver_state() {
    CURRENT_DRIVER.with(|c| c.set(None));
}

/// RAII guard returned by [`set_driver_state_guarded`]. Clears the
/// thread-local driver pointer on drop — including during panic unwind.
/// Without this, a panic between set and clear leaves `CURRENT_DRIVER`
/// pointing into a popped stack frame, and futures' `Drop` impls
/// (`SendCompletion`, `SleepFuture`, ...) dereference it while the executor's
/// slabs unwind — a use-after-free.
pub(crate) struct DriverStateGuard(());

impl Drop for DriverStateGuard {
    fn drop(&mut self) {
        clear_driver_state();
    }
}

// The connection whose reader callback is running on this thread, if any.
//
// `forward_recv_buf` detaches the accumulator only inside the connection's
// own reader callback, while it is the innermost one running. Recorded only
// on a driver whose `forward_recv_buf` reads it
// (`DriverIo::ZERO_COPY_FORWARD`).
thread_local! {
    static READER_CALLBACK_CONN: std::cell::Cell<Option<u32>> =
        const { std::cell::Cell::new(None) };
}

/// Marks `conn_index`'s reader callback as running until dropped, then
/// restores the previous value. Only the innermost running callback is
/// recorded, so while a nested callback on another connection runs, the
/// outer connection is not detected.
struct ReaderCallback(Option<u32>);

impl ReaderCallback {
    fn enter(conn_index: u32) -> Self {
        ReaderCallback(READER_CALLBACK_CONN.with(|c| c.replace(Some(conn_index))))
    }
}

/// Marks `conn_index`'s reader callback as running until dropped, on a driver
/// that reads the mark (`DriverIo::ZERO_COPY_FORWARD`); `None` on the others.
#[inline]
fn reader_callback(conn_index: u32) -> Option<ReaderCallback> {
    ActiveDriver::ZERO_COPY_FORWARD.then(|| ReaderCallback::enter(conn_index))
}

impl Drop for ReaderCallback {
    fn drop(&mut self) {
        READER_CALLBACK_CONN.with(|c| c.set(self.0));
    }
}

/// Whether the innermost reader callback running on this thread is
/// `conn_index`'s. Only the io_uring driver, and the portable driver on
/// `UringBackend`, ask.
#[cfg_attr(not(any(has_io_uring, uring_engine_only)), allow(dead_code))]
pub(crate) fn in_reader_callback(conn_index: u32) -> bool {
    READER_CALLBACK_CONN.with(|c| c.get() == Some(conn_index))
}

/// Runs `f` as if inside `conn_index`'s reader callback, for unit tests that
/// call `forward_recv_buf` directly.
#[cfg(test)]
#[cfg_attr(not(any(has_io_uring, uring_engine_only)), allow(dead_code))]
pub(crate) fn as_reader_callback<R>(conn_index: u32, f: impl FnOnce() -> R) -> R {
    let _cb = ReaderCallback::enter(conn_index);
    f()
}

/// Set the thread-local driver pointer, returning a guard that clears it
/// when dropped (normally or during unwind).
///
/// # Safety
///
/// Same contract as [`set_driver_state`]: `state` must point to valid
/// `DriverState` on the current thread's stack for the guard's lifetime.
pub(crate) unsafe fn set_driver_state_guarded(state: &mut DriverState) -> DriverStateGuard {
    unsafe { set_driver_state(state) };
    DriverStateGuard(())
}

/// Run `f` with the thread-local driver state pointing at `driver` and
/// `executor`, for work the runtime does outside a task poll that drops
/// user futures: a connection task dropped at its connection's release. The
/// futures' `Drop` impls then reach the executor as they do inside a poll.
/// When the state is already installed, `f` runs under it; no caller
/// reaches that branch today (`handle_close` and `drain_pending_closes` run
/// outside every guard), and it keeps a nested call from clearing the
/// outer guard.
pub(crate) fn with_driver_state<R>(
    driver: &mut ActiveDriver,
    executor: &mut Executor,
    f: impl FnOnce(&mut ActiveDriver, &mut Executor) -> R,
) -> R {
    if CURRENT_DRIVER.with(|c| c.get()).is_some() {
        return f(driver, executor);
    }
    let driver = driver as *mut ActiveDriver;
    let executor = executor as *mut Executor;
    // SAFETY: both pointers come from live `&mut` references that outlive
    // this call, and `state` lives on this frame for the guard's lifetime.
    let mut state = DriverState {
        driver: unsafe { NonNull::new_unchecked(driver) },
        executor: unsafe { NonNull::new_unchecked(executor) },
    };
    let _guard = unsafe { set_driver_state_guarded(&mut state) };
    // SAFETY: as in the run loops' `poll_ready_tasks`: the driver and the
    // executor are reached only through these pointers while the guard is
    // installed.
    let driver = unsafe { &mut *driver };
    let executor = unsafe { &mut *executor };
    f(driver, executor)
}

/// Access the thread-local driver state. Panics if called outside the executor.
///
/// # Safety
///
/// This function is safe to call because:
/// 1. The pointer is always set before polling and cleared after
/// 2. Single-threaded execution means no concurrent access
/// 3. NonNull provides a runtime non-null check in debug builds
pub(crate) fn with_state<R>(f: impl FnOnce(&mut ActiveDriver, &mut Executor) -> R) -> R {
    let opt_non_null = CURRENT_DRIVER.with(|c| c.get());
    let mut non_null = opt_non_null.expect("called outside executor");

    let state = unsafe { non_null.as_mut() };
    let driver = unsafe { &mut *state.driver.as_mut() };
    let executor = unsafe { &mut *state.executor.as_mut() };
    f(driver, executor)
}

/// Access the thread-local driver state, returning `None` if called outside the executor.
pub(crate) fn try_with_state<R>(
    f: impl FnOnce(&mut ActiveDriver, &mut Executor) -> R,
) -> Option<R> {
    let opt_non_null = CURRENT_DRIVER.with(|c| c.get());
    let mut non_null = opt_non_null?;

    let state = unsafe { non_null.as_mut() };
    let driver = unsafe { &mut *state.driver.as_mut() };
    let executor = unsafe { &mut *state.executor.as_mut() };
    Some(f(driver, executor))
}

/// The error a send returns when no worker is running on this thread: a task
/// dropped at worker exit has no driver to send through.
pub(crate) fn worker_exited() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "ringline worker has exited")
}

/// Spawn a standalone async task on the current worker thread.
///
/// Unlike connection tasks (which are 1:1 with connections), standalone tasks
/// are not bound to any connection. They run on the same single-threaded
/// executor, can use [`sleep()`](crate::sleep) and [`timeout()`](crate::timeout),
/// and can open and use connections with [`connect`](crate::connect). `on_tick`
/// and `on_notify` run inside the executor, so they can call `spawn`.
///
/// Returns `Err` if called outside the ringline async executor, or
/// [`WouldBlock`](io::ErrorKind::WouldBlock) if the standalone task slab is
/// full, which the `standalone_tasks_exhausted` pool counter also records.
///
/// The future is dropped with the error. A slot frees only when a task on this
/// worker finishes, and nothing signals that, so a retry must await something
/// first; a retry in a loop with no await never succeeds.
pub fn spawn(future: impl Future<Output = ()> + 'static) -> io::Result<TaskId> {
    try_with_state(
        |_driver, executor| match executor.standalone_slab.spawn(Box::pin(future)) {
            Some(idx) => {
                executor.ready_queue.push_back(idx | STANDALONE_BIT);
                Ok(TaskId::new(idx))
            }
            None => Err(standalone_slab_full()),
        },
    )
    .unwrap_or_else(|| Err(io::Error::other("called outside executor")))
}

fn standalone_slab_full() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "standalone task slab full, see ConfigBuilder::standalone_task_capacity",
    )
}

impl TaskId {
    /// Cancel a standalone task. Drops the future immediately, freeing
    /// the slab slot. A task that cancels itself keeps running until it next
    /// returns to the executor, and its future is dropped then.
    ///
    /// A `TaskId` carries no generation: once the task has completed, its
    /// slot can be reused, and cancelling the old id cancels whatever task
    /// now holds the slot. Call this only while the task is known to be
    /// running; [`JoinHandle::abort`] checks for you.
    ///
    /// Must be called from within the ringline executor (i.e., from a
    /// connection task or standalone task). Panics otherwise.
    ///
    /// Any pending timers owned by the dropped future are cancelled
    /// via their `Drop` impl. Stale entries in the ready queue are
    /// silently skipped when the executor encounters them.
    pub fn cancel(self) {
        with_state(|_driver, executor| {
            executor.standalone_slab.cancel(self.0);
        });
    }
}

// ── JoinHandle ──────────────────────────────────────────────────────

/// Shared state between a spawned wrapper future and its [`JoinHandle`].
struct JoinState<T> {
    /// The task's outcome, written by the wrapper when it completes or panics.
    result: Option<Result<T, crate::JoinError>>,
    /// Raw task ID of the task awaiting this handle (includes `STANDALONE_BIT`
    /// for standalone tasks). Set by `JoinHandle::poll` when it returns `Pending`.
    waiter: Option<u32>,
    /// True once the outcome is decided: completed, panicked or cancelled.
    finished: bool,
}

impl<T> JoinState<T> {
    /// Record the outcome, if none is recorded yet, and return the waiter to
    /// wake.
    fn finish(&mut self, result: Result<T, crate::JoinError>) -> Option<u32> {
        if self.finished {
            return None;
        }
        self.finished = true;
        self.result = Some(result);
        self.waiter.take()
    }
}

/// Owned by a `spawn_with_handle` task. Dropping the task before it finished
/// (abort, `TaskId::cancel`, worker shutdown) resolves the handle as cancelled
/// and wakes its waiter.
struct CancelOnDrop<T> {
    state: Rc<RefCell<JoinState<T>>>,
}

impl<T> Drop for CancelOnDrop<T> {
    fn drop(&mut self) {
        let Ok(mut s) = self.state.try_borrow_mut() else {
            return;
        };
        let waiter = s.finish(Err(crate::JoinError::cancelled()));
        drop(s);
        if let Some(waiter_id) = waiter {
            // `None` outside the executor (worker teardown), where there is no
            // task left to wake.
            let _ = try_with_state(|_driver, executor| {
                executor.wake_task(waiter_id);
            });
        }
    }
}

/// Handle to a spawned task's return value.
///
/// Obtained from [`spawn_with_handle()`]. Implements [`Future`]: awaiting it
/// yields `Ok` with the task's return value once the task completes, or `Err`
/// with a [`JoinError`](crate::JoinError) if the task panicked or was
/// aborted.
///
/// # Drop semantics
///
/// Dropping a `JoinHandle` without awaiting it **detaches** the task: the
/// task continues running but its result is discarded. This matches tokio's
/// semantics.
///
/// # Abort
///
/// [`abort()`](Self::abort) cancels the spawned task. The handle then resolves
/// to a [`JoinError`](crate::JoinError) for which
/// [`is_cancelled`](crate::JoinError::is_cancelled) is true, unless the task
/// aborted itself and finished before it next yielded.
pub struct JoinHandle<T> {
    state: Rc<RefCell<JoinState<T>>>,
    task_id: TaskId,
}

impl<T> JoinHandle<T> {
    /// Get the underlying [`TaskId`].
    pub fn id(&self) -> TaskId {
        self.task_id
    }

    /// Cancel the spawned task.
    ///
    /// The future is dropped immediately and its slab slot is freed. Awaiting
    /// the handle then resolves to a cancelled [`JoinError`](crate::JoinError).
    /// A task aborting itself runs until it next returns to the executor: if
    /// that is a yield, the future is dropped then and the handle resolves as
    /// cancelled; if the task returns or panics first, the handle keeps that
    /// outcome. If the task has already finished, this does nothing and the
    /// handle keeps its outcome.
    pub fn abort(&self) {
        if self.state.borrow().finished {
            return;
        }
        self.task_id.cancel();
    }
}

impl<T: 'static> Future for JoinHandle<T> {
    type Output = Result<T, crate::JoinError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut s = self.state.borrow_mut();
        if let Some(result) = s.result.take() {
            return Poll::Ready(result);
        }
        // Register this task as the waiter so the child can wake us.
        s.waiter = Some(CURRENT_TASK_ID.with(|c| c.get()));
        pending(cx)
    }
}

pin_project_lite::pin_project! {
    /// Polls `inner`, and resolves to `Err` with the payload if a poll panics.
    struct CatchUnwind<F> {
        #[pin]
        inner: F,
    }
}

impl<F: Future> Future for CatchUnwind<F> {
    type Output = Result<F::Output, Box<dyn std::any::Any + Send>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let inner = self.project().inner;
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inner.poll(cx))) {
            Ok(Poll::Ready(value)) => Poll::Ready(Ok(value)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(payload) => Poll::Ready(Err(payload)),
        }
    }
}

/// Spawn a standalone async task and return a handle to await its result.
///
/// Like [`spawn()`], the future runs on the current worker's single-threaded
/// executor. The returned [`JoinHandle<T>`] is a future: awaiting it yields
/// `Ok` with the task's return value once it completes, or a
/// [`JoinError`](crate::JoinError).
///
/// # Detach semantics
///
/// Dropping the handle without awaiting it detaches the task: the task keeps
/// running but its result is silently discarded.
///
/// # Errors
///
/// Returns `Err` if called outside the ringline executor, or
/// [`WouldBlock`](io::ErrorKind::WouldBlock) if the standalone task slab is
/// full. See [`spawn`] for what a retry must do.
///
/// # Panics in the spawned task
///
/// A panic in the spawned future resolves the handle to a
/// [`JoinError`](crate::JoinError) whose `is_panic` is true, and is handled
/// under the runtime's [`TaskPanicPolicy`](crate::TaskPanicPolicy).
pub fn spawn_with_handle<T: 'static>(
    future: impl Future<Output = T> + 'static,
) -> io::Result<JoinHandle<T>> {
    let state = Rc::new(RefCell::new(JoinState {
        result: None,
        waiter: None,
        finished: false,
    }));
    let state_for_wrapper = Rc::clone(&state);
    // Created outside the async block so that dropping the task before its
    // first poll still drops the guard.
    let cancel_guard = CancelOnDrop {
        state: Rc::clone(&state),
    };

    let wrapper = async move {
        let _cancel_guard = cancel_guard;
        let result = match (CatchUnwind { inner: future }).await {
            Ok(value) => Ok(value),
            Err(payload) => {
                with_state(|driver, _executor| {
                    driver
                        .panic_reporter
                        .report("spawn_with_handle task", &*payload);
                });
                Err(crate::JoinError::panicked(payload))
            }
        };
        let waiter = state_for_wrapper.borrow_mut().finish(result);
        // The borrow is released before calling with_state, which guards
        // against a re-entrant borrow in the wakeup path.
        if let Some(waiter_id) = waiter {
            with_state(|_driver, executor| {
                executor.wake_task(waiter_id);
            });
        }
    };

    try_with_state(
        |_driver, executor| match executor.standalone_slab.spawn(Box::pin(wrapper)) {
            Some(idx) => {
                executor.ready_queue.push_back(idx | STANDALONE_BIT);
                Ok(JoinHandle {
                    state: Rc::clone(&state),
                    task_id: TaskId::new(idx),
                })
            }
            None => Err(standalone_slab_full()),
        },
    )
    .unwrap_or_else(|| Err(io::Error::other("called outside executor")))
}

/// Offload a blocking closure to the dedicated blocking thread pool.
///
/// The closure runs on a background thread, `SCHED_BATCH` on Linux, keeping
/// the io_uring event loop unblocked. Returns a future that resolves
/// to `Ok` with the closure's return value, or to `Err` with a
/// [`JoinError`](crate::JoinError) if the closure panicked. A panic does not
/// end the pool thread, and is handled under the runtime's
/// [`TaskPanicPolicy`](crate::TaskPanicPolicy).
///
/// # Errors
///
/// Returns `Err` if called outside the ringline executor or if the blocking
/// pool is not configured (`blocking_threads = 0`).
pub fn spawn_blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> io::Result<BlockingJoinHandle<T>> {
    try_with_state(|driver, executor| {
        let pool = driver
            .blocking_pool
            .as_ref()
            .ok_or_else(|| io::Error::other("blocking pool not configured"))?;
        let blocking_tx = driver
            .blocking_tx
            .as_ref()
            .ok_or_else(|| io::Error::other("blocking pool not configured"))?;

        let request_id = executor.next_blocking_id;
        executor.next_blocking_id += 1;

        let task_id = CURRENT_TASK_ID.with(|c| c.get());
        executor
            .pending_blocking
            .insert(request_id, (task_id, None));

        let work = Box::new(move || -> Box<dyn std::any::Any + Send> { Box::new(f()) });

        if pool
            .request_tx
            .send(crate::blocking::BlockingRequest {
                work,
                request_id,
                response_tx: blocking_tx.clone(),
                wake_handle: driver.wake_handle,
            })
            .is_err()
        {
            executor.pending_blocking.remove(&request_id);
            return Err(io::Error::other("blocking pool shut down"));
        }

        Ok(BlockingJoinHandle {
            request_id,
            owner: crate::runtime::waker::current_worker(),
            _phantom: std::marker::PhantomData,
        })
    })
    .unwrap_or_else(|| Err(io::Error::other("called outside executor")))
}

/// Future returned by [`spawn_blocking()`]. Resolves to the closure's return
/// value, or to a [`JoinError`](crate::JoinError) if the closure panicked.
///
/// Dropping the handle does not stop the closure. Dropped on the worker that
/// created it, the handle releases the closure's result: at once if it has
/// arrived, otherwise when it arrives. Dropped on another thread, the result
/// is held until that worker exits.
///
/// Polled on another worker it stays pending until a task on the owning worker
/// drives it.
pub struct BlockingJoinHandle<T> {
    request_id: u64,
    /// The worker whose executor holds the `pending_blocking` entry.
    owner: u32,
    _phantom: std::marker::PhantomData<T>,
}

impl<T> Drop for BlockingJoinHandle<T> {
    fn drop(&mut self) {
        // Only the owning worker's executor holds the entry. Dropped
        // elsewhere (the handle is `Send`), it stays there.
        if crate::runtime::waker::current_worker() != self.owner {
            return;
        }
        // A result that arrives after the entry is removed is dropped on
        // delivery. One that already arrived is dropped here, after the
        // executor borrow ends, since its destructor is user code.
        let removed =
            try_with_state(|_driver, executor| executor.pending_blocking.remove(&self.request_id));
        match removed {
            Some(entry) => drop(entry),
            // Outside a task poll (a connection's task dropped at teardown).
            None => {
                crate::runtime::defer_release(crate::runtime::Orphan::Blocking(self.request_id))
            }
        }
    }
}

impl<T: 'static> Future for BlockingJoinHandle<T> {
    type Output = Result<T, crate::JoinError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        with_state(|_driver, executor| {
            // On another worker this id names that worker's entry, and the
            // result is not there.
            if self.owner != crate::runtime::waker::current_worker() {
                return pending(cx);
            }
            if let Some((_, slot)) = executor.pending_blocking.get_mut(&self.request_id)
                && let Some(boxed) = slot.take()
            {
                executor.pending_blocking.remove(&self.request_id);
                return Poll::Ready(match boxed {
                    Ok(value) => Ok(*value
                        .downcast::<T>()
                        .expect("type mismatch in BlockingJoinHandle")),
                    Err(payload) => Err(crate::JoinError::panicked(payload)),
                });
            }
            // A `Shared` can pass this future between tasks of a worker.
            if let Some((owner, _)) = executor.pending_blocking.get_mut(&self.request_id) {
                *owner = CURRENT_TASK_ID.with(|c| c.get());
            }
            pending(cx)
        })
    }
}

/// Begin an outbound TCP connection.
///
/// Returns a builder. Nothing is submitted until the builder is awaited;
/// [`BackpressuredSend`] has the same contract. Awaiting resolves to an
/// owned [`Connection`], the same type that `on_accept` receives.
///
/// ```ignore
/// let conn = connect(addr).await?;
/// let conn = connect(addr).timeout(Duration::from_millis(500)).await?;
/// let conn = connect(addr).tls("example.com").await?;
/// let conn = connect(addr).tls("example.com").timeout(d).await?;
/// ```
///
/// Callable from a connection task, a task spawned with [`spawn()`], or an
/// [`on_start`](crate::AsyncEventHandler::on_start) future.
///
/// # Receiving
///
/// A plaintext connection, from this function, from [`connect_unix`] or
/// accepted on a plaintext listener, receives directly into its own
/// accumulator, on both backends. When a read
/// parks (`with_data`, `with_bytes`, `recv_ready`, or a
/// [`ConnStream`](crate::ConnStream) read), the runtime submits a one-shot
/// receive whose destination is the free space of the connection's
/// accumulator, so the received bytes are not copied out of a ring buffer.
/// The receive asks for all the free space. With nothing buffered, the
/// connection receives into its own buffer of
/// [`ConfigBuilder::recv_direct_region`](crate::ConfigBuilder::recv_direct_region)
/// bytes, or of the initial accumulator capacity if that is larger and at
/// most twice the region. With part of a message buffered, the buffer grows
/// when less than the parser's [`ParseResult::NeedAtLeast`] value, or less
/// than half of `recv_direct_region`, is free: to hold the rest of the
/// message when that value is at least `recv_direct_region`, and otherwise to
/// the larger of the receive size and the buffered bytes plus
/// `recv_direct_region`. The receive size is `recv_direct_region`, or for a
/// connection whose largest [`ParseResult::Consumed`] value from `with_data`
/// or `with_bytes` so far is `m`, the larger of `recv_direct_region` and
/// `min(4m, m + 4 * recv_direct_region)`. A buffer larger than the
/// connection's own is borrowed from the worker's free buffers
/// ([`ConfigBuilder::recv_direct_pool_max`](crate::ConfigBuilder::recv_direct_pool_max)).
///
/// `try_with_data` does not park or arm a receive. While a receive is in
/// flight, for example after a parked read was dropped, the buffered bytes
/// are in that receive's buffer and `try_with_data` returns `None`.
///
/// `forward_to_conn` sends from the accumulator (see
/// [`RecvHalf::forward_to_conn`]).
///
/// A receive into the accumulator is armed only when a read parks, or while
/// a `forward_to_conn` from the connection runs; bytes that arrive while
/// nothing reads stay in the socket.
///
/// On io_uring, a poll for `POLLRDHUP`, armed when the connection opens, completes on a
/// FIN, a reset or a socket error from the peer, and not on data. If no
/// receive is in flight then, a one-byte `MSG_PEEK` receive checks the
/// socket. When no bytes are queued in the socket and none are buffered in
/// the accumulator, the end of the stream is recorded as a parked read would
/// record it, and [`Connection::peer_closed`] returns `true`. Otherwise the
/// bytes reach the next reads in order, and once they have been read the end
/// is recorded, whether or not a read parks again. A reset is reported to the
/// read as an error and closes the connection. If the poll, or the peek it
/// triggers, cannot be submitted (counted in `ring::RECV_ARM_FAILURES`), it
/// is submitted again before the worker next waits for completions. Until
/// then, a receive that a parked read arms also sees the end.
///
/// The peer's FIN finishes the read half and closes nothing: the task may
/// keep sending, and the connection closes when the task returns, drops the
/// last half or calls `close`, or on an error (`docs/half-close-design.md`).
/// After the task returns or calls `close`, sends started from any task are
/// refused with `NotConnected` until the connection is released; after that
/// a bounded send fails with `ConnectionAborted`.
/// After the FIN the runtime arms no receive for the socket, so a reset that
/// arrives then is reported by the next send. Sends made once the Close is
/// submitted (after queued sends drain) fail with `NotConnected`, and sends
/// made after [`SendHalf::abort`] with `ConnectionAborted`.
///
/// On io_uring, a TLS connection receives ciphertext directly too, up to
/// `recv_direct_region` bytes per receive. With the default engine the
/// destination is the buffer rustls processes records in, so no copy is made
/// before decryption; with the `tls-buffered` feature it is a buffer rustls
/// copies the ciphertext from. Decrypted plaintext goes to the accumulator.
/// During the handshake a receive is re-armed after each completion. A FIN
/// before the handshake completes closes the connection, and an outbound
/// connect resolves `UnexpectedEof`. A handshake that has not completed
/// within [`ConfigBuilder::tls_handshake_timeout`](crate::ConfigBuilder::tls_handshake_timeout)
/// also closes the connection, and an outbound connect resolves `TimedOut`.
/// After the handshake, a receive is armed
/// when a read parks, as on a plaintext connection.
/// When the `POLLRDHUP` poll fires because the peer sent a FIN or reset while
/// nothing reads, the runtime arms one and re-arms it after each completion
/// until the receive reads the close_notify, returns 0 at the FIN, or fails.
/// A receive error behind plaintext no task has read ends the read half and
/// leaves the connection open (see [`Connection::is_alive`]).
/// The poll does not fire on a close_notify sent without a FIN; the alert is
/// read when a receive next completes.
///
/// On mio, while no receive is in flight on a connection, the runtime asks
/// the socket to report the peer's FIN or reset, or queued bytes. On a
/// plaintext connection a FIN or reset with no bytes queued is recorded as a
/// parked read would record it; queued bytes stay in the socket until a read
/// parks, and a FIN or reset behind them is seen when a read reaches it. A
/// TLS connection on mio receives ciphertext into its TLS engine's buffer and
/// decrypts it into the accumulator: the receive is armed again after each
/// completion while the handshake runs, and afterwards when a read parks or
/// the check reports queued bytes, a FIN or a reset.
///
/// # Concurrency
///
/// Submission happens on the first poll, so two builders awaited one after the
/// other run serially:
///
/// ```ignore
/// let a = connect(x);            // nothing submitted
/// let b = connect(y);            // nothing submitted
/// let (ca, cb) = (a.await?, b.await?);   // serial: A then B
/// ```
///
/// To run two connects concurrently, pass both builders to [`join`](crate::join).
/// `join` polls each builder once, which submits both, and then waits for both:
///
/// ```ignore
/// let (a, b) = join(connect(x), connect(y)).await;
/// let (ca, cb) = (a?, b?);
/// ```
///
/// [`join_all`](crate::join_all) takes any number. Each connect takes a send
/// pool slot for a TLS handshake or a first request, all at once:
/// [`join_all_limited`](crate::join_all_limited) bounds that.
///
/// # Ring backpressure
///
/// On io_uring the connect is an SQE, and the submission queue can refuse it
/// under backpressure (for example `io_uring_enter` returns `EAGAIN` or
/// `EBUSY`; any push error counts as a refusal). With a
/// [`timeout`](TcpConnect::timeout), the push is retried, with waits from
/// 50 µs doubling to 10 ms, until it is taken (the connect then proceeds) or
/// the timeout runs out (the connect resolves
/// [`TimedOut`](io::ErrorKind::TimedOut)). Without a timeout the connect
/// resolves [`WouldBlock`](io::ErrorKind::WouldBlock) at once, with no
/// `raw_os_error()`. This holds for TLS and for [`connect_unix`] too.
///
/// # File table
///
/// In a `ringline_uring_backend` build the worker holds the socket only in
/// its ring's fixed file table. When the table has no free entry, the
/// connect resolves with `EMFILE` as its `raw_os_error()`, for TLS and for
/// [`connect_unix`] too. The table holds the smaller of the soft
/// `RLIMIT_NOFILE` and twice `max_connections` plus room for the close
/// drains, UDP sockets, files and NVMe devices the worker can hold. Launch
/// raises the soft limit to at least `max_connections` plus those and some
/// overhead, so the table runs out only when the `Close`s of dropped
/// connections have not completed: the connection's slot is free once its
/// `Close` is submitted, and the table entry once the `Close` completes,
/// usually in the next wait.
///
/// # Panics
///
/// Awaiting outside the ringline async executor panics.
pub fn connect(addr: SocketAddr) -> TcpConnect {
    TcpConnect {
        addr,
        server_name: None,
        timeout: None,
    }
}

/// Begin an outbound Unix-domain connection.
///
/// See [`connect`] for the submission and concurrency contract; it is the same
/// here. This builder has no `tls` method: the driver terminates TLS on
/// `SocketAddr` connections only, so TLS over a Unix socket cannot be
/// expressed.
///
/// On both backends, a path longer than `sun_path` allows (103 bytes on
/// macOS, 107 on Linux) resolves to an error of kind `InvalidInput`. On
/// Hermit, which has no Unix-domain sockets, awaiting the builder resolves to
/// [`Unsupported`](io::ErrorKind::Unsupported).
///
/// On Linux, a listener whose backlog is full refuses the connect with
/// `EAGAIN`, and nothing reports when a backlog slot frees. With a
/// [`timeout`](UnixConnect::timeout), the connect is retried until the
/// timeout runs out, with waits from 50 µs doubling to 10 ms, and then
/// resolves [`TimedOut`](io::ErrorKind::TimedOut). It can succeed once the
/// listener accepts: retries run at most 10 ms apart, and a slot another
/// client takes first is not reserved for this connect. Without a timeout it
/// resolves [`WouldBlock`](io::ErrorKind::WouldBlock) (`raw_os_error()` is
/// `EAGAIN`) at once. On io_uring, a connect the submission queue refuses is
/// handled the same way (see [`connect`]'s "Ring backpressure"), except that
/// its `WouldBlock` has no `raw_os_error()`.
///
/// On macOS, a full backlog refuses the connect with `ECONNREFUSED`, as a
/// socket file with no listener does, so it resolves
/// [`ConnectionRefused`](io::ErrorKind::ConnectionRefused) at once, with or
/// without a timeout.
///
/// A path containing a NUL byte, at any position, resolves to an error of
/// kind `InvalidInput` on both backends, as
/// `std::os::unix::net::UnixStream::connect` does. A
/// leading NUL does not select an abstract name; on Linux, use
/// `connect_unix_abstract` for that. An empty path resolves to
/// `InvalidInput` too.
///
/// ```ignore
/// let conn = connect_unix(path).await?;
/// let conn = connect_unix(path).timeout(Duration::from_millis(500)).await?;
/// ```
///
/// # Panics
///
/// Awaiting outside the ringline async executor panics.
pub fn connect_unix(path: impl AsRef<std::path::Path>) -> UnixConnect {
    UnixConnect {
        addr: crate::backend::UnixAddr::Path(path.as_ref().to_path_buf()),
        timeout: None,
    }
}

/// Begin an outbound connection to a Unix-domain socket bound to an abstract
/// name (Linux only).
///
/// `name` is the bytes after the leading NUL, as
/// `std::os::unix::net::SocketAddr::from_abstract_name` takes it, and may
/// contain NUL bytes. No trailing NUL is added, so this reaches a listener
/// that std, or [`RinglineBuilder::bind_unix_abstract`](crate::RinglineBuilder::bind_unix_abstract),
/// bound to the same bytes. A name longer than 107 bytes resolves to an error
/// of kind `InvalidInput`.
///
/// Everything else is as for [`connect_unix`]: the same
/// [`timeout`](UnixConnect::timeout) and full-backlog handling, on both
/// backends. The connection's [`peer_addr`](crate::Connection::peer_addr) is
/// [`PeerAddr::Unix`](crate::PeerAddr::Unix) with an empty path.
///
/// ```ignore
/// let conn = connect_unix_abstract(b"my-server").await?;
/// ```
///
/// # Panics
///
/// Awaiting outside the ringline async executor panics.
#[cfg(target_os = "linux")]
pub fn connect_unix_abstract(name: impl AsRef<[u8]>) -> UnixConnect {
    UnixConnect {
        addr: crate::backend::UnixAddr::Abstract(name.as_ref().to_vec()),
        timeout: None,
    }
}

/// Builder for an outbound TCP connection, from [`connect`].
///
/// Nothing is submitted until the builder is awaited. The transport is fixed by
/// the function that produced the builder; TLS and the timeout are set by
/// methods on it (#528).
#[must_use = "a connect builder does nothing until awaited"]
pub struct TcpConnect {
    addr: SocketAddr,
    server_name: Option<String>,
    timeout: Option<Duration>,
}

impl TcpConnect {
    /// Terminate TLS on this connection, with `server_name` as the SNI hostname.
    ///
    /// Requires a client configuration from
    /// [`ConfigBuilder::tls_client`](crate::ConfigBuilder::tls_client); without
    /// one the connect fails when awaited.
    ///
    /// If the peer's FIN arrives before the handshake completes, the connect
    /// resolves [`UnexpectedEof`](io::ErrorKind::UnexpectedEof). If the
    /// handshake has not completed within
    /// [`ConfigBuilder::tls_handshake_timeout`](crate::ConfigBuilder::tls_handshake_timeout)
    /// of the TCP connect completing, it resolves
    /// [`TimedOut`](io::ErrorKind::TimedOut).
    pub fn tls(mut self, server_name: impl Into<String>) -> Self {
        self.server_name = Some(server_name.into());
        self
    }

    /// Fail the connect if it has not completed within `timeout`.
    ///
    /// On a TLS connection the window covers the TCP connect only, not the
    /// handshake that follows;
    /// [`ConfigBuilder::tls_handshake_timeout`](crate::ConfigBuilder::tls_handshake_timeout)
    /// bounds the handshake.
    ///
    /// The duration is truncated to whole milliseconds, because both backends
    /// arm in milliseconds. `Duration::ZERO` arms a timeout that fires
    /// immediately rather than meaning "no timeout"; omit the call for that.
    ///
    /// On io_uring a connect whose SQE the submission queue refuses is
    /// retried until the timeout runs out; without a timeout it resolves
    /// [`WouldBlock`](io::ErrorKind::WouldBlock) at once (see [`connect`]).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
}

/// Builder for an outbound Unix-domain connection, from [`connect_unix`] or,
/// on Linux, `connect_unix_abstract`.
///
/// Nothing is submitted until the builder is awaited. There is no `tls` method;
/// see [`connect_unix`].
#[must_use = "a connect builder does nothing until awaited"]
pub struct UnixConnect {
    addr: crate::backend::UnixAddr,
    timeout: Option<Duration>,
}

impl UnixConnect {
    /// Fail the connect if it has not completed within `timeout`.
    ///
    /// See [`TcpConnect::timeout`] for how the duration is treated. A full
    /// listener backlog (on Linux), and on io_uring a connect the submission
    /// queue refuses, are retried until the timeout runs out (see
    /// [`connect_unix`] and [`connect`]).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
}

impl std::future::IntoFuture for TcpConnect {
    type Output = io::Result<Connection>;
    type IntoFuture = ConnectFuture;

    fn into_future(self) -> ConnectFuture {
        ConnectFuture {
            state: ConnectState::Unsubmitted {
                target: ConnectTarget::Tcp {
                    addr: self.addr,
                    server_name: self.server_name,
                },
                timeout: self.timeout,
            },
        }
    }
}

impl std::future::IntoFuture for UnixConnect {
    type Output = io::Result<Connection>;
    type IntoFuture = ConnectFuture;

    fn into_future(self) -> ConnectFuture {
        ConnectFuture {
            state: ConnectState::Unsubmitted {
                target: ConnectTarget::Unix { addr: self.addr },
                timeout: self.timeout,
            },
        }
    }
}

/// What a [`ConnectFuture`] will submit on its first poll.
enum ConnectTarget {
    Tcp {
        addr: SocketAddr,
        server_name: Option<String>,
    },
    Unix {
        addr: crate::backend::UnixAddr,
    },
}

// ── DNS Resolution ──────────────────────────────────────────────────

/// Resolve a hostname to a [`SocketAddr`] using the dedicated resolver pool.
///
/// Performs `getaddrinfo` on a background thread, keeping the io_uring event
/// loop unblocked. Returns the first resolved address.
///
/// # Errors
///
/// Returns `Err` if called outside the ringline executor, the resolver pool
/// is not configured (`resolver_threads = 0`), or `getaddrinfo` fails.
pub fn resolve(host: &str, port: u16) -> io::Result<ResolveFuture> {
    let host = host.to_string();
    try_with_state(|driver, executor| {
        let resolver = driver
            .resolver
            .as_ref()
            .ok_or_else(|| io::Error::other("resolver pool not configured"))?;
        let resolve_tx = driver
            .resolve_tx
            .as_ref()
            .ok_or_else(|| io::Error::other("resolver pool not configured"))?;

        let request_id = executor.next_resolve_id;
        executor.next_resolve_id += 1;

        let task_id = CURRENT_TASK_ID.with(|c| c.get());
        executor
            .pending_resolves
            .insert(request_id, (task_id, None));

        if resolver
            .request_tx
            .send(crate::resolver::ResolveRequest {
                host,
                port,
                request_id,
                response_tx: resolve_tx.clone(),
                wake_handle: driver.wake_handle,
            })
            .is_err()
        {
            executor.pending_resolves.remove(&request_id);
            return Err(io::Error::other("resolver pool shut down"));
        }

        Ok(ResolveFuture {
            request_id,
            owner: crate::runtime::waker::current_worker(),
        })
    })
    .unwrap_or_else(|| Err(io::Error::other("called outside executor")))
}

/// Future returned by [`resolve()`]. Resolves to a [`SocketAddr`].
///
/// Polled on another worker it stays pending until a task on the owning worker
/// drives it.
pub struct ResolveFuture {
    request_id: u64,
    /// The worker whose executor holds the `pending_resolves` entry.
    owner: u32,
}

impl Drop for ResolveFuture {
    fn drop(&mut self) {
        // Only the owning worker's executor holds the entry. Dropped
        // elsewhere (the future is `Send`), it stays there.
        if crate::runtime::waker::current_worker() != self.owner {
            return;
        }
        // A result that arrives after the entry is removed is dropped on
        // delivery.
        let removed =
            try_with_state(|_driver, executor| executor.pending_resolves.remove(&self.request_id));
        match removed {
            Some(entry) => drop(entry),
            // Outside a task poll (a connection's task dropped at teardown).
            None => crate::runtime::defer_release(crate::runtime::Orphan::Resolve(self.request_id)),
        }
    }
}

impl Future for ResolveFuture {
    type Output = io::Result<std::net::SocketAddr>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        with_state(|_driver, executor| {
            // On another worker this id names that worker's entry, and the
            // result is not there.
            if self.owner != crate::runtime::waker::current_worker() {
                return pending(cx);
            }
            if let Some((_, slot)) = executor.pending_resolves.get_mut(&self.request_id)
                && let Some(result) = slot.take()
            {
                executor.pending_resolves.remove(&self.request_id);
                return Poll::Ready(result);
            }
            // A `Shared` can pass this future between tasks of a worker.
            if let Some((owner, _)) = executor.pending_resolves.get_mut(&self.request_id) {
                *owner = CURRENT_TASK_ID.with(|c| c.get());
            }
            pending(cx)
        })
    }
}

/// Request graceful shutdown of the worker event loop from any async task.
///
/// Callable from any task, from
/// [`AsyncEventHandler::on_start()`](crate::AsyncEventHandler::on_start) futures,
/// and from `on_tick` and `on_notify`.
///
/// Stops the calling worker only. Its tasks stop as described under
/// [`Runtime::shutdown`](crate::Runtime::shutdown): once the worker sees the
/// request it polls no task again, so a task woken after the worker's last
/// poll pass is dropped without running the code after its `.await`. The
/// runtime is not shut down, even when the last worker stops:
/// [`Runtime::wait_on_signal`](crate::Runtime::wait_on_signal) keeps waiting,
/// and [`Runtime::shutdown`](crate::Runtime::shutdown) is still the caller's
/// to call.
///
/// Returns `Err` if called outside the ringline async executor.
pub fn request_shutdown() -> io::Result<()> {
    try_with_state(|driver, _| {
        let mut ctx = driver.make_ctx();
        ctx.request_shutdown();
    })
    .ok_or_else(|| io::Error::other("called outside executor"))
}

/// A connection's slot index and generation, for runtime internals.
///
/// `Copy`, and `!Send` for the same reason as [`Connection`]: the index means
/// something only on the worker that owns the connection. Applications hold a
/// [`Connection`] or its halves.
#[derive(Clone, Copy)]
pub(crate) struct ConnCtx {
    pub(crate) conn_index: u32,
    pub(crate) generation: u32,
    /// Pins the handle to its owning worker thread — see [`Connection`].
    /// `PhantomData<*const ()>` is how a type opts out of `Send`/`Sync` on
    /// stable Rust; `impl !Send` is still nightly-only (rust-lang/rust#68318).
    pub(crate) _not_send: PhantomData<*const ()>,
}

/// The connection's `recv_buffered` count at the start of a reporting
/// reader's poll, taken after the generation check
/// (`docs/recv-arrival-times-design.md`).
fn arrival_mark(driver: &ActiveDriver, conn_index: u32) -> usize {
    driver.recv_buffered(conn_index)
}

/// A closure's `Consumed(n)` for a call that showed it `len` bytes, with `n`
/// clamped to `len`: a closure cannot consume bytes it was not shown, so a
/// larger `n` consumes all of them, and the reader records and returns `len`
/// on both backends (D12 in `docs/journal/2026-11-send-recv-paradigms-audit.md`).
fn clamp_consumed(result: ParseResult, len: usize) -> ParseResult {
    match result {
        ParseResult::Consumed(n) if n > len => ParseResult::Consumed(len),
        other => other,
    }
}

/// Settle a reporting reader's resolving poll in the connection's arrival
/// log. `before` is the poll's [`arrival_mark`]; `report` is false when the
/// call resolved without reporting (nothing buffered for `try_with_data`, end
/// of stream, or a close), which leaves `recv_arrival` at
/// `None`.
fn arrival_settle(driver: &mut ActiveDriver, conn_index: u32, before: usize, report: bool) {
    let after = driver.recv_buffered(conn_index);
    driver.arrival[conn_index as usize].settle_read(before, after, report);
}

impl ConnCtx {
    /// Create a new ConnCtx for the given connection.
    pub(crate) fn new(conn_index: u32, generation: u32) -> Self {
        ConnCtx {
            conn_index,
            generation,
            _not_send: PhantomData,
        }
    }

    /// This connection's [`ConnId`].
    pub(crate) fn id(&self) -> ConnId {
        ConnId::new(self.conn_index, self.generation)
    }

    // ── Recv ─────────────────────────────────────────────────────────

    /// See [`Connection::with_data`].
    pub(crate) fn with_data<'a, F: FnMut(&[u8]) -> ParseResult>(
        &self,
        f: F,
    ) -> WithDataFuture<'a, F> {
        WithDataFuture {
            conn_index: self.conn_index,
            generation: self.generation,
            f: Some(f),
            _borrow: PhantomData,
        }
    }

    /// See [`Connection::with_data_result`].
    pub(crate) fn with_data_result<'a, F: FnMut(&[u8]) -> ParseResult>(
        &self,
        f: F,
    ) -> WithDataResultFuture<'a, F> {
        WithDataResultFuture {
            inner: self.with_data(f),
        }
    }

    /// See [`Connection::with_bytes`].
    pub(crate) fn with_bytes<'a, F: FnMut(Bytes) -> ParseResult>(
        &self,
        f: F,
    ) -> WithBytesFuture<'a, F> {
        WithBytesFuture {
            conn_index: self.conn_index,
            generation: self.generation,
            f: Some(f),
            _borrow: PhantomData,
        }
    }

    /// Returns a future that becomes ready when received bytes are buffered
    /// for the connection, or when the connection has finished receiving.
    pub(crate) fn recv_ready(&self) -> RecvReadyFuture {
        RecvReadyFuture {
            conn_index: self.conn_index,
            generation: self.generation,
            _not_send: PhantomData,
        }
    }

    /// Crate-internal body of [`Connection::recv_arrival`]; see that method.
    pub(crate) fn recv_arrival(&self) -> Option<crate::RecvArrival> {
        try_with_state(|driver, _| {
            if driver.connections.generation(self.conn_index) != self.generation {
                return None;
            }
            driver.arrival[self.conn_index as usize].latest()
        })
        .flatten()
    }

    /// See [`Connection::try_with_data`].
    pub(crate) fn try_with_data<F: FnOnce(&[u8]) -> ParseResult>(
        &self,
        f: F,
    ) -> Option<ParseResult> {
        try_with_state(|driver, _executor| {
            // A stale handle must not read the slot's new occupant — this both
            // hands the caller another connection's bytes and advances that
            // connection's accumulator past them. See #429.
            if driver.connections.generation(self.conn_index) != self.generation {
                return None;
            }
            let before = arrival_mark(driver, self.conn_index);
            let data = driver.accumulators.data(self.conn_index);
            if data.is_empty() {
                arrival_settle(driver, self.conn_index, before, false);
                return None;
            }
            let len = data.len();
            let conn_index = self.conn_index;
            let result = match catch_unwind(AssertUnwindSafe(|| {
                let _cb = reader_callback(conn_index);
                f(data)
            })) {
                Ok(result) => result,
                Err(panic) => {
                    // A forward inside the closure recorded a count for this
                    // call's consume; clear it, or the next read consumes
                    // less than its closure reports (PL9).
                    driver.take_forward_zc_consumed(conn_index);
                    resume_unwind(panic)
                }
            };
            let forwarded = driver.take_forward_zc_consumed(self.conn_index);
            let result = clamp_consumed(result, len);
            if let ParseResult::Consumed(consumed) = result {
                driver
                    .accumulators
                    .consume(self.conn_index, consumed.saturating_sub(forwarded));
            }
            arrival_settle(driver, self.conn_index, before, true);
            Some(result)
        })
        .flatten()
    }

    // ── Send from the accumulator ────────────────────────────────────

    /// Crate-internal body of [`SendHalf::forward_recv_buf`]; see that method
    /// for behaviour and errors.
    pub(crate) fn forward_recv_buf(&self, data: &[u8]) -> io::Result<SendCompletion> {
        try_with_state(|driver, executor| {
            let conn_index = self.conn_index;

            // Before the zero-copy branch: it acts on the slot's accumulator,
            // which belongs to whichever connection holds the slot now. The
            // same refusal as the copy path's `send` (#544).
            if driver.connections.generation(conn_index) != self.generation {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "stale connection",
                ));
            }
            // After the connection's task returned, as `send`.
            if let Some(e) = task_returned_refusal(driver, self.id()) {
                return Err(e);
            }
            // Between two pieces of a split bounded send: the zero-copy path
            // below takes no pool slot and would land between them.
            if let Some(e) = driver.send_queues[conn_index as usize].split_refusal(self.generation)
            {
                return Err(e);
            }
            // The zero-copy path, which detaches the accumulator: see the
            // drivers' `forward_recv_buf_zero_copy`.
            if let Some(result) = driver.forward_recv_buf_zero_copy(executor, self.id(), data) {
                return result;
            }

            // Not the whole accumulator, outside the connection's reader
            // closure, a submitted Close, or a driver without the zero-copy
            // path: copy send, as `send`.
            let id = executor.register_send(conn_index);
            let mut ctx = send_ctx(driver, executor, conn_index);
            if let Err(e) = ctx.send_awaited(self.id(), data, id) {
                executor.withdraw_send(id);
                return Err(e);
            }
            Ok(SendCompletion::pending(conn_index, self.generation, id))
        })
        .unwrap_or_else(|| Err(worker_exited()))
    }

    /// See [`SendHalf::send_pool_held`].
    pub(crate) fn send_pool_held(&self) -> usize {
        try_with_state(|driver, _| {
            driver
                .send_copy_pool
                .held_by(self.conn_index, self.generation)
        })
        .unwrap_or(0)
    }

    // ── Send (awaitable) ─────────────────────────────────────────────

    /// See [`SendHalf::send`].
    pub(crate) fn send(&self, data: &[u8]) -> io::Result<SendCompletion> {
        try_with_state(|driver, executor| {
            if let Some(e) = task_returned_refusal(driver, self.id()) {
                return Err(e);
            }
            let id = executor.register_send(self.conn_index);
            let mut ctx = send_ctx(driver, executor, self.conn_index);
            if let Err(e) = ctx.send_awaited(self.id(), data, id) {
                executor.withdraw_send(id);
                return Err(e);
            }
            Ok(SendCompletion::pending(
                self.conn_index,
                self.generation,
                id,
            ))
        })
        .unwrap_or_else(|| Err(worker_exited()))
    }

    /// See [`SendHalf::send_admitted`].
    pub(crate) fn send_admitted<'a>(&self, data: &'a [u8]) -> Admission<'a> {
        Admission {
            conn_index: self.conn_index,
            generation: self.generation,
            data,
            state: AdmissionState::Fresh,
            needed: 0,
            waited_since: 0,
            piece_len: 0,
            offset: 0,
            _not_send: PhantomData,
        }
    }

    /// See [`SendHalf::send_backpressured`].
    pub(crate) fn send_backpressured<'a>(&self, data: &'a [u8]) -> BackpressuredSend<'a> {
        BackpressuredSend {
            state: BackpressuredState::Admitting(self.send_admitted(data)),
            _not_send: PhantomData,
        }
    }

    /// See [`SendHalf::writable`].
    pub(crate) fn writable(&self) -> impl Future<Output = io::Result<()>> + use<> {
        WritableFuture {
            conn_index: self.conn_index,
            generation: self.generation,
            waiting: false,
            armed: false,
            rechecking: false,
            task: None,
            _not_send: PhantomData,
        }
    }

    /// See [`SendHalf::send_buffer_size`].
    pub(crate) fn send_buffer_size(&self) -> impl Future<Output = io::Result<usize>> + use<> {
        let read = self.sock_opt(SockOptReq::SendBuffer);
        async move { read.await.map(|v| v as usize) }
    }

    /// See [`SendHalf::set_max_pacing_rate`].
    pub(crate) fn set_max_pacing_rate(
        &self,
        bytes_per_sec: u64,
    ) -> impl Future<Output = io::Result<()>> + use<> {
        let write = self.sock_opt(SockOptReq::SetMaxPacingRate(bytes_per_sec));
        async move { write.await.map(drop) }
    }

    /// `SO_MAX_PACING_RATE` read through the connection's socket-option
    /// route, for tests on io_uring, where the socket has no descriptor of
    /// its own.
    #[cfg(all(test, has_io_uring))]
    pub(crate) fn max_pacing_rate(&self) -> impl Future<Output = io::Result<u64>> + use<> {
        self.sock_opt(SockOptReq::MaxPacingRate)
    }

    fn sock_opt(&self, req: SockOptReq) -> SockOptFuture {
        SockOptFuture {
            conn_index: self.conn_index,
            generation: self.generation,
            req,
            submitted: false,
            _not_send: PhantomData,
        }
    }

    // ── Connect ──────────────────────────────────────────────────────

    // ── Shutdown / cancel ─────────────────────────────────────────────

    /// Shutdown the write side of the connection (half-close).
    ///
    /// Sends a TCP FIN to the peer. The read side remains open.
    ///
    /// Any `send_backpressured` still waiting for pool capacity on this
    /// connection fails with [`BrokenPipe`](io::ErrorKind::BrokenPipe) rather
    /// than waiting for a turn it could no longer use. Sends queued or
    /// submitted before this call are not affected: their bytes may already be
    /// on the way, and the FIN is ordered behind them.
    ///
    /// A send made after this call fails at once with `EPIPE`
    /// ([`BrokenPipe`](io::ErrorKind::BrokenPipe)), on both backends, before
    /// anything is queued, and the connection stays open. This covers every
    /// send entry point: `send`, `send_parts` (`build` and `submit_batch`)
    /// and `forward_recv_buf` return the `Err` from the call;
    /// `send_admitted`, `send_backpressured` and `submit_batch_admitted`
    /// resolve to it on their first poll; `forward_to_conn` with this
    /// connection as the sink resolves to it on its first poll; and
    /// `ConnStream::poll_write` returns it.
    ///
    /// The write half is also shut when a send admitted in pieces stops
    /// between pieces: its future is dropped, or a piece fails or is
    /// refused (see "Cancellation" on
    /// [`BackpressuredSend`]). The same entry points then fail with
    /// `BrokenPipe` and the message `write half shut: a split send
    /// stopped after N of M bytes`, whose `raw_os_error()` is `None`. A
    /// call to this method records no such cancellation.
    pub(crate) fn shutdown_write(&self) {
        try_with_state(|driver, executor| {
            // A split send between pieces needs no guard from here on: every
            // later send is refused with `EPIPE`, which is the refusal the
            // caller is promised, so `split_open` must not refuse it first.
            driver.send_queues[self.conn_index as usize].take_split_open(self.generation);
            let mut ctx = driver.make_ctx();
            ctx.shutdown_write(self.id());
            executor.fail_waiting_bounded_sends(
                self.conn_index,
                self.generation,
                io::ErrorKind::BrokenPipe,
                "write half is shut down",
            );
        });
    }

    // ── TLS ──────────────────────────────────────────────────────────

    /// See [`Connection::tls_info`].
    pub(crate) fn tls_info(&self) -> Option<crate::tls::TlsInfo> {
        try_with_state(|driver, _| {
            let ctx = driver.make_ctx();
            ctx.tls_info(self.id())
        })
        .flatten()
    }

    /// See [`Connection::eof_truncated`].
    pub(crate) fn eof_truncated(&self) -> bool {
        try_with_state(|driver, _| {
            driver
                .connections
                .get(self.conn_index)
                .filter(|c| c.generation == self.generation)
                .map(|c| matches!(c.read, crate::connection::ReadHalf::Eof { truncated: true }))
                .unwrap_or(false)
        })
        .unwrap_or(false)
    }

    /// See [`Connection::peer_closed`].
    pub(crate) fn peer_closed(&self) -> bool {
        // `try_with_state`, as `is_alive`: reachable from a `Drop` outside a
        // task poll.
        try_with_state(|driver, _| {
            driver.connections.get(self.conn_index).is_some_and(|c| {
                c.generation == self.generation
                    && !matches!(c.read, crate::connection::ReadHalf::Open)
            })
        })
        .unwrap_or(false)
    }

    // ── Close / metadata ─────────────────────────────────────────────

    /// See [`SendHalf::close`].
    pub(crate) fn close(&self) {
        let opt_non_null = CURRENT_DRIVER.with(|c| c.get());
        if opt_non_null.is_none() {
            return;
        }
        let mut non_null = opt_non_null.unwrap();
        let state = unsafe { non_null.as_mut() };
        let driver = unsafe { &mut *state.driver.as_mut() };
        if driver.connections.generation(self.conn_index) != self.generation {
            return;
        }
        // A split bounded send between pieces: `close_graceful` shuts the
        // write half first (`ConnSendState::truncate_split_open`).
        // A bounded send still waiting on the connection could only be sent
        // ahead of the close: it fails now
        // (`docs/send-pool-partition-design.md`, "Teardown and parking").
        let executor = unsafe { &mut *state.executor.as_mut() };
        executor.fail_waiting_bounded_sends(
            self.conn_index,
            self.generation,
            io::ErrorKind::NotConnected,
            "connection is closing",
        );
        // From here every send the application starts on the connection is
        // refused (`ConnSendState::app_closed`), so the queue drains and the
        // close takes effect however another task keeps sending.
        driver.send_queues[self.conn_index as usize].app_closed = true;
        driver.close_graceful(self.conn_index);
        driver.sync_sealed_output(executor);
        // A `writable` future fails once the close is requested; wake it,
        // since the drain may never commit the `Close` that would.
        if let Some(task) = driver.send_queues[self.conn_index as usize]
            .writable_task
            .take()
        {
            executor.wake_task(task);
        }
    }

    /// See [`SendHalf::abort`]. The reader and the sends the executor holds
    /// (waiting for capacity, or in flight) fail here; the driver fails the
    /// sends it has queued and closes the connection.
    pub(crate) fn abort(&self) {
        try_with_state(|driver, executor| {
            let idx = self.conn_index as usize;
            let Some(cs) = driver.connections.get_mut(self.conn_index) else {
                return;
            };
            if cs.generation != self.generation {
                return;
            }
            let state = &mut driver.send_queues[idx];
            if state.aborted || state.close_submitted {
                return;
            }
            // As `shutdown_write`: every later send is refused with
            // `ConnectionAborted`, ahead of the split send's guard.
            state.take_split_open(self.generation);
            cs.read = crate::connection::ReadHalf::Error;
            executor.fail_recv(
                self.conn_index,
                self.generation,
                crate::handler::aborted_error(),
            );
            executor.abort_sends(self.conn_index, self.generation);
            driver.abort(self.conn_index);
            // A `writable` future fails as the parked reader does: its next
            // poll finds the connection aborted.
            if let Some(task) = driver.send_queues[idx].writable_task.take() {
                executor.wake_task(task);
            }
        });
    }

    /// See [`Connection::listener`].
    pub(crate) fn listener(&self) -> Option<crate::ListenerId> {
        try_with_state(|driver, _| {
            let conn = driver.connections.get(self.conn_index)?;
            if conn.generation != self.generation {
                return None;
            }
            conn.listener
        })
        .flatten()
    }

    /// See [`Connection::peer_addr`].
    pub(crate) fn peer_addr(&self) -> Option<crate::connection::PeerAddr> {
        try_with_state(|driver, _| {
            let conn = driver.connections.get(self.conn_index)?;
            if conn.generation != self.generation {
                return None;
            }
            conn.peer_addr.clone()
        })
        .flatten()
    }

    /// See [`Connection::is_outbound`].
    pub(crate) fn is_outbound(&self) -> bool {
        try_with_state(|driver, _| {
            driver
                .connections
                .get(self.conn_index)
                .map(|cs| cs.generation == self.generation && cs.outbound)
                .unwrap_or(false)
        })
        .unwrap_or(false)
    }

    /// See [`Connection::is_alive`].
    pub(crate) fn is_alive(&self) -> bool {
        // `try_with_state`, not `with_state`: this is reachable from a `Drop`
        // that runs outside a task poll. A connection-bound task is dropped by
        // the teardown path (`remove_connection` on mio, `handle_close` on
        // io_uring), which does not set `CURRENT_DRIVER`, so a panicking
        // accessor there would unwind out of the event loop and kill the
        // worker. `close()` and the half `Drop`s are null-safe for the same
        // reason. Outside the executor the answer is unknowable, and `false`
        // is the safe one: callers use this to decide whether to reuse a
        // connection.
        try_with_state(|driver, _| {
            driver
                .connections
                .get(self.conn_index)
                .map(|cs| {
                    cs.generation == self.generation
                        && !cs.close_requested()
                        && cs.read != crate::connection::ReadHalf::Error
                        && !cs.failed_after_eof
                        && !cs.abort_draining
                })
                .unwrap_or(false)
        })
        .unwrap_or(false)
    }

    /// See [`Connection::is_recv_direct`].
    pub(crate) fn is_recv_direct(&self) -> bool {
        try_with_state(|driver, _| {
            driver
                .connections
                .get(self.conn_index)
                .is_some_and(|cs| cs.generation == self.generation)
                && driver.is_recv_direct(self.conn_index)
        })
        .unwrap_or(false)
    }
}

// ── AsyncSendBuilder ─────────────────────────────────────────────────

/// Builder for scatter-gather sends in the async API.
///
/// From [`SendHalf::send_parts`]. [`build`](Self::build) takes a closure that
/// chains `.copy()` and `.guard()` and ends with `.submit()`;
/// [`submit_batch`](Self::submit_batch) takes pre-classified `SendPart`s. Both
/// submit the send at the call and return a [`SendCompletion`]; dropping it
/// does not cancel the send. On the mio backend all parts are copied into a
/// single buffer and sent as one operation; guards are consumed by copying
/// their data.
///
/// `!Send`: its connection id names a slot in its worker's table, and a send
/// through it on another worker would go out on that worker's connection.
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ringline::AsyncSendBuilder>();
/// ```
pub struct AsyncSendBuilder {
    pub(crate) token: ConnId,
    /// Makes the type `!Send`: a send on another worker would index that
    /// worker's table.
    pub(crate) _not_send: PhantomData<*const ()>,
}

/// Withdraws a registered send id when dropped, unless disarmed.
///
/// On io_uring, `AsyncSendBuilder::build` registers the id before its closure
/// runs and `AsyncSendBuilder::submit_batch` before the guards' code runs; on
/// both drivers, `BatchAdmission`'s immediate submit registers it before the
/// guards' code runs. A panic there
/// unwinds past the withdrawal that follows, and the entry would stay in the
/// completion table for the life of the worker: no future holds it, so nothing
/// would free it, and a send that was submitted before the panic would settle
/// it for nobody. Dropped while unwinding, this withdraws it, as
/// `SendCompletion`'s `Drop` cancels its entry, through the thread-local driver
/// state.
pub(crate) struct WithdrawUnlessDisarmed(pub(crate) Option<SendId>);

impl WithdrawUnlessDisarmed {
    /// The closure returned: its caller withdraws the id if it must.
    pub(crate) fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for WithdrawUnlessDisarmed {
    fn drop(&mut self) {
        if let Some(id) = self.0 {
            let _ = try_with_state(|_, executor| executor.withdraw_send(id));
        }
    }
}

/// Total byte length carried by a batch of send parts.
pub(crate) fn total_part_len(parts: &[crate::handler::SendPart<'_>]) -> usize {
    use crate::handler::SendPart;
    parts
        .iter()
        .map(|part| match part {
            SendPart::Copy(data) => data.len(),
            SendPart::Guard(guard) => guard.as_bytes().len(),
        })
        .sum()
}

// ── WithDataFuture ───────────────────────────────────────────────────

/// Register the current task as `conn_index`'s receive waiter and arm the
/// connection's receive, which the caller does only after its parser has seen
/// every buffered byte: a direct receive into the accumulator on a plaintext
/// TCP or Unix connection, and into its TLS engine's buffer on a
/// TLS one. `need` is the parser's `NeedAtLeast` value, if it returned one.
pub(crate) fn park_recv(
    driver: &mut ActiveDriver,
    executor: &mut Executor,
    conn_index: u32,
    need: Option<usize>,
) {
    executor.owner_task[conn_index as usize] = Some(CURRENT_TASK_ID.with(|c| c.get()));
    executor.recv_waiters[conn_index as usize] = true;
    driver.arm_reader(executor, conn_index, need);
}

/// Future returned by [`Connection::with_data`].
pub struct WithDataFuture<'a, F> {
    conn_index: u32,
    /// Generation snapshot from `ConnCtx` at construction time. Compared on
    /// poll / drop so a stale future that survived a slot-reuse cycle
    /// doesn't read or wake the *new* connection's state.
    generation: u32,
    f: Option<F>,
    /// Holds the half's borrow, so a second read on it is a compile error.
    _borrow: PhantomData<&'a mut RecvHalf>,
}

impl<F: FnMut(&[u8]) -> ParseResult + Unpin> Future for WithDataFuture<'_, F> {
    type Output = usize;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<usize> {
        with_state(|driver, executor| {
            // Reject stale futures that survived a slot-reuse cycle. A
            // standalone task holding a `ConnCtx` whose underlying
            // connection has closed-then-been-reused would otherwise read
            // the new connection's accumulator. Return Poll::Ready(0)
            // (EOF-equivalent) so the caller's read loop terminates
            // gracefully.
            if driver.connections.generation(self.conn_index) != self.generation {
                self.f.take();
                return Poll::Ready(0);
            }
            let before = arrival_mark(driver, self.conn_index);
            let poll = self.poll_current(driver, executor, cx);
            if let Poll::Ready(consumed) = poll {
                arrival_settle(driver, self.conn_index, before, consumed > 0);
            }
            poll
        })
    }
}

impl<F: FnMut(&[u8]) -> ParseResult + Unpin> WithDataFuture<'_, F> {
    /// `poll` for a future whose generation matches the connection's.
    fn poll_current(
        &mut self,
        driver: &mut ActiveDriver,
        executor: &mut Executor,
        cx: &Context<'_>,
    ) -> Poll<usize> {
        let data = driver.accumulators.data(self.conn_index);
        if data.is_empty() {
            // The read half is finished (the peer's end, an error or a
            // pending close): resolve 0 instead of parking.
            let is_closed = driver
                .connections
                .get(self.conn_index)
                .map(|c| c.recv_finished())
                .unwrap_or(true); // connection already released
            if is_closed {
                let cb_conn = self.conn_index;
                let f = self.f.as_mut().expect("WithDataFuture polled after Ready");
                let _ = {
                    let _cb = reader_callback(cb_conn);
                    f(&[])
                };
                self.f.take();
                // Nothing was shown, so nothing was consumed, whatever the
                // closure returned (`clamp_consumed`).
                return Poll::Ready(0);
            }

            // No data available — register as recv waiter and park.
            driver
                .accumulators
                .compact_at_message_start(self.conn_index);
            park_recv(driver, executor, self.conn_index, None);
            return pending(cx);
        }

        // Data available — call closure immediately (zero-overhead hot path).
        let cb_conn = self.conn_index;
        let len = data.len();
        let f = self.f.as_mut().expect("WithDataFuture polled after Ready");
        let result = match catch_unwind(AssertUnwindSafe(|| {
            let _cb = reader_callback(cb_conn);
            f(data)
        })) {
            Ok(result) => result,
            Err(panic) => {
                // As in `try_with_data`: clear a forward's count (PL9).
                driver.take_forward_zc_consumed(cb_conn);
                resume_unwind(panic)
            }
        };
        let result = clamp_consumed(result, len);
        let forwarded = driver.take_forward_zc_consumed(self.conn_index);
        match result {
            ParseResult::Consumed(consumed) if consumed > 0 => {
                driver
                    .accumulators
                    .consume(self.conn_index, consumed.saturating_sub(forwarded));
                driver.accumulators.note_consumed(self.conn_index, consumed);
                self.f.take();
                return Poll::Ready(consumed);
            }
            _ => {}
        }
        // A length-prefixed parser announced the remainder — reserve
        // once so the arriving chunks append without regrowth.
        if let ParseResult::NeedAtLeast(additional) = result {
            driver.accumulators.reserve(self.conn_index, additional);
        }
        driver
            .accumulators
            .compact_at_message_start(self.conn_index);

        // NeedMore or Consumed(0) on non-empty data: incomplete parse. A
        // finished read half means the rest is not coming.
        let is_closed = driver
            .connections
            .get(self.conn_index)
            .map(|c| c.recv_finished())
            .unwrap_or(true);
        if is_closed {
            self.f.take();
            return Poll::Ready(0);
        }

        // Connection still open — wait for more data before retrying.
        let need = match result {
            ParseResult::NeedAtLeast(additional) => Some(additional),
            _ => None,
        };
        park_recv(driver, executor, self.conn_index, need);
        pending(cx)
    }
}

// ── WithDataResultFuture ─────────────────────────────────────────────

/// Future returned by [`Connection::with_data_result`].
///
/// Wraps [`WithDataFuture`] and adds one thing: when the inner future
/// reports `0`, this one checks the executor's per-connection recv error
/// slot (written by the backends at every real socket-read failure, and when
/// the runtime ends the read half on its own account) and
/// returns `Err(e)` if an error was recorded for this connection generation,
/// `Ok(0)` otherwise. Data already buffered is delivered first, so a peer
/// that sent bytes and then reset still gets its bytes parsed before the
/// reset is reported.
///
/// The generation used for the lookup is the one captured at construction;
/// `Executor::recv_errors` documents why that is what makes a post-teardown
/// poll still see the cause.
///
/// Dropping the future before it resolves is inert: it registers no state
/// beyond what `WithDataFuture` registers, and the error slot stays readable,
/// until taken, by a later `with_data_result` on the same connection.
pub struct WithDataResultFuture<'a, F> {
    inner: WithDataFuture<'a, F>,
}

impl<F: FnMut(&[u8]) -> ParseResult + Unpin> Future for WithDataResultFuture<'_, F> {
    type Output = io::Result<usize>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let conn_index = self.inner.conn_index;
        let generation = self.inner.generation;
        match Pin::new(&mut self.inner).poll(cx) {
            Poll::Ready(0) => {
                let error = with_state(|_driver, executor| {
                    executor.take_recv_error(conn_index, generation)
                });
                match error {
                    Some(error) => Poll::Ready(Err(error)),
                    None => Poll::Ready(Ok(0)),
                }
            }
            Poll::Ready(consumed) => Poll::Ready(Ok(consumed)),
            Poll::Pending => Poll::Pending,
        }
    }
}

// ── WithBytesFuture ──────────────────────────────────────────────────

/// Future returned by [`Connection::with_bytes`].
pub struct WithBytesFuture<'a, F> {
    conn_index: u32,
    /// See `WithDataFuture` for the role of `generation`.
    generation: u32,
    f: Option<F>,
    /// See `WithDataFuture`.
    _borrow: PhantomData<&'a mut RecvHalf>,
}

impl<F: FnMut(Bytes) -> ParseResult + Unpin> Future for WithBytesFuture<'_, F> {
    type Output = usize;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<usize> {
        with_state(|driver, executor| {
            // Single connection-table lookup: extract generation + closed
            // state together so the rest of poll needs no further accesses.
            // `get()` returns None when the slot is inactive (connection
            // already released), which we treat the same as a stale token.
            let (conn_generation, is_closed) = match driver.connections.get(self.conn_index) {
                None => {
                    // Slot is inactive — definitely stale.
                    self.f.take();
                    return Poll::Ready(0);
                }
                Some(conn) => (conn.generation, conn.recv_finished()),
            };
            if conn_generation != self.generation {
                // Slot was recycled for a different connection.
                self.f.take();
                return Poll::Ready(0);
            }
            let before = arrival_mark(driver, self.conn_index);
            let poll = self.poll_current(driver, executor, is_closed, cx);
            if let Poll::Ready(consumed) = poll {
                arrival_settle(driver, self.conn_index, before, consumed > 0);
            }
            poll
        })
    }
}

impl<F: FnMut(Bytes) -> ParseResult + Unpin> WithBytesFuture<'_, F> {
    /// `poll` for a future whose generation matches the connection's.
    /// `is_closed` is the connection's `recv_finished()` before any callback
    /// runs.
    fn poll_current(
        &mut self,
        driver: &mut ActiveDriver,
        executor: &mut Executor,
        is_closed: bool,
        cx: &Context<'_>,
    ) -> Poll<usize> {
        let data = driver.accumulators.data(self.conn_index);
        if data.is_empty() {
            // No data yet — check closed state from the lookup above.
            if is_closed {
                let cb_conn = self.conn_index;
                let f = self.f.as_mut().expect("WithBytesFuture polled after Ready");
                let _ = {
                    let _cb = reader_callback(cb_conn);
                    f(Bytes::new())
                };
                self.f.take();
                // Nothing was shown, so nothing was consumed, whatever the
                // closure returned (`clamp_consumed`).
                return Poll::Ready(0);
            }

            park_recv(driver, executor, self.conn_index, None);
            return pending(cx);
        }

        // Detach accumulator as frozen Bytes (O(1), tail capacity retained).
        let frozen = driver.accumulators.take_frozen(self.conn_index);
        let len = frozen.len();

        let cb_conn = self.conn_index;
        let f = self.f.as_mut().expect("WithBytesFuture polled after Ready");
        // clone is an O(1) Bytes refcount bump; the original `frozen` is retained for the prepend calls below.
        let result = match catch_unwind(AssertUnwindSafe(|| {
            let _cb = reader_callback(cb_conn);
            f(frozen.clone())
        })) {
            Ok(result) => result,
            Err(panic) => {
                // The bytes are out of the accumulator while the callback
                // runs. Put them back before the panic continues, so a later
                // read on the connection sees them (PL9).
                driver.accumulators.put_back(self.conn_index, frozen);
                resume_unwind(panic)
            }
        };
        let result = clamp_consumed(result, len);

        match result {
            ParseResult::Consumed(consumed) if consumed > 0 => {
                // Put back the unconsumed remainder (if any) as a
                // refcounted slice handoff.
                if consumed < len {
                    driver
                        .accumulators
                        .put_back(self.conn_index, frozen.slice(consumed..));
                } else {
                    // A direct connection's next receive reuses this
                    // allocation if no slice of it is alive by then.
                    if driver.is_recv_direct(self.conn_index) {
                        driver.accumulators.keep_spent(self.conn_index, frozen);
                    }
                }
                driver.accumulators.note_consumed(self.conn_index, consumed);
                self.f.take();
                return Poll::Ready(consumed);
            }
            _ => {}
        }

        // NeedMore or Consumed(0) on non-empty data: incomplete parse.
        // Put everything back.
        driver.accumulators.put_back(self.conn_index, frozen);
        // A length-prefixed parser announced the remainder — record the
        // reserve target so the unfreeze merge allocates once at full
        // size when the next chunks arrive.
        if let ParseResult::NeedAtLeast(additional) = result {
            driver.accumulators.reserve(self.conn_index, additional);
        }

        // A finished read half means the rest is not coming. Read it again:
        // the callback can have finished it (a `close` on the connection),
        // and the value from before the callback would park a reader whose
        // connection is closing (F21).
        let is_closed = driver
            .connections
            .get(self.conn_index)
            .map(|c| c.recv_finished())
            .unwrap_or(true);
        if is_closed {
            self.f.take();
            return Poll::Ready(0);
        }

        let need = match result {
            ParseResult::NeedAtLeast(additional) => Some(additional),
            _ => None,
        };
        park_recv(driver, executor, self.conn_index, need);
        pending(cx)
    }
}

// ── RecvHalf — the exclusive read side of a connection ───────────────

/// The exclusive read side of a connection.
///
/// Obtained from [`Connection::split`]. Neither `Copy` nor `Clone`, and every
/// read method takes `&mut self`.
///
/// `&mut self` prevents a second call only while the return value carries the
/// borrow. [`forward_to_conn`](Self::forward_to_conn) returns
/// `ForwardFuture<'_>`, so a read during a forward is a compile error:
///
/// ```compile_fail
/// # use ringline::{ParseResult, RecvHalf, SendHalf};
/// # async fn f(mut rx: RecvHalf, mut sink: SendHalf) {
/// let forward = rx.forward_to_conn(&mut sink, 16);
/// rx.with_data(|_| ParseResult::Consumed(0)).await;
/// drop(forward);
/// # }
/// ```
///
/// A second forward from one source is refused the same way:
///
/// ```compile_fail
/// # use ringline::{RecvHalf, SendHalf};
/// # async fn f(mut rx: RecvHalf, mut a: SendHalf, mut b: SendHalf) {
/// let first = rx.forward_to_conn(&mut a, 16);
/// let second = rx.forward_to_conn(&mut b, 16);
/// drop((first, second));
/// # }
/// ```
///
/// `with_data`, `with_data_result` and `with_bytes` hold the borrow the same way,
/// so a second read is a compile error too:
///
/// ```compile_fail
/// # use ringline::{ParseResult, RecvHalf};
/// # async fn f(mut rx: RecvHalf) {
/// let first = rx.with_data(|_| ParseResult::Consumed(0));
/// let second = rx.with_data(|_| ParseResult::Consumed(0));
/// drop((first, second));
/// # }
/// ```
///
/// [`recv_ready`](Self::recv_ready) does not. It consumes nothing, and a caller
/// fires while it is pending. Polling a `RecvReadyFuture` from another task on the
/// same worker replaces the reader as the connection's receive waiter, so the
/// reader is not woken by that arrival or by later ones until it is polled again.
///
/// Available on both backends.
pub struct RecvHalf {
    conn: ConnCtx,
    /// Pinned to its owning worker thread; see [`Connection`].
    _not_send: PhantomData<*const ()>,
}

impl RecvHalf {
    /// See [`Connection::with_data`].
    pub fn with_data<F: FnMut(&[u8]) -> ParseResult>(&mut self, f: F) -> WithDataFuture<'_, F> {
        self.conn.with_data(f)
    }

    /// See [`Connection::with_data_result`].
    pub fn with_data_result<F: FnMut(&[u8]) -> ParseResult>(
        &mut self,
        f: F,
    ) -> WithDataResultFuture<'_, F> {
        self.conn.with_data_result(f)
    }

    /// See [`Connection::with_bytes`].
    pub fn with_bytes<F: FnMut(Bytes) -> ParseResult>(&mut self, f: F) -> WithBytesFuture<'_, F> {
        self.conn.with_bytes(f)
    }

    /// See [`Connection::id`].
    pub fn id(&self) -> ConnId {
        self.conn.id()
    }

    /// See [`Connection::is_alive`].
    pub fn is_alive(&self) -> bool {
        self.conn.is_alive()
    }

    /// See [`Connection::is_recv_direct`].
    pub fn is_recv_direct(&self) -> bool {
        self.conn.is_recv_direct()
    }

    /// The connection's slot index and generation.
    pub(crate) fn as_conn_ref(&self) -> ConnCtx {
        self.conn
    }

    /// See [`Connection::eof_truncated`].
    pub fn eof_truncated(&self) -> bool {
        self.conn.eof_truncated()
    }

    /// See [`Connection::peer_closed`].
    pub fn peer_closed(&self) -> bool {
        self.conn.peer_closed()
    }

    /// See [`Connection::recv_arrival`].
    pub fn recv_arrival(&self) -> Option<crate::RecvArrival> {
        self.conn.recv_arrival()
    }

    /// See [`Connection::try_with_data`].
    pub fn try_with_data<F: FnOnce(&[u8]) -> ParseResult>(&mut self, f: F) -> Option<ParseResult> {
        self.conn.try_with_data(f)
    }

    /// See [`Connection::recv_ready`].
    pub fn recv_ready(&mut self) -> RecvReadyFuture {
        self.conn.recv_ready()
    }

    /// Forward the next `len` received bytes to another connection on this
    /// worker.
    ///
    /// The sink is its [`SendHalf`], borrowed mutably for as long as the forward
    /// runs, so a bidirectional proxy splits both connections and runs one
    /// forward in each direction.
    ///
    /// ```ignore
    /// let backend = ringline::connect(addr).await?;
    /// let (mut backend_tx, backend_rx) = backend.split();
    /// // client -> backend; a second task forwards backend -> client
    /// client_rx.forward_to_conn(&mut backend_tx, len).await?;
    /// ```
    ///
    /// Resolves `Ok(n)` with `n == len` once `len` bytes are forwarded, that
    /// is, once the sends that carry them to the sink have completed, and
    /// with `n < len` when the source's read half ends cleanly first: the
    /// peer's FIN, a TLS peer's close_notify (or a FIN without one, which
    /// [`eof_truncated`](Self::eof_truncated) reports), or a close of the
    /// source that the handler requested. A source that fails, such as on a reset, resolves
    /// `Err` with the error [`with_data_result`](Self::with_data_result) would
    /// have returned (the failed read's, or a failed send's on the source),
    /// which the forward takes so a later read does not return it again.
    /// [`ForwardError::forwarded`](crate::ForwardError::forwarded) gives the
    /// bytes forwarded before any error, and `?` converts the error to an
    /// `io::Error`.
    ///
    /// # Thread affinity
    ///
    /// Both connections belong to this worker, because [`SendHalf`] is `!Send`
    /// and a half from another worker cannot reach this call.
    ///
    /// # TLS
    ///
    /// The source may be a TLS connection: rustls' plaintext is collected and
    /// forwarded, which is what makes a TLS-terminating proxy work. The sink may
    /// not, because the forward sends bytes as they are, with nothing on the path
    /// to encrypt them. A TLS sink is refused with `EPROTOTYPE`, or with
    /// `EPIPE` when it is closed or stale (see "Errors").
    ///
    /// # Errors
    ///
    /// Refused at the call, resolving on the first poll without having installed
    /// anything: `EBUSY` if a forward is already running on this connection;
    /// `EPIPE` if the source or sink slot is already stale, the application
    /// has closed the sink ([`SendHalf::close`]), the sink's `on_accept` task
    /// has returned, or the sink's write half is shut down
    /// ([`SendHalf::shutdown_write`]); and otherwise `EPROTOTYPE` if the sink
    /// is a TLS connection. A sink whose write half a split send that
    /// stopped between pieces shut gives `BrokenPipe` with the message `shutdown_write`
    /// describes.
    ///
    /// A sink that fails mid-forward resolves it `Err`. A chunk whose send
    /// fails resolves it with that send's error (`ECONNRESET`, for example),
    /// and a sink whose slot has been released with `EPIPE`;
    /// [`ForwardError::forwarded`](crate::ForwardError::forwarded) counts
    /// the bytes whose sends completed before it. A released slot may be
    /// reused, and writing to a recycled index would deliver this stream to a
    /// different peer, so the sink's generation is checked before every
    /// write. On both backends a forward waiting on its source resolves
    /// `EPIPE` when the sink closes, or when the runtime shuts the sink's
    /// write half after a send or receive on it failed (a sink kept open for
    /// bytes its task has not read; see [`Connection::is_alive`]), unless a
    /// send of the forward's failed, which gives its own error.
    ///
    /// # The source on io_uring
    ///
    /// A plaintext source receives directly into its accumulator, and a TLS
    /// source's decrypted plaintext lands there too. The forward takes the
    /// bytes the accumulator holds, up to what is left of `len`, and sends
    /// them on the sink through the sink's send queue under a guard: zero-copy
    /// at or above `send_zc_threshold`, copied into a pool slot below it. On a
    /// sink whose zero-copy sends the kernel has reported copying (see
    /// [`ConfigBuilder::send_zc_threshold`](crate::ConfigBuilder::send_zc_threshold)),
    /// a chunk that fits one pool slot is treated as below the threshold.
    /// While the sink holds
    /// [`zero_copy_hold_cap`](crate::ConfigBuilder::zero_copy_hold_cap) send
    /// slab entries and the slab is over half used, the chunk is copied into
    /// the send pool instead: the forward resolves `Other` when the pool has
    /// no free slots for it now, or `InvalidInput` when the chunk is wider than
    /// the whole pool, and the chunk stays buffered on the source. While a
    /// bounded send waits on the sink, a chunk below `send_zc_threshold`, or
    /// one copied at `zero_copy_hold_cap`, is refused: the forward resolves
    /// `Other` and the chunk stays buffered on the source. A chunk sent
    /// zero-copy is not refused and goes out ahead of the waiting send. One
    /// send is in
    /// flight at a time, and the source receives the next chunk
    /// while it is. Because the sends go through the sink's queue, they are
    /// ordered with other sends on the sink. A send the runtime cannot submit,
    /// for example with the worker's send slab
    /// ([`ConfigBuilder::send_slab_slots`](crate::ConfigBuilder::send_slab_slots))
    /// full, resolves the forward with that error and leaves the chunk
    /// buffered on the source. Dropping the future lets a chunk already
    /// submitted go out and leaves the rest buffered.
    ///
    /// # The source on mio
    ///
    /// The worker's event loop takes each chunk the source receives, up to
    /// what is left of `len`, and queues it on the sink as a send, in order
    /// with the sink's other sends. This path lets a proxy built on ringline
    /// run where the io_uring driver is not compiled. On `MioBackend` (and
    /// on Hermit) the chunk is copied into the queued send. In a `--cfg
    /// ringline_uring_backend` build, a chunk of at least
    /// [`send_zc_threshold`](crate::ConfigBuilder::send_zc_threshold) bytes
    /// is detached from the source's accumulator and sent zero-copy under a
    /// guard, as on io_uring (on a Unix-domain sink, with a plain `sendmsg`);
    /// a smaller chunk, or one for a sink whose zero-copy sends the kernel
    /// reported copying, at
    /// [`zero_copy_hold_cap`](crate::ConfigBuilder::zero_copy_hold_cap) or
    /// with the send slab full, is copied into the queued send.
    /// The source stops reading once it holds the hold cap of entries awaiting
    /// the sink (`forward_hold_cap`), which closes the source's TCP window rather
    /// than growing the queue without bound, and resumes when the sink drains.
    /// A forward is not checked against waiting bounded sends: its chunks can
    /// go out ahead of one. It is refused, with [`io::ErrorKind::Other`], while
    /// a bounded send on the sink is between two of its pieces (see "Large
    /// messages" on [`BackpressuredSend`]).
    ///
    /// # Dropping the future
    ///
    /// Dropping the future stops the relay. A chunk already submitted
    /// (io_uring) or bytes already queued on the sink (mio) still go out, and
    /// no further bytes are taken from the source. Their results are
    /// discarded.
    ///
    /// # Outside a worker
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), the returned future resolves to an `EPIPE` error.
    pub fn forward_to_conn<'h, 's: 'h>(
        &'h mut self,
        sink: &'s mut SendHalf,
        len: usize,
    ) -> ForwardFuture<'h> {
        self.conn
            .forward_to(sink.conn.conn_index, sink.conn.generation, len)
    }
}

/// An owned connection: its two halves.
///
/// Delivered to
/// [`AsyncEventHandler::on_accept`](crate::AsyncEventHandler::on_accept) for
/// accepted connections, and resolved from [`connect`](crate::connect) and
/// [`connect_unix`](crate::connect_unix) for outbound ones.
///
/// Not `Copy`, not `Clone`, and `!Send`, so one task owns one connection. A
/// `Copy` handle would let two readers interleave on one connection and
/// desynchronise the protocol (#423, #425, #429).
///
/// Most handlers can use this directly: the read and write methods are the
/// same ones on [`SendHalf`] and [`RecvHalf`].
///
/// ```ignore
/// async move {
///     loop {
///         let n = conn.with_data(|d| ParseResult::Consumed(d.len())).await;
///         if n == 0 { break; }
///     }
/// }
/// ```
///
/// Sending while a read is in flight — an echo writing from inside its own
/// `with_data` closure — needs the two halves to be separately borrowable, so
/// call [`split`](Self::split):
///
/// ```ignore
/// let (mut tx, mut rx) = conn.split();
/// let n = rx.with_data(|d| { let _ = tx.send(d); ParseResult::Consumed(d.len()) }).await;
/// ```
///
/// Dropping the last half closes the connection, with the same graceful close as
/// [`SendHalf::close`]. On a TLS connection the peer receives close_notify, unless
/// the drop happens during unwinding, or the half is held by the top-level future
/// of a panicked `on_accept` task.
///
/// Fan-in from several tasks to one connection is an explicit queue
/// (`runtime::channel`) drained by the owning task, not a shared handle. See
/// `docs/connection-handle-ownership-design.md`.
///
/// # Example: Echo Handler
///
/// ```no_run
/// use ringline::{AsyncEventHandler, Connection, ParseResult};
///
/// struct Echo;
///
/// impl AsyncEventHandler for Echo {
///     fn on_accept(&self, mut conn: Connection) -> impl std::future::Future<Output = ()> + 'static {
///         async move {
///             let (mut tx, mut rx) = conn.split();
///             loop {
///                 let n = rx.with_data(|data| {
///                     // Echo back whatever we received
///                     let _ = tx.send(data);
///                     ParseResult::Consumed(data.len())
///                 }).await;
///                 // n == 0 means connection closed (EOF)
///                 if n == 0 { break; }
///             }
///         }
///     }
///     fn create_for_worker(_id: usize) -> Self { Echo }
/// }
/// ```
///
/// # Example: Line-Based Protocol
///
/// ```no_run
/// use ringline::{AsyncEventHandler, Connection, ParseResult};
///
/// struct LineEcho;
///
/// impl AsyncEventHandler for LineEcho {
///     fn on_accept(&self, mut conn: Connection) -> impl std::future::Future<Output = ()> + 'static {
///         async move {
///             let (mut tx, mut rx) = conn.split();
///             loop {
///                 let n = rx.with_data(|data| {
///                     // Find newline
///                     if let Some(pos) = data.iter().position(|&b| b == b'\n') {
///                         let line = &data[..=pos];
///                         let _ = tx.send(line);
///                         ParseResult::Consumed(pos + 1)
///                     } else {
///                         ParseResult::NeedMore
///                     }
///                 }).await;
///                 if n == 0 { break; }
///             }
///         }
///     }
///     fn create_for_worker(_id: usize) -> Self { LineEcho }
/// }
/// ```
///
/// # Example: Zero-Copy with `with_bytes`
///
/// For protocols where you want to avoid copying parsed values, use
/// `with_bytes` which provides `Bytes` handles:
///
/// ```no_run
/// use ringline::{AsyncEventHandler, Connection, ParseResult};
/// use bytes::Bytes;
///
/// struct ZeroCopyHandler;
///
/// impl AsyncEventHandler for ZeroCopyHandler {
///     fn on_accept(&self, mut conn: Connection) -> impl std::future::Future<Output = ()> + 'static {
///         async move {
///             let (mut tx, mut rx) = conn.split();
///             loop {
///                 let n = rx.with_bytes(|bytes| {
///                     // Parse protocol, return Bytes::slice() for the value
///                     // The slice stays valid even after the accumulator advances
///                     if let Some((consumed, value)) = parse_message(&bytes) {
///                         process_value(value); // value: Bytes
///                         ParseResult::Consumed(consumed)
///                     } else {
///                         ParseResult::NeedMore
///                     }
///                 }).await;
///                 if n == 0 { break; }
///             }
///         }
///     }
///     fn create_for_worker(_id: usize) -> Self { ZeroCopyHandler }
/// }
///
/// fn parse_message(data: &Bytes) -> Option<(usize, Bytes)> {
///     // Parse length-prefixed message: 4-byte big-endian length + payload
///     if data.len() < 4 { return None; }
///     let len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
///     if data.len() < 4 + len { return None; }
///     let value = data.slice(4..4 + len);
///     Some((4 + len, value))
/// }
///
/// fn process_value(_value: Bytes) {
///     // Process the zero-copy value
/// }
/// ```
///
/// # Send Patterns
///
/// ```no_run
/// use ringline::{AsyncEventHandler, Connection, ParseResult};
///
/// struct SendExample;
///
/// impl AsyncEventHandler for SendExample {
///     fn on_accept(&self, mut conn: Connection) -> impl std::future::Future<Output = ()> + 'static {
///         async move {
///             let (mut tx, mut rx) = conn.split();
///             // Without waiting: dropping the `SendCompletion` does not
///             // cancel the send.
///             let _ = tx.send(b"hello");
///
///             // Await send completion
///             if let Ok(future) = tx.send(b"world") {
///                 future.await.ok();
///             }
///         }
///     }
///     fn create_for_worker(_id: usize) -> Self { SendExample }
/// }
/// ```
///
/// # Thread affinity
///
/// A connection is meaningful only on the worker thread that owns it, so
/// `Connection` and its halves are neither `Send` nor `Sync`:
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ringline::Connection>();
/// ```
///
/// ```compile_fail
/// fn assert_sync<T: Sync>() {}
/// assert_sync::<ringline::Connection>();
/// ```
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ringline::SendHalf>();
/// ```
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ringline::RecvHalf>();
/// ```
///
/// ```compile_fail
/// fn assert_sync<T: Sync>() {}
/// assert_sync::<ringline::SendHalf>();
/// ```
///
/// ```compile_fail
/// fn assert_sync<T: Sync>() {}
/// assert_sync::<ringline::RecvHalf>();
/// ```
///
/// Ringline is thread-per-core: each worker owns its own driver and
/// `ConnectionTable`, and a connection is an `(index, generation)` pair into
/// that worker's table. Used from another worker the index is still in bounds,
/// so the lookup does not fail. It resolves against a different table, and if
/// the generation also matches, I/O lands on an unrelated connection. Capturing
/// a `Connection` in a [`spawn_blocking`] closure is a compile error for the same
/// reason: its pool threads have no driver. [`spawn`] is unaffected, because it
/// requires only `'static`.
pub struct Connection {
    tx: SendHalf,
    rx: RecvHalf,
}

impl Connection {
    /// The connection handed to `on_accept`.
    ///
    /// `spawn_accept_task` runs outside a task poll, so the event loop sets the
    /// claim itself while it owns `&mut Driver`. The slot is freshly accepted, so
    /// the claim is always free.
    pub(crate) fn for_accept(conn: ConnCtx) -> Self {
        Self::from_claimed(conn)
    }

    /// Build the pair from a slot whose halves the caller has already marked
    /// claimed.
    ///
    /// Two callers use this. `spawn_accept_task` runs outside a task poll, and
    /// the event loop sets the claim while it owns `&mut Driver`.
    /// `ConnectFuture::poll` runs inside `with_state` and sets the claim there.
    pub(crate) fn from_claimed(conn: ConnCtx) -> Self {
        Self {
            tx: SendHalf {
                conn,
                _not_send: PhantomData,
            },
            rx: RecvHalf {
                conn,
                _not_send: PhantomData,
            },
        }
    }

    /// A dangling pair for in-memory unit tests.
    ///
    /// The halves are unclaimed and the connection does not exist. The result is only safe on buffered paths (encoders,
    /// write buffers, pending queues) that never reach the wire. Gated on the
    /// `testing` feature because calling an I/O method on it is undefined.
    #[cfg(feature = "testing")]
    #[doc(hidden)]
    pub fn for_test(conn_index: u32, generation: u32) -> Self {
        Self::from_claimed(ConnCtx::new(conn_index, generation))
    }

    /// The connection's slot index and generation.
    pub(crate) fn ctx(&self) -> ConnCtx {
        self.tx.conn
    }

    /// Split into the independently borrowable write and read halves.
    ///
    /// Needed whenever a send has to happen while a read borrow is live.
    pub fn split(self) -> (SendHalf, RecvHalf) {
        (self.tx, self.rx)
    }

    /// The write half alone, borrowed.
    pub fn send_half(&mut self) -> &mut SendHalf {
        &mut self.tx
    }

    /// The read half alone, borrowed.
    pub fn recv_half(&mut self) -> &mut RecvHalf {
        &mut self.rx
    }

    // ── recv ────────────────────────────────────────────────────────────

    /// Wait until recv data is available, then process it.
    ///
    /// The closure receives accumulated bytes and returns a [`ParseResult`]:
    /// - `ParseResult::Consumed(n)` — `n` bytes were consumed from the buffer.
    /// - `ParseResult::NeedMore` — the closure needs more data before making progress.
    ///
    /// Resolves immediately when data is already buffered (cache-hit hot path).
    ///
    /// If the closure returns `NeedMore` or `Consumed(0)` on non-empty data
    /// (incomplete parse), the future parks and retries when more data arrives.
    /// The closure must therefore be safe to call multiple times (`FnMut`).
    ///
    /// Resolves `0` once the peer has finished sending (its FIN or
    /// close_notify arrived), after the buffered bytes, and on a read error;
    /// [`with_data_result`](Self::with_data_result) tells the two apart. The
    /// peer's end closes nothing: the task may keep sending, and the
    /// connection closes when the task returns, drops the last half or calls
    /// [`close`](Self::close). A task that keeps reading after `0` gets `0`
    /// again without parking.
    pub fn with_data<F: FnMut(&[u8]) -> ParseResult>(&mut self, f: F) -> WithDataFuture<'_, F> {
        self.rx.with_data(f)
    }

    /// Like `with_data`, but the future distinguishes a
    /// clean peer close from a transport failure.
    ///
    /// Resolves to:
    /// - `Ok(n)` with `n > 0` — the closure consumed `n` bytes;
    /// - `Ok(0)` — the peer finished sending (its FIN or close_notify
    ///   arrived) and no error was recorded, or this future is stale: the
    ///   connection slot has been closed and reused. The peer's end closes
    ///   nothing; the task may still send, and the connection closes when
    ///   the task returns (see [`peer_closed`](Self::peer_closed));
    /// - `Err(e)` — the socket read failed with a non-`WouldBlock` error
    ///   (`ConnectionReset` after an RST, for example), or the runtime ended
    ///   the read half on its own account: a write to it failed (the write's
    ///   error), a message ran past `recv_accumulator_max`
    ///   (`QuotaExceeded`), or on io_uring a receive
    ///   could not be armed. Buffered bytes are always delivered before the
    ///   error is surfaced. When a send on a plaintext connection whose read
    ///   half is open fails, the runtime reads what the socket holds before
    ///   it reports the send's error, stopping after 1 MiB, and within
    ///   `recv_accumulator_max`; bytes it reads count as buffered. A
    ///   connection left holding bytes no task has read stays open for its
    ///   task (see [`is_alive`](Self::is_alive)).
    ///
    /// The error is reported once: a later `with_data_result` on the same
    /// connection resolves to `Ok(0)`. `Ok(n)` is at most the number of
    /// bytes the closure was shown ([`ParseResult::Consumed`]), so the
    /// empty-slice call made once the connection is closed resolves to
    /// `Ok(0)` or the recorded error whatever the closure returns.
    ///
    /// A TLS record the engine cannot process (a bad record, a failed
    /// decrypt) closes the connection and is reported as `InvalidData`, with
    /// rustls' error as the source; a decrypted record that runs past
    /// `recv_accumulator_max` is `QuotaExceeded`, as on a plaintext
    /// connection. The peer's close_notify is a clean close, `Ok(0)`.
    ///
    /// `with_data` keeps returning `0` for both cases; nothing about it
    /// changes. Use this variant when a protocol handler must tell "the peer
    /// hung up" from "the transport broke". Check
    /// `eof_truncated` after `Ok(0)` on TLS
    /// connections, exactly as with `with_data`.
    pub fn with_data_result<F: FnMut(&[u8]) -> ParseResult>(
        &mut self,
        f: F,
    ) -> WithDataResultFuture<'_, F> {
        self.rx.with_data_result(f)
    }

    /// Wait until recv data is available, then provide it as zero-copy `Bytes`.
    ///
    /// Like [`with_data()`](Self::with_data), but the closure receives a `Bytes`
    /// handle that can be sliced (O(1), refcounted) instead of copied. The
    /// closure returns a [`ParseResult`] indicating bytes consumed.
    ///
    /// This enables zero-copy RESP parsing: the parser can call `bytes.slice()`
    /// to extract sub-ranges without allocating.
    pub fn with_bytes<F: FnMut(Bytes) -> ParseResult>(&mut self, f: F) -> WithBytesFuture<'_, F> {
        self.rx.with_bytes(f)
    }

    /// Returns a future that resolves when received bytes are buffered for
    /// the connection, or when the connection has finished receiving.
    ///
    /// The future consumes nothing and does not borrow the connection, so a
    /// reader started after it resolves sees the same bytes, and dropping it
    /// loses none.
    pub fn recv_ready(&mut self) -> RecvReadyFuture {
        self.rx.recv_ready()
    }

    /// See [`RecvHalf::forward_to_conn`].
    pub fn forward_to_conn<'h, 's: 'h>(
        &'h mut self,
        sink: &'s mut SendHalf,
        len: usize,
    ) -> ForwardFuture<'h> {
        self.rx.forward_to_conn(sink, len)
    }

    // ── send ────────────────────────────────────────────────────────────

    /// See [`SendHalf::send`].
    pub fn send(&mut self, data: &[u8]) -> io::Result<SendCompletion> {
        self.tx.send(data)
    }

    /// See [`SendHalf::send_parts`].
    pub fn send_parts(&mut self) -> AsyncSendBuilder {
        self.tx.send_parts()
    }

    /// See [`SendHalf::zero_copy_capped`].
    pub fn zero_copy_capped(&self) -> bool {
        self.tx.zero_copy_capped()
    }

    /// See [`SendHalf::send_pool_held`].
    #[doc(hidden)]
    pub fn send_pool_held(&self) -> usize {
        self.tx.send_pool_held()
    }

    /// See [`SendHalf::send_backpressured`].
    pub fn send_backpressured<'a>(&mut self, data: &'a [u8]) -> BackpressuredSend<'a> {
        self.tx.send_backpressured(data)
    }

    /// See [`SendHalf::send_admitted`].
    pub fn send_admitted<'a>(&mut self, data: &'a [u8]) -> Admission<'a> {
        self.tx.send_admitted(data)
    }

    /// See [`SendHalf::writable`]. The future borrows the whole
    /// connection, so a task that reads while it waits uses
    /// [`split`](Self::split).
    pub fn writable(&mut self) -> impl Future<Output = io::Result<()>> {
        self.tx.writable()
    }

    /// See [`SendHalf::send_buffer_size`].
    pub fn send_buffer_size(&mut self) -> impl Future<Output = io::Result<usize>> {
        self.tx.send_buffer_size()
    }

    /// See [`SendHalf::set_max_pacing_rate`].
    pub fn set_max_pacing_rate(
        &mut self,
        bytes_per_sec: u64,
    ) -> impl Future<Output = io::Result<()>> {
        self.tx.set_max_pacing_rate(bytes_per_sec)
    }

    // ── lifecycle and identity ──────────────────────────────────────────

    /// Close this connection: see [`SendHalf::close`].
    ///
    /// Sends accepted before the close are written to the socket ahead of
    /// the end, and sends started after it are refused, so a task that keeps
    /// sending cannot hold the close open. [`SendHalf::close`] gives the
    /// errors, and the cases in which the peer can still lose bytes.
    pub fn close(&mut self) {
        self.tx.close();
    }

    /// See [`SendHalf::abort`].
    pub fn abort(&mut self) {
        self.tx.abort();
    }

    /// This connection's [`ConnId`].
    pub fn id(&self) -> ConnId {
        self.tx.id()
    }

    /// Whether this handle still refers to a live connection on which no
    /// close has been requested.
    ///
    /// Returns `false` if the slot has been released and its generation bumped,
    /// or if the connection is closing, even before the Close CQE has released
    /// the slot. Because `close()` sets `Closing` synchronously, a caller such as
    /// a pool sees a client's close on its next turn.
    ///
    /// The peer's FIN or close_notify does not change this: the read half is
    /// finished, the connection stays open for the task, and
    /// [`peer_closed`](Self::peer_closed) reports the end. A reset or a
    /// socket error seen while the read half is open makes this return
    /// `false` once the runtime has seen it, whether or not a read is parked.
    /// On a connection holding received bytes no task has read (plaintext,
    /// or a TLS connection's decrypted plaintext), the runtime ends the read
    /// half with the error and leaves the connection open, so the task reads
    /// those bytes and then the error, and the connection closes when the
    /// task drops it. Its write half is shut: later sends fail at once with
    /// `EPIPE` (`BrokenPipe`), a bounded send waiting for send-pool capacity
    /// ([`SendHalf::send_admitted`], [`SendHalf::send_backpressured`])
    /// fails with `BrokenPipe`, and a [`RecvHalf::forward_to_conn`] into the
    /// connection fails with `EPIPE`. A connection with nothing left unread,
    /// or a plaintext one with a `forward_to_conn` running from it, closes
    /// when the runtime sees the error. So `false` does not mean nothing is
    /// left to read: a task that wants those bytes reads until the read
    /// resolves `0` (`with_data`, `with_bytes`) or the error
    /// (`with_data_result`).
    ///
    /// A send that fails on a plaintext connection whose read half is open
    /// first reads what the peer left in the socket, without waiting. This
    /// returns `false` from the failure on, the write half is shut, and the
    /// bytes read join the unread ones above. A send that fails on a TLS
    /// connection whose read half is open closes it, with any decrypted
    /// plaintext no task has read. On io_uring a reset that a
    /// plaintext connection's hangup poll finds behind bytes no task has read
    /// is recorded when a read or a send reaches it, so until then this
    /// returns `true`.
    ///
    /// The runtime sees a reset on io_uring through the `POLLRDHUP` poll
    /// every plaintext or TLS connection arms. On mio it sees it through the
    /// `Hangup` check a plaintext connection's socket gets while no receive
    /// is in flight, and on an established TLS connection through the
    /// `Hangup` and `ReadClosed` operations that watch it while it is idle,
    /// after which it reads the socket to the reset. On mio a reset that
    /// arrives behind bytes a plaintext task has not read is seen when a read
    /// reaches it, as is one behind unread TLS bytes under the poll selector
    /// (Hermit without `ringkern-backend`), which has no `ReadClosed`. There
    /// a send can reach the reset first: its error closes the connection,
    /// and the TLS records still in the socket are never decrypted.
    /// After the runtime has read the peer's end (its FIN, or a
    /// close_notify), it arms no receive for the socket; a reset that arrives
    /// then is reported by the next send. On a connection with nothing left
    /// unread, that send closes the connection. On one with received bytes
    /// no task has read, it shuts the write half as above and this returns
    /// `false`; the connection stays open, and the task reads the bytes and
    /// then `0`, the end it had before the reset.
    ///
    /// A client deciding whether to reuse a connection checks both:
    /// `is_alive() && !peer_closed()`.
    pub fn is_alive(&self) -> bool {
        self.tx.is_alive()
    }

    /// Whether the connection receives directly into its accumulator: every
    /// plaintext connection, accepted or from [`connect`] or
    /// [`connect_unix`], on both backends. A TLS connection receives into
    /// its TLS engine's buffer on both backends; this returns `false` for
    /// it. Also `false` outside the executor, and once the runtime has
    /// released the connection's slot after its close completes.
    pub fn is_recv_direct(&self) -> bool {
        self.rx.is_recv_direct()
    }

    /// Access peer address.
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), it returns `None`.
    pub fn peer_addr(&self) -> Option<crate::connection::PeerAddr> {
        self.tx.peer_addr()
    }

    /// Which listener accepted this connection, or `None` if it is outbound.
    ///
    /// A runtime can bind several listeners and they all feed the same
    /// `on_accept`; this is how a handler tells them apart. Ids follow
    /// `bind()` call order — see [`ListenerId`](crate::ListenerId).
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), it returns `None`.
    pub fn listener(&self) -> Option<crate::ListenerId> {
        self.tx.listener()
    }

    /// Check if this connection is outbound (initiated via connect).
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), it returns `false`.
    pub fn is_outbound(&self) -> bool {
        self.tx.is_outbound()
    }

    // ── the rest of the connection surface ─────────────────────────────────

    /// Whether this TLS connection's EOF was a truncation: the peer's TCP
    /// FIN arrived without a preceding close_notify alert. A truncated
    /// stream may be missing data the peer (or an active attacker injecting
    /// the FIN) cut off — length- or delimiter-framed protocols should treat
    /// it as an error rather than a clean end-of-stream.
    ///
    /// Check this when a recv (`with_data`/`with_bytes`) reports EOF. The
    /// flag is readable while the connection slot is still held (the wake
    /// that delivered the EOF and this check run before the slot is
    /// recycled); it returns `false` for plaintext connections, for clean
    /// TLS shutdowns, and once the slot has been reused.
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), it returns `false`.
    pub fn eof_truncated(&self) -> bool {
        self.rx.as_conn_ref().eof_truncated()
    }

    /// Whether the peer has finished sending: its FIN or close_notify has
    /// arrived, or the read side failed. On both backends an established
    /// connection, plaintext or TLS, receives only while a read is parked or
    /// a forward from it runs, until the peer's FIN or a reset arrives. A
    /// FIN, reset or socket error with no byte waiting ahead of it is seen
    /// whether or not a read is parked (on io_uring through the `POLLRDHUP`
    /// poll, see [`connect`]), so this can turn true while a task does other
    /// work. On a plaintext connection, one behind bytes that nothing has
    /// read is seen when a read reaches it. A TLS connection, once the
    /// peer's FIN or a reset has arrived, receives to the end with no reader,
    /// even behind bytes nothing has read: a clean TLS close (close_notify,
    /// then FIN) turns this true while the connection is idle, and the
    /// plaintext received ahead of it waits for the next read. A close_notify
    /// without a FIN is seen only when a read reaches it. The exception is
    /// mio's poll selector (Hermit without the `ringkern-backend` feature),
    /// whose backend does not report a FIN behind bytes nothing has read:
    /// there such a FIN on a TLS connection is seen when a read reaches it.
    ///
    /// The peer's end does not close the connection. The task may keep
    /// sending, and the connection closes when the task returns, drops the
    /// last half, or calls [`close`](Self::close), or on an error. After the
    /// end the runtime arms no receive for the socket, so a reset that
    /// arrives then is seen by the next send, not here. A read made once this
    /// is true
    /// resolves `0`, or the error, without parking; bytes received before
    /// the end are delivered first, so this can be true while reads still
    /// return data.
    ///
    /// Returns `false` outside the executor and once the slot has been
    /// released or reused.
    pub fn peer_closed(&self) -> bool {
        self.rx.as_conn_ref().peer_closed()
    }

    /// When the bytes consumed by the most recent reader call on this
    /// connection arrived.
    ///
    /// The reader calls that set it are `with_data`, `with_data_result`,
    /// `with_bytes` and `try_with_data`, on this connection or its
    /// [`RecvHalf`]. The call's bytes are the ones it removed from the
    /// connection, whatever the parser returned.
    /// Forwards and `ConnStream` do not set it.
    ///
    /// Returns `None` until a reader call has consumed a byte, after a call
    /// that consumed none or resolved at end of stream, and once the
    /// connection has been torn down, whether or not its slot is reused.
    ///
    /// Read it before the task's next `.await`. A task that runs two reader
    /// calls on one connection at once, for example with `join!`, cannot tell
    /// which call set it.
    ///
    /// See [`RecvArrival`](crate::RecvArrival) for what an arrival time
    /// measures.
    pub fn recv_arrival(&self) -> Option<crate::RecvArrival> {
        self.rx.recv_arrival()
    }

    /// Non-blocking accumulator access. Calls `f` with buffered data if any,
    /// returning `Some(result)`. Returns `None` without calling `f` if the
    /// accumulator is empty, if this handle is stale (its connection closed
    /// and the slot may hold another), or while a plaintext receive is in
    /// flight, which holds the accumulator's bytes until it completes (on
    /// both backends; a TLS receive does not).
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), it returns `None` without calling `f`.
    pub fn try_with_data<F: FnOnce(&[u8]) -> ParseResult>(&mut self, f: F) -> Option<ParseResult> {
        self.rx.as_conn_ref().try_with_data(f)
    }

    /// See [`SendHalf::forward_recv_buf`].
    pub fn forward_recv_buf(&mut self, data: &[u8]) -> io::Result<SendCompletion> {
        self.tx.conn.forward_recv_buf(data)
    }

    /// See [`SendHalf::shutdown_write`].
    pub fn shutdown_write(&mut self) {
        self.tx.conn.shutdown_write();
    }

    /// Query TLS session info for this connection.
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), it returns `None`.
    pub fn tls_info(&self) -> Option<crate::tls::TlsInfo> {
        self.tx.conn.tls_info()
    }
}

/// The write side of a connection, from [`Connection::split`].
///
/// Not `Copy` and not `Clone`, so one task owns the writes. Several producers
/// feeding one connection is an explicit queue — `runtime::channel`'s
/// `Sender`/`Receiver` — with the owning task draining it, rather than a shared
/// handle. That is deliberate: the per-connection send queue provides
/// *non-corruption* (one `send`'s bytes reach the wire contiguously, TLS
/// records do not interleave) but it cannot provide *ordering*, because which
/// task's message goes first is whichever the executor polled. Message order is
/// a protocol property and only the application knows the intended order, so a
/// shared send handle would advertise a guarantee the transport cannot keep.
///
/// Unlike [`RecvHalf`], this does not borrow the read side: sending while a
/// reader is live is ordinary (an echo does exactly that), so the two halves
/// are independent.
///
/// Available on both backends.
pub struct SendHalf {
    conn: ConnCtx,
    _not_send: PhantomData<*const ()>,
}

impl SendHalf {
    /// Send data and await completion. On io_uring it copies `data` into
    /// send-pool slots (under TLS, encrypts it into them) and pushes the send
    /// to the ring at the call, or queues it behind a send already in flight
    /// on the connection; on mio it copies `data` into the connection's send
    /// queue, or under TLS encrypts it into a buffer that it queues. It
    /// returns a future that resolves with `data.len()` once this send's
    /// last byte has gone to the socket, or with the error that ended it.
    /// Under TLS that is the plaintext length, not the ciphertext's. Each
    /// future resolves with its own send's result, so several may be awaited
    /// at once.
    ///
    /// Dropping the future does not cancel the send: the bytes still go out
    /// and the result is discarded, so `tx.send(data)?;` sends without
    /// waiting. [`send_backpressured`](Self::send_backpressured) and
    /// [`send_admitted`](Self::send_admitted) wait for send-pool capacity
    /// instead of failing when the pool is full.
    ///
    /// # Errors
    ///
    /// `NotConnected` if this handle is stale (its connection closed and
    /// the slot may hold another). `ConnectionAborted` after
    /// [`abort`](Self::abort). `NotConnected` after [`close`](Self::close),
    /// after the connection's `on_accept` task has returned (a send from a
    /// task it spawned; see [`AsyncEventHandler::on_accept`](crate::AsyncEventHandler::on_accept)),
    /// and on a TLS connection once its close_notify has been queued (by
    /// `close()`, a handler return, or a fatal encrypt error). On io_uring
    /// also `NotConnected` once the connection's Close has been submitted.
    /// On io_uring and in a `--cfg ringline_uring_backend` build,
    /// `Other` if the send copy
    /// pool cannot admit the whole buffer (retryable once in-flight sends
    /// complete) and `InvalidInput` if the buffer is wider than the entire
    /// pool; on a TLS connection the pool is checked against the ciphertext
    /// bound before anything is encrypted, and that bound includes one
    /// record of headroom for a record rustls may have queued ahead of the
    /// data (a key update or an alert), so a message whose ciphertext alone
    /// would exactly fill the pool is refused too. On mio outside a
    /// `--cfg ringline_uring_backend` build a plaintext or TLS `send` takes
    /// no send-pool slot, so it never fails for pool reasons (the bounded
    /// sends, `send_admitted`, `send_backpressured` and
    /// `submit_batch_admitted`, do use pool admission there). On both
    /// backends, `Other` while a bounded send
    /// ([`send_admitted`](Self::send_admitted),
    /// [`send_backpressured`](Self::send_backpressured), a waiting batch)
    /// waits for send-pool slots on this connection, so that this send does not
    /// go out ahead of it. Nothing was queued or transmitted on those
    /// errors, so the same buffer may be sent again later. A TLS encryption
    /// failure (`Other`; on TLS 1.2, the traffic keys exhausted) closes the
    /// connection on both backends, because the record layer is finished: a
    /// record sealed before the failure has spent a sequence number, and
    /// TLS 1.2 cannot rekey, so the buffer cannot be sent again on it.
    /// Submission-queue pressure is not an error: the send is queued and
    /// retried with no limit on the attempts, so a send the ring keeps
    /// refusing stays queued until the ring accepts it or the connection
    /// closes.
    ///
    /// An empty `data` queues nothing and its `SendCompletion` resolves
    /// `Ok(0)`.
    ///
    /// With no worker running on the calling thread, as in a `Drop` that runs
    /// when a worker drops its tasks at exit, it returns `NotConnected`
    /// ("ringline worker has exited") and sends nothing.
    pub fn send(&mut self, data: &[u8]) -> io::Result<SendCompletion> {
        self.conn.send(data)
    }

    /// Begin building a scatter-gather send with mixed copy and zero-copy guard
    /// parts.
    ///
    /// [`build`](AsyncSendBuilder::build) takes a closure that chains
    /// `.copy(data)` and `.guard(guard)` and ends with `.submit()`.
    /// [`submit_batch`](AsyncSendBuilder::submit_batch) takes pre-classified
    /// `SendPart`s. Both return a [`SendCompletion`]; dropping it does not
    /// cancel the send. On the mio backend outside a
    /// `--cfg ringline_uring_backend` build every part is copied: the parts are
    /// gathered into one buffer, which is copied again into the connection's
    /// queue (two copies), and the number of parts and guards has no limit. A
    /// batch whose parts carry no bytes is rejected with `InvalidInput`.
    /// On an io_uring plaintext connection (including
    /// `--cfg ringline_uring_backend`) the copy parts of one batch are
    /// gathered into one send-pool slot, so together they must fit the
    /// `slot_size` given to [`ConfigBuilder::send_pool`](crate::ConfigBuilder::send_pool);
    /// a wider batch is rejected with `InvalidInput`. On io_uring (including
    /// `--cfg ringline_uring_backend`), `build`,
    /// `submit_batch` and a plaintext `submit_batch_admitted` take up to 32
    /// parts and 8 guards; more is `InvalidInput`. A TLS
    /// `submit_batch_admitted` batch is gathered into one buffer and has no
    /// part limit. A batch with guards whose parts
    /// together total less than `send_zc_threshold` is gathered, guards
    /// included, into one pool slot and sent as a plain send when a slot is
    /// free and the gather fits it; otherwise, and at or above the
    /// threshold, it goes out zero-copy through the send slab. Once the
    /// kernel has reported copying one of the connection's zero-copy sends,
    /// every batch with guards counts as below the threshold (see
    /// [`ConfigBuilder::send_zc_threshold`](crate::ConfigBuilder::send_zc_threshold)).
    /// `Other` when
    /// the pool, or for a zero-copy batch the send slab, has no free entry, or
    /// when the connection holds
    /// [`zero_copy_hold_cap`](crate::ConfigBuilder::zero_copy_hold_cap)
    /// entries while the slab is over half used; `NotConnected` as for
    /// [`send`](Self::send). A batch that takes a pool slot — copy parts,
    /// TLS, or guards gathered below the threshold — is refused with `Other`
    /// while a bounded send waits for send-pool slots on this connection;
    /// guards alone at or above the threshold go out zero-copy ahead of that
    /// wait. Any batch, guard-only and zero-copy ones
    /// included, is refused with `Other` while a bounded send on this
    /// connection is between two of its pieces (see "Large messages" on
    /// [`send_backpressured`](Self::send_backpressured)). A TLS batch is gathered,
    /// encrypted into as many slots as its ciphertext needs, and queued in
    /// order, sent as one run when the send slab has a free entry.
    pub fn send_parts(&mut self) -> AsyncSendBuilder {
        self.conn.send_parts()
    }

    /// Whether a guarded send on this connection that would take a send slab
    /// entry (at or above the connection's guard threshold —
    /// `send_zc_threshold`, raised past every size once the kernel reported
    /// copying one of the connection's zero-copy sends — or below it when no
    /// pool slot can take the gather) would be refused now at
    /// [`zero_copy_hold_cap`](crate::ConfigBuilder::zero_copy_hold_cap): the
    /// connection holds that many send slab entries and the worker's slab is
    /// over half used. A caller that cannot get its parts back from a refusal
    /// (`submit_batch`, `build`) checks this first and sends the
    /// bytes as a copy instead. False on a TLS connection, whose guarded sends
    /// are copied and are not refused at the cap, on a closed connection, and
    /// on mio outside a `--cfg ringline_uring_backend` build, which has no
    /// send slab.
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), it returns `false`.
    pub fn zero_copy_capped(&self) -> bool {
        self.conn.zero_copy_capped()
    }

    /// The send-pool slots this connection holds now: slots holding its
    /// data or TLS records that are not yet released, and slots reserved for
    /// its sends and not yet filled. On mio outside a
    /// `--cfg ringline_uring_backend` build, the pool holds no data: a bounded
    /// send's reserved slots count, and plain sends take no slot. In a
    /// `--cfg ringline_uring_backend` build, TLS records, plaintext `send`
    /// data and plaintext `send_parts` copy parts also hold slots. After the
    /// connection closes, the count covers its sends still in flight until
    /// the next connection on its index takes a slot, and is zero from then
    /// on. A diagnostic for measuring the pool, not a stable interface.
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), it returns 0.
    #[doc(hidden)]
    pub fn send_pool_held(&self) -> usize {
        self.conn.send_pool_held()
    }

    /// Send `data`, waiting for send-pool capacity instead of failing when
    /// the pool is full.
    ///
    /// The counterpart to `send`, which fails immediately when
    /// the copy pool is exhausted. Reach for this when the peer should set
    /// the pace rather than the pool — forwarding a fast source to a slow
    /// sink, for instance — and for `send` when a full pool means you would
    /// rather drop the message than wait.
    ///
    /// Nothing is submitted, and no queue is joined, until the returned
    /// future is polled; dropping one you never awaited does nothing. See
    /// [`BackpressuredSend`] for admission order, cancellation
    /// semantics and the error kinds.
    ///
    /// `data` is borrowed until the future resolves, so it is read at
    /// submission time rather than copied up front.
    ///
    /// When the connection's `on_accept` task ends while this send waits for
    /// capacity in another task:
    ///
    /// - If any send admitted in pieces is between pieces on the connection,
    ///   this send fails with [`BrokenPipe`](io::ErrorKind::BrokenPipe), whose
    ///   message names the bytes queued (see "Cancellation" on
    ///   [`BackpressuredSend`]), whether the task returned or panicked.
    /// - Otherwise, if the task panicked, it fails with
    ///   [`NotConnected`](io::ErrorKind::NotConnected).
    /// - Otherwise, if the task returned, it fails with `NotConnected` on a
    ///   TLS connection whose close_notify the return queued. On a plaintext
    ///   connection, or a TLS connection already closing without a
    ///   close_notify (after a receive error, for example), it keeps waiting,
    ///   and is sent if it is admitted before the connection's queued sends
    ///   drain and the connection closes; the close does not wait for it.
    ///   Otherwise it fails with
    ///   [`ConnectionAborted`](io::ErrorKind::ConnectionAborted) when the
    ///   connection is released.
    ///
    /// This covers a send already waiting. A send first polled after the
    /// task returned fails with `NotConnected`, or with `ConnectionAborted`
    /// once the connection is released. After a panic with no send between
    /// pieces, a send started before the close completes can still wait for
    /// capacity.
    ///
    /// ```no_run
    /// # async fn f(tx: &mut ringline::SendHalf, body: &[u8]) -> std::io::Result<()> {
    /// let sent = tx.send_backpressured(body).await?;
    /// assert_eq!(sent as usize, body.len());
    /// # Ok(())
    /// # }
    /// ```
    pub fn send_backpressured<'a>(&mut self, data: &'a [u8]) -> BackpressuredSend<'a> {
        self.conn.send_backpressured(data)
    }

    /// Wait for send-pool capacity as [`send_backpressured`](Self::send_backpressured)
    /// does, and resolve once the send is admitted and queued, with a
    /// [`SendCompletion`] that resolves when it settles.
    ///
    /// `send_backpressured` resolves only when the send settles, so a timeout
    /// around it also times the bytes queued ahead of it on this connection.
    /// With this, a caller can bound the wait for capacity and the wait for
    /// the peer separately. See [`Admission`] for admission order,
    /// cancellation and the error kinds.
    ///
    /// When the connection's `on_accept` task returns or panics while this
    /// send waits for capacity in another task, it fails or, when the task
    /// returned and no close_notify is queued, can keep waiting, as
    /// [`send_backpressured`](Self::send_backpressured) describes. One first
    /// polled after the task returned is refused.
    ///
    /// ```no_run
    /// # async fn f(tx: &mut ringline::SendHalf, body: &[u8]) -> std::io::Result<()> {
    /// use std::time::Duration;
    /// let sent = match ringline::timeout(Duration::from_secs(1), tx.send_admitted(body)).await {
    ///     Ok(admitted) => admitted?,
    ///     Err(_elapsed) => {
    ///         // No capacity within the limit.
    ///         tx.close();
    ///         return Ok(());
    ///     }
    /// };
    /// if ringline::timeout(Duration::from_secs(10), sent).await.is_err() {
    ///     // The peer did not take the bytes within the limit.
    ///     tx.close();
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn send_admitted<'a>(&mut self, data: &'a [u8]) -> Admission<'a> {
        self.conn.send_admitted(data)
    }

    /// Wait until the connection's socket reports room for more bytes
    /// (`POLLOUT`). Sends nothing and takes no send-pool slot.
    ///
    /// A server that sends a large reply in pieces awaits this before each
    /// piece, so that a piece takes send-pool slots only once its socket has
    /// room for it, and a peer that stops reading holds no slots for the
    /// pieces it has not taken. A piece of at most a third of the send buffer
    /// ([`send_buffer_size`](Self::send_buffer_size)) is expected to go into
    /// the socket whole once this resolves; `docs/send-admission-design.md`
    /// says what that rests on and what was measured.
    ///
    /// Bytes this connection has queued and not yet handed to the socket
    /// come first: while sends are queued (on io_uring, behind the one in the
    /// kernel, or waiting for room), the connection is not writable, and this
    /// waits until they have been handed to the kernel (io_uring) or written
    /// (mio) before it looks at the socket.
    ///
    /// Resolves `Ok` when the socket reports `POLLOUT`, and `Err` when it
    /// reports an error or a hangup: the error the connection recorded for
    /// its reader if there is one, otherwise `ConnectionReset` for an error
    /// and `BrokenPipe` for a hangup. The socket's pending error is not read,
    /// which would take it from the reader. Also `Err` for a connection that
    /// is aborted, before or while this waits (`ConnectionAborted`), one
    /// whose close is requested or committed, or that has been released (the
    /// error recorded for its reader, or `NotConnected`), and one whose write
    /// half is shut down (`BrokenPipe`).
    ///
    /// On io_uring it waits on the connection's `POLLOUT` poll, the one a
    /// send waiting for room uses, arming it one shot if none is armed, so
    /// the cancel that `close` and `abort` issue covers it. When a send that
    /// waited for room is resubmitted, on a `POLLOUT` or by the backstop,
    /// the send may take the room, so this waits until no send on the
    /// connection is in the kernel, queued or waiting for room, and then
    /// looks at the socket again. Once the poll is multishot (after the peer
    /// half-closes, or after a send made on a `POLLOUT` got `EAGAIN`), it
    /// reports only changes, so this also arms a one-shot poll of its own.
    /// After the peer half-closes that poll completes at once, with
    /// `POLLOUT` if the socket is writable then; otherwise it completes when
    /// the socket becomes writable. On mio it asks the completion backend
    /// whether the socket is writable (a zero-timeout `poll(2)`, or in a
    /// `ringline_uring_backend` build an io_uring `POLLOUT` poll), and
    /// otherwise waits for the connection's next event, or for its queue to
    /// be written, and asks again.
    ///
    /// Bound the wait: a socket whose peer never reads never reports room,
    /// and no backstop ends the wait. A peer's reset or hangup and the
    /// worker's shutdown end it with an error. Dropping the future ends its
    /// wait, and leaves an armed poll to complete as a waiting send's would.
    ///
    /// The future borrows the half, so one waits per connection:
    ///
    /// ```compile_fail
    /// # async fn f(tx: &mut ringline::SendHalf) {
    /// let first = tx.writable();
    /// let second = tx.writable();
    /// let _ = (first.await, second.await);
    /// # }
    /// ```
    ///
    /// ```no_run
    /// # async fn f(tx: &mut ringline::SendHalf, piece: &[u8]) -> std::io::Result<()> {
    /// use std::time::Duration;
    /// match ringline::timeout(Duration::from_secs(1), tx.writable()).await {
    ///     Ok(ready) => ready?,
    ///     // The peer took nothing for a second.
    ///     Err(_elapsed) => {
    ///         tx.abort();
    ///         return Ok(());
    ///     }
    /// }
    /// let sent = tx.send_admitted(piece).await?;
    /// sent.await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn writable(&mut self) -> impl Future<Output = io::Result<()>> {
        self.conn.writable()
    }

    /// The socket's send buffer in bytes (`SO_SNDBUF`; on Linux the value the
    /// kernel reports, which grows with the connection while the kernel tunes
    /// it). A server that sends a large reply in pieces gated on
    /// [`writable`](Self::writable) sizes each piece from it, as described
    /// there.
    ///
    /// On io_uring the socket is a fixed file, so this installs a real
    /// descriptor for it with `IORING_OP_FIXED_FD_INSTALL`, reads the option
    /// and closes the descriptor, one round trip through the ring; a full
    /// submission queue delays the install and does not fail it. On mio the
    /// worker's backend reads the option when the future is first polled,
    /// and the future resolves in the worker's next pass. On mio, if an
    /// earlier `send_buffer_size` or
    /// [`set_max_pacing_rate`](Self::set_max_pacing_rate) on the connection
    /// was dropped while its operation was in flight, a
    /// future for the same request takes that operation's result, and one
    /// for a different request waits for that operation to complete first.
    ///
    /// # Errors
    ///
    /// The refusals of [`writable`](Self::writable) for a connection that is
    /// aborted, closing, released or whose write half is shut down, and the
    /// error the install or `getsockopt` returns.
    ///
    /// ```no_run
    /// # async fn f(tx: &mut ringline::SendHalf) -> std::io::Result<()> {
    /// let piece = (tx.send_buffer_size().await? / 3).min(128 * 1024);
    /// # let _ = piece;
    /// # Ok(())
    /// # }
    /// ```
    pub fn send_buffer_size(&mut self) -> impl Future<Output = io::Result<usize>> {
        self.conn.send_buffer_size()
    }

    /// Cap the rate at which the kernel sends this connection's data, in
    /// bytes per second (`SO_MAX_PACING_RATE`, `setsockopt` at `SOL_SOCKET`
    /// with a 64-bit value). `u64::MAX` removes the cap; it is the value a
    /// socket reports before any rate is set. Measured on Linux 6.12: a
    /// rate above `u32::MAX` reads back unchanged, and setting `u64::MAX`
    /// restores a fresh socket's value. tc-fq(8): the fq qdisc enforces the
    /// rate by spacing the flow's packets, and a qdisc `maxrate` below it
    /// takes precedence; tc-fq(8) does not state whether the cap applies
    /// without fq. A server that sends large replies as fast as the socket
    /// accepts them can set it to keep one connection's bursts from
    /// overflowing a queue on the path.
    ///
    /// On io_uring the socket is a fixed file, so this installs a real
    /// descriptor for it with `IORING_OP_FIXED_FD_INSTALL`, sets the option
    /// and closes the descriptor, as [`send_buffer_size`](Self::send_buffer_size)
    /// does. On mio the worker's backend sets the option when the future is
    /// first polled, after waiting for the completion of an operation a
    /// dropped `send_buffer_size` or `set_max_pacing_rate` future left in
    /// flight for a different request, and the future resolves in the
    /// worker's next pass. A
    /// future dropped before it resolves may or may not have set the
    /// option.
    ///
    /// # Errors
    ///
    /// The refusals of [`writable`](Self::writable), the error the install
    /// or `setsockopt` returns, and [`io::ErrorKind::Unsupported`] on a
    /// platform other than Linux, which has no such option.
    ///
    /// ```no_run
    /// # async fn f(tx: &mut ringline::SendHalf) -> std::io::Result<()> {
    /// // 1 Gbit/s.
    /// tx.set_max_pacing_rate(125_000_000).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn set_max_pacing_rate(
        &mut self,
        bytes_per_sec: u64,
    ) -> impl Future<Output = io::Result<()>> {
        self.conn.set_max_pacing_rate(bytes_per_sec)
    }

    /// Close this connection now, without draining its sends: for a peer
    /// that has stopped reading, where [`close`](Self::close) would wait
    /// for it.
    ///
    /// Every send on the connection that has not resolved fails with
    /// [`ConnectionAborted`](io::ErrorKind::ConnectionAborted), whatever the
    /// kernel reports for it: queued sends, sends waiting for send-pool
    /// capacity, and sends in flight. A send started afterwards fails the same
    /// way until the connection is released; after that `send` fails with
    /// `NotConnected` and a bounded send with `ConnectionAborted`, as on any
    /// released connection. A read parked on the connection ends:
    /// [`with_data`](Connection::with_data) resolves to 0, and
    /// [`with_data_result`](Connection::with_data_result) to
    /// `ConnectionAborted`, which replaces a receive error not yet taken. The
    /// sends' send-pool slots and zero-copy buffers are released without
    /// waiting for the peer: those of queued sends at once, and those of a
    /// send the kernel holds when its completion or notification arrives
    /// after the reset. No close_notify is sent.
    ///
    /// On a TCP connection the peer reads `ECONNRESET` on Linux. On macOS
    /// loopback, a peer that only reads may not see the reset until it sends.
    /// On io_uring the socket is disconnected (an `IORING_OP_CONNECT` to
    /// `AF_UNSPEC`, which resets it and discards its queued data) ahead of the
    /// `Close`, so the kernel returns the zero-copy buffers of its sends even
    /// while other connections' requests keep the socket from being released.
    /// On mio the socket is closed with `SO_LINGER {1, 0}`. The connection is
    /// also reset when the worker exits before the `Close` has run. On
    /// io_uring a Unix-domain connection is closed with its queued sends
    /// dropped; the peer reads end of file, or `ECONNRESET` if this end had
    /// unread data.
    ///
    /// It also applies to a connection that is already closing, for example
    /// one whose [`close`](Self::close) waits for a peer that stopped
    /// reading. On io_uring it does nothing once the connection's `Close` is
    /// committed: submitted, or queued for retry when the submission queue is
    /// full. A zero-copy send whose data the kernel had already taken then
    /// keeps its buffer until the peer acknowledges the data or the kernel
    /// gives up on the socket. On mio it applies until the connection is
    /// released. As for `close`, it does nothing if the connection has been
    /// released, or when called outside the worker's executor, and the
    /// connection's task is dropped when the close completes.
    pub fn abort(&mut self) {
        self.conn.abort();
    }

    /// Close this connection.
    ///
    /// Queued sends drain first, then, on a TLS connection, a close_notify
    /// alert, then the FIN. A bounded send still waiting for send-pool slots
    /// fails with `NotConnected` ("connection is closing"). The drain has no
    /// time bound of its own: a peer that stops reading holds the connection
    /// until it reads, resets, or the worker exits, or, on an accepted TCP
    /// connection with
    /// [`ConfigBuilder::tcp_user_timeout`](crate::ConfigBuilder::tcp_user_timeout)
    /// set, until that timeout ends the connection. If a close is already
    /// pending, for example after a read error, this sends no alert. No alert
    /// follows a write shutdown (`shutdown_write`).
    ///
    /// Sends accepted before the close, awaited or not, from this task or
    /// another, are written to the socket in order, ahead of the end, unless
    /// the connection fails or is aborted first. The peer can still lose the
    /// tail of them when this end closes with unread input (below). An
    /// awaited send accepted before the close resolves with its own result.
    ///
    /// Sends started after the close, on this handle or from another task
    /// that shares it, are refused, so a task that keeps sending cannot hold
    /// the close open. [`send`](Self::send),
    /// [`send_parts`](Self::send_parts) (`build`, `submit_batch`) and
    /// [`forward_recv_buf`](Self::forward_recv_buf) fail with
    /// `NotConnected`. So do [`send_admitted`](Self::send_admitted),
    /// [`send_backpressured`](Self::send_backpressured) and
    /// `submit_batch_admitted` until the connection is released; after that
    /// they fail with `ConnectionAborted`. A [`RecvHalf::forward_to_conn`]
    /// into the connection fails with `EPIPE`.
    ///
    /// The connection's task is dropped when the close completes, once the
    /// queued sends (and, on TLS, the close_notify) have drained: on mio in
    /// that event-loop iteration, on
    /// io_uring when the Close CQE lands, usually the next. Code after
    /// `close()` is guaranteed to run only until
    /// its next `.await`; the task may be dropped there without another poll.
    /// A `close()` from another task or from `on_tick` against a task parked
    /// in an `.await` drops that task without another poll.
    ///
    /// Closing a socket with unread inbound bytes makes the kernel send an
    /// RST (Linux and macOS), and bytes of the drained sends still in the
    /// socket's send buffer are discarded, so the peer can lose the tail of
    /// the last message. Read to EOF before closing when that matters.
    ///
    /// Does nothing if the connection has already been released (its slot may
    /// now hold another connection), or when called outside the worker's
    /// executor.
    pub fn close(&mut self) {
        self.conn.close();
    }

    /// Send `data`, the bytes a `with_data` closure was handed, without
    /// copying them when possible, and return a [`SendCompletion`] that
    /// resolves with `data.len()` once the send completes. As for
    /// [`send`](Self::send), dropping it does not cancel the send.
    ///
    /// On io_uring, and on mio in a `--cfg ringline_uring_backend` build, if
    /// `data` is exactly the connection's whole recv accumulator and the call
    /// is made inside a `with_data`, `with_data_result` or `try_with_data`
    /// closure on this connection, and not inside a reader closure on another
    /// connection nested in it, the accumulator is detached and sent under a
    /// guard (copied into the send pool below `send_zc_threshold`). Otherwise
    /// `data` is copied as by [`send`](Self::send).
    ///
    /// On mio outside that build, `data` is always copied as by `send`,
    /// encrypted first on a TLS connection. On io_uring and in that build a
    /// TLS connection is always encrypted into the send pool; a detached
    /// accumulator is first gathered into a temporary buffer.
    ///
    /// On io_uring, and on mio in a `ringline_uring_backend` build, a
    /// connection holding
    /// [`forward_hold_cap`](crate::ConfigBuilder::forward_hold_cap) send slab
    /// entries while the worker's slab is over half used stops receiving until
    /// that changes. A peer that writes more before reading than half the slab
    /// can queue, or more than the cap while other connections keep the slab
    /// over half used, stalls until it reads or that changes. A TLS connection
    /// is not held unless
    /// [`tls_send_zc_threshold`](crate::ConfigBuilder::tls_send_zc_threshold)
    /// is set: it uses send pool slots, and a forward fails once the pool is
    /// exhausted.
    ///
    /// # Errors
    ///
    /// `NotConnected` if this handle is stale: its connection closed and the
    /// slot now holds another. Otherwise the errors of [`send`](Self::send),
    /// and, when the accumulator is detached, `Other` if the zero-copy send
    /// slab is full. On a plaintext connection on io_uring, or on mio in a
    /// `ringline_uring_backend` build, a forward that
    /// detaches the accumulator, at or above `send_zc_threshold` (or wider
    /// than one pool slot, once the kernel has reported copying one of the
    /// connection's zero-copy sends), takes no
    /// send-pool slot and is not refused while a bounded send waits, but is
    /// refused with `Other` while a bounded send on this connection is
    /// between two of its pieces (see "Large messages" on
    /// [`send_backpressured`](Self::send_backpressured)). Nothing is sent or
    /// consumed on `Err`.
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), it returns `NotConnected`.
    pub fn forward_recv_buf(&mut self, data: &[u8]) -> io::Result<SendCompletion> {
        self.conn.forward_recv_buf(data)
    }

    /// Shut down the write side of the connection (half-close).
    ///
    /// Sends a TCP FIN to the peer. The read side remains open.
    ///
    /// Any `send_backpressured` still waiting for pool capacity on this
    /// connection fails with [`BrokenPipe`](io::ErrorKind::BrokenPipe) rather
    /// than waiting for a turn it could no longer use. Sends queued or
    /// submitted before this call are not affected: their bytes may already be
    /// on the way, and the FIN is ordered behind them.
    ///
    /// A send made after this call fails at once with `EPIPE`
    /// ([`BrokenPipe`](io::ErrorKind::BrokenPipe)), on both backends, before
    /// anything is queued, and the connection stays open. This covers every
    /// send entry point: `send`, `send_parts` (`build` and `submit_batch`)
    /// and `forward_recv_buf` return the `Err` from the call;
    /// `send_admitted`, `send_backpressured` and `submit_batch_admitted`
    /// resolve to it on their first poll; `forward_to_conn` with this
    /// connection as the sink resolves to it on its first poll; and
    /// `ConnStream::poll_write` returns it.
    ///
    /// The write half is also shut when a send admitted in pieces stops
    /// between pieces: its future is dropped, or a piece fails or is
    /// refused (see "Cancellation" on
    /// [`BackpressuredSend`]). The same entry points then fail with
    /// `BrokenPipe` and the message `write half shut: a split send
    /// stopped after N of M bytes`, whose `raw_os_error()` is `None`. A
    /// call to this method records no such cancellation.
    ///
    /// On io_uring the shutdown runs on the worker's io-wq pool, and a close
    /// issued before it finishes waits for it; see
    /// [the `fs` module docs](crate::fs#blocking-file-io-and-connection-closes-io_uring).
    ///
    /// With no worker running on the calling thread, which is the case in a
    /// `Drop` that runs when a worker drops its tasks at exit, this does
    /// nothing.
    pub fn shutdown_write(&mut self) {
        self.conn.shutdown_write();
    }

    /// See [`Connection::peer_closed`].
    pub fn peer_closed(&self) -> bool {
        self.conn.peer_closed()
    }

    /// See [`Connection::tls_info`].
    pub fn tls_info(&self) -> Option<crate::tls::TlsInfo> {
        self.conn.tls_info()
    }

    /// See [`Connection::id`].
    pub fn id(&self) -> ConnId {
        self.conn.id()
    }

    /// See [`Connection::is_alive`].
    pub fn is_alive(&self) -> bool {
        self.conn.is_alive()
    }

    /// See [`Connection::peer_addr`].
    pub fn peer_addr(&self) -> Option<crate::connection::PeerAddr> {
        self.conn.peer_addr()
    }

    /// See [`Connection::listener`].
    pub fn listener(&self) -> Option<crate::ListenerId> {
        self.conn.listener()
    }

    /// See [`Connection::is_outbound`].
    pub fn is_outbound(&self) -> bool {
        self.conn.is_outbound()
    }
}

/// Which half of a connection a [`release_half`] call is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Half {
    Send,
    Recv,
}

/// A half of `conn_index` is gone: clear its flag, and close the connection if
/// the other half is gone too. Does nothing if the slot holds a later connection.
///
/// With `abrupt` set the close sends no TLS close_notify. An unwinding handler
/// passes it, so the peer sees a truncated stream, not a clean end.
pub(crate) fn release_half(
    driver: &mut ActiveDriver,
    conn_index: u32,
    generation: u32,
    half: Half,
    abrupt: bool,
) {
    if driver.connections.generation(conn_index) != generation {
        return;
    }
    let idx = conn_index as usize;
    let (mine, other) = match half {
        Half::Send => (&mut driver.send_half_taken, &driver.recv_half_taken),
        Half::Recv => (&mut driver.recv_half_taken, &driver.send_half_taken),
    };
    if let Some(taken) = mine.get_mut(idx) {
        *taken = false;
    }
    if other.get(idx).copied().unwrap_or(false) {
        return;
    }
    if abrupt {
        driver.close_connection(conn_index);
    } else {
        driver.close_graceful(conn_index);
    }
}

/// Request the close of `conn_index` because its `on_accept` task returned, or
/// panicked (`panicked`), and fail the bounded sends other tasks have waiting
/// on it for send-pool capacity, in the cases below. Called by both drivers'
/// `poll_ready_tasks`.
///
/// A return closes gracefully and a panic sends no close_notify. Unless a
/// close was already requested, either one shuts the write half first when a
/// split bounded send is between pieces (`ConnSendState::truncate_split_open`),
/// so on TLS no close_notify follows the queued prefix of its message.
///
/// - After a split send stopped between pieces: every waiting send fails with
///   the `BrokenPipe` `end_split_truncated` uses.
/// - Otherwise after a panic, or on a TLS connection whose close_notify is
///   queued: every waiting send fails with `NotConnected`. One behind the
///   close_notify would be refused once admitted.
/// - Otherwise (the task returned and no close_notify is queued) a waiting
///   send keeps its place. It is sent if the FIFO admits it before the
///   close is finalized, which does not wait for it, and otherwise fails
///   with `ConnectionAborted` when the slot is released.
///
/// After a return, every send the application starts on the connection is
/// refused (`ConnSendState::task_returned`), so a task the connection task
/// spawned cannot hold the close open by looping on sends (RINGLINE-226).
pub(crate) fn close_for_ended_task(
    driver: &mut ActiveDriver,
    executor: &mut Executor,
    conn_index: u32,
    panicked: bool,
) {
    let generation = driver.connections.generation(conn_index);
    if !panicked && driver.connections.get(conn_index).is_some() {
        driver.send_queues[conn_index as usize].task_returned = true;
    }
    if panicked {
        driver.close_connection(conn_index);
    } else {
        driver.close_graceful(conn_index);
    }
    driver.sync_sealed_output(executor);
    // Read after the close, and not from `split_open` before it: a task that
    // owned the last half dropped it inside its poll, and that close has
    // already moved the progress here.
    let truncated = driver.send_queues[conn_index as usize]
        .split_truncated
        .filter(|s| s.generation == generation);
    if let Some(s) = truncated {
        executor.fail_waiting_bounded_sends(
            conn_index,
            generation,
            io::ErrorKind::BrokenPipe,
            &crate::handler::split_truncated_error(s).to_string(),
        );
    }
    if panicked || driver.close_notify_queued(conn_index) {
        executor.fail_waiting_bounded_sends(
            conn_index,
            generation,
            io::ErrorKind::NotConnected,
            "connection is closing",
        );
    }
}

/// After a half's release: if the connection's close is now requested, wake
/// a `writable` future waiting on it, which then fails; the close's drain to
/// a peer that does not read may never commit the `Close` that would.
pub(crate) fn wake_writable_if_closing(
    driver: &mut ActiveDriver,
    executor: &mut Executor,
    conn_index: u32,
    generation: u32,
) {
    let closing = driver
        .connections
        .get(conn_index)
        .is_some_and(|c| c.generation == generation && c.close_requested());
    if closing && let Some(task) = driver.send_queues[conn_index as usize].writable_task.take() {
        executor.wake_task(task);
    }
}

/// Run [`release_half`] now, or queue it if the half was dropped outside a task
/// poll, as at connection teardown or in the synchronous body of `on_accept`.
fn drop_half(conn: ConnCtx, half: Half) {
    let abrupt = std::thread::panicking();
    let released = try_with_state(|driver, executor| {
        release_half(driver, conn.conn_index, conn.generation, half, abrupt);
        wake_writable_if_closing(driver, executor, conn.conn_index, conn.generation);
    });
    if released.is_none() {
        crate::runtime::defer_release(crate::runtime::Orphan::ConnHalf {
            conn_index: conn.conn_index,
            generation: conn.generation,
            half,
            abrupt,
        });
    }
}

impl Drop for SendHalf {
    /// Dropping the last half closes the connection.
    fn drop(&mut self) {
        drop_half(self.conn, Half::Send);
    }
}

impl Drop for RecvHalf {
    /// Dropping the last half closes the connection.
    fn drop(&mut self) {
        drop_half(self.conn, Half::Recv);
    }
}

// ── Forwarding to a connection ───────────────────────────────────────

// ── RecvReadyFuture ──────────────────────────────────────────────────

/// Future returned by [`Connection::recv_ready`]. Resolves when:
/// 1. The driver holds received bytes for the connection in its
///    accumulator, OR
/// 2. The connection has finished receiving.
///
/// Does not borrow the half, and is `!Send`:
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ringline::RecvReadyFuture>();
/// ```
pub struct RecvReadyFuture {
    conn_index: u32,
    /// See `WithDataFuture` for the role of `generation`.
    generation: u32,
    /// Makes the type `!Send`: a poll on another worker would index that
    /// worker's table.
    _not_send: PhantomData<*const ()>,
}

impl Future for RecvReadyFuture {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        with_state(|driver, executor| {
            // Stale future from a reused slot — synthesize "ready" so the
            // caller's loop sees the closure and terminates.
            if driver.connections.generation(self.conn_index) != self.generation {
                return Poll::Ready(());
            }
            // Bytes a consumer can take now: the accumulator only. Bytes an
            // in-flight receive holds are not readable until it completes.
            if driver.recv_readable(self.conn_index) > 0 {
                return Poll::Ready(());
            }

            // A finished read half resolves instead of parking.
            let is_closed = driver
                .connections
                .get(self.conn_index)
                .map(|c| c.recv_finished())
                .unwrap_or(true);
            if is_closed {
                return Poll::Ready(());
            }

            // Not ready — register as recv waiter and park.
            park_recv(driver, executor, self.conn_index, None);
            pending(cx)
        })
    }
}

// ── Writable ────────────────────────────────────────────────────────────

/// Future returned by [`SendHalf::writable`]. The driver's `poll_writable`
/// reads and sets its state.
pub(crate) struct WritableFuture {
    pub(crate) conn_index: u32,
    /// See `WithDataFuture` for the role of `generation`.
    pub(crate) generation: u32,
    /// The future's task is registered as the connection's `writable_task`.
    waiting: bool,
    /// The future has started its wait on the socket, with nothing queued or
    /// waiting for room on the connection: on io_uring it armed or joined
    /// the connection's poll, or armed a probe; on mio it armed or joined
    /// the connection's `Writable`.
    pub(crate) armed: bool,
    /// io_uring: the future got `Recheck`: a send that waited for room, or
    /// one parked on a retry list, went into the kernel. Until the future
    /// next arms, a send in the kernel also blocks it, so that it arms no
    /// poll of its own while that send may get `EAGAIN` and wait again: the
    /// send then waits on the poll `wait_for_room` arms, multishot after a
    /// resubmit on `POLLOUT`, not on the future's one-shot poll, whose
    /// `POLLOUT` would resubmit it at once, and so on while the socket
    /// reports `POLLOUT` and refuses the send.
    #[cfg_attr(not(has_io_uring), allow(dead_code))]
    pub(crate) rechecking: bool,
    /// The task the future last registered, whose registration and event it
    /// may clear.
    pub(crate) task: Option<u32>,
    /// Makes the type `!Send`: a poll on another worker would index that
    /// worker's tables.
    _not_send: PhantomData<*const ()>,
}

/// The error a `writable` future on `conn_index` resolves with before it
/// looks at the socket, or `None` if it may wait. See
/// [`SendHalf::writable`].
fn writable_refusal(
    driver: &ActiveDriver,
    executor: &Executor,
    conn_index: u32,
    generation: u32,
) -> Option<io::Error> {
    let Some(conn) = driver
        .connections
        .get(conn_index)
        .filter(|c| c.generation == generation)
    else {
        // Released: the error recorded for this generation's reader, if any,
        // as a reader that polls after the release reads it.
        return Some(
            recorded_error(driver, executor, conn_index, generation)
                .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "stale connection")),
        );
    };
    let state = &driver.send_queues[conn_index as usize];
    if state.aborted {
        return Some(crate::handler::aborted_error());
    }
    // A connection reading its socket after a failed send (`abort_draining`)
    // fails a gate with that send's error, as a closing one does.
    if state.close_submitted
        || !matches!(conn.lifecycle, crate::connection::Lifecycle::Open)
        || conn.abort_draining
    {
        return Some(
            recorded_error(driver, executor, conn_index, generation).unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "connection closing")
            }),
        );
    }
    if let Some(e) = state.write_shutdown_refusal(conn.write, generation) {
        return Some(e);
    }
    None
}

/// The error the connection recorded for its reader, copied and left in
/// place: on io_uring the error a hangup peek took from the socket, on both
/// backends the failed send's error while the connection reads its socket
/// after the send failed (`Driver::abort_drains`), and on both backends the receive
/// error `fail_recv` stored for this generation, which outlives the slot's
/// release (`Executor::recv_errors`).
fn recorded_error(
    driver: &ActiveDriver,
    executor: &Executor,
    conn_index: u32,
    generation: u32,
) -> Option<io::Error> {
    fn copy(e: &io::Error) -> io::Error {
        match e.raw_os_error() {
            Some(code) => io::Error::from_raw_os_error(code),
            None => io::Error::new(e.kind(), e.to_string()),
        }
    }
    if let Some(e) = driver.recorded_conn_error(conn_index, generation) {
        return Some(e);
    }
    match executor.recv_errors.get(conn_index as usize) {
        Some(Some((g, e))) if *g == generation => Some(copy(e)),
        _ => None,
    }
}

/// The error a `writable` future resolves with for `errno`, from a poll's
/// error, hangup or cancel: a refusal if the connection has one now, then
/// the error the connection recorded, then `errno`.
pub(crate) fn writable_error(
    driver: &ActiveDriver,
    executor: &Executor,
    conn_index: u32,
    generation: u32,
    errno: i32,
) -> io::Error {
    writable_refusal(driver, executor, conn_index, generation)
        .or_else(|| recorded_error(driver, executor, conn_index, generation))
        .unwrap_or_else(|| io::Error::from_raw_os_error(errno))
}

impl WritableFuture {
    /// Register `task` as the task to wake for this connection's socket.
    /// On io_uring `blocked` says whether it waits for queued and waiting
    /// sends rather than on the socket.
    pub(crate) fn register(&mut self, driver: &mut ActiveDriver, task: u32, blocked: bool) {
        driver.register_writable(self.conn_index, task, blocked);
        self.task = Some(task);
        self.waiting = true;
    }

    /// End the wait. The connection's registration and event are cleared
    /// only while they are still this future's task's, so that a second
    /// future on the connection keeps its own.
    pub(crate) fn stop_waiting(&mut self, driver: &mut ActiveDriver) {
        self.armed = false;
        self.rechecking = false;
        let task = self.task.take();
        if !std::mem::take(&mut self.waiting) {
            return;
        }
        if driver.connections.generation(self.conn_index) != self.generation {
            return;
        }
        driver.clear_writable(self.conn_index, task);
    }
}

/// The future of [`SendHalf::send_buffer_size`] and
/// [`SendHalf::set_max_pacing_rate`]: reads or writes the socket option
/// `req` names, resolving with the value read, or 0 for a write.
struct SockOptFuture {
    conn_index: u32,
    /// See `WithDataFuture` for the role of `generation`.
    generation: u32,
    req: SockOptReq,
    /// io_uring: the install is in flight, and the task is registered as the
    /// connection's `sockopt_task`. mio: the connection's `SockOpt` is in
    /// flight, and the task is registered in its `sock_opts` entry.
    submitted: bool,
    _not_send: PhantomData<*const ()>,
}

impl Future for SockOptFuture {
    type Output = io::Result<u64>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<u64>> {
        let this = self.get_mut();
        with_state(|driver, executor| {
            if let Some(e) = writable_refusal(driver, executor, this.conn_index, this.generation) {
                driver.sock_opt_refused(this.conn_index, this.generation, &mut this.submitted);
                return Poll::Ready(Err(e));
            }
            let task = CURRENT_TASK_ID.with(|c| c.get());
            driver.poll_sock_opt(
                this.conn_index,
                this.generation,
                this.req,
                &mut this.submitted,
                task,
                cx,
            )
        })
    }
}

impl Drop for SockOptFuture {
    fn drop(&mut self) {
        if self.submitted {
            let (conn_index, generation) = (self.conn_index, self.generation);
            let _ = try_with_state(|driver, _| {
                driver.sock_opt_dropped(conn_index, generation);
            });
        }
    }
}

impl Future for WritableFuture {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        with_state(|driver, executor| {
            if let Some(e) = writable_refusal(driver, executor, this.conn_index, this.generation) {
                this.stop_waiting(driver);
                return Poll::Ready(Err(e));
            }
            let task = CURRENT_TASK_ID.with(|c| c.get());
            driver.poll_writable(executor, this, task, cx)
        })
    }
}

impl Drop for WritableFuture {
    fn drop(&mut self) {
        if !self.waiting {
            return;
        }
        // Drop can run outside a poll, where the thread-local may be gone.
        let Some(mut non_null) = CURRENT_DRIVER.with(|c| c.get()) else {
            return;
        };
        let state = unsafe { non_null.as_mut() };
        let driver = unsafe { &mut *state.driver.as_mut() };
        self.stop_waiting(driver);
    }
}

// ── Admission ───────────────────────────────────────────────────────────

/// Where an [`Admission`] is in the admission handshake.
enum AdmissionState {
    /// Nothing has touched runtime state yet. Dropping here is inert, which
    /// is what makes construction lazy.
    Fresh,
    /// Enqueued on the worker's send-capacity FIFO, waiting for its turn.
    Waiting(SendId),
    /// Resolved: admitted and handed on as a [`SendCompletion`], or refused.
    /// Drop has nothing to undo.
    Done,
}

/// Future returned by [`SendHalf::send_admitted`]: waits in the worker's
/// send-capacity FIFO, as [`BackpressuredSend`] does, and resolves once the
/// send is admitted and queued on the connection, with a [`SendCompletion`]
/// that resolves when the send settles.
///
/// A send large enough to be admitted in pieces (see "Large messages" on
/// [`BackpressuredSend`]) resolves once its last piece is admitted and
/// queued. Its `SendCompletion` resolves when the last piece settles and
/// reports the whole length.
///
/// # Admission
///
/// As for [`BackpressuredSend`]: nothing happens until the first poll, the
/// message's worst-case pool cost is computed then, and the future is
/// admitted when it reaches the head of the FIFO and the pool covers that
/// cost, or earlier, ahead of an older waiter on another connection, when
/// the worker's [`SendAdmissionOrder`] lets it pass. The entry at the head
/// submits only when its task polls the future, so poll or drop it
/// promptly, and bound the wait: an unbounded waiter at the head holds back
/// every bounded send on the worker that the order does not let pass for as
/// long as it waits.
///
/// # Cancellation
///
/// Dropping while waiting removes the entry and hands the queue to the next
/// waiter. Dropping a send admitted in pieces after its first piece and
/// before its last shuts the connection's write half, and later sends fail
/// with a `BrokenPipe` that names the bytes queued, as for
/// [`BackpressuredSend`]. Once it has resolved, the send is queued and its
/// bytes go out in order with the connection's other sends; dropping the
/// [`SendCompletion`] only discards the result.
///
/// # Errors
///
/// The refusals of [`BackpressuredSend`] that come before submission:
/// `InvalidInput` for a message that can never be admitted, `BrokenPipe`
/// for a write half that is shut down, `ConnectionAborted` for a connection
/// that was aborted ([`SendHalf::abort`]) or released while waiting,
/// `NotConnected` for a send first polled after [`SendHalf::close`], or after
/// the connection's `on_accept` task returned, and before the connection is
/// released, for one waiting when `close` is called
/// or when the connection's `on_accept` task panics, for a TLS connection whose
/// close_notify is queued and, on io_uring, for any connection whose close
/// was committed before or while it waited, and anything the submission
/// itself reports. Errors after submission come from the [`SendCompletion`].
///
/// `!Send`: its connection index and its place in the admission FIFO belong
/// to its worker, and a poll on another worker would use that worker's.
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ringline::Admission<'static>>();
/// ```
#[must_use = "an admission future does nothing until polled"]
pub struct Admission<'a> {
    conn_index: u32,
    /// See `WithDataFuture` for the role of `generation`.
    generation: u32,
    data: &'a [u8],
    state: AdmissionState,
    /// The slots the send is admitted against, set at the first poll.
    needed: usize,
    /// `monotonic_ns` when the first poll was told to wait, or 0 if it was
    /// not (`metrics::send_admission`). Per piece for a split send.
    waited_since: u64,
    /// The length of each piece of a split send (the last takes what is
    /// left), or 0 for a send admitted whole (`bounded_send_piece_len`).
    piece_len: usize,
    /// The offset in `data` of the piece waiting now: the bytes of the
    /// pieces already admitted and queued. 0 for a send admitted whole.
    offset: usize,
    /// Makes the type `!Send`: a poll on another worker would index that
    /// worker's tables.
    _not_send: PhantomData<*const ()>,
}

impl Admission<'_> {
    /// The bytes admitted next: the whole message, or the waiting piece.
    fn piece(&self) -> &[u8] {
        if self.piece_len == 0 {
            self.data
        } else {
            let end = self.data.len().min(self.offset + self.piece_len);
            &self.data[self.offset..end]
        }
    }

    /// Whether pieces of this split send are queued and more remain: a send
    /// on the connection now would land between pieces.
    fn between_pieces(&self) -> bool {
        self.offset != 0
    }

    /// Resolve and mark done in one step, so no error path forgets the
    /// transition and leaves `Drop` trying to cancel an id that never was.
    fn finish(&mut self, result: io::Result<SendCompletion>) -> Poll<io::Result<SendCompletion>> {
        self.state = AdmissionState::Done;
        Poll::Ready(result)
    }

    /// Give up on `id` with `ConnectionAborted`, taking it off the queue on
    /// the way out. Used when the connection slot has been recycled and no
    /// result was parked: without the `cancel` the entry would stay in the
    /// table, and if it were the head it would stall every bounded send on
    /// the worker.
    fn abandon(&mut self, executor: &mut Executor, id: SendId) -> Poll<io::Result<SendCompletion>> {
        executor.cancel_send(id);
        self.finish(Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "connection closed",
        )))
    }
}

/// `driver.make_ctx()` for a non-waiting send on `conn_index`, marked when a
/// bounded send or sealed TLS output waits on the connection
/// (`DriverCtx::ticket_waiting`). Sealed output is read from the driver, so
/// output held since the last `Driver::sync_sealed` counts.
pub(crate) fn send_ctx<'d>(
    driver: &'d mut ActiveDriver,
    executor: &Executor,
    conn_index: u32,
) -> crate::handler::DriverCtx<'d> {
    let waiting = executor.send_waiting_on(conn_index) || driver.sealed_output_waiting(conn_index);
    let mut ctx = driver.make_ctx();
    ctx.core.ticket_waiting = waiting;
    ctx
}

/// The refusal of a non-bounded send the application starts on `conn`
/// after the connection's task returned (`ConnSendState::task_returned`):
/// [`ConnSendState::start_refusal`](crate::handler::ConnSendState::start_refusal)'s
/// error then, and `None` otherwise or for a handle whose slot holds
/// another connection, which the driver refuses as stale. The public send
/// entry points that do not wait for capacity call it before they reach
/// the driver; `Admission` and `BatchAdmission` call `start_refusal` on
/// their first poll.
pub(crate) fn task_returned_refusal(driver: &ActiveDriver, conn: ConnId) -> Option<io::Error> {
    let state = &driver.send_queues[conn.index as usize];
    if state.task_returned && driver.connections.generation(conn.index) == conn.generation {
        state.start_refusal()
    } else {
        None
    }
}

impl Future for Admission<'_> {
    type Output = io::Result<SendCompletion>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<SendCompletion>> {
        let this = self.get_mut();
        with_state(|driver, executor| {
            let task_id = CURRENT_TASK_ID.with(|c| c.get());

            match this.state {
                AdmissionState::Done => panic!("Admission polled after completion"),

                AdmissionState::Fresh => {
                    // Slot-reuse safety, as every other connection future
                    // does: a recycled index is a different connection.
                    //
                    // This check belongs *only* here. Once an id exists it
                    // identifies the operation on its own — an id's slot
                    // generation changes when the slot is freed, so it stops
                    // matching once its operation is freed — and the queue is the
                    // authority on its outcome.
                    if driver.connections.generation(this.conn_index) != this.generation {
                        return this.finish(Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "connection closed",
                        )));
                    }
                    // After `abort`, once the Close is committed, or once
                    // the application closed the connection or its task
                    // returned, the refusal every send started now gets;
                    // ahead of the write-half and close_notify checks, which
                    // an abort can leave set. Checked on the first poll
                    // only: a send already waiting keeps its place after
                    // the task's return (`ConnSendState::task_returned`).
                    if let Some(e) = driver.send_queues[this.conn_index as usize].start_refusal() {
                        return this.finish(Err(e));
                    }
                    // Waiting for capacity in order to write to a half-closed
                    // socket is never useful, and a doomed entry at the head
                    // of a shared FIFO delays every other connection on this
                    // worker. Every send entry point refuses here, or at its
                    // `DriverCtx` check (`write_shutdown_refusal`).
                    if let Some(e) = driver.connections.get(this.conn_index).and_then(|c| {
                        driver.send_queues[this.conn_index as usize]
                            .write_shutdown_refusal(c.write, this.generation)
                    }) {
                        return this.finish(Err(e));
                    }
                    // Likewise a TLS connection whose close_notify is queued:
                    // the send would be refused once it won capacity.
                    if driver.close_notify_queued(this.conn_index) {
                        return this.finish(Err(crate::handler::close_notify_sent_error()));
                    }
                    // A send whose cost is a large share of the pool is
                    // admitted in pieces (RINGLINE-72); its completion
                    // reports the whole length as a `u32`.
                    let planned = {
                        let ctx = driver.make_ctx();
                        crate::handler::bounded_send_piece_len(
                            ctx.core.send_copy_pool,
                            ctx.core.tls_table,
                            this.conn_index,
                            this.data.len(),
                        )
                        .and_then(|piece| {
                            if piece.is_some() {
                                crate::handler::send_len(this.data.len())?;
                            }
                            Ok(piece)
                        })
                    };
                    match planned {
                        Ok(piece) => this.piece_len = piece.unwrap_or(0),
                        Err(e) => return this.finish(Err(e)),
                    }
                    let needed = {
                        let ctx = driver.make_ctx();
                        crate::handler::bounded_send_slots(
                            ctx.core.send_copy_pool,
                            ctx.core.tls_table,
                            this.conn_index,
                            this.piece().len(),
                        )
                    };
                    let needed = match needed {
                        Ok(n) => n,
                        // Permanent: no amount of waiting grows the pool.
                        Err(e) => return this.finish(Err(e)),
                    };
                    let id = executor.enqueue_send_capacity(
                        this.conn_index,
                        this.generation,
                        needed,
                        task_id,
                    );
                    this.needed = needed;
                    this.state = AdmissionState::Waiting(id);
                    // Fall through: the pool is usually free, and costing the
                    // common case a wake-up round-trip would be a poor
                    // default for the API reached for under load. Under
                    // `Budget`, this is also where a new waiter that can pass
                    // is admitted without a wake.
                    this.poll_waiting(driver, executor, id, true, cx)
                }

                AdmissionState::Waiting(id) => {
                    // Before anything else: a future can be polled from a
                    // different task than the one that enqueued it (moved
                    // into a `join!`, handed to a spawned task). The queue
                    // wakes owners by task id, and a stale owner on the head
                    // stalls the whole FIFO, not just this send.
                    executor.set_send_owner(id, task_id);
                    // Teardown and `shutdown_write` take waiting entries out of
                    // the FIFO with a result, so consult the queue before
                    // asking for a turn. A waiting entry is never submitted,
                    // so its result is an error.
                    if let Some(result) = executor.take_send_result(id) {
                        if this.between_pieces() {
                            end_split_truncated(driver, executor, this.conn_index, this.generation);
                        }
                        let result = result.map(|n| {
                            SendCompletion::ready(this.conn_index, this.generation, Ok(n))
                        });
                        return this.finish(result);
                    }
                    if driver.connections.generation(this.conn_index) != this.generation {
                        return this.abandon(executor, id);
                    }
                    this.poll_waiting(driver, executor, id, false, cx)
                }
            }
        })
    }
}

impl Admission<'_> {
    /// The waiting half of `poll`, shared by the first poll (`first_poll`)
    /// and later ones.
    ///
    /// Under `Strict` the queue's [`turn`](Executor::send_capacity_turn)
    /// decides. Under `Budget` [`admit`](Executor::send_capacity_admit)
    /// decides, and a send it lets pass the head is submitted with the pool
    /// marking what it takes (`SendCopyPool::begin_passing`), so B counts
    /// those slots until they return.
    ///
    /// A split send loops here: each piece admitted is queued, the next
    /// piece's ticket is enqueued in the same poll
    /// (`Executor::enqueue_next_send_piece`), and the loop asks for its turn
    /// at once, as a first poll does.
    fn poll_waiting(
        &mut self,
        driver: &mut ActiveDriver,
        executor: &mut Executor,
        mut id: SendId,
        mut first_poll: bool,
        cx: &Context<'_>,
    ) -> Poll<io::Result<SendCompletion>> {
        loop {
            let Some(passing) = admission_decision(driver, executor, id, first_poll) else {
                if first_poll {
                    self.waited_since = crate::recv::arrival::monotonic_ns().max(1);
                }
                return pending(cx);
            };
            let token = ConnId::new(self.conn_index, self.generation);
            let piece_end = self.offset + self.piece().len();
            let last = piece_end == self.data.len();
            let submit = {
                let mut ctx = driver.make_ctx();
                if passing.is_some() {
                    ctx.core.send_copy_pool.begin_passing();
                }
                let submit = ctx.send_bounded(token, self.piece(), id);
                if passing.is_some() {
                    ctx.core.send_copy_pool.end_passing();
                }
                submit
            };
            if let Err(e) = submit {
                // Nothing was queued and no completion is coming, so the id
                // has to leave the queue or it holds the head forever.
                executor.cancel_send(id);
                if self.between_pieces() {
                    end_split_truncated(driver, executor, self.conn_index, self.generation);
                }
                return self.finish(Err(e));
            }
            // Promotes this id to `InFlight` and wakes the new head.
            self.count_admitted();
            let passed_head = match passing {
                None => {
                    executor.mark_send_submitted(id);
                    false
                }
                Some(slots) => {
                    executor.mark_send_passed(id, slots);
                    true
                }
            };
            if last {
                // From here the `SendCompletion` owns the id, and its `Drop`
                // cancels it.
                let mut sent = SendCompletion::pending(self.conn_index, self.generation, id);
                sent.passed_head = passed_head;
                if self.piece_len != 0 {
                    // The last piece: the message is queued whole. Sends on
                    // the connection settle in order, and a failed one ends
                    // its write, so this piece's result is the message's.
                    driver.send_queues[self.conn_index as usize].split_open = None;
                    sent.reported_len = self.data.len() as u32;
                }
                return self.finish(Ok(sent));
            }
            // More pieces: this piece's completion is not awaited. Abandoning
            // the id here, through `executor`, does what dropping a
            // `SendCompletion` would (its completion frees the entry) without
            // the second `&mut Executor` that `SendCompletion::drop` takes
            // from `CURRENT_DRIVER`. No send may land on the connection
            // before the next piece.
            executor.cancel_send(id);
            driver.send_queues[self.conn_index as usize].split_open =
                Some(crate::handler::SplitProgress {
                    generation: self.generation,
                    queued: piece_end as u32,
                    total: self.data.len() as u32,
                });
            self.offset = piece_end;
            self.waited_since = 0;
            let needed = {
                let ctx = driver.make_ctx();
                crate::handler::bounded_send_slots(
                    ctx.core.send_copy_pool,
                    ctx.core.tls_table,
                    self.conn_index,
                    self.piece().len(),
                )
            };
            let needed = match needed {
                Ok(n) => n,
                Err(e) => {
                    end_split_truncated(driver, executor, self.conn_index, self.generation);
                    return self.finish(Err(e));
                }
            };
            let task_id = CURRENT_TASK_ID.with(|c| c.get());
            id =
                executor.enqueue_next_send_piece(self.conn_index, self.generation, needed, task_id);
            self.needed = needed;
            self.state = AdmissionState::Waiting(id);
            first_poll = true;
        }
    }
}

/// End a split send that stops between pieces (dropped, refused or failed
/// after a piece was queued). The peer has a prefix of the message, and a
/// later send would follow it, so the write half is shut as
/// [`SendHalf::shutdown_write`] does: a FIN follows the queued pieces, and a
/// bounded send waiting on the connection fails with `BrokenPipe`. When the
/// split send was still open (no `shutdown_write`, `abort` or close took it
/// first), its progress is recorded and every later send fails with a
/// `BrokenPipe` whose message names it (`ConnSendState::split_truncated`);
/// otherwise later sends get that path's own refusal. Nothing for a
/// connection whose slot was reused.
fn end_split_truncated(
    driver: &mut ActiveDriver,
    executor: &mut Executor,
    conn_index: u32,
    generation: u32,
) {
    if driver.connections.generation(conn_index) != generation {
        return;
    }
    let state = &mut driver.send_queues[conn_index as usize];
    state.truncate_split_open(generation);
    let msg = match state.split_truncated {
        Some(s) if s.generation == generation => {
            crate::handler::split_truncated_error(s).to_string()
        }
        _ => "a split send on this connection stopped between pieces".to_string(),
    };
    let mut ctx = driver.make_ctx();
    ctx.shutdown_write(ConnId::new(conn_index, generation));
    executor.fail_waiting_bounded_sends(conn_index, generation, io::ErrorKind::BrokenPipe, &msg);
}

impl Admission<'_> {
    /// Count an admission in `metrics::send_admission`, with its wait if the
    /// first poll waited.
    fn count_admitted(&self) {
        use crate::metrics::{SEND_ADMISSION, send_admission as m};
        SEND_ADMISSION.increment(m::ADMITTED);
        if self.waited_since != 0 {
            let waited = crate::recv::arrival::monotonic_ns().saturating_sub(self.waited_since);
            SEND_ADMISSION.increment(m::WAITED);
            SEND_ADMISSION.add(m::WAIT_NS, waited);
            SEND_ADMISSION.add(m::WAITED_SLOTS, self.needed as u64);
        }
    }
}

/// Whether waiting entry `id` is admitted now: `None` to keep waiting,
/// `Some(None)` when it is admitted at the head, `Some(Some(slots))` when the
/// worker's order lets it pass the head with `slots`.
///
/// Under `Strict` the queue's [`turn`](Executor::send_capacity_turn)
/// decides, and under `Budget` [`admit`](Executor::send_capacity_admit) does.
/// The caller submits a passing send between `SendCopyPool::begin_passing`
/// and `end_passing`, then marks it with `Executor::mark_send_passed`.
///
/// On io_uring the queue's sealed tickets are brought up to date first
/// (`Driver::sync_sealed`), so a send is never encrypted ahead of TLS
/// output held since the last sync.
fn admission_decision(
    driver: &mut ActiveDriver,
    executor: &mut Executor,
    id: SendId,
    first_poll: bool,
) -> Option<Option<usize>> {
    driver.sync_sealed_output(executor);
    let driver = &*driver;
    let decision = if executor.send_admission_order() == SendAdmissionOrder::Strict {
        let free = driver.send_copy_pool.free_count();
        executor.send_capacity_turn(id, free).then_some(None)
    } else {
        let pool = PoolView::of(&driver.send_copy_pool);
        match executor.send_capacity_admit(id, pool, first_poll, |conn| driver.send_idle(conn)) {
            Admit::Wait => None,
            Admit::Head => Some(None),
            Admit::Pass { slots } => Some(Some(slots)),
        }
    };
    if first_poll && decision.is_none() {
        executor.count_send_waited();
    }
    decision
}

impl Drop for Admission<'_> {
    fn drop(&mut self) {
        let AdmissionState::Waiting(id) = self.state else {
            // Never polled, or already resolved: nothing was left behind.
            return;
        };
        // Drop runs outside a poll, so the thread-local may be gone (worker
        // teardown). Same guard as `SendCompletion::drop`.
        let Some(mut non_null) = CURRENT_DRIVER.with(|c| c.get()) else {
            return;
        };
        let state = unsafe { non_null.as_mut() };
        let executor = unsafe { &mut *state.executor.as_mut() };
        // Removed, and the next waiter takes the head.
        executor.cancel_send(id);
        if self.between_pieces() {
            let driver = unsafe { &mut *state.driver.as_mut() };
            end_split_truncated(driver, executor, self.conn_index, self.generation);
        }
    }
}

// ── BatchAdmission ───────────────────────────────────────────────────

/// The refusal of a waiting batch ([`AsyncSendBuilder::submit_batch_admitted`]),
/// with every part of the batch.
///
/// `From<BatchRefused> for io::Error` returns [`error`](Self::error) and drops
/// the parts, for a caller that does not want them back.
#[non_exhaustive]
pub struct BatchRefused<'a> {
    /// Why the batch was refused.
    pub error: io::Error,
    /// Every part of the batch, in the order given, guards included.
    pub parts: Vec<crate::handler::SendPart<'a>>,
}

impl fmt::Debug for BatchRefused<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchRefused")
            .field("error", &self.error)
            .field("parts", &self.parts.len())
            .finish()
    }
}

impl fmt::Display for BatchRefused<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "send batch refused: {}", self.error)
    }
}

impl std::error::Error for BatchRefused<'_> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl From<BatchRefused<'_>> for io::Error {
    fn from(refused: BatchRefused<'_>) -> Self {
        refused.error
    }
}

/// What a [`BatchAdmission`] resolves to: the number of parts submitted
/// (always all of them) and the batch's [`SendCompletion`], or its refusal
/// with every part.
pub type BatchAdmitted<'a> = Result<(usize, SendCompletion), BatchRefused<'a>>;

/// Future returned by [`AsyncSendBuilder::submit_batch_admitted`]: a batch
/// of [`SendPart`](crate::SendPart)s that waits in the worker's admission
/// FIFO for its own send-pool cost, as [`Admission`] waits for a copied
/// send's, and submits once admitted.
///
/// # Pool cost
///
/// - On io_uring, a plaintext batch with copy parts waits for one slot,
///   since its copy parts may not exceed one slot together. A batch of
///   guards alone joins no FIFO and is submitted on its first poll, except
///   while a split send on the connection is between pieces (see
///   [`BackpressuredSend`]): then it waits in the FIFO behind the rest of
///   the pieces, for no slot, or for one slot if it counts below the
///   connection's guard threshold (`send_zc_threshold`, or every size once
///   the kernel reported copying one of the connection's zero-copy sends)
///   and fits one slot, since it is then gathered into that slot once
///   admitted.
/// - On io_uring, a TLS batch is copied and encrypted, and waits for the
///   ciphertext bound of its total length, as `send_admitted` does.
/// - On mio the batch is copied, and waits for its total length, as
///   `send_admitted` does.
///
/// The send-slab entry a zero-copy batch needs is not part of admission:
/// the batch takes it once admitted. A full slab refuses the batch, and so
/// does a connection that holds
/// [`zero_copy_hold_cap`](crate::ConfigBuilder::zero_copy_hold_cap) entries
/// while the slab is over half used.
/// Releasing a slab entry wakes nothing, and `writable` waits for socket
/// room, not for a slab entry: after a slab refusal, a caller copies the
/// parts' bytes or aborts.
///
/// # Refusals
///
/// Every refusal returns all the parts in [`BatchRefused::parts`]: each check
/// reads the parts before any is consumed.
///
/// - On either backend, an empty batch (`InvalidInput`), and the refusals of
///   [`Admission`]: `InvalidInput` for a batch that can never fit the pool,
///   `BrokenPipe`, `ConnectionAborted` and `NotConnected`.
/// - On a plaintext io_uring connection also, with `InvalidInput`: more than
///   32 parts or 8 guards, more than `u32::MAX` bytes, copy parts over one
///   slot, and a guard outside its registered region, checked whatever the
///   batch's size. Once the batch is admitted, a full send slab is refused
///   with `WouldBlock` ("send slab exhausted"), and so is a connection at
///   `zero_copy_hold_cap` while the slab is over half used.
///
/// Pool exhaustion is not a refusal: the batch waits.
///
/// # Ordering
///
/// On a plaintext io_uring connection a batch of guards alone joins no FIFO,
/// so it can be sent before an earlier waiting send on the same connection.
/// A split send between pieces is the exception: the batch waits behind its
/// remaining pieces, so its bytes follow the whole message, on both backends.
/// If it counts below the connection's guard threshold (`send_zc_threshold`,
/// or every size once the kernel reported copying one of the connection's
/// zero-copy sends) and fits one slot, it is copied into a free pool slot
/// when there is one, and otherwise sent zero-copy; one that waited behind a
/// split send's pieces waited for that slot.
///
/// # Cancellation
///
/// Dropping the future while it waits removes its entry from the FIFO and
/// drops the parts. Bound the wait (an unbounded waiter at the head holds back
/// every bounded send the order does not let pass). To keep the parts when
/// the wait expires, poll the future through a reference and take them back
/// with [`into_parts`](Self::into_parts):
///
/// ```no_run
/// # async fn example(tx: &mut ringline::SendHalf, parts: Vec<ringline::SendPart<'_>>) {
/// use std::time::Duration;
/// let mut batch = tx.send_parts().submit_batch_admitted(parts);
/// match ringline::timeout(Duration::from_millis(100), &mut batch).await {
///     Ok(Ok((_n, sent))) => drop(sent),
///     Ok(Err(refused)) => drop(refused.parts),
///     Err(_elapsed) => {
///         let parts = batch.into_parts();
///         // Copy the parts' bytes, or abort the connection.
///         # drop(parts);
///     }
/// }
/// # }
/// ```
///
/// `!Send`, as [`Admission`] is.
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ringline::BatchAdmission<'static>>();
/// ```
#[must_use = "a batch admission future does nothing until polled"]
pub struct BatchAdmission<'a> {
    conn_index: u32,
    /// See `WithDataFuture` for the role of `generation`.
    generation: u32,
    parts: Vec<crate::handler::SendPart<'a>>,
    state: AdmissionState,
    /// Makes the type `!Send`: a poll on another worker would index that
    /// worker's tables.
    _not_send: PhantomData<*const ()>,
}

impl<'a> BatchAdmission<'a> {
    /// The batch's parts, taking its entry out of the FIFO if it is waiting.
    /// Empty once the future has resolved: the result carried the parts or
    /// the batch was submitted.
    pub fn into_parts(mut self) -> Vec<crate::handler::SendPart<'a>> {
        // `Drop` removes a waiting entry.
        std::mem::take(&mut self.parts)
    }

    pub(crate) fn new(token: ConnId, parts: Vec<crate::handler::SendPart<'a>>) -> Self {
        BatchAdmission {
            conn_index: token.index,
            generation: token.generation,
            parts,
            state: AdmissionState::Fresh,
            _not_send: PhantomData,
        }
    }

    /// Resolve with `error` and every part.
    fn refuse(&mut self, error: io::Error) -> Poll<BatchAdmitted<'a>> {
        self.state = AdmissionState::Done;
        Poll::Ready(Err(BatchRefused {
            error,
            parts: std::mem::take(&mut self.parts),
        }))
    }

    /// Submit the batch under `id`. `fifo` is false for an id from
    /// `register_send` (a batch that joined no FIFO), true for one from
    /// `enqueue_send_capacity`; `passing` is the admission decision's slots
    /// for a batch that passed the head.
    fn submit(
        &mut self,
        driver: &mut ActiveDriver,
        executor: &mut Executor,
        id: SendId,
        fifo: bool,
        passing: Option<usize>,
    ) -> Poll<BatchAdmitted<'a>> {
        let token = ConnId::new(self.conn_index, self.generation);
        let submitted = {
            let mut ctx = driver.make_ctx();
            if passing.is_some() {
                // The submit runs the guards' code (`SendGuard::as_bytes`
                // and `region`). A panic there must not leave the pool
                // marking every later allocation as passing, so marking ends
                // before the panic continues.
                ctx.core.send_copy_pool.begin_passing();
                let submitted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    submit_batch_parts(&mut ctx, token, &mut self.parts, id)
                }));
                ctx.core.send_copy_pool.end_passing();
                submitted.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            } else {
                submit_batch_parts(&mut ctx, token, &mut self.parts, id)
            }
        };
        match submitted {
            Ok(n) => {
                let mut sent = SendCompletion::pending(self.conn_index, self.generation, id);
                if fifo {
                    match passing {
                        None => executor.mark_send_submitted(id),
                        Some(slots) => {
                            executor.mark_send_passed(id, slots);
                            sent.passed_head = true;
                        }
                    }
                }
                self.state = AdmissionState::Done;
                Poll::Ready(Ok((n, sent)))
            }
            Err(e) => {
                // Nothing was queued and no completion is coming.
                if fifo {
                    executor.cancel_send(id);
                } else {
                    executor.withdraw_send(id);
                }
                self.refuse(e)
            }
        }
    }
}

/// The send-pool slots a batch takes, or why it is refused before it waits.
/// Reads the parts and consumes none. A batch that is not
/// [`batch_zero_copy`](crate::driver_ops::DriverOps::batch_zero_copy) is
/// gathered and sent as a bounded send, and needs its bounded-send cost.
fn batch_slots(
    driver: &mut ActiveDriver,
    conn_index: u32,
    parts: &[crate::handler::SendPart<'_>],
    total: usize,
) -> io::Result<crate::driver_ops::BatchSlots> {
    let ctx = driver.make_ctx();
    if ctx.batch_zero_copy(conn_index) {
        return ctx.batch_zero_copy_slots(conn_index, parts);
    }
    crate::handler::bounded_send_slots(
        ctx.core.send_copy_pool,
        ctx.core.tls_table,
        conn_index,
        total,
    )
    .map(crate::driver_ops::BatchSlots::required)
}

/// Submit an admitted batch's `parts` under `id`, and return how many were
/// submitted. On `Err`, `parts` holds every part: each check runs before a
/// part is consumed.
///
/// A plaintext io_uring batch goes through `SendBuilder`
/// (`DriverOps::submit_batch_zero_copy`). Any other batch is gathered into one
/// buffer, borrowing the guards, and sent with `send_bounded`; the parts are
/// dropped once it is queued.
fn submit_batch_parts(
    ctx: &mut crate::handler::DriverCtx<'_>,
    token: ConnId,
    parts: &mut Vec<crate::handler::SendPart<'_>>,
    id: SendId,
) -> io::Result<usize> {
    use crate::handler::SendPart;
    if ctx.batch_zero_copy(token.index) {
        return ctx.submit_batch_zero_copy(token, parts, id);
    }
    let mut buf = Vec::with_capacity(total_part_len(parts));
    for part in parts.iter() {
        match part {
            SendPart::Copy(data) => buf.extend_from_slice(data),
            SendPart::Guard(guard) => buf.extend_from_slice(guard.as_bytes()),
        }
    }
    ctx.send_bounded(token, &buf, id)?;
    let n = parts.len();
    parts.clear();
    Ok(n)
}

impl<'a> Future for BatchAdmission<'a> {
    type Output = BatchAdmitted<'a>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<BatchAdmitted<'a>> {
        let this = self.get_mut();
        with_state(|driver, executor| {
            let task_id = CURRENT_TASK_ID.with(|c| c.get());
            match this.state {
                AdmissionState::Done => panic!("BatchAdmission polled after completion"),

                AdmissionState::Fresh => {
                    // The checks `Admission` makes on its first poll, in the
                    // same order.
                    if driver.connections.generation(this.conn_index) != this.generation {
                        return this.refuse(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "connection closed",
                        ));
                    }
                    if let Some(e) = driver.send_queues[this.conn_index as usize].start_refusal() {
                        return this.refuse(e);
                    }
                    if let Some(e) = driver.connections.get(this.conn_index).and_then(|c| {
                        driver.send_queues[this.conn_index as usize]
                            .write_shutdown_refusal(c.write, this.generation)
                    }) {
                        return this.refuse(e);
                    }
                    if driver.close_notify_queued(this.conn_index) {
                        return this.refuse(crate::handler::close_notify_sent_error());
                    }
                    let total = total_part_len(&this.parts);
                    if total == 0 {
                        return this.refuse(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "empty send batch",
                        ));
                    }
                    let slots = match batch_slots(driver, this.conn_index, &this.parts, total) {
                        Ok(n) => n,
                        Err(e) => return this.refuse(e),
                    };
                    // Guards alone need no pool slot: submit now, as
                    // `submit_batch` does (a short batch is gathered into a
                    // slot if one is free, and goes out zero-copy if not),
                    // unless a split send on the connection is between
                    // pieces. Then the batch waits in the FIFO behind the
                    // rest of the pieces (`enqueue_next_send_piece`), as a
                    // batch that needs slots does, and is charged the slot a
                    // gather takes: admitted with a slot free, it is
                    // gathered, and a charge of 0 would let a send that
                    // passes the head hold a slot `Budget` did not count.
                    if slots.required == 0
                        && !driver.send_queues[this.conn_index as usize]
                            .split_open_on(this.generation)
                    {
                        let id = executor.register_send(this.conn_index);
                        let unwinding = WithdrawUnlessDisarmed(Some(id));
                        let done = this.submit(driver, executor, id, false, None);
                        unwinding.disarm();
                        return done;
                    }
                    let id = executor.enqueue_send_capacity(
                        this.conn_index,
                        this.generation,
                        slots.taken(),
                        task_id,
                    );
                    this.state = AdmissionState::Waiting(id);
                    this.poll_waiting(driver, executor, id, true, cx)
                }

                AdmissionState::Waiting(id) => {
                    executor.set_send_owner(id, task_id);
                    // Teardown and `shutdown_write` take waiting entries out
                    // of the FIFO with an error result.
                    if let Some(result) = executor.take_send_result(id) {
                        let e = match result {
                            Err(e) => e,
                            Ok(_) => io::Error::other("a waiting batch settled without a send"),
                        };
                        return this.refuse(e);
                    }
                    if driver.connections.generation(this.conn_index) != this.generation {
                        executor.cancel_send(id);
                        return this.refuse(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "connection closed",
                        ));
                    }
                    this.poll_waiting(driver, executor, id, false, cx)
                }
            }
        })
    }
}

impl<'a> BatchAdmission<'a> {
    /// The waiting half of `poll`, as `Admission::poll_waiting`.
    fn poll_waiting(
        &mut self,
        driver: &mut ActiveDriver,
        executor: &mut Executor,
        id: SendId,
        first_poll: bool,
        cx: &Context<'_>,
    ) -> Poll<BatchAdmitted<'a>> {
        let Some(passing) = admission_decision(driver, executor, id, first_poll) else {
            return pending(cx);
        };
        self.submit(driver, executor, id, true, passing)
    }
}

impl Drop for BatchAdmission<'_> {
    fn drop(&mut self) {
        let AdmissionState::Waiting(id) = self.state else {
            return;
        };
        let Some(mut non_null) = CURRENT_DRIVER.with(|c| c.get()) else {
            return;
        };
        let state = unsafe { non_null.as_mut() };
        let executor = unsafe { &mut *state.executor.as_mut() };
        executor.cancel_send(id);
    }
}

// ── BackpressuredSend ────────────────────────────────────────────────

/// Where a [`BackpressuredSend`] is: waiting for admission, then for the
/// send to settle.
enum BackpressuredState<'a> {
    /// Waiting in the FIFO, or not yet polled.
    Admitting(Admission<'a>),
    /// Admitted and queued; waiting for the backend to settle it.
    Settling(SendCompletion),
    /// Resolved. Drop has nothing to undo.
    Done,
}

/// Future returned by [`SendHalf::send_backpressured`]: a send that **waits**
/// for send-pool capacity instead of failing when the pool is full.
///
/// # How it differs from [`SendHalf::send`]
///
/// `send` submits immediately and returns `Err` if the copy pool is
/// exhausted. This parks instead, in a per-worker FIFO, and submits when its
/// turn comes. Use it when the peer, not the pool, should set the pace —
/// a proxy forwarding a fast source to a slow sink, say. Use `send` when a
/// full pool means you would rather shed the message than wait.
///
/// # Admission
///
/// Nothing happens until the first poll: building the future touches no
/// runtime state, so dropping one you never awaited is a no-op. On the first
/// poll the message's worst-case pool cost is computed and the future joins
/// the FIFO; it is released when it reaches the head and the pool can cover
/// that cost, or earlier when the worker's [`SendAdmissionOrder`] lets it
/// pass (below). Under [`SendAdmissionOrder::Strict`] admission is
/// first-come-first-served per worker, so a large message cannot be starved
/// by a stream of small ones. Under [`SendAdmissionOrder::Budget`], the
/// default, a waiter that fits can also be admitted ahead of an older waiter
/// on another connection that does not fit. A waiter passes only while the
/// slots held by sends that passed a head, with its own, are at most
/// min(`slots`, P - H), where P is the pool's slot count and H the slots the
/// FIFO's head needs, so those sends never hold more than `slots`. When
/// `slots` is at most P - H, the head is admitted once the sends that did not
/// pass hold at most P - H - `slots`; while they hold more, a stream of
/// passing sends can keep it waiting past the point at which `Strict` would
/// admit it. Sends on one connection are admitted in order either way.
///
/// The entry at the head submits only when its task polls the future, so a
/// head entry whose task is woken but does not poll holds every bounded send
/// on the worker behind it. Poll or drop the future promptly; dropping it
/// hands the head to the next waiter.
///
/// On a TLS connection the cost is the ciphertext bound, which is larger
/// than `data.len()`.
///
/// # Large messages
///
/// A message whose cost is more than the pool's slots, or more than both a
/// quarter of them and 32 slots, is admitted in pieces: each piece costs at
/// most a sixteenth of the pool's slots, and at least one slot, waits in the FIFO as a send of its
/// own, and is queued on the connection once admitted. The next piece then
/// takes a place at the back of the FIFO, so other connections' sends
/// waiting ahead of it are admitted between two pieces of a large message,
/// and a large message waits for one piece's cost at a time rather
/// than for its whole cost. A message larger than the whole pool is sent
/// this way. The future resolves when the last piece settles. The
/// `ringline/send_admission` counters count each piece as an admission.
///
/// A message's bytes are never interleaved with another send on the
/// connection. While a message is between pieces, a second bounded send on
/// the connection ([`send_backpressured`](SendHalf::send_backpressured),
/// [`send_admitted`](SendHalf::send_admitted),
/// [`submit_batch_admitted`](AsyncSendBuilder::submit_batch_admitted)) waits
/// behind the rest of its pieces, and a non-waiting send
/// ([`send`](SendHalf::send), [`send_parts`](SendHalf::send_parts),
/// `forward_recv_buf`, [`ConnStream`](crate::ConnStream) writes, and
/// `forward_to_conn` into the connection) is refused with
/// [`io::ErrorKind::Other`] and the message of the refusal behind a waiting
/// bounded send. That includes the guard-only and zero-copy sends that a
/// waiting bounded send does not refuse.
///
/// Measurements are in `docs/journal/2026-12-tls-16mib-admission.md` in the
/// repository.
///
/// It is [`SendHalf::send_admitted`] followed by awaiting the
/// [`SendCompletion`] the admission resolves to: use `send_admitted` to time
/// the wait for capacity apart from the wait for the peer.
///
/// # Cancellation
///
/// Dropping while waiting removes the entry and hands the queue to the next
/// waiter. Dropping after submission abandons the result: the write may or
/// may not have reached the wire, exactly as for any cancelled write. The
/// future never submits twice.
///
/// Dropping a message admitted in pieces after its first piece and before
/// its last leaves the pieces already queued to go out, so the peer receives
/// a prefix of the message. A later send would follow that prefix, so the
/// drop shuts the write half as [`SendHalf::shutdown_write`] does: a FIN
/// follows the queued pieces, and a bounded send waiting on the connection
/// and every later send fail with [`BrokenPipe`](io::ErrorKind::BrokenPipe)
/// (a later send fails with `NotConnected` after an explicit
/// [`SendHalf::close`] or the connection task's return).
/// A piece that is refused or fails ends the message the same way, and so
/// does a close made between pieces, by [`SendHalf::close`], by dropping the
/// connection's last half, or by the connection's task returning or
/// panicking: the queued pieces go out, and on TLS no close_notify follows them, so the peer sees
/// the message truncated.
///
/// The FIN is requested at the drop: at once when every queued piece has
/// been written to the socket, otherwise behind the last one. A
/// [`SendHalf::abort`] made after the drop, as a handler does when a timeout
/// drops the send, then resets the connection, but the FIN may already be
/// on the wire, so the peer can read the prefix and the end of the stream
/// before the reset arrives. A peer that must tell a truncated message from
/// a whole one needs the message's length.
///
/// The error of a send refused after a split send stopped this way names
/// it, on both backends: its message is `write half shut: a split send
/// stopped after N of M bytes`, where N is the bytes of the pieces queued and M the
/// message's length. Its kind is `BrokenPipe`, and its `raw_os_error()` is
/// `None`. Every send entry point returns it where it returns `EPIPE` after
/// [`SendHalf::shutdown_write`]. An explicit `shutdown_write` or
/// [`SendHalf::abort`] between pieces is not a cancellation: later sends
/// fail with the plain `EPIPE` or `ConnectionAborted`. After an explicit
/// [`SendHalf::close`] or the connection task's return, and on io_uring once
/// any close's `Close` is committed, a send is refused with `NotConnected`
/// as on any closing connection.
///
/// # Errors
///
/// - [`InvalidInput`](io::ErrorKind::InvalidInput) — the message can never
///   be admitted: on a TLS connection, a slot too small to hold one whole
///   record; a pool too small for one piece; or a message admitted in pieces
///   that is longer than `u32::MAX` bytes.
/// - [`BrokenPipe`](io::ErrorKind::BrokenPipe) — the write half is shut down,
///   or was shut down while this send was waiting. When a send admitted in
///   pieces stopped between pieces on this connection (see
///   "Cancellation"), the message is `write half shut: a split send
///   stopped after N of M bytes`.
/// - [`ConnectionAborted`](io::ErrorKind::ConnectionAborted) — the connection
///   was aborted ([`SendHalf::abort`]), or released while waiting or in flight.
/// - [`NotConnected`](io::ErrorKind::NotConnected) — `close()` was called,
///   or the connection's `on_accept` task returned, before this send's first
///   poll and the connection is not yet released;
///   or `close()` was called, or the connection's `on_accept` task panicked,
///   while this send waited for capacity; or the connection is TLS and its close_notify is already
///   queued (by `close()`, a handler return, or a fatal encrypt error). On
///   io_uring also: the connection's close was committed before or while this
///   send waited for capacity. A waiter in the admission FIFO is neither in flight nor in the per-connection send queue,
///   so it does not hold off `try_finalize_close`; if the close is finalized
///   while it waits, winning capacity finds the Close already submitted and
///   the send is refused rather than written. Which of this and
///   `ConnectionAborted` you see is a race between the capacity wake and
///   teardown — treat both as "the connection went away", and expect either
///   on a peer that closed.
/// - Anything the underlying send reports, including `BrokenPipe` (`EPIPE`) from
///   the socket itself when the peer has reset.
///
/// On success it resolves to the number of bytes **you passed in**, not the
/// bytes on the wire; under TLS those differ.
///
/// `!Send`: its connection index and its place in the admission FIFO belong
/// to its worker, and a poll on another worker would use that worker's.
///
/// # Panics
///
/// Polling it again after it has resolved panics.
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ringline::BackpressuredSend<'static>>();
/// ```
#[must_use = "a send_backpressured future does nothing until polled"]
pub struct BackpressuredSend<'a> {
    state: BackpressuredState<'a>,
    /// Keeps the type `!Send` whatever its states hold: a poll on another
    /// worker would index that worker's tables.
    _not_send: PhantomData<*const ()>,
}

// `BackpressuredSend` was `UnwindSafe` and `RefUnwindSafe` when it held only
// ids. The `SendCompletion` it now holds while settling is neither, because of
// the `io::Error` it can carry; these keep the traits the type had.
impl std::panic::UnwindSafe for BackpressuredSend<'_> {}
impl std::panic::RefUnwindSafe for BackpressuredSend<'_> {}

impl Future for BackpressuredSend<'_> {
    type Output = io::Result<u32>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<u32>> {
        let this = self.get_mut();
        loop {
            match &mut this.state {
                BackpressuredState::Done => panic!("BackpressuredSend polled after completion"),
                BackpressuredState::Admitting(admission) => match Pin::new(admission).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        this.state = BackpressuredState::Done;
                        return Poll::Ready(Err(e));
                    }
                    // Poll the completion in the same poll: a send that
                    // settled synchronously resolves without a wake.
                    Poll::Ready(Ok(sent)) => this.state = BackpressuredState::Settling(sent),
                },
                BackpressuredState::Settling(sent) => match Pin::new(sent).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(result) => {
                        this.state = BackpressuredState::Done;
                        return Poll::Ready(result);
                    }
                },
            }
        }
    }
}

// ── SendCompletion ───────────────────────────────────────────────────

/// Future that awaits one send's completion. The send was submitted when the
/// future was created; the future resolves with that send's own result, the
/// length its caller passed or the error that ended it, and with no other
/// send's. No allocation.
///
/// Dropping it does not cancel the send: the bytes still go out, and the
/// result is discarded. The future may be handed to another task on the same
/// worker, which may first poll it after the creating task has returned and
/// the connection has closed: it resolves with the send's own result. Dropped
/// outside a task on its worker, the future leaves its entry in the table for
/// the life of the worker.
///
/// `!Send`: its id names an entry in its worker's completion table, and a poll
/// on another worker would read that worker's.
///
/// # Panics
///
/// Polling it again after it has resolved panics.
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ringline::SendCompletion>();
/// ```
pub struct SendCompletion {
    conn_index: u32,
    /// See `WithDataFuture` for the role of `generation`.
    generation: u32,
    state: SendCompletionState,
    /// The table's [`waited_for_room`](Self::waited_for_room) flag, copied
    /// when the poll takes the result and the entry leaves the table.
    waited_for_room: bool,
    /// The send was admitted past a waiting head; see
    /// [`passed_head`](Self::passed_head).
    passed_head: bool,
    /// The length a successful result reports in place of the send's own:
    /// the whole message, for the last piece of a split bounded send; 0 for
    /// none (a split message is never empty). Not an `Option`, which would
    /// grow the type by 8 bytes.
    reported_len: u32,
    /// Makes the type `!Send`: a poll on another worker would index that
    /// worker's table.
    _not_send: PhantomData<*const ()>,
}

enum SendCompletionState {
    /// The send's entry in the executor's completion table.
    Pending(SendId),
    /// A result known when the future was created; taken by the first poll.
    Ready(Option<io::Result<u32>>),
}

/// Shows the connection the send targets, and `Pending` while the result is
/// to come or `Ready` once it is known, including after a poll has taken it.
impl fmt::Debug for SendCompletion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match self.state {
            SendCompletionState::Pending(_) => "Pending",
            SendCompletionState::Ready(_) => "Ready",
        };
        f.debug_struct("SendCompletion")
            .field("conn_index", &self.conn_index)
            .field("generation", &self.generation)
            .field("state", &format_args!("{state}"))
            .finish_non_exhaustive()
    }
}

impl SendCompletion {
    /// A future for the send `id` names, which the caller has submitted.
    pub(crate) fn pending(conn_index: u32, generation: u32, id: SendId) -> Self {
        SendCompletion {
            conn_index,
            generation,
            state: SendCompletionState::Pending(id),
            waited_for_room: false,
            passed_head: false,
            reported_len: 0,
            _not_send: PhantomData,
        }
    }

    /// A future that resolves with `result` on its first poll.
    fn ready(conn_index: u32, generation: u32, result: io::Result<u32>) -> Self {
        SendCompletion {
            conn_index,
            generation,
            state: SendCompletionState::Ready(Some(result)),
            waited_for_room: false,
            passed_head: false,
            reported_len: 0,
            _not_send: PhantomData,
        }
    }

    /// Whether the send has waited for room in its socket: a write on its
    /// connection found the socket full while the send was in flight, that
    /// is, admitted and not settled. On io_uring that is a send of the
    /// connection that came back short or with `EAGAIN`, including one
    /// that took no byte; on mio a `Send` or `SendV` of the connection
    /// that found the socket full, or, except in a `ringline_uring_backend`
    /// build, one that was submitted before a backend wait and was still in
    /// flight after it.
    /// Once true it stays true, and it can be read before the send settles.
    ///
    /// The flag is per connection at the moment of the write: every awaited
    /// send then in flight on the connection is marked, the one whose bytes
    /// met the full socket and the ones queued behind it. With one send in
    /// flight per connection, it is whether that send's own bytes waited.
    ///
    /// Read outside a task on the send's worker, it returns false until the
    /// future has resolved, and then the value taken with the result.
    ///
    /// For a send admitted in pieces (see "Large messages" on
    /// [`BackpressuredSend`]) it describes the last piece only.
    /// Hidden: `tests/writable_gate.rs` reads it.
    #[doc(hidden)]
    pub fn waited_for_room(&self) -> bool {
        if self.waited_for_room {
            return true;
        }
        match self.state {
            SendCompletionState::Pending(id) => {
                try_with_state(|_, executor| executor.send_waited_for_room(id)).unwrap_or(false)
            }
            SendCompletionState::Ready(_) => false,
        }
    }

    /// Whether the send was admitted past a waiting head: a `send_admitted`
    /// or `send_backpressured` that [`SendAdmissionOrder::Budget`] let pass a
    /// head that did not fit. False for every other send, and always under
    /// [`SendAdmissionOrder::Strict`]. For a send admitted in pieces (see
    /// "Large messages" on [`BackpressuredSend`]) it describes the last
    /// piece only.
    #[doc(hidden)]
    pub fn passed_head(&self) -> bool {
        self.passed_head
    }
}

impl Future for SendCompletion {
    type Output = io::Result<u32>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<u32>> {
        let this = self.get_mut();
        let id = match &mut this.state {
            SendCompletionState::Ready(result) => {
                return Poll::Ready(
                    result
                        .take()
                        .expect("SendCompletion polled after completion"),
                );
            }
            SendCompletionState::Pending(id) => *id,
        };
        with_state(|driver, executor| {
            // A future polled from another task than the one that submitted
            // (moved into a `join!`, handed to a spawned task) is woken where
            // it now lives.
            executor.set_send_owner(id, CURRENT_TASK_ID.with(|c| c.get()));
            let waited_for_room = executor.send_waited_for_room(id);
            match executor.take_send_result(id) {
                Some(result) => {
                    this.state = SendCompletionState::Ready(None);
                    this.waited_for_room = waited_for_room;
                    Poll::Ready(match this.reported_len {
                        0 => result,
                        len => result.map(|_| len),
                    })
                }
                // A recycled slot means teardown ran and left no result for
                // this id: take the entry off the table and report the
                // close.
                None if driver.connections.generation(this.conn_index) != this.generation => {
                    executor.cancel_send(id);
                    this.state = SendCompletionState::Ready(None);
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "connection closed",
                    )))
                }
                None => pending(cx),
            }
        })
    }
}

impl Drop for SendCompletion {
    fn drop(&mut self) {
        let SendCompletionState::Pending(id) = self.state else {
            return;
        };
        // Drop runs outside a poll, so the thread-local may be gone (worker
        // teardown), and the table with it.
        let Some(mut non_null) = CURRENT_DRIVER.with(|c| c.get()) else {
            return;
        };
        let state = unsafe { non_null.as_mut() };
        let executor = unsafe { &mut *state.executor.as_mut() };
        // In flight: marked abandoned, so the completion still coming frees
        // the entry. Already resolved: freed now.
        executor.cancel_send(id);
    }
}

// ── ConnectFuture ────────────────────────────────────────────────────

/// Future for an outbound connection, from awaiting [`TcpConnect`] or
/// [`UnixConnect`].
///
/// Submits the connect on its first poll, waits for the completion, and
/// resolves to an owned [`Connection`]. A future that is never polled allocates
/// no socket and no connection slot.
///
/// Two of these futures awaited one after the other run serially. See
/// [`connect`] for running them concurrently.
///
/// Polled on another worker it stays pending until a task on the owning worker
/// drives it.
#[must_use = "a connect future does nothing until polled"]
pub struct ConnectFuture {
    state: ConnectState,
}

enum ConnectState {
    /// Nothing submitted yet.
    Unsubmitted {
        target: ConnectTarget,
        timeout: Option<Duration>,
    },
    /// The connect is in the kernel; waiting for its completion.
    Waiting {
        conn_index: u32,
        generation: u32,
        /// The worker whose connection table holds `conn_index`.
        owner: u32,
    },
    /// Resolved, or failed before submitting. Holds no slot.
    Done,
}

/// The error a connect's setup failure resolves to: an `Io` error keeps
/// its own kind, and every other variant is wrapped in `io::Error::other`.
fn connect_setup_error(e: crate::error::Error) -> io::Error {
    match e {
        crate::error::Error::Io(e) => e,
        e => io::Error::other(e),
    }
}

impl ConnectFuture {
    /// Submit the connect described by `target`, with its timeout if one was
    /// set.
    ///
    /// The driver call is chosen by transport and by whether a server name was
    /// given. Each arms the timeout itself, before the io_uring backend pushes
    /// the Connect, so that a push the ring refuses is retried until the
    /// deadline (and resolves `WouldBlock` without a timeout).
    fn submit(
        target: &ConnectTarget,
        timeout: Option<Duration>,
        driver: &mut crate::backend::ActiveDriver,
        executor: &mut crate::runtime::Executor,
    ) -> io::Result<(u32, u32)> {
        let mut ctx = driver.make_ctx();
        let token = match target {
            ConnectTarget::Tcp {
                addr,
                server_name: Some(name),
                ..
            } => ctx.start_connect_tls(*addr, name, timeout),
            ConnectTarget::Tcp {
                addr,
                server_name: None,
                ..
            } => ctx.start_connect(*addr, timeout),
            ConnectTarget::Unix { addr } => ctx.start_connect_unix(addr, timeout),
        }
        .map_err(connect_setup_error)?;
        // A plaintext connection receives directly into its accumulator. A
        // TLS connection receives into its TLS engine's buffer.
        if !matches!(
            target,
            ConnectTarget::Tcp {
                server_name: Some(_),
                ..
            }
        ) {
            driver.mark_recv_direct(token.index);
        }
        let calling_task = CURRENT_TASK_ID.with(|c| c.get());
        executor.owner_task[token.index as usize] = Some(calling_task);
        executor.connect_waiters[token.index as usize] = true;
        Ok((token.index, token.generation))
    }
}

impl Future for ConnectFuture {
    type Output = io::Result<Connection>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<Connection>> {
        let this = self.get_mut();
        with_state(|driver, executor| {
            // First poll: submit. A submission failure holds no slot, so the
            // state moves to `Done` and `Drop` has nothing to release.
            let (conn_index, generation, owner) = match &this.state {
                ConnectState::Unsubmitted { target, timeout } => {
                    match Self::submit(target, *timeout, driver, executor) {
                        Ok(pair) => {
                            this.state = ConnectState::Waiting {
                                conn_index: pair.0,
                                generation: pair.1,
                                owner: crate::runtime::waker::current_worker(),
                            };
                            (pair.0, pair.1, crate::runtime::waker::current_worker())
                        }
                        Err(e) => {
                            this.state = ConnectState::Done;
                            return Poll::Ready(Err(e));
                        }
                    }
                }
                ConnectState::Waiting {
                    conn_index,
                    generation,
                    owner,
                } => (*conn_index, *generation, *owner),
                ConnectState::Done => {
                    return Poll::Ready(Err(io::Error::other(
                        "connect future polled after completion",
                    )));
                }
            };

            // On another worker this index is that worker's connection.
            if owner != crate::runtime::waker::current_worker() {
                return pending(cx);
            }

            // Slot-reuse safety.
            if driver.connections.generation(conn_index) != generation {
                this.state = ConnectState::Done;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "connection closed",
                )));
            }
            match executor.io_results[conn_index as usize].take() {
                Some(IoResult::Connect(result)) => {
                    this.state = ConnectState::Done;
                    match result {
                        Ok(()) => {
                            // Claim both halves. A freshly connected slot has
                            // no half outstanding, and `Connection` is not
                            // `Copy`, so no other handle can claim them (#528).
                            let idx = conn_index as usize;
                            driver.recv_half_taken[idx] = true;
                            driver.send_half_taken[idx] = true;
                            Poll::Ready(Ok(Connection::from_claimed(ConnCtx::new(
                                conn_index, generation,
                            ))))
                        }
                        Err(e) => Poll::Ready(Err(e)),
                    }
                }
                _ => {
                    // Not ready yet — re-register waiter.
                    executor.owner_task[conn_index as usize] =
                        Some(CURRENT_TASK_ID.with(|c| c.get()));
                    executor.connect_waiters[conn_index as usize] = true;
                    pending(cx)
                }
            }
        })
    }
}

impl Drop for ConnectFuture {
    fn drop(&mut self) {
        // `Unsubmitted` and `Done` hold no slot: an unpolled future never
        // reached the driver, and a resolved future has either handed its slot
        // to the `Connection` or failed without one.
        let (conn_index, generation, owner) = match self.state {
            ConnectState::Waiting {
                conn_index,
                generation,
                owner,
            } => (conn_index, generation, owner),
            _ => return,
        };
        // Only the owning worker's table holds the slot. Dropped elsewhere
        // (the future is `Send`), the connection stays there.
        if crate::runtime::waker::current_worker() != owner {
            return;
        }
        match CURRENT_DRIVER.with(|c| c.get()) {
            Some(mut non_null) => {
                let state = unsafe { non_null.as_mut() };
                let driver = unsafe { &mut *state.driver.as_mut() };
                let executor = unsafe { &mut *state.executor.as_mut() };
                release_connect(driver, executor, conn_index, generation);
            }
            // Outside a task poll (a connection's task dropped at teardown).
            None => crate::runtime::defer_release(crate::runtime::Orphan::Connect {
                conn_index,
                generation,
            }),
        }
    }
}

/// Give up an outbound connection whose `ConnectFuture` was dropped before it
/// resolved. Still connecting: clear the waiter, and the completion handler
/// closes the connection when the connect completes. Already connected (the
/// future had not been polled since): close it now, since no task will.
pub(crate) fn release_connect(
    driver: &mut crate::backend::ActiveDriver,
    executor: &mut crate::runtime::Executor,
    conn_index: u32,
    generation: u32,
) {
    // The slot may already hold another connection.
    if driver.connections.generation(conn_index) != generation {
        return;
    }
    let idx = conn_index as usize;
    executor.connect_waiters[idx] = false;
    executor.io_results[idx] = None;
    let open = driver
        .connections
        .get(conn_index)
        .is_some_and(|c| c.lifecycle == crate::connection::Lifecycle::Open);
    if open {
        driver.close_connection(conn_index);
    }
}

// ── Yield ────────────────────────────────────────────────────────────

/// Return control to the worker's event loop once.
///
/// A task runs until it awaits a future that is not ready. Until then no
/// other task on its worker is polled, and no I/O completion, readiness event
/// or timer is processed. A task that does a long stretch of work without such
/// an await, such as many `send` calls in a row, can await
/// `yield_now()` between parts of it.
///
/// The first poll wakes the task and returns `Pending`; the second returns
/// `Ready`. Tasks already in the worker's ready queue are polled before the
/// second poll. Tasks woken by the completions, readiness events or timers
/// that the event loop processes before the second poll, and tasks woken
/// from other threads, may be polled after it. The event loop does not block
/// while a task is runnable.
///
/// The second poll can come later in the same loop iteration. On io_uring it
/// follows the loop's flush of queued SQEs and its dispatch of the
/// completions the kernel has posted. On mio it follows the write of queued
/// sends, when that write completes an awaited send, and, in an iteration
/// with a connection close pending, it precedes `drain_pending_closes`.
pub fn yield_now() -> YieldNow {
    YieldNow { yielded: false }
}

/// Future returned by [`yield_now`].
#[must_use = "futures do nothing unless awaited"]
pub struct YieldNow {
    yielded: bool,
}

impl Future for YieldNow {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.yielded {
            return Poll::Ready(());
        }
        self.yielded = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

#[cfg(test)]
mod connect_setup_error_tests {
    use super::*;

    /// An `Io` error from connect setup keeps its own error, kind and all.
    #[test]
    fn io_error_keeps_its_kind() {
        let original = io::Error::new(io::ErrorKind::InvalidInput, "path too long");
        let err = connect_setup_error(crate::error::Error::Io(original));
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(err.to_string(), "path too long");
    }

    /// Every other variant is wrapped, so the kind is `Other`.
    #[test]
    fn other_variants_are_wrapped_as_other() {
        let err = connect_setup_error(crate::error::Error::ConnectionLimitReached);
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(err.to_string().contains("connection limit reached"));
    }
}

#[cfg(test)]
mod send_completion_debug_tests {
    use super::*;

    /// `Debug` shows the connection and whether the result is known, and
    /// takes nothing: a `Ready` result is still there for the first poll.
    #[test]
    fn debug_shows_the_connection_and_the_state() {
        let ready = SendCompletion::ready(3, 7, Ok(5));
        assert_eq!(
            format!("{ready:?}"),
            "SendCompletion { conn_index: 3, generation: 7, state: Ready, .. }"
        );
        assert!(matches!(
            ready.state,
            SendCompletionState::Ready(Some(Ok(5)))
        ));

        // Dropped with no driver state installed, it touches no table.
        let mut table = crate::runtime::send_completion::SendCompletions::new();
        let pending = SendCompletion::pending(3, 7, table.register(3, 3));
        assert_eq!(
            format!("{pending:?}"),
            "SendCompletion { conn_index: 3, generation: 7, state: Pending, .. }"
        );
    }
}

#[cfg(test)]
mod yield_now_tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Wake, Waker};

    struct CountWakes(AtomicUsize);

    impl Wake for CountWakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// The first poll wakes the task once and returns `Pending`; the second
    /// returns `Ready` without waking it. No executor is involved.
    #[test]
    fn yield_now_is_pending_once_then_ready() {
        let wakes = Arc::new(CountWakes(AtomicUsize::new(0)));
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        let mut fut = yield_now();
        assert!(Pin::new(&mut fut).poll(&mut cx).is_pending());
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
        assert!(Pin::new(&mut fut).poll(&mut cx).is_ready());
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    }
}

// ── Sleep ────────────────────────────────────────────────────────────

/// Create a future that completes after the given duration.
///
/// The first poll records the deadline in the worker's timer heap. The worker
/// bounds each wait for I/O by its earliest deadline and wakes the task on the
/// calling task's worker once the deadline passes: there is no busy-waiting,
/// no timer thread, and no system call per timer. The duration counts from
/// the first poll.
///
/// # Panics
///
/// Panics if all 65536 of the worker's timer slots are held (a slot is held
/// from a timer's creation until its future is dropped), or if called outside
/// the ringline async executor.
pub fn sleep(duration: Duration) -> SleepFuture {
    SleepFuture {
        duration,
        timer_slot: None,
        owner: 0,
        generation: 0,
        absolute: None,
    }
}

/// Future returned by [`sleep()`] or [`sleep_until()`]. Completes after
/// the configured duration or at the given deadline.
///
/// Polled on another worker it stays pending until a task on the owning worker
/// drives it.
pub struct SleepFuture {
    duration: Duration,
    /// None until the timer is armed, then Some(slot_index). The slot's
    /// deadline is recorded when it is allocated.
    timer_slot: Option<u32>,
    /// Generation when the slot was allocated.
    generation: u16,
    /// If Some, this is an absolute timer (sleep_until).
    absolute: Option<Deadline>,
    /// The worker whose timer pool holds `timer_slot`.
    owner: u32,
}

impl SleepFuture {
    /// Take a timer slot for the current task and record its deadline.
    /// `None` when every slot is held.
    fn arm(&mut self, executor: &mut crate::runtime::Executor) -> Option<()> {
        let waker_id = CURRENT_TASK_ID.with(|c| c.get());
        let (slot, generation) = executor.timer_pool.allocate(waker_id)?;
        if let Some(deadline) = self.absolute {
            executor
                .timer_pool
                .set_absolute(slot, deadline.secs, deadline.nsecs);
        } else {
            executor.timer_pool.set_relative(slot, self.duration);
        }
        self.timer_slot = Some(slot);
        self.generation = generation;
        self.owner = crate::runtime::waker::current_worker();
        Some(())
    }
}

impl Future for SleepFuture {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        with_state(|_driver, executor| {
            match self.timer_slot {
                Some(slot) => {
                    // On another worker this slot is that worker's timer.
                    if self.owner != crate::runtime::waker::current_worker() {
                        return pending(cx);
                    }
                    if executor.timer_pool.is_fired(slot) {
                        executor.timer_pool.release(slot);
                        // Polled again, the sleep takes a new slot and arms it.
                        self.timer_slot = None;
                        return Poll::Ready(());
                    }
                    // A `Shared` can pass this future between tasks of a worker.
                    executor.timer_pool.waker_ids[slot as usize] =
                        CURRENT_TASK_ID.with(|c| c.get());
                }
                None => {
                    if self.arm(executor).is_none() {
                        // Documented contract: the infallible variants panic
                        // on pool exhaustion (try_sleep/try_timeout are the
                        // fallible API). Completing immediately instead was
                        // far worse than the panic: every timeout() fired a
                        // spurious zero-duration Elapsed that cancelled
                        // healthy I/O, and a sleep() loop became a busy-spin
                        // keeping the pool exhausted.
                        panic!(
                            "timer slot pool exhausted ({} slots) — use try_sleep()/try_timeout() to handle it",
                            executor.timer_pool.capacity()
                        );
                    }
                }
            }
            pending(cx)
        })
    }
}

impl Drop for SleepFuture {
    fn drop(&mut self) {
        let Some(slot) = self.timer_slot else { return };
        // Only the owning worker's pool holds the slot. Dropped elsewhere
        // (the future is `Send`), the slot stays allocated there.
        if crate::runtime::waker::current_worker() != self.owner {
            return;
        }
        match CURRENT_DRIVER.with(|c| c.get()) {
            Some(mut non_null) => {
                let state = unsafe { non_null.as_mut() };
                let executor = unsafe { &mut *state.executor.as_mut() };
                executor.timer_pool.release(slot);
            }
            // Outside a task poll (a connection's task dropped at teardown).
            None => crate::runtime::defer_release(crate::runtime::Orphan::TimerSlot(slot)),
        }
    }
}

/// Create a sleep future, returning an error if the timer pool is exhausted.
///
/// Unlike [`sleep()`] which panics on pool exhaustion, this returns
/// `Err(TimerExhausted)` so callers can handle capacity limits gracefully.
///
/// The timer slot is allocated and the deadline recorded at call time, not
/// on first poll, so the duration counts from this call.
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn try_sleep(duration: Duration) -> Result<SleepFuture, TimerExhausted> {
    try_arm(SleepFuture {
        duration,
        timer_slot: None,
        owner: 0,
        generation: 0,
        absolute: None,
    })
}

/// Allocate `sleep`'s timer slot now and record its deadline, for
/// [`try_sleep`] and [`try_sleep_until`].
fn try_arm(mut sleep: SleepFuture) -> Result<SleepFuture, TimerExhausted> {
    with_state(|_driver, executor| {
        sleep.arm(executor).ok_or_else(|| {
            crate::metrics::POOL.increment(crate::metrics::pool::TIMER_EXHAUSTED);
            TimerExhausted
        })?;
        Ok(sleep)
    })
}

// ── Deadline (absolute timer support) ─────────────────────────────────

/// A monotonic clock deadline for use with absolute timers.
///
/// Created via [`Deadline::after()`] or [`Deadline::now()`].
/// Uses `CLOCK_MONOTONIC`, the clock [`std::time::Instant`] reads on Linux.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Deadline {
    pub(crate) secs: u64,
    pub(crate) nsecs: u32,
}

impl Deadline {
    /// Capture the current monotonic time.
    pub fn now() -> Self {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // Safety: clock_gettime with CLOCK_MONOTONIC is safe.
        unsafe {
            libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
        }
        Deadline {
            secs: ts.tv_sec as u64,
            nsecs: ts.tv_nsec as u32,
        }
    }

    /// Create a deadline `duration` from now.
    pub fn after(duration: Duration) -> Self {
        let now = Self::now();
        // Saturates: a deadline that far out is never reached.
        let mut secs = now.secs.saturating_add(duration.as_secs());
        let mut nsecs = now.nsecs + duration.subsec_nanos();
        if nsecs >= 1_000_000_000 {
            nsecs -= 1_000_000_000;
            secs = secs.saturating_add(1);
        }
        Deadline { secs, nsecs }
    }

    /// Duration remaining until this deadline (saturates at zero).
    pub fn remaining(&self) -> Duration {
        let now = Self::now();
        if now.secs > self.secs || (now.secs == self.secs && now.nsecs >= self.nsecs) {
            return Duration::ZERO;
        }
        let mut secs = self.secs - now.secs;
        let nsecs = if self.nsecs >= now.nsecs {
            self.nsecs - now.nsecs
        } else {
            secs -= 1;
            1_000_000_000 + self.nsecs - now.nsecs
        };
        Duration::new(secs, nsecs)
    }
}

/// Create a future that completes at the given absolute deadline.
///
/// The deadline is fixed when the future is created, so a loop of
/// `sleep_until` calls on deadlines a fixed interval apart does not drift.
///
/// # Panics
///
/// Panics if the timer slot pool is exhausted, or if called outside the
/// ringline async executor.
pub fn sleep_until(deadline: Deadline) -> SleepFuture {
    SleepFuture {
        duration: Duration::ZERO, // unused for absolute timers
        timer_slot: None,
        owner: 0,
        generation: 0,
        absolute: Some(deadline),
    }
}

/// Create an absolute-deadline sleep, returning an error if the timer pool is exhausted.
///
/// Unlike [`sleep_until()`] which panics on pool exhaustion, this returns
/// `Err(TimerExhausted)` so callers can handle capacity limits gracefully.
///
/// The timer slot is allocated at call time, not on first poll.
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn try_sleep_until(deadline: Deadline) -> Result<SleepFuture, TimerExhausted> {
    try_arm(SleepFuture {
        duration: Duration::ZERO, // unused for absolute timers
        timer_slot: None,
        owner: 0,
        generation: 0,
        absolute: Some(deadline),
    })
}

// ── Timeout ──────────────────────────────────────────────────────────

/// Error returned when a [`timeout()`] deadline expires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Elapsed;

impl fmt::Display for Elapsed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("deadline has elapsed")
    }
}

impl std::error::Error for Elapsed {}

/// Wrap a future with a deadline. If the future does not complete within
/// `duration`, returns `Err(Elapsed)`.
///
/// # Panics
///
/// Panics on first poll if the timer pool is exhausted, or if polled outside
/// the ringline async executor. [`try_timeout`] returns an error for an
/// exhausted pool instead.
///
/// # Example
///
/// ```no_run
/// # async fn example() {
/// use std::time::Duration;
/// match ringline::timeout(Duration::from_secs(1), async { 42 }).await {
///     Ok(value) => { /* completed in time */ }
///     Err(_elapsed) => { /* timed out */ }
/// }
/// # }
/// ```
pub fn timeout<F: Future>(duration: Duration, future: F) -> TimeoutFuture<F> {
    TimeoutFuture {
        future,
        sleep: sleep(duration),
    }
}

/// Wrap a future with a deadline, returning an error if the timer pool is full.
///
/// Unlike [`timeout()`] which panics on pool exhaustion, this returns
/// `Err(TimerExhausted)` so callers can handle capacity limits gracefully.
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn try_timeout<F: Future>(
    duration: Duration,
    future: F,
) -> Result<TimeoutFuture<F>, TimerExhausted> {
    let sleep = try_sleep(duration)?;
    Ok(TimeoutFuture { future, sleep })
}

/// Wrap a future with an absolute deadline. If the future does not complete
/// before `deadline`, returns `Err(Elapsed)`.
///
/// # Panics
///
/// Panics if the timer slot pool is exhausted.
pub fn timeout_at<F: Future>(deadline: Deadline, future: F) -> TimeoutFuture<F> {
    TimeoutFuture {
        future,
        sleep: sleep_until(deadline),
    }
}

/// Wrap a future with an absolute deadline, returning an error if the timer pool is full.
///
/// Unlike [`timeout_at()`] which panics on pool exhaustion, this returns
/// `Err(TimerExhausted)` so callers can handle capacity limits gracefully.
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn try_timeout_at<F: Future>(
    deadline: Deadline,
    future: F,
) -> Result<TimeoutFuture<F>, TimerExhausted> {
    let sleep = try_sleep_until(deadline)?;
    Ok(TimeoutFuture { future, sleep })
}

pin_project_lite::pin_project! {
    /// Future returned by [`timeout()`] or [`timeout_at()`].
    pub struct TimeoutFuture<F> {
        #[pin]
        future: F,
        #[pin]
        sleep: SleepFuture,
    }
}

impl<F: Future> Future for TimeoutFuture<F> {
    type Output = Result<F::Output, Elapsed>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();

        // Poll the inner future first.
        if let Poll::Ready(output) = this.future.poll(cx) {
            return Poll::Ready(Ok(output));
        }

        // Poll the sleep timer.
        if let Poll::Ready(()) = this.sleep.poll(cx) {
            return Poll::Ready(Err(Elapsed));
        }

        Poll::Pending
    }
}

// ── Disk I/O async API ──────────────────────────────────────────────

/// Future that awaits a disk-I/O completion that carries no buffer:
/// `fs::fsync`, `fs::rename`, `fs::remove`, `fs::mkdir`, `direct_io::fsync`
/// and `nvme_flush`.
/// Reads and writes return a [`ReadFuture`](crate::fs::ReadFuture) or
/// [`WriteFuture`](crate::fs::WriteFuture), which hold their buffer. The
/// operation was submitted before this future was created; its completion
/// stores the result and wakes the task.
///
/// Resolves to `0` on success. A failure resolves to the errno's
/// `io::Error`; an NVMe command the device failed resolves to an `io::Error`
/// of kind `Other` whose inner error is the
/// [`NvmeStatus`](crate::NvmeStatus).
///
/// Polled from a task on another worker it stays pending until a task on the
/// owning worker drives it; polled outside the ringline executor it panics.
/// Dropped on a thread other than the owning worker, it leaves its result slot
/// on the owning worker taken until that worker exits.
pub struct DiskIoFuture {
    pub(crate) key: crate::runtime::DiskIoKey,
    /// Whether the operation is an NVMe command, whose failure can carry a
    /// device status word.
    nvme: bool,
    /// Set once `poll` has returned `Ready`: the result has been taken.
    done: bool,
    /// The worker whose executor holds `key`.
    owner: u32,
}

impl DiskIoFuture {
    pub(crate) fn new(key: crate::runtime::DiskIoKey, nvme: bool) -> Self {
        DiskIoFuture {
            key,
            nvme,
            done: false,
            owner: crate::runtime::waker::current_worker(),
        }
    }
}

impl Future for DiskIoFuture {
    type Output = io::Result<i32>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<i32>> {
        assert!(!self.done, "DiskIoFuture polled after completion");
        let poll = with_state(|_driver, executor| {
            // On another worker `key` names that worker's entry, and the
            // result is not there.
            if self.owner != crate::runtime::waker::current_worker() {
                return pending(cx);
            }
            let task_id = CURRENT_TASK_ID.with(|c| c.get());
            match executor.poll_disk_io(self.key, task_id) {
                Some((result, _)) if result < 0 => {
                    Poll::Ready(Err(disk_io_error(self.nvme, result)))
                }
                Some((result, _)) => Poll::Ready(Ok(result)),
                None => pending(cx),
            }
        });
        if poll.is_ready() {
            self.done = true;
        }
        poll
    }
}

/// The error a negative disk-I/O result resolves to: for an NVMe command, a
/// status word the device returned or an errno; otherwise an errno.
pub(crate) fn disk_io_error(nvme: bool, result: i32) -> io::Error {
    if nvme {
        return crate::nvme::error_from_result(result);
    }
    io::Error::from_raw_os_error(-result)
}

impl Drop for DiskIoFuture {
    fn drop(&mut self) {
        // Only the owning worker's executor holds the key. Dropped elsewhere
        // (the future is `Send`), the key stays held there (#575).
        if !self.done && crate::runtime::waker::current_worker() == self.owner {
            crate::fs::abandon_disk_io_key(self.key);
        }
    }
}

/// Close an NVMe device. Returns `Unsupported` on mio (without
/// `ringline_uring_backend`) and Ringkern.
///
/// The handle is invalid at once, and a command already submitted finishes on
/// this device. The device's descriptor and fixed-file slot are closed once no
/// command on it is in flight (via `IORING_OP_CLOSE` on the io_uring driver,
/// or synchronously when the last in-flight command finishes in a
/// `ringline_uring_backend` build), and its slot in the device table is
/// free when that close completes, so until then an open can fail because the
/// device table is full.
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn close_nvme_device(device: crate::nvme::NvmeDevice) -> io::Result<()> {
    with_state(|driver, _| {
        let mut ctx = driver.make_ctx();
        ctx.close_nvme_device(device)
    })
}

/// Open an NVMe generic character device (`/dev/ng<X>n<Y>`) for passthrough
/// commands on namespace `nsid`.
///
/// Available on io_uring and in a `ringline_uring_backend` build; on mio
/// (without `ringline_uring_backend`) and Ringkern this returns `Unsupported`.
/// The open runs on the
/// worker thread, `open(2)`, an Identify Namespace for the logical block
/// size ([`nvme_lba_size`]) and a synchronous registration of the fd as a
/// fixed file, so every connection on the worker waits for it (#845).
///
/// Returns an [`NvmeDevice`](crate::nvme::NvmeDevice) handle for
/// [`nvme_read()`], [`nvme_write()`], [`nvme_flush()`] and
/// [`close_nvme_device()`].
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn open_nvme_device(path: &str, nsid: u32) -> io::Result<crate::nvme::NvmeDevice> {
    with_state(|driver, _| {
        let mut ctx = driver.make_ctx();
        ctx.open_nvme_device(path, nsid)
    })
}

/// The logical block size of `device`'s namespace in bytes, which
/// [`open_nvme_device`] read with Identify Namespace. A read or write of
/// `num_blocks` blocks transfers `num_blocks` times this.
///
/// If Identify Namespace failed at open, returns its error, and so do
/// [`nvme_read`] and [`nvme_write`]; [`nvme_flush`] does not need it. The
/// error carries the cause in its message and kind; a device status from
/// Identify is not available as [`NvmeStatus`](crate::NvmeStatus). Returns
/// `Unsupported` on mio (without `ringline_uring_backend`) and Ringkern.
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn nvme_lba_size(device: crate::nvme::NvmeDevice) -> io::Result<u32> {
    with_state(|driver, _| driver.make_ctx().nvme_lba_size(device))
}

/// The bytes `num_blocks` logical blocks of `device` hold.
fn nvme_transfer_len(
    ctx: &crate::handler::DriverCtx<'_>,
    device: crate::nvme::NvmeDevice,
    num_blocks: u16,
) -> io::Result<u32> {
    let lba_size = ctx.nvme_lba_size(device)?;
    u32::try_from(u64::from(num_blocks) * u64::from(lba_size)).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "num_blocks * LBA size exceeds u32::MAX",
        )
    })
}

/// Read `num_blocks` logical blocks starting at `lba` into `buf`'s spare
/// capacity.
///
/// The command transfers `num_blocks` times the namespace's logical block
/// size, which [`open_nvme_device`] reads with Identify Namespace. `buf` is
/// any [`IoBufMut`](crate::buf::IoBufMut) whose spare capacity holds that
/// many bytes. Its address should be 4-byte aligned, or the kernel copies the
/// transfer through a bounce buffer; [`AlignedBuf`](crate::buf::AlignedBuf)
/// provides the alignment. The returned
/// future completes when the io_uring CQE arrives and yields
/// `(io::Result<usize>, buf)`: `Ok(n)` with the initialized length extended
/// by the `n` bytes transferred for a command the device completed, an
/// `io::Error` of kind `Other` whose inner error (`get_ref()`,
/// `into_inner()`) is the [`NvmeStatus`](crate::NvmeStatus) for one the
/// device failed, and the errno's `io::Error` for a transport failure.
///
/// If the future is dropped before the command completes, the buffer is kept
/// until the command completes and then dropped.
///
/// A command that cannot be submitted resolves at once to `(Err(e), buf)`:
/// [`io::ErrorKind::WouldBlock`] when the NVMe command slab is full, which a
/// later retry with the same buffer can pass; [`io::ErrorKind::InvalidInput`]
/// if `buf`'s spare capacity is smaller than the transfer, or if the
/// transfer's range is not inside the region `buf`'s
/// [`IoBuf::region`](crate::buf::IoBuf::region) names; the Identify
/// Namespace error if the LBA size is unknown ([`nvme_lba_size`]); and
/// `Unsupported` on mio (without `ringline_uring_backend`) and Ringkern.
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn nvme_read<B: crate::buf::IoBufMut>(
    device: crate::nvme::NvmeDevice,
    lba: u64,
    num_blocks: u16,
    mut buf: B,
) -> crate::fs::ReadFuture<B> {
    use crate::fs::ReadFuture;
    with_state(|driver, executor| {
        let mut ctx = driver.make_ctx();
        let data_len = match nvme_transfer_len(&ctx, device, num_blocks) {
            Ok(len) => len,
            Err(e) => return ReadFuture::failed(e, buf),
        };
        let (ptr, spare, initial_len) = match crate::fs::spare_region(&mut buf) {
            Ok(region) => region,
            Err(e) => return ReadFuture::failed(e, buf),
        };
        if spare < data_len {
            let e = io::Error::new(
                io::ErrorKind::InvalidInput,
                "buffer spare capacity is smaller than num_blocks * LBA size",
            );
            return ReadFuture::failed(e, buf);
        }
        // Safety: the future owns `buf`, or parks it on drop until the
        // command completes.
        match crate::fs::submit_with_key(executor, |key| unsafe {
            ctx.nvme_read(
                device,
                lba,
                num_blocks,
                ptr as u64,
                data_len,
                buf.region(),
                key,
            )
        }) {
            Ok((key, target)) => ReadFuture::new(key, target, initial_len, Some(data_len), buf),
            Err(e) => ReadFuture::failed(e, buf),
        }
    })
}

/// Submit an NVMe flush and return a future for the result.
///
/// Flushes volatile write caches on the device, ensuring all previously
/// written data is persisted to non-volatile storage. The returned future
/// completes when the io_uring CQE arrives, with the outcomes
/// [`nvme_read`] describes.
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn nvme_flush(device: crate::nvme::NvmeDevice) -> io::Result<DiskIoFuture> {
    with_state(|driver, executor| {
        let mut ctx = driver.make_ctx();
        let (key, ()) = crate::fs::submit_with_key(executor, |key| ctx.nvme_flush(device, key))?;
        Ok(DiskIoFuture::new(key, true))
    })
}

/// Write `num_blocks` logical blocks starting at `lba` from `buf`.
///
/// `buf` is any [`IoBuf`](crate::buf::IoBuf) whose initialized length is
/// exactly `num_blocks` times the namespace's logical block size (see
/// [`nvme_read`]), aligned as for [`nvme_read`]. The returned future
/// completes when the io_uring CQE arrives and yields
/// `(io::Result<usize>, buf)`, with the outcomes [`nvme_read`] describes.
///
/// If the future is dropped before the command completes, the buffer is kept
/// until the command completes and then dropped.
///
/// A command that cannot be submitted resolves at once to `(Err(e), buf)`:
/// [`io::ErrorKind::InvalidInput`] if the initialized length is not the
/// transfer length, otherwise as for [`nvme_read`].
///
/// # Panics
///
/// Panics if called outside the ringline async executor.
pub fn nvme_write<B: crate::buf::IoBuf>(
    device: crate::nvme::NvmeDevice,
    lba: u64,
    num_blocks: u16,
    buf: B,
) -> crate::fs::WriteFuture<B> {
    use crate::fs::WriteFuture;
    with_state(|driver, executor| {
        let mut ctx = driver.make_ctx();
        let data_len = match nvme_transfer_len(&ctx, device, num_blocks) {
            Ok(len) => len,
            Err(e) => return WriteFuture::failed(e, buf),
        };
        let (ptr, len) = match crate::fs::init_region(&buf) {
            Ok(region) => region,
            Err(e) => return WriteFuture::failed(e, buf),
        };
        if len != data_len {
            let e = io::Error::new(
                io::ErrorKind::InvalidInput,
                "buffer length is not num_blocks * LBA size",
            );
            return WriteFuture::failed(e, buf);
        }
        // Safety: the future owns `buf`, or parks it on drop until the
        // command completes.
        match crate::fs::submit_with_key(executor, |key| unsafe {
            ctx.nvme_write(
                device,
                lba,
                num_blocks,
                ptr as u64,
                data_len,
                buf.region(),
                key,
            )
        }) {
            Ok((key, target)) => WriteFuture::new(key, target, Some(data_len), buf),
            Err(e) => WriteFuture::failed(e, buf),
        }
    })
}

// ── UDP async API ───────────────────────────────────────────────────

/// A UDP socket, from
/// [`AsyncEventHandler::on_udp_bind()`](crate::AsyncEventHandler::on_udp_bind).
///
/// Each worker gets its own socket for each UDP bind. Workers share the port
/// through `SO_REUSEPORT`, except on a connected zero-port bind, where each socket
/// has its own port. It is not `Copy` or `Clone`, and it is `!Send`, for the reasons
/// [`Connection`] gives. Reads
/// and [`send_ready`](Self::send_ready) take `&mut self`, and their futures hold
/// that borrow, because each has one waiter slot and a second waiter would replace
/// the first. `send_to` and `send_to_gso` take `&self`.
///
/// Call [`split`](Self::split) to send while a read borrow is live, for example
/// from inside a [`with_datagram`](Self::with_datagram) closure.
///
/// Dropping a `UdpSocket` or its `UdpRecvHalf` closes nothing. The socket lives
/// until the worker exits, and arriving datagrams queue up to
/// [`udp_recv_queue_capacity`](crate::ConfigBuilder::udp_recv_queue_capacity).
/// Each socket has its own buffers on io_uring, so an unread socket does not
/// stop the worker's other sockets receiving.
///
/// ```compile_fail
/// # use ringline::UdpSocket;
/// # fn f(mut udp: UdpSocket) {
/// let first = udp.recv_from();
/// let second = udp.recv_from();
/// drop((first, second));
/// # }
/// ```
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ringline::UdpSocket>();
/// ```
pub struct UdpSocket {
    tx: UdpSendHalf,
    rx: UdpRecvHalf,
}

/// The read side of a [`UdpSocket`], from [`UdpSocket::split`].
///
/// A socket has one receive waiter slot. `&mut self` allows one receive future at
/// a time, so several consumers need one receive loop that forwards through a
/// channel.
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ringline::UdpRecvHalf>();
/// ```
///
/// ```compile_fail
/// fn assert_sync<T: Sync>() {}
/// assert_sync::<ringline::UdpRecvHalf>();
/// ```
pub struct UdpRecvHalf {
    udp_index: u32,
    _not_send: PhantomData<*const ()>,
}

/// The write side of a [`UdpSocket`], from [`UdpSocket::split`].
///
/// Several tasks on a worker can send through an `Rc<UdpSendHalf>`, because
/// `send_to` and `send_to_gso` take `&self`. `send_ready` takes `&mut self`, so a
/// task that needs it owns the half, and other tasks forward to that task through
/// a channel.
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ringline::UdpSendHalf>();
/// ```
///
/// ```compile_fail
/// fn assert_sync<T: Sync>() {}
/// assert_sync::<ringline::UdpSendHalf>();
/// ```
pub struct UdpSendHalf {
    udp_index: u32,
    _not_send: PhantomData<*const ()>,
}

impl UdpSocket {
    /// The socket at `udp_index` on this worker.
    pub(crate) fn new(udp_index: u32) -> Self {
        UdpSocket {
            tx: UdpSendHalf {
                udp_index,
                _not_send: PhantomData,
            },
            rx: UdpRecvHalf {
                udp_index,
                _not_send: PhantomData,
            },
        }
    }

    /// Split into the independently borrowable write and read halves.
    pub fn split(self) -> (UdpSendHalf, UdpRecvHalf) {
        (self.tx, self.rx)
    }

    /// See [`UdpRecvHalf::index`].
    pub fn index(&self) -> usize {
        self.rx.index()
    }

    /// See [`UdpRecvHalf::recv_from`].
    pub fn recv_from(&mut self) -> UdpRecvFuture<'_> {
        self.rx.recv_from()
    }

    /// See [`UdpRecvHalf::with_datagram`].
    pub fn with_datagram<F, R>(&mut self, f: F) -> UdpWithDatagramFuture<'_, F, R>
    where
        F: FnMut(&[u8], SocketAddr) -> R + Unpin,
    {
        self.rx.with_datagram(f)
    }

    /// See [`UdpRecvHalf::recv_batch_timed`].
    pub fn recv_batch_timed<F>(&mut self, max: usize, f: F) -> UdpRecvBatchTimedFuture<'_, F>
    where
        F: FnMut(&[u8], SocketAddr, Instant) + Unpin,
    {
        self.rx.recv_batch_timed(max, f)
    }

    /// See [`UdpRecvHalf::recv_batch`].
    pub fn recv_batch<F>(&mut self, max: usize, f: F) -> UdpRecvBatchFuture<'_, F>
    where
        F: FnMut(&[u8], SocketAddr) + Unpin,
    {
        self.rx.recv_batch(max, f)
    }

    /// See [`UdpSendHalf::send_ready`].
    pub fn send_ready(&mut self) -> UdpSendReadyFuture<'_> {
        self.tx.send_ready()
    }

    /// See [`UdpSendHalf::send_to`].
    pub fn send_to(&self, peer: SocketAddr, data: &[u8]) -> Result<(), crate::error::UdpSendError> {
        self.tx.send_to(peer, data)
    }

    /// See [`UdpSendHalf::send_to_gso`].
    pub fn send_to_gso(
        &self,
        peer: SocketAddr,
        data: &[u8],
        segment_size: u16,
    ) -> Result<(), crate::error::UdpSendError> {
        self.tx.send_to_gso(peer, data, segment_size)
    }

    /// See [`UdpSendHalf::take_error`].
    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        self.tx.take_error()
    }
}

impl UdpRecvHalf {
    /// Returns the UDP socket index within this worker.
    pub fn index(&self) -> usize {
        self.udp_index as usize
    }

    /// Receive a datagram, returning the payload and source address.
    ///
    /// Suspends until a datagram is available. Each call returns exactly one
    /// datagram. The payload is copied into a `Vec<u8>` (datagrams are
    /// typically small, so this is acceptable for the initial implementation).
    ///
    /// For fan-out to multiple consumers, run a single recv loop and forward the
    /// payloads through your own channel.
    pub fn recv_from(&mut self) -> UdpRecvFuture<'_> {
        UdpRecvFuture {
            udp_index: self.udp_index,
            _borrow: PhantomData,
        }
    }

    /// Receive the next datagram and invoke `f(payload, peer)` over it.
    ///
    /// On io_uring and in a `--cfg ringline_uring_backend` build, unlike
    /// [`recv_from()`](Self::recv_from), this call does not copy the payload
    /// into a new `Vec`: the callback runs over the kernel-provided buffer
    /// directly. The buffer is queued for return to the ring when the callback
    /// for its last datagram returns, so a GRO-coalesced buffer holding several
    /// datagrams stays held until then; the worker returns queued buffers once
    /// per loop pass. On mio outside `ringline_uring_backend`, the backend has
    /// already copied the datagram into a `Vec` (`to_vec()`) when it received
    /// it, and the callback runs over that copy. Either way, any data the
    /// caller wants to keep must be copied out inside `f`.
    pub fn with_datagram<F, R>(&mut self, f: F) -> UdpWithDatagramFuture<'_, F, R>
    where
        F: FnMut(&[u8], SocketAddr) -> R + Unpin,
    {
        UdpWithDatagramFuture {
            udp_index: self.udp_index,
            f: Some(f),
            _marker: std::marker::PhantomData,
            _borrow: PhantomData,
        }
    }

    /// Timestamped counterpart of
    /// [`recv_batch`](Self::recv_batch) — each invocation of `f`
    /// receives a third argument: the [`Instant`] the driver first
    /// observed the datagram in user space (captured once at the start of
    /// completion handling on the io_uring backend and in a
    /// `--cfg ringline_uring_backend` build, or in the `recv_from` poll on mio
    /// outside `ringline_uring_backend`). Use this to feed protocol drivers that
    /// measure RTT (like quinn-proto's `handle_datagram(now, ...)`)
    /// without including executor wake + task poll latency in the
    /// measurement — that latency would otherwise be charged to the
    /// network path and trigger spurious loss / congestion signals
    /// at high pps.
    ///
    /// All other semantics, zero-copy borrow and the `max` trade-off, match
    /// [`recv_batch`](Self::recv_batch).
    pub fn recv_batch_timed<F>(&mut self, max: usize, f: F) -> UdpRecvBatchTimedFuture<'_, F>
    where
        F: FnMut(&[u8], SocketAddr, Instant) + Unpin,
    {
        debug_assert!(max > 0, "recv_batch_timed max must be at least 1");
        UdpRecvBatchTimedFuture {
            udp_index: self.udp_index,
            max,
            f: Some(f),
            _borrow: PhantomData,
        }
    }

    /// Drain up to `max` currently-queued datagrams in a single poll.
    ///
    /// Resolves once at least one datagram is available. On poll-Ready,
    /// the callback is invoked up to `max` times — once per queued
    /// datagram — before the future returns the count drained, which is the
    /// number of times the callback ran. With
    /// [`udp_gro`](crate::ConfigBuilder::udp_gro), one kernel receive can
    /// hold several datagrams; each is a separate callback and counts
    /// against `max`, and the datagrams after the `max`th stay queued for
    /// the next call. This
    /// collapses what would otherwise be N task wake-cycles into one
    /// and is the high-throughput counterpart to
    /// [`with_datagram()`](Self::with_datagram).
    ///
    /// **Pick `max` carefully.** A larger value reduces executor
    /// overhead at high pps but delays the next trip through your
    /// recv→handle→send loop, which on protocol drivers like QUIC
    /// translates into delayed ACK / `MAX_STREAM_DATA` emission and
    /// can stall the peer's congestion window. As a rule of thumb,
    /// 4–16 is a reasonable starting point: enough to amortise the
    /// per-poll overhead at thousands of pps without buffering more
    /// than a few millisecond's worth of inbound traffic before the
    /// next send-side flush. `max = 0` is invalid and panics in debug
    /// builds.
    ///
    /// io_uring multishot recv keeps writing CQEs into our recv queue
    /// between event-loop iterations, so by the time a task is polled
    /// the queue may already hold several datagrams. Draining several
    /// at once avoids the per-packet executor wake/poll overhead that
    /// becomes the bottleneck at packet rates approaching the upper
    /// end of what a single core can process (5K+ pps).
    ///
    /// Each invocation of `f` runs over the same buffer
    /// [`with_datagram()`](Self::with_datagram) uses: on io_uring and in a
    /// `--cfg ringline_uring_backend` build, the kernel-provided buffer, which
    /// is queued for return after the callback for its last datagram and
    /// returned once per loop pass; on mio outside `ringline_uring_backend`, a
    /// `Vec` the backend copied the datagram into when it received it.
    pub fn recv_batch<F>(&mut self, max: usize, f: F) -> UdpRecvBatchFuture<'_, F>
    where
        F: FnMut(&[u8], SocketAddr) + Unpin,
    {
        debug_assert!(max > 0, "recv_batch max must be at least 1");
        UdpRecvBatchFuture {
            udp_index: self.udp_index,
            max,
            f: Some(f),
            _borrow: PhantomData,
        }
    }
}

impl UdpSendHalf {
    /// Returns the UDP socket index within this worker.
    pub fn index(&self) -> usize {
        self.udp_index as usize
    }

    /// Resolve when [`UdpSendHalf::send_to`] can take a datagram: this socket
    /// has a free send slot and the worker's send copy pool has a free slot.
    ///
    /// Use this to back off when [`UdpSendHalf::send_to`] returns
    /// [`crate::error::UdpSendError::PoolExhausted`], rather than busy-looping.
    /// On the io_uring backend and in a `--cfg ringline_uring_backend` build,
    /// the future suspends until a send completion on this socket frees a
    /// socket slot, or any send on the worker, TCP and TLS included, returns a
    /// pool slot. On mio outside `ringline_uring_backend`, sends are
    /// synchronous; this future yields to the executor once and then resolves,
    /// so callers can still use it to stay backend-agnostic.
    pub fn send_ready(&mut self) -> UdpSendReadyFuture<'_> {
        UdpSendReadyFuture {
            udp_index: self.udp_index,
            _borrow: PhantomData,
            yielded: false,
        }
    }

    /// Send a datagram to the given peer (fire-and-forget, copying).
    ///
    /// On the io_uring backend and in a `--cfg ringline_uring_backend` build,
    /// this copies `data` into the send pool and submits a send SQE; up to
    /// [`udp_send_slots`](crate::ConfigBuilder::udp_send_slots) sends can be in
    /// flight per socket. On mio outside `ringline_uring_backend`, it is a
    /// synchronous non-blocking send, and `WouldBlock` is surfaced as
    /// [`crate::error::UdpSendError::PoolExhausted`] so callers have a single
    /// "try again later" branch on both backends.
    ///
    /// # Errors
    ///
    /// On mio outside `ringline_uring_backend`, the call returns the error of
    /// its own send, or an ICMP error the kernel has queued on a connected
    /// socket from an earlier datagram (a send to the connected peer is sent
    /// again once after an `ECONNREFUSED`).
    ///
    /// On the io_uring backend and in a `--cfg ringline_uring_backend` build,
    /// `Ok(())` means the send was submitted. A send that then fails in the
    /// kernel is reported on a later call, and the error is not tied to a
    /// datagram: the socket keeps the first such error since the last report,
    /// and the next `send_to` or `send_to_gso` on the socket returns it as
    /// [`UdpSendError::Io`](crate::error::UdpSendError::Io) without sending
    /// its own datagram, as does [`take_error`](Self::take_error). Either one
    /// clears it. A payload longer than a UDP datagram can carry (65,507 bytes
    /// to an IPv4 or IPv4-mapped IPv6 peer, 65,527 to another IPv6 peer) is
    /// refused at once with `EMSGSIZE`, on both backends.
    ///
    /// The `ringline/udp` `op=datagrams_sent` metric counts a send once it has
    /// succeeded: at completion on io_uring and in a
    /// `--cfg ringline_uring_backend` build, at the call on mio outside
    /// `ringline_uring_backend`.
    ///
    /// # Ordering
    ///
    /// On the io_uring backend and in a `--cfg ringline_uring_backend` build,
    /// datagrams sent on one socket can leave, and arrive, in a different
    /// order from the calls while the socket's send buffer is full: sends in
    /// flight at once are not ordered with each other. On a loopback interface
    /// with a rate-limiting qdisc, 2% to 14% of datagrams arrived behind a
    /// later one (release build, Linux 6.12 and 7.1), and 15% to 32% with the
    /// sender and receiver on one CPU. A send to the connected peer that is
    /// sent again after an `ECONNREFUSED` can also arrive after later sends.
    /// On mio outside `ringline_uring_backend`, sends happen during the call,
    /// in call order.
    ///
    /// With [`udp_send_slots`](crate::ConfigBuilder::udp_send_slots) set to 1,
    /// a socket's sends leave in call order on io_uring and in a
    /// `--cfg ringline_uring_backend` build: the next send is submitted only
    /// after the previous one completes, so `send_to` returns
    /// [`PoolExhausted`](crate::error::UdpSendError::PoolExhausted) until then.
    /// In a loopback test of one task sending 1,200-byte datagrams
    /// (Linux 6.12 and 7.1, release build), one slot took 14% to 158% longer
    /// than 256 slots to send 200,000 datagrams with no qdisc on the
    /// interface, where the send buffer did not fill, and with a full send
    /// buffer and sender and receiver on one CPU it received 18% to 36% fewer
    /// datagrams per second.
    pub fn send_to(&self, peer: SocketAddr, data: &[u8]) -> Result<(), crate::error::UdpSendError> {
        with_state(|driver, _executor| driver.udp_send(self.udp_index, peer, data, None))
    }

    /// Take the socket's pending send error, clearing it.
    ///
    /// On the io_uring backend and in a `--cfg ringline_uring_backend` build,
    /// this is the first error a send on this socket completed with since the
    /// last report, which the next [`send_to`](Self::send_to) would otherwise
    /// return. On mio outside `ringline_uring_backend`, where sends return
    /// their own errors, it reads and clears the socket's `SO_ERROR`, such as
    /// an ICMP error queued on a connected socket; the worker's receive on the
    /// socket usually takes such an error first, so there this usually returns
    /// `Ok(None)`. `Ok(None)` when there is none.
    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        with_state(|driver, _executor| driver.udp_take_error(self.udp_index))
    }

    /// Send `data` segmented into back-to-back `segment_size`-byte UDP
    /// datagrams in a *single* `sendmsg` syscall, using Linux GSO
    /// (`UDP_SEGMENT`).
    ///
    /// `data.len()` must be a positive multiple of `segment_size`, except
    /// the final packet may be shorter — the kernel splits the buffer
    /// at every `segment_size` boundary and sends a smaller trailing
    /// packet for any remainder.
    ///
    /// On the io_uring backend and in a `--cfg ringline_uring_backend` build,
    /// this attaches the cmsg to the existing per-slot `msghdr` and submits
    /// one SQE — at high packet rates this is several times faster than
    /// calling `send_to` per datagram. On mio outside `ringline_uring_backend`
    /// (which doesn't have a built-in place to bolt on cmsgs), this falls back
    /// to calling the underlying `send_to` once per `segment_size` chunk,
    /// without the syscall savings. The two paths differ in these ways: mio
    /// outside `ringline_uring_backend` has no limit on the total length, sends
    /// chunk by chunk and returns at the first failure with the earlier chunks
    /// already sent (so a retry after `PoolExhausted` sends those chunks
    /// again), whereas io_uring and `ringline_uring_backend` refuse a send
    /// before sending any of it. `DATAGRAMS_SENT` moves once per chunk sent on
    /// mio outside `ringline_uring_backend`, and once per GSO send that
    /// completes without error on io_uring and in a
    /// `--cfg ringline_uring_backend` build.
    ///
    /// Errors:
    /// - `Io(InvalidInput)` on io_uring and in a `--cfg ringline_uring_backend`
    ///   build if `data` is too large for the send pool slot, and on every
    ///   backend if `segment_size` is zero or larger than `data`.
    /// - `PoolExhausted` if no free slot is currently available (on mio outside
    ///   `ringline_uring_backend`, if a chunk's send would block) — wait on
    ///   [`send_ready`](Self::send_ready) and retry.
    /// - On io_uring and in a `--cfg ringline_uring_backend` build,
    ///   `SubmissionQueueFull` if the ring refuses the send.
    /// - On mio outside `ringline_uring_backend`, the `Io` error of a chunk's
    ///   send, as `send_to` describes.
    /// - On io_uring and in a `--cfg ringline_uring_backend` build,
    ///   `Io(EMSGSIZE)` if `data` is longer than one UDP datagram can carry,
    ///   and an earlier send's error, as [`send_to`](Self::send_to) describes.
    ///
    /// Sends on one socket are not ordered on io_uring or in a
    /// `--cfg ringline_uring_backend` build while its send buffer is full; see
    /// the Ordering section of [`send_to`](Self::send_to).
    pub fn send_to_gso(
        &self,
        peer: SocketAddr,
        data: &[u8],
        segment_size: u16,
    ) -> Result<(), crate::error::UdpSendError> {
        with_state(|driver, _executor| {
            driver.udp_send(self.udp_index, peer, data, Some(segment_size))
        })
    }
}

/// Future returned by [`UdpRecvHalf::recv_from()`].
pub struct UdpRecvFuture<'a> {
    udp_index: u32,
    /// Holds the half's borrow: the socket has one receive waiter slot.
    _borrow: PhantomData<&'a mut UdpRecvHalf>,
}

impl Future for UdpRecvFuture<'_> {
    type Output = (Vec<u8>, SocketAddr);

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        with_state(|driver, executor| {
            let idx = self.udp_index as usize;
            if idx < executor.udp_recv_queues.len()
                && let Some(mut entry) = executor.udp_recv_queues[idx].pop_front()
            {
                // GRO-coalesced entry: hand out ONE datagram per call (the
                // docs promise "the next datagram"). Returning the whole
                // coalesced blob concatenated N datagrams into one.
                if entry.segment_size != 0 {
                    let (start, end) = entry.next_segment_range();
                    let peer = entry.peer;
                    let seg = entry.data()[start..end].to_vec();
                    entry.consumed = end as u32;
                    if entry.exhausted() {
                        if let Some(bid) = entry.bid_to_release() {
                            driver.release_udp_buf(self.udp_index, bid);
                        }
                    } else {
                        executor.udp_recv_queues[idx].push_front(entry);
                    }
                    return Poll::Ready((seg, peer));
                }
                let bid = entry.bid_to_release();
                let owned = entry.into_owned();
                if let Some(bid) = bid {
                    driver.release_udp_buf(self.udp_index, bid);
                }
                return Poll::Ready(owned);
            }
            // Register as waiter so the CQE handler wakes us. `&mut self` allows
            // one live future on this half. A dropped future leaves its task id
            // here, so an overwrite is correct.
            let task_id = CURRENT_TASK_ID.with(|c| c.get());
            if idx < executor.udp_recv_waiters.len() {
                executor.udp_recv_waiters[idx] = Some(task_id);
            }
            pending(cx)
        })
    }
}

/// Future returned by [`UdpRecvHalf::with_datagram()`].
///
/// The callback is invoked over a borrowed slice into the kernel-provided
/// buffer (io_uring and `--cfg ringline_uring_backend`), which makes it a
/// zero-copy alternative to [`UdpRecvHalf::recv_from()`], or, on mio outside
/// `ringline_uring_backend`, the `Vec` the backend copied the datagram into
/// when it received it. When backed by a provided buffer ring, the buffer is
/// queued for return to the ring when the callback for its last datagram
/// returns.
pub struct UdpWithDatagramFuture<'a, F, R>
where
    F: FnMut(&[u8], SocketAddr) -> R + Unpin,
{
    udp_index: u32,
    f: Option<F>,
    _marker: std::marker::PhantomData<fn() -> R>,
    /// See [`UdpRecvFuture`].
    _borrow: PhantomData<&'a mut UdpRecvHalf>,
}

impl<F, R> Future for UdpWithDatagramFuture<'_, F, R>
where
    F: FnMut(&[u8], SocketAddr) -> R + Unpin,
{
    type Output = R;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<R> {
        let this = self.get_mut();
        with_state(|driver, executor| {
            let idx = this.udp_index as usize;
            if idx < executor.udp_recv_queues.len()
                && let Some(mut entry) = executor.udp_recv_queues[idx].pop_front()
            {
                let f = this
                    .f
                    .as_mut()
                    .expect("UdpWithDatagramFuture polled after Ready");
                // One datagram per call: for a GRO-coalesced entry, run the
                // callback on the next segment and keep the remainder queued.
                let (start, end) = entry.next_segment_range();
                let mut release = ReleaseUdpBuf::new(driver, this.udp_index, &entry);
                let r = f(&entry.data()[start..end], entry.peer);
                this.f.take();
                entry.consumed = end as u32;
                if !entry.exhausted() {
                    release.bid = None;
                    executor.udp_recv_queues[idx].push_front(entry);
                }
                return Poll::Ready(r);
            }
            let task_id = CURRENT_TASK_ID.with(|c| c.get());
            if idx < executor.udp_recv_waiters.len() {
                executor.udp_recv_waiters[idx] = Some(task_id);
            }
            pending(cx)
        })
    }
}

/// Returns a popped datagram's ring buffer when dropped, including when the
/// receive callback panics. A task that panics in a callback leaves the worker
/// running, and a lost buffer shrinks the socket's ring for good.
struct ReleaseUdpBuf<'a> {
    driver: &'a mut ActiveDriver,
    udp_index: u32,
    /// `None` when the entry goes back on the queue, and on mio outside
    /// `ringline_uring_backend`.
    bid: Option<u16>,
}

impl<'a> ReleaseUdpBuf<'a> {
    fn new(
        driver: &'a mut ActiveDriver,
        udp_index: u32,
        entry: &crate::runtime::PendingUdpDatagram,
    ) -> Self {
        ReleaseUdpBuf {
            driver,
            udp_index,
            bid: entry.bid_to_release(),
        }
    }
}

impl Drop for ReleaseUdpBuf<'_> {
    fn drop(&mut self) {
        if let Some(bid) = self.bid {
            self.driver.release_udp_buf(self.udp_index, bid);
        }
    }
}

/// Future returned by [`UdpRecvHalf::recv_batch()`].
///
/// Drains up to `max` queued datagrams on the first poll where at
/// least one is available, one callback per datagram, counting each GRO
/// segment as a datagram. Returns the count of datagrams drained
/// (between 1 and `max`). See [`UdpRecvHalf::recv_batch`] for the rationale
/// on choosing `max`.
pub struct UdpRecvBatchFuture<'a, F>
where
    F: FnMut(&[u8], SocketAddr) + Unpin,
{
    udp_index: u32,
    max: usize,
    f: Option<F>,
    /// See [`UdpRecvFuture`].
    _borrow: PhantomData<&'a mut UdpRecvHalf>,
}

impl<F> Future for UdpRecvBatchFuture<'_, F>
where
    F: FnMut(&[u8], SocketAddr) + Unpin,
{
    type Output = usize;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<usize> {
        let this = self.get_mut();
        with_state(|driver, executor| {
            let idx = this.udp_index as usize;
            if idx >= executor.udp_recv_queues.len() || executor.udp_recv_queues[idx].is_empty() {
                let task_id = CURRENT_TASK_ID.with(|c| c.get());
                if idx < executor.udp_recv_waiters.len() {
                    executor.udp_recv_waiters[idx] = Some(task_id);
                }
                return pending(cx);
            }

            let f = this
                .f
                .as_mut()
                .expect("UdpRecvBatchFuture polled after Ready");

            let mut drained: usize = 0;
            while drained < this.max
                && let Some(mut entry) = executor.udp_recv_queues[idx].pop_front()
            {
                let mut release = ReleaseUdpBuf::new(driver, this.udp_index, &entry);
                let peer = entry.peer;
                // One callback per datagram, and `max` counts datagrams: a
                // GRO-coalesced entry is split into its segments, and one
                // that `max` ends inside goes back on the queue holding its
                // buffer (D21).
                drained += entry.take_segments(this.max - drained, |seg| f(seg, peer));
                if !entry.exhausted() {
                    release.bid = None;
                    executor.udp_recv_queues[idx].push_front(entry);
                }
            }
            this.f.take();
            Poll::Ready(drained)
        })
    }
}

/// Future returned by [`UdpRecvHalf::recv_batch_timed()`].
///
/// Identical to [`UdpRecvBatchFuture`] except the callback receives
/// the driver-captured arrival timestamp as a third argument.
pub struct UdpRecvBatchTimedFuture<'a, F>
where
    F: FnMut(&[u8], SocketAddr, Instant) + Unpin,
{
    udp_index: u32,
    max: usize,
    f: Option<F>,
    /// See [`UdpRecvFuture`].
    _borrow: PhantomData<&'a mut UdpRecvHalf>,
}

impl<F> Future for UdpRecvBatchTimedFuture<'_, F>
where
    F: FnMut(&[u8], SocketAddr, Instant) + Unpin,
{
    type Output = usize;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<usize> {
        let this = self.get_mut();
        with_state(|driver, executor| {
            let idx = this.udp_index as usize;
            if idx >= executor.udp_recv_queues.len() || executor.udp_recv_queues[idx].is_empty() {
                let task_id = CURRENT_TASK_ID.with(|c| c.get());
                if idx < executor.udp_recv_waiters.len() {
                    executor.udp_recv_waiters[idx] = Some(task_id);
                }
                return pending(cx);
            }

            let f = this
                .f
                .as_mut()
                .expect("UdpRecvBatchTimedFuture polled after Ready");

            let mut drained: usize = 0;
            while drained < this.max
                && let Some(mut entry) = executor.udp_recv_queues[idx].pop_front()
            {
                let mut release = ReleaseUdpBuf::new(driver, this.udp_index, &entry);
                let recv_at = entry.recv_at;
                let peer = entry.peer;
                // As in `UdpRecvBatchFuture`; the segments of a coalesced
                // entry share its arrival timestamp.
                drained += entry.take_segments(this.max - drained, |seg| f(seg, peer, recv_at));
                if !entry.exhausted() {
                    release.bid = None;
                    executor.udp_recv_queues[idx].push_front(entry);
                }
            }
            this.f.take();
            Poll::Ready(drained)
        })
    }
}

/// Future returned by [`UdpSendHalf::send_ready()`].
pub struct UdpSendReadyFuture<'a> {
    /// Mio outside `ringline_uring_backend`: whether this future has yielded
    /// once (cooperative backoff).
    yielded: bool,
    udp_index: u32,
    /// Holds the half's borrow: the socket has one send waiter slot.
    _borrow: PhantomData<&'a mut UdpSendHalf>,
}

impl Future for UdpSendReadyFuture<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let udp_index = self.udp_index;
        with_state(|driver, executor| {
            driver.poll_udp_send_ready(executor, udp_index, &mut self.yielded, cx)
        })
    }
}
