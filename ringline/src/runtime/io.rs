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
use crate::driver_ops::DriverOps;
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
// `offer_for_park` declines an offer made from inside the connection's own
// reader callback, while it is the innermost one running. `with_bytes` takes
// the request out of the driver before its callback runs. A
// `forward_recv_buf` that detaches the accumulator takes it out during the
// callback. `holds_unread` returns false
// for a request taken out either way (#669).
#[cfg(has_io_uring)]
thread_local! {
    static READER_CALLBACK_CONN: std::cell::Cell<Option<u32>> =
        const { std::cell::Cell::new(None) };
}

/// Marks `conn_index`'s reader callback as running until dropped, then
/// restores the previous value. Only the innermost running callback is
/// recorded, so while a nested callback on another connection runs, the
/// outer connection is not detected.
#[cfg(has_io_uring)]
struct ReaderCallback(Option<u32>);

#[cfg(has_io_uring)]
impl ReaderCallback {
    fn enter(conn_index: u32) -> Self {
        ReaderCallback(READER_CALLBACK_CONN.with(|c| c.replace(Some(conn_index))))
    }
}

#[cfg(has_io_uring)]
impl Drop for ReaderCallback {
    fn drop(&mut self) {
        READER_CALLBACK_CONN.with(|c| c.set(self.0));
    }
}

/// Whether the innermost reader callback running on this thread is
/// `conn_index`'s.
#[cfg(has_io_uring)]
pub(crate) fn in_reader_callback(conn_index: u32) -> bool {
    READER_CALLBACK_CONN.with(|c| c.get() == Some(conn_index))
}

/// Runs `f` as if inside `conn_index`'s reader callback, for unit tests that
/// call `forward_recv_buf` directly.
#[cfg(all(has_io_uring, test))]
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
fn worker_exited() -> io::Error {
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
/// The poll does not fire on a close_notify sent without a FIN; the alert is
/// read when a receive next completes.
///
/// On mio, while no receive is in flight on a plaintext connection, the
/// runtime asks the socket to report the peer's FIN or reset, or queued
/// bytes. A FIN or reset with no bytes queued is recorded as a parked read
/// would record it. Queued bytes stay in the socket until a read parks, and a
/// FIN or reset behind them is seen when a read reaches it. A TLS connection
/// on mio reads its socket, 8 KiB at a time, whenever it is readable, and
/// decrypts into the accumulator.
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
/// The mio backend does not implement Unix-domain connects: awaiting the
/// builder resolves to an error there, on every platform that uses mio
/// (macOS, `force-mio`). On io_uring, a path longer than `sun_path` allows
/// (107 bytes) resolves to an error of kind `InvalidInput`.
///
/// A listener whose backlog is full refuses the connect with `EAGAIN`, and on
/// io_uring nothing reports when a backlog slot frees. With a
/// [`timeout`](UnixConnect::timeout), the connect is retried until the
/// timeout runs out, with waits from 50 µs doubling to 10 ms, and then
/// resolves [`TimedOut`](io::ErrorKind::TimedOut). It can succeed once the
/// listener accepts: retries run at most 10 ms apart, and a slot another
/// client takes first is not reserved for this connect. Without a timeout it
/// resolves [`WouldBlock`](io::ErrorKind::WouldBlock) (`raw_os_error()` is
/// `EAGAIN`) at once. A connect the submission queue refuses is handled the
/// same way (see [`connect`]'s "Ring backpressure"), except that its
/// `WouldBlock` has no `raw_os_error()`.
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
        path: path.as_ref().to_path_buf(),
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

/// Builder for an outbound Unix-domain connection, from [`connect_unix`].
///
/// Nothing is submitted until the builder is awaited. There is no `tls` method;
/// see [`connect_unix`].
#[must_use = "a connect builder does nothing until awaited"]
pub struct UnixConnect {
    path: std::path::PathBuf,
    timeout: Option<Duration>,
}

impl UnixConnect {
    /// Fail the connect if it has not completed within `timeout`.
    ///
    /// See [`TcpConnect::timeout`] for how the duration is treated. On
    /// io_uring a full listener backlog, and a connect the submission queue
    /// refuses, are retried until the timeout runs out (see [`connect_unix`]
    /// and [`connect`]).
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
                target: ConnectTarget::Unix { path: self.path },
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
        path: std::path::PathBuf,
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
/// poll pass is dropped without running the code after its `.await`.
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

/// Bytes a zero-copy `forward_recv_buf` detached from the accumulator during
/// the closure that just ran, cleared as it is read.
///
/// The forward already removed them, so the delivery path must advance by what
/// the closure reported consuming *minus* this. Read it unconditionally after
/// every closure call, including the ones that report consuming nothing, or a
/// stale count would shorten a later consume.
#[cfg(has_io_uring)]
#[inline]
fn take_forward_zc_consumed(driver: &mut crate::backend::ActiveDriver, conn_index: u32) -> usize {
    let forwarded = std::mem::replace(&mut driver.forward_zc_consumed[conn_index as usize], 0);
    if forwarded != 0 {
        // The closure has returned, so nothing borrows the forwarded bytes.
        driver.forward_zc_held[conn_index as usize] = None;
    }
    forwarded as usize
}

/// Zero-copy send guard over a detached slice of a connection's receive
/// accumulator.
///
/// `forward_recv_buf` uses this when the bytes it was handed are
/// accumulator-backed rather than a single kernel buffer. Holding the `Bytes`
/// keeps the allocation alive until the kernel posts the ZC notification (on
/// a Unix-domain connection, until the plain `sendmsg` completes), so the
/// message reaches the wire without being copied into a send-pool slot.
/// The memory is a plain heap allocation, not a registered region.
#[cfg(has_io_uring)]
struct AccumulatorGuard(bytes::Bytes);

#[cfg(has_io_uring)]
impl crate::guard::SendGuard for AccumulatorGuard {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    fn region(&self) -> crate::buffer::fixed::RegionId {
        crate::buffer::fixed::RegionId::UNREGISTERED
    }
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

    /// See `Connection::offer_for_park`.
    #[cfg_attr(not(feature = "unstable-accept"), allow(dead_code))]
    pub(crate) fn offer_for_park(&self, state: Option<crate::park::ParkState>) {
        let _ = try_with_state(|driver, _| {
            #[cfg(has_io_uring)]
            {
                if driver.connections.generation(self.conn_index) == self.generation {
                    driver.offer_park(self.conn_index, state);
                }
            }
            #[cfg(not(has_io_uring))]
            {
                let _ = (driver, state);
            }
        });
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
            #[cfg(has_io_uring)]
            let conn_index = self.conn_index;
            let result = match catch_unwind(AssertUnwindSafe(|| {
                #[cfg(has_io_uring)]
                let _cb = ReaderCallback::enter(conn_index);
                f(data)
            })) {
                Ok(result) => result,
                Err(panic) => {
                    // A forward inside the closure recorded a count for this
                    // call's consume; clear it, or the next read consumes
                    // less than its closure reports (PL9).
                    #[cfg(has_io_uring)]
                    take_forward_zc_consumed(driver, conn_index);
                    resume_unwind(panic)
                }
            };
            #[cfg(has_io_uring)]
            let forwarded = take_forward_zc_consumed(driver, self.conn_index);
            #[cfg(not(has_io_uring))]
            let forwarded = 0usize;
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
            // Once the Close is submitted, the copy path's `send` refuses
            // without committing anything; the zero-copy branch would queue
            // a send that is never driven.
            #[cfg(has_io_uring)]
            let closing = driver.send_queues[conn_index as usize].close_submitted;

            // The bytes are in the accumulator. Copying the whole message into
            // a send-pool slot is what made ringline lose to its own mio
            // fallback at 16 KiB (#397) — 93.9% of forwards took this path,
            // averaging 15 KB copied per operation. Detach the accumulator
            // instead (O(1) freeze) and send it under a guard, so the message
            // reaches the wire uncopied.
            //
            // Only when the forward covers the whole accumulator: then the
            // detach is a single `take_frozen` with no remainder to put back,
            // and "forwarded" and "consumed" cannot disagree about which bytes
            // went out. Anything else keeps the copy path.
            //
            // And only inside this connection's reader closure, whose
            // delivery path reads `forward_zc_consumed` when it returns. A
            // slice kept from a `with_bytes` callback can have the range
            // `put_back` gave the accumulator, so it matches the check below
            // after the callback has returned; detaching then would leave a
            // count that makes the next read consume less than its closure
            // reports, so the read after it delivers those bytes again.
            #[cfg(has_io_uring)]
            if !closing && in_reader_callback(conn_index) {
                let whole = {
                    let acc = driver.accumulators.data(conn_index);
                    !acc.is_empty()
                        && acc.len() == data.len()
                        && std::ptr::eq(acc.as_ptr(), data.as_ptr())
                };
                if whole {
                    let frozen = driver.accumulators.take_frozen(conn_index);
                    debug_assert_eq!(frozen.len(), data.len());
                    // The delivery future must not also advance past these
                    // bytes — they are no longer in the accumulator.
                    driver.forward_zc_consumed[conn_index as usize] = frozen.len() as u32;
                    let token = self.id();
                    // A refused send drops the guard; this handle puts the
                    // bytes back, so nothing is committed on `Err`. After a
                    // send that copied and dropped the guard, it is what
                    // keeps `data` allocated while the caller's closure runs.
                    let keep = frozen.clone();
                    // `guard()` honours `send_zc_threshold`, so a forward below
                    // it still folds into a copy exactly as before. The id
                    // settles when the guarded (or folded) send completes.
                    let id = executor.register_send(conn_index);
                    let result = send_ctx(driver, executor, conn_index)
                        .send_parts(token)
                        .and_then(|builder| {
                            builder
                                .without_zero_copy_cap()
                                .guard(crate::guard::GuardBox::new(AccumulatorGuard(frozen)))
                                .submit_awaited(id)
                        });
                    if let Err(e) = result {
                        executor.withdraw_send(id);
                        driver.accumulators.put_back(conn_index, keep);
                        driver.forward_zc_consumed[conn_index as usize] = 0;
                        return Err(e);
                    }
                    driver.forward_zc_held[conn_index as usize] = Some(keep);
                    driver.forwards_recv_buf[conn_index as usize] = true;
                    return Ok(SendCompletion::pending(conn_index, self.generation, id));
                }
            }

            // Not the whole accumulator, outside the connection's reader
            // closure, a submitted Close, or mio: copy send, as `send`.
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

    /// A forward from this connection to the sink connection that sends from
    /// this connection's accumulator. Refuses, resolving on the first poll: a
    /// forward already running from this connection (`EBUSY`), a stale source
    /// or sink (`EPIPE`) and a TLS sink (`EPROTOTYPE`).
    #[cfg(has_io_uring)]
    pub(crate) fn forward_to<'a>(
        &self,
        sink_index: u32,
        sink_generation: u32,
        len: usize,
    ) -> ForwardFuture<'a> {
        let refusal = try_with_state(|driver, _| {
            let refusal = if driver.connections.generation(self.conn_index) != self.generation {
                Some(libc::EPIPE)
            } else if driver
                .connections
                .get(self.conn_index)
                .is_some_and(|c| c.direct_forwarding)
            {
                Some(libc::EBUSY)
            } else if driver.connections.generation(sink_index) != sink_generation {
                Some(libc::EPIPE)
            } else if driver.tls_table.as_ref().is_some_and(|t| t.has(sink_index)) {
                Some(libc::EPROTOTYPE)
            } else {
                None
            };
            if refusal.is_none()
                && let Some(cs) = driver.connections.get_mut(self.conn_index)
            {
                cs.direct_forwarding = true;
            }
            refusal
        })
        .unwrap_or(Some(libc::EPIPE));
        ForwardFuture {
            conn_index: self.conn_index,
            generation: self.generation,
            refused: refusal,
            direct: refusal.is_none().then_some(DirectForward {
                sink_index,
                sink_generation,
                len: len as u64,
                forwarded: 0,
                in_flight: None,
            }),
            _borrow: PhantomData,
            _not_send: PhantomData,
        }
    }

    /// See [`RecvHalf::forward_to_conn`].
    #[cfg(not(has_io_uring))]
    pub(crate) fn forward_to<'a>(
        &self,
        sink_index: u32,
        sink_generation: u32,
        len: usize,
    ) -> ForwardFuture<'a> {
        let source = self.conn_index;
        let generation = self.generation;
        let armed = try_with_state(|driver, executor| {
            let src = source as usize;
            if driver.connections.generation(source) != generation
                || driver.connections.generation(sink_index) != sink_generation
            {
                return Err(libc::EPIPE);
            }
            // Returned, not asserted: `EBUSY` is a documented error of this
            // function, and a `debug_assert` here made that documented path
            // unreachable in every debug build — which is every test run and
            // all of CI. A caller matching on EBUSY worked in release and
            // panicked under test.
            if driver.forward_conn[src].is_some() {
                return Err(libc::EBUSY);
            }
            // A forward writes bytes onto the sink as they are — nothing on
            // this path encrypts. Queuing plaintext on a TLS connection would
            // put it on the wire in the clear, so refuse rather than do it.
            if driver.tls_table.as_ref().is_some_and(|t| t.has(sink_index)) {
                return Err(libc::EPROTOTYPE);
            }
            driver.forward_conn[src] = Some(crate::backend::portable::driver::MioForwardState {
                sink_index,
                sink_generation,
                len: len as u64,
                forwarded: 0,
            });
            driver.forward_feeder[sink_index as usize] = Some(source);
            // A forward that ended with its slot's previous occupant may have
            // left a result nobody took; it is not this forward's.
            driver.forward_done[src] = None;

            // Bytes the connection already received but the handler never
            // consumed are part of the forward, as on io_uring, where the
            // forward sends from the accumulator. This
            // also settles a forward that is satisfied on the spot (`len == 0`,
            // or the accumulator already covered it), which must not park for a
            // read that is never coming.
            driver.forward_take_accumulated(source);
            // The forward wants the source's bytes: the source's `Recv` is
            // armed now, or held while the sink is at `forward_hold_cap`.
            if driver.forward_conn[src].is_some()
                && let Some(err) = driver.arm_recv(source, None)
            {
                executor.fail_recv(source, generation, err);
            }
            Ok(())
        })
        .unwrap_or(Err(libc::EPIPE));
        ForwardFuture {
            conn_index: source,
            generation,
            refused: armed.err(),
            _borrow: PhantomData,
            _not_send: PhantomData,
        }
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

    /// See [`SendHalf::zero_copy_capped`].
    #[cfg(has_io_uring)]
    pub(crate) fn zero_copy_capped(&self) -> bool {
        try_with_state(|driver, _| {
            driver.connections.generation(self.conn_index) == self.generation
                && !driver
                    .tls_table
                    .as_ref()
                    .is_some_and(|t| t.has(self.conn_index))
                && driver.send_slab.zero_copy_over_cap(
                    self.conn_index,
                    self.generation,
                    driver.zero_copy_hold_cap,
                )
        })
        .unwrap_or(false)
    }

    /// See [`SendHalf::send_parts`].
    #[cfg(has_io_uring)]
    pub(crate) fn send_parts(&self) -> AsyncSendBuilder {
        AsyncSendBuilder {
            token: self.id(),
            _not_send: PhantomData,
        }
    }

    // ── Send (awaitable) ─────────────────────────────────────────────

    /// See [`SendHalf::send`].
    pub(crate) fn send(&self, data: &[u8]) -> io::Result<SendCompletion> {
        try_with_state(|driver, executor| {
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
        SendBufferSize {
            conn_index: self.conn_index,
            generation: self.generation,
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
    /// than waiting for a turn it could no longer use. Already-submitted sends
    /// are left alone: their bytes may already be on the way, and the FIN is
    /// ordered behind them. Plain `send` is unaffected either way.
    pub(crate) fn shutdown_write(&self) {
        try_with_state(|driver, executor| {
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
        #[cfg(has_io_uring)]
        {
            driver.close_connection_graceful(self.conn_index);
            driver.sync_sealed(executor);
        }
        #[cfg(not(has_io_uring))]
        driver.close_connection(self.conn_index);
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
            let state = &driver.send_queues[idx];
            if state.aborted || state.close_submitted {
                return;
            }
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
                .map(|cs| cs.generation == self.generation && !cs.close_requested())
                .unwrap_or(false)
        })
        .unwrap_or(false)
    }

    /// See [`Connection::is_recv_direct`].
    pub(crate) fn is_recv_direct(&self) -> bool {
        #[cfg(has_io_uring)]
        {
            try_with_state(|driver, _| {
                driver
                    .connections
                    .get(self.conn_index)
                    .is_some_and(|cs| cs.generation == self.generation && cs.recv_direct)
            })
            .unwrap_or(false)
        }
        #[cfg(not(has_io_uring))]
        {
            try_with_state(|driver, _| {
                driver
                    .connections
                    .get(self.conn_index)
                    .is_some_and(|cs| cs.generation == self.generation)
                    && driver.recv_direct(self.conn_index)
            })
            .unwrap_or(false)
        }
    }
}

// ── AsyncSendBuilder ─────────────────────────────────────────────────

#[cfg(has_io_uring)]
/// Builder for scatter-gather sends in the async API.
///
/// From [`SendHalf::send_parts`]. [`build`](Self::build) takes a closure that
/// chains `.copy()` and `.guard()` and ends with `.submit()`;
/// [`submit_batch`](Self::submit_batch) takes pre-classified `SendPart`s. Both
/// submit the send at the call and return a [`SendCompletion`]; dropping it
/// does not cancel the send.
///
/// `!Send`: its connection id names a slot in its worker's table, and a send
/// through it on another worker would go out on that worker's connection.
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ringline::AsyncSendBuilder>();
/// ```
pub struct AsyncSendBuilder {
    token: ConnId,
    /// Makes the type `!Send`: a send on another worker would index that
    /// worker's table.
    _not_send: PhantomData<*const ()>,
}

#[cfg(has_io_uring)]
impl AsyncSendBuilder {
    /// Build and submit the send by calling the provided closure with a
    /// `SendBuilder`, and return a [`SendCompletion`] that resolves with the
    /// total length of its parts once the send completes.
    ///
    /// The closure chains `.copy()` / `.guard()` calls and ends with
    /// `.submit()`. `submit` refuses a batch that carries no bytes with
    /// `InvalidInput`, and refuses with `Other` one that would take a
    /// send-pool slot while a bounded send waits on the connection. A `build`
    /// that submits nothing is refused with
    /// `InvalidInput`: a closure that returns `Ok` without a successful
    /// `submit`, including one that discards `submit`'s error, sent nothing.
    ///
    /// # Example
    /// ```no_run
    /// # async fn example(tx: &mut ringline::SendHalf) -> std::io::Result<()> {
    /// let sent = tx.send_parts().build(|b| {
    ///     b.copy(b"header").submit()
    /// })?;
    /// sent.await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), it returns `NotConnected` and does not
    /// call the closure.
    pub fn build<F>(self, f: F) -> io::Result<SendCompletion>
    where
        F: FnOnce(crate::handler::SendBuilder<'_, '_>) -> io::Result<()>,
    {
        try_with_state(|driver, executor| {
            let conn_index = self.token.index;
            let id = executor.register_send(conn_index);
            let unwinding = WithdrawUnlessDisarmed(Some(id));
            let mut ctx = send_ctx(driver, executor, conn_index);
            let builder = ctx.send_parts_awaited(self.token, id);
            let built = f(builder);
            unwinding.disarm();
            if let Err(e) = built {
                executor.withdraw_send(id);
                return Err(e);
            }
            if !ctx.parts_id_carried {
                executor.withdraw_send(id);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the build closure submitted no send",
                ));
            }
            Ok(SendCompletion::pending(
                conn_index,
                self.token.generation,
                id,
            ))
        })
        .unwrap_or_else(|| Err(worker_exited()))
    }

    /// Submit a scatter-gather send from pre-classified `SendPart`s, and
    /// return the number of parts submitted (always `parts.len()`) with a
    /// [`SendCompletion`] that resolves when the batch has been sent.
    ///
    /// This avoids the lifetime constraints of the closure-based [`build()`](Self::build),
    /// allowing callers to mix copy and guard parts in a single SQE from borrowed data.
    ///
    /// All parts go into a single SQE. If the batch exceeds the internal
    /// iovec or guard limits, or on a plaintext connection its copy parts
    /// together exceed one send-pool slot, the entire batch is rejected with
    /// `Err` (`InvalidInput`; nothing is sent, guard parts are dropped): the
    /// call never consumes a prefix. Callers wanting larger batches should
    /// split them (ringline-redis flushes at 8 guards or 17 iovecs). A batch
    /// that is empty or carries no bytes is rejected with `InvalidInput`.
    /// A batch that needs a send slab entry is rejected with `Other` when the
    /// slab is full, or when the connection holds
    /// [`zero_copy_hold_cap`](crate::ConfigBuilder::zero_copy_hold_cap)
    /// entries while the slab is over half used. A batch that would take a
    /// send-pool slot (copy parts, any batch on TLS, or one below
    /// `send_zc_threshold`) is rejected with `Other` while a bounded send
    /// waits on the connection.
    ///
    /// Awaiting the future parks the task until the kernel signals the send,
    /// which returns control to the event loop so completions are reaped and
    /// send-pool slots recycled. Awaiting [`yield_now`] is not a substitute:
    /// the task resumes without waiting for the send to complete.
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), it returns `NotConnected`.
    pub fn submit_batch(
        self,
        parts: Vec<crate::handler::SendPart<'_>>,
    ) -> io::Result<(usize, SendCompletion)> {
        use crate::handler::SendPart;
        try_with_state(|driver, executor| {
            if total_part_len(&parts) == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty send batch",
                ));
            }
            let conn_index = self.token.index;
            let id = executor.register_send(conn_index);
            // `submit` runs the guards' code: `SendGuard::as_bytes`,
            // `SendGuard::region`, and each guard's `Drop` when the batch is
            // refused.
            let unwinding = WithdrawUnlessDisarmed(Some(id));
            let mut ctx = send_ctx(driver, executor, conn_index);
            let mut builder = ctx.send_parts(self.token)?;
            let mut consumed = 0usize;
            for part in parts {
                match part {
                    SendPart::Copy(data) => {
                        builder = builder.copy(data);
                    }
                    SendPart::Guard(guard) => {
                        builder = builder.guard(guard);
                    }
                }
                consumed += 1;
            }
            let submitted = builder.submit_awaited(id);
            unwinding.disarm();
            if let Err(e) = submitted {
                executor.withdraw_send(id);
                return Err(e);
            }
            Ok((
                consumed,
                SendCompletion::pending(conn_index, self.token.generation, id),
            ))
        })
        .unwrap_or_else(|| Err(worker_exited()))
    }

    /// Submit a batch as [`submit_batch`](Self::submit_batch) does, after
    /// waiting in the worker's admission FIFO for its send-pool cost; a
    /// refusal returns every part. See [`BatchAdmission`].
    ///
    /// Nothing happens until the future is first polled.
    pub fn submit_batch_admitted<'a>(
        self,
        parts: Vec<crate::handler::SendPart<'a>>,
    ) -> BatchAdmission<'a> {
        BatchAdmission::new(self.token, parts)
    }
}

/// Withdraws a registered send id when dropped, unless disarmed.
///
/// `AsyncSendBuilder::build` registers the id before its closure runs, and
/// `AsyncSendBuilder::submit_batch` before the guards' code runs. A panic there
/// unwinds past the withdrawal that follows, and the entry would stay in the
/// completion table for the life of the worker: no future holds it, so nothing
/// would free it, and a send that was submitted before the panic would settle
/// it for nobody. Dropped while unwinding, this withdraws it, as
/// `SendCompletion`'s `Drop` cancels its entry, through the thread-local driver
/// state.
#[cfg(has_io_uring)]
struct WithdrawUnlessDisarmed(Option<SendId>);

#[cfg(has_io_uring)]
impl WithdrawUnlessDisarmed {
    /// The closure returned: its caller withdraws the id if it must.
    fn disarm(mut self) {
        self.0 = None;
    }
}

#[cfg(has_io_uring)]
impl Drop for WithdrawUnlessDisarmed {
    fn drop(&mut self) {
        if let Some(id) = self.0 {
            let _ = try_with_state(|_, executor| executor.withdraw_send(id));
        }
    }
}

/// Total byte length carried by a batch of send parts.
fn total_part_len(parts: &[crate::handler::SendPart<'_>]) -> usize {
    use crate::handler::SendPart;
    parts
        .iter()
        .map(|part| match part {
            SendPart::Copy(data) => data.len(),
            SendPart::Guard(guard) => guard.as_bytes().len(),
        })
        .sum()
}

// ── mio AsyncSendBuilder (copy-only fallback) ───────────────────────

#[cfg(not(has_io_uring))]
/// Builder for scatter-gather sends in the async API (mio fallback).
///
/// On the mio backend, all parts are copied into a single buffer and
/// sent as one operation. Zero-copy guards are consumed by copying their
/// data.
///
/// `!Send`: its connection id names a slot in its worker's table, and a send
/// through it on another worker would go out on that worker's connection.
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ringline::AsyncSendBuilder>();
/// ```
pub struct AsyncSendBuilder {
    token: ConnId,
    /// Makes the type `!Send`: a send on another worker would index that
    /// worker's table.
    _not_send: PhantomData<*const ()>,
}

#[cfg(not(has_io_uring))]
impl ConnCtx {
    /// See [`SendHalf::zero_copy_capped`]: mio has no send slab.
    pub(crate) fn zero_copy_capped(&self) -> bool {
        false
    }

    /// See [`SendHalf::send_parts`].
    pub(crate) fn send_parts(&self) -> AsyncSendBuilder {
        AsyncSendBuilder {
            token: self.id(),
            _not_send: PhantomData,
        }
    }
}

#[cfg(not(has_io_uring))]
impl AsyncSendBuilder {
    /// Build and submit the send by concatenating all parts, and return a
    /// [`SendCompletion`] that resolves with their total length once the
    /// bytes have been written to the socket.
    ///
    /// The closure chains `.copy()` / `.guard()` calls and ends with
    /// `.submit()`. `submit` refuses a batch that carries no bytes with
    /// `InvalidInput`, and a closure that returns `Ok` without a successful
    /// `submit` sends nothing: `build` returns `InvalidInput`. A `build` made
    /// while a bounded send waits on the connection is refused with `Other`.
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), it returns `NotConnected` and does not
    /// call the closure.
    pub fn build<F>(self, f: F) -> io::Result<SendCompletion>
    where
        F: FnOnce(MioSendBuilder<'_>) -> io::Result<()>,
    {
        try_with_state(|driver, executor| {
            let mut buf = Vec::new();
            let mut submitted = false;
            f(MioSendBuilder {
                buf: &mut buf,
                submitted: &mut submitted,
            })?;
            if !submitted {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the build closure submitted no send",
                ));
            }
            let conn_index = self.token.index;
            let id = executor.register_send(conn_index);
            let mut ctx = send_ctx(driver, executor, conn_index);
            if let Err(e) = ctx.send_awaited(self.token, &buf, id) {
                executor.withdraw_send(id);
                return Err(e);
            }
            Ok(SendCompletion::pending(
                conn_index,
                self.token.generation,
                id,
            ))
        })
        .unwrap_or_else(|| Err(worker_exited()))
    }

    /// Submit a scatter-gather send from pre-classified `SendPart`s, and
    /// return the number of parts submitted with a [`SendCompletion`] that
    /// resolves when the batch has been written to the socket.
    ///
    /// On the mio backend, guard data is copied (no kernel zero-copy). A
    /// batch that is empty or carries no bytes is rejected with
    /// `InvalidInput`. A batch submitted while a bounded send waits on the
    /// connection is refused with `Other`.
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), it returns `NotConnected`.
    pub fn submit_batch(
        self,
        parts: Vec<crate::handler::SendPart<'_>>,
    ) -> io::Result<(usize, SendCompletion)> {
        use crate::handler::SendPart;
        try_with_state(|driver, executor| {
            let mut buf = Vec::new();
            let mut consumed = 0usize;
            for part in &parts {
                match part {
                    SendPart::Copy(data) => buf.extend_from_slice(data),
                    SendPart::Guard(guard) => buf.extend_from_slice(guard.as_bytes()),
                }
                consumed += 1;
            }
            if buf.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty send batch",
                ));
            }
            let conn_index = self.token.index;
            let id = executor.register_send(conn_index);
            let mut ctx = send_ctx(driver, executor, conn_index);
            if let Err(e) = ctx.send_awaited(self.token, &buf, id) {
                executor.withdraw_send(id);
                return Err(e);
            }
            Ok((
                consumed,
                SendCompletion::pending(conn_index, self.token.generation, id),
            ))
        })
        .unwrap_or_else(|| Err(worker_exited()))
    }

    /// Submit a batch as [`submit_batch`](Self::submit_batch) does, after
    /// waiting in the worker's admission FIFO for its send-pool cost; a
    /// refusal returns every part. See [`BatchAdmission`].
    ///
    /// Nothing happens until the future is first polled.
    pub fn submit_batch_admitted<'a>(
        self,
        parts: Vec<crate::handler::SendPart<'a>>,
    ) -> BatchAdmission<'a> {
        BatchAdmission::new(self.token, parts)
    }
}

/// Mio send builder — accumulates parts into a single buffer.
#[cfg(not(has_io_uring))]
pub struct MioSendBuilder<'a> {
    buf: &'a mut Vec<u8>,
    /// Set by a successful [`submit`](Self::submit); `build` sends only then.
    submitted: &'a mut bool,
}

#[cfg(not(has_io_uring))]
impl<'a> MioSendBuilder<'a> {
    /// Add a copy part.
    pub fn copy(self, data: &[u8]) -> Self {
        self.buf.extend_from_slice(data);
        self
    }

    /// Add a guard part (copies the data on mio backend).
    pub fn guard(self, guard: crate::guard::GuardBox) -> Self {
        self.buf.extend_from_slice(guard.as_bytes());
        self
    }

    /// Submit the accumulated send: `build` sends it once the closure
    /// returns. A batch that carries no bytes is refused with `InvalidInput`.
    pub fn submit(self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty send batch",
            ));
        }
        *self.submitted = true;
        Ok(())
    }
}

// ── WithDataFuture ───────────────────────────────────────────────────

/// Whether `conn_index` receives directly into its accumulator (a plaintext
/// TCP or Unix connection).
#[cfg(has_io_uring)]
fn is_recv_direct(driver: &ActiveDriver, conn_index: u32) -> bool {
    driver
        .connections
        .get(conn_index)
        .is_some_and(|cs| cs.recv_direct)
}

/// Register the current task as `conn_index`'s receive waiter and arm the
/// connection's receive, which the caller does only after its parser has seen
/// every buffered byte: a direct receive into the accumulator on a plaintext
/// TCP or Unix connection, and into its TLS engine's buffer on a
/// TLS one. `need` is the parser's `NeedAtLeast` value, if it returned one.
pub(crate) fn park_recv(
    #[allow(unused_variables)] driver: &mut ActiveDriver,
    executor: &mut Executor,
    conn_index: u32,
    #[allow(unused_variables)] need: Option<usize>,
) {
    executor.owner_task[conn_index as usize] = Some(CURRENT_TASK_ID.with(|c| c.get()));
    executor.recv_waiters[conn_index as usize] = true;
    // A `Recv` into a plaintext connection's accumulator, or into a TLS
    // connection's ciphertext buffer.
    #[cfg(not(has_io_uring))]
    if let Some(err) = driver.arm_recv(conn_index, need) {
        // The connection closed instead. Record why for the reader, then
        // poll again to resolve the read.
        let generation = driver.connections.generation(conn_index);
        executor.fail_recv(conn_index, generation, err);
        executor.wake_recv(conn_index);
    }
    #[cfg(has_io_uring)]
    {
        if driver.defer_recv_arm
            && let Some(cs) = driver.connections.get(conn_index)
            && cs.recv_direct
        {
            let generation = cs.generation;
            driver
                .deferred_recv_arms
                .push((conn_index, generation, need));
            return;
        }
        if driver.arm_direct_recv_or_close(conn_index, need) {
            // The connection closed instead. Record why for the reader, then
            // poll again to resolve the read.
            for (index, generation, err) in driver.take_recv_aborts() {
                executor.fail_recv(index, generation, err);
            }
            executor.wake_recv(conn_index);
        }
    }
}

/// Register the current task as `conn_index`'s receive waiter for a mio
/// `forward_to_conn`, which waits outside [`park_recv`]: the event loop
/// arms the source's receives itself while the forward runs.
#[cfg(not(has_io_uring))]
fn park_forward_waiter(executor: &mut Executor, conn_index: u32) {
    executor.owner_task[conn_index as usize] = Some(CURRENT_TASK_ID.with(|c| c.get()));
    executor.recv_waiters[conn_index as usize] = true;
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
                #[cfg(has_io_uring)]
                let cb_conn = self.conn_index;
                let f = self.f.as_mut().expect("WithDataFuture polled after Ready");
                let _ = {
                    #[cfg(has_io_uring)]
                    let _cb = ReaderCallback::enter(cb_conn);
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
        #[cfg(has_io_uring)]
        let cb_conn = self.conn_index;
        let len = data.len();
        let f = self.f.as_mut().expect("WithDataFuture polled after Ready");
        let result = match catch_unwind(AssertUnwindSafe(|| {
            #[cfg(has_io_uring)]
            let _cb = ReaderCallback::enter(cb_conn);
            f(data)
        })) {
            Ok(result) => result,
            Err(panic) => {
                // As in `try_with_data`: clear a forward's count (PL9).
                #[cfg(has_io_uring)]
                take_forward_zc_consumed(driver, cb_conn);
                resume_unwind(panic)
            }
        };
        let result = clamp_consumed(result, len);
        #[cfg(has_io_uring)]
        let forwarded = take_forward_zc_consumed(driver, self.conn_index);
        #[cfg(not(has_io_uring))]
        let forwarded = 0usize;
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
/// the runtime closes the connection on its own account) and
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
                #[cfg(has_io_uring)]
                let cb_conn = self.conn_index;
                let f = self.f.as_mut().expect("WithBytesFuture polled after Ready");
                let _ = {
                    #[cfg(has_io_uring)]
                    let _cb = ReaderCallback::enter(cb_conn);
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

        #[cfg(has_io_uring)]
        let cb_conn = self.conn_index;
        let f = self.f.as_mut().expect("WithBytesFuture polled after Ready");
        // clone is an O(1) Bytes refcount bump; the original `frozen` is retained for the prepend calls below.
        let result = match catch_unwind(AssertUnwindSafe(|| {
            #[cfg(has_io_uring)]
            let _cb = ReaderCallback::enter(cb_conn);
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
                    #[cfg(has_io_uring)]
                    if driver
                        .connections
                        .get(self.conn_index)
                        .is_some_and(|cs| cs.recv_direct)
                    {
                        driver.accumulators.keep_spent(self.conn_index, frozen);
                    }
                    #[cfg(not(has_io_uring))]
                    if driver.recv_direct(self.conn_index) {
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

    /// Offer this connection for rebalancing. See
    /// [`Connection::offer_for_park`].
    #[cfg(any(feature = "unstable-accept", test))]
    pub fn offer_for_park(&self, state: Option<crate::park::ParkState>) {
        self.conn.offer_for_park(state);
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
    /// A result `< len` means the peer sent FIN first.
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
    /// to encrypt them. A TLS sink is refused with `EPROTOTYPE`.
    ///
    /// # Errors
    ///
    /// Refused at the call, resolving on the first poll without having installed
    /// anything: `EBUSY` if a forward is already running on this connection,
    /// `EPIPE` if the source or sink slot is already stale, and `EPROTOTYPE` if
    /// the sink is a TLS connection.
    ///
    /// Resolves `Err(EPIPE)` if the sink connection closes mid-forward. Its slot
    /// may be reused, and writing to a recycled index would deliver this stream
    /// to a different peer, so the sink's generation is checked before every
    /// write.
    ///
    /// # The source on io_uring
    ///
    /// A plaintext source receives directly into its accumulator, and a TLS
    /// source's decrypted plaintext lands there too. The forward takes the
    /// bytes the accumulator holds, up to what is left of `len`, and sends
    /// them on the sink through the sink's send queue under a guard: zero-copy
    /// at or above `send_zc_threshold`, copied into a pool slot below it. While
    /// the sink holds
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
    /// Bytes are read into a queued send on the sink and copied on the way.
    /// This path exists so that a proxy built on ringline runs without io_uring.
    /// The source stops reading once it holds the hold cap of entries awaiting
    /// the sink (`forward_hold_cap`), which closes the source's TCP window rather
    /// than growing the queue without bound, and resumes when the sink drains.
    /// A forward is not checked against waiting bounded sends: its chunks can
    /// go out ahead of one.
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
/// of a panicked `on_accept` task. Mio attempts the alert in those cases too.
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
/// fn parse_message(data: &[u8]) -> Option<(usize, Bytes)> {
///     // Parse length-prefixed message: 4-byte big-endian length + payload
///     if data.len() < 4 { return None; }
///     let len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
///     if data.len() < 4 + len { return None; }
///     let value = Bytes::copy_from_slice(&data[4..4+len]);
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
    ///   (`ConnectionReset` after an RST, for example), or the runtime closed
    ///   the connection on its own account: a write to it failed (the write's
    ///   error), a message ran past `recv_accumulator_max`
    ///   (`QuotaExceeded`), or on io_uring a receive
    ///   could not be armed. Buffered bytes are always delivered before the
    ///   error is surfaced. On io_uring, when a send on a plaintext
    ///   connection fails, the runtime reads what the socket holds before it
    ///   reports the send's error, stopping after 1 MiB, and within
    ///   `recv_accumulator_max`; bytes it reads count as buffered.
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

    // ── lifecycle and identity ──────────────────────────────────────────

    /// See [`SendHalf::close`].
    pub fn close(&mut self) {
        self.tx.close();
    }

    /// See [`SendHalf::abort`].
    pub fn abort(&mut self) {
        self.tx.abort();
    }

    /// Offer this connection for rebalancing onto a less loaded worker
    /// (#443), carrying `state` across.
    ///
    /// Call it at a point where the handler holds nothing it cannot rebuild —
    /// after finishing a response, not mid-request. Park drops the future and
    /// makes a fresh one on the new worker via
    /// [`AsyncEventHandler::on_adopt`](crate::AsyncEventHandler::on_adopt),
    /// so `state` is the only thing that survives.
    ///
    /// Once the connection is parked, sends on this handle, from the handler,
    /// a spawned task or `on_tick`, return `NotConnected` until the future is
    /// dropped.
    ///
    /// A connection is parked only if its handler calls this, whatever the load
    /// imbalance.
    ///
    /// The offer is cleared when more data arrives, since that means a new
    /// request started and the boundary is gone. So a handler offers once per
    /// idle point and never has to revoke.
    ///
    /// Call it outside any reader callback, after the response to every
    /// request read so far has been queued. An offer is ignored when it
    /// is made from inside one of the connection's reader callbacks
    /// (`with_data`, `with_bytes`, `try_with_data`), or
    /// while the runtime holds received bytes for the connection, such as
    /// the next request. Offer again at the next idle point.
    /// A connection whose next request has always arrived by the time the
    /// handler offers is therefore never parked. Only the innermost
    /// running callback is detected. An offer for connection A made from
    /// inside a callback on connection B, itself inside A's callback, is
    /// declined only while the runtime still holds A's bytes. It does not
    /// hold them in a `with_bytes` callback, or after a `forward_recv_buf`
    /// that detached the accumulator.
    /// `metrics::park_diag::OFFER_DECLINED` counts offers ignored because of
    /// a running reader callback or held bytes.
    ///
    /// The runtime does not see bytes the handler has taken into its own
    /// memory, for example a `ConnStream`'s buffered data, `Bytes` kept from
    /// `with_bytes`, or requests the handler has queued. Do not offer while
    /// holding any.
    ///
    /// A TLS connection keeps its TLS session when parked: the session moves
    /// with it, with any ciphertext received but not yet decrypted, so the
    /// peer sees no new handshake.
    ///
    /// Park also requires the io_uring backend, `AcceptMode::Merged` and a
    /// kernel with `IORING_OP_FIXED_FD_INSTALL` (mainline 6.8). On mio this
    /// does nothing; on io_uring without either of the other two the offer
    /// is recorded and never acted on.
    ///
    /// Requires the `unstable-accept` feature. Outside semver.
    #[cfg(any(feature = "unstable-accept", test))]
    pub fn offer_for_park(&self, state: Option<crate::park::ParkState>) {
        self.tx.offer_for_park(state);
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
    /// [`peer_closed`](Self::peer_closed) reports the end. A reset or a socket
    /// error seen while the read half is open closes the connection, and this
    /// returns `false` once the runtime has seen it, whether or not a read is
    /// parked: on io_uring through the `POLLRDHUP` poll every plaintext or
    /// TLS connection arms, and on mio through the check a plaintext
    /// connection's socket gets while no receive is in flight, or a TLS
    /// connection's reads (see [`connect`]). On mio a reset that arrives
    /// behind bytes the task has not read is seen when a read reaches it.
    /// After the peer's FIN the
    /// runtime arms no receive for the socket; a reset that arrives then is
    /// reported by the next send, which closes the connection. A client
    /// deciding whether to reuse
    /// a connection checks both: `is_alive() && !peer_closed()`.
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
    /// arrived, or the read side failed. The runtime sees a FIN or a read
    /// error whether or not a read is parked (on io_uring through the
    /// `POLLRDHUP` poll, see [`connect`]), so this turns true while a task
    /// does other work. A close_notify is seen when a receive reads it. On
    /// mio the runtime receives whenever the socket is readable, except
    /// while a forward from the connection waits on its sink. On io_uring a
    /// receive is armed during the handshake, when a read parks, and after
    /// each completion once the peer's FIN or a reset has arrived; a
    /// close_notify that arrives after the last receive, while the TCP
    /// stream stays open and no read is parked, is seen once a read parks.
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
    /// returning `Some(result)`. Returns `None` if the accumulator is empty.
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
    /// Send data and await completion. Copies data into the send pool, submits
    /// the SQE eagerly, then returns a future that resolves with `data.len()`
    /// once this send's last byte has gone to the socket, or with the error
    /// that ended it. Under TLS that is the plaintext length, not the
    /// ciphertext's. Each future resolves with its own send's result, so
    /// several may be awaited at once.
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
    /// [`abort`](Self::abort). `NotConnected` on a TLS connection once its
    /// close_notify has been queued: on io_uring `close` queues it, and on
    /// mio it is queued once the sends queued before `close` are written,
    /// so a send made between the two is queued ahead of it. On io_uring
    /// also `NotConnected` once the connection's Close has been submitted.
    /// On io_uring,
    /// `Other` if the send copy
    /// pool cannot admit the whole buffer (retryable once in-flight sends
    /// complete) and `InvalidInput` if the buffer is wider than the entire
    /// pool; on a TLS connection the pool is checked against the ciphertext
    /// bound before anything is encrypted, and that bound includes one
    /// record of headroom for a record rustls may have queued ahead of the
    /// data (a key update or an alert), so a message whose ciphertext alone
    /// would exactly fill the pool is refused too. On mio a plaintext send never
    /// fails for pool reasons. On both backends, `Other` while a bounded send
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
    /// retried. Persistent submission-queue starvation is reported like a
    /// write error: the awaited `SendCompletion` resolves `Err` and the
    /// connection is closed. With the future dropped, it surfaces only as the
    /// connection closing.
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
    /// cancel the send. On the mio backend every part is copied. A batch
    /// whose parts carry no bytes is rejected with `InvalidInput`.
    /// On an io_uring plaintext connection the copy parts of one batch are
    /// gathered into one send-pool slot, so together they must fit the
    /// `slot_size` given to [`ConfigBuilder::send_pool`](crate::ConfigBuilder::send_pool);
    /// a wider batch is rejected with `InvalidInput`. Up to 32 parts and 8
    /// guards; more is `InvalidInput`. A batch with guards whose parts
    /// together total less than `send_zc_threshold` is gathered, guards
    /// included, into one pool slot and sent as a plain send when a slot is
    /// free and the gather fits it; otherwise, and at or above the
    /// threshold, it goes out zero-copy through the send slab. `Other` when
    /// the pool, or for a zero-copy batch the send slab, has no free entry, or
    /// when the connection holds
    /// [`zero_copy_hold_cap`](crate::ConfigBuilder::zero_copy_hold_cap)
    /// entries while the slab is over half used; `NotConnected` as for
    /// [`send`](Self::send). A TLS batch is gathered,
    /// encrypted into as many slots as its ciphertext needs, and queued in
    /// order, sent as one run when the send slab has a free entry.
    pub fn send_parts(&mut self) -> AsyncSendBuilder {
        self.conn.send_parts()
    }

    /// Whether a guarded send on this connection that would take a send slab
    /// entry (at or above `send_zc_threshold`, or below it when no pool slot
    /// can take the gather) would be refused now at
    /// [`zero_copy_hold_cap`](crate::ConfigBuilder::zero_copy_hold_cap): the
    /// connection holds that many send slab entries and the worker's slab is
    /// over half used. A caller that cannot get its parts back from a refusal
    /// (`submit_batch`, `build`) checks this first and sends the
    /// bytes as a copy instead. False on a TLS connection, whose guarded sends
    /// are copied and are not refused at the cap, on a closed connection, and
    /// on mio, which has no send slab.
    ///
    /// With no worker running on the calling thread (a `Drop` that runs when a
    /// worker drops its tasks at exit), it returns `false`.
    pub fn zero_copy_capped(&self) -> bool {
        self.conn.zero_copy_capped()
    }

    /// The send-pool slots this connection holds now: slots holding its
    /// data or TLS records that are not yet released, and slots reserved for
    /// its sends and not yet filled. On mio the pool holds no data: a bounded
    /// send's reserved slots count, and plain sends take no slot. After the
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
    /// pieces it has not taken. On Linux, TCP reports `POLLOUT` once the
    /// memory queued in the socket is at most two thirds of its send buffer,
    /// so a piece whose bytes and per-segment overhead fit in a third of the
    /// buffer goes into the socket whole.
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
    /// the socket becomes writable. On mio it checks the socket with a
    /// zero-timeout `poll(2)`, and otherwise waits for the connection's next
    /// event, or for its queue to be written, and checks again.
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

    /// The socket's send buffer in bytes (`SO_SNDBUF`; on Linux the kernel's
    /// `sk_sndbuf`, which grows with the connection while the kernel tunes
    /// it). A server that sends a large reply in pieces gated on
    /// [`writable`](Self::writable) sizes each piece from it: on Linux a
    /// piece whose bytes and per-segment overhead fit in a third of the
    /// buffer goes into the socket whole once the gate opens.
    ///
    /// On io_uring the socket is a fixed file, so this installs a real
    /// descriptor for it with `IORING_OP_FIXED_FD_INSTALL`, reads the option
    /// and closes the descriptor, one round trip through the ring; a full
    /// submission queue delays the install and does not fail it. On mio the
    /// worker's backend reads the option when the future is first polled,
    /// and the future resolves in the worker's next pass.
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
    /// On mio the socket is closed with `SO_LINGER {1, 0}`. On io_uring a
    /// Unix-domain connection is closed with its queued sends dropped; the peer
    /// reads end of file, or `ECONNRESET` if this end had unread data.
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
    /// time bound: a peer that stops reading holds the connection until it reads, resets, or the worker
    /// exits. On io_uring, if a close is already pending, for example after
    /// a read error, this sends no alert; mio queues the alert in that case
    /// too, unless the connection was aborted or a send failed. No alert
    /// follows a write shutdown (`shutdown_write`). On mio the close waits
    /// up to 5 s for the alert to be written; it then drops the alert and
    /// closes the connection with a FIN.
    ///
    /// A TLS send made after the alert is queued returns `NotConnected`,
    /// because it would follow the alert. On io_uring `close()` queues the
    /// alert, so every TLS send after `close()` is refused. On mio the alert
    /// is queued once the sends queued before it are written: a TLS send
    /// made before then is queued ahead of the alert, and a bounded send
    /// still waiting for send-pool slots when the alert is queued fails
    /// with `NotConnected`.
    ///
    /// The connection's task is dropped when the close completes, once the
    /// queued sends have drained (and, on mio, a queued close_notify has
    /// been written or its 5 s bound has passed): on mio in that event-loop
    /// iteration, on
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
    /// On io_uring, if `data` is exactly the connection's whole recv
    /// accumulator and the call is made inside a `with_data`,
    /// `with_data_result` or `try_with_data` closure on this connection, and
    /// not inside a reader closure on another connection nested in it, the
    /// accumulator is detached and sent under a guard (copied into the send
    /// pool below `send_zc_threshold`). Otherwise `data` is copied as by
    /// [`send`](Self::send).
    ///
    /// On mio, `data` is always copied as by `send`, encrypted first
    /// on a TLS connection. On io_uring a TLS connection is always encrypted
    /// into the send pool; a detached accumulator is first gathered into a
    /// temporary buffer.
    ///
    /// On io_uring, a connection holding
    /// [`forward_hold_cap`](crate::ConfigBuilder::forward_hold_cap) send slab
    /// entries while the worker's slab is over half used stops receiving until
    /// that changes. A peer that writes more before reading than half the slab
    /// can queue, or more than the cap while other connections keep the slab
    /// over half used, stalls until it reads or that changes. A TLS connection
    /// is not held: it uses send pool slots, and a forward fails once the pool
    /// is exhausted.
    ///
    /// # Errors
    ///
    /// `NotConnected` if this handle is stale: its connection closed and the
    /// slot now holds another. Otherwise the errors of [`send`](Self::send),
    /// and, when the accumulator is detached, `Other` if the zero-copy send
    /// slab is full. On a plaintext io_uring connection a forward that
    /// detaches the accumulator, at or above `send_zc_threshold`, takes no
    /// send-pool slot and is not refused while a bounded send waits. Nothing
    /// is sent or consumed on `Err`.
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
    /// than waiting for a turn it could no longer use. Already-submitted sends
    /// are left alone: their bytes may already be on the way, and the FIN is
    /// ordered behind them. Plain `send` is unaffected either way.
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

    /// Offer this connection for rebalancing. See
    /// [`Connection::offer_for_park`].
    #[cfg(any(feature = "unstable-accept", test))]
    pub fn offer_for_park(&self, state: Option<crate::park::ParkState>) {
        self.conn.offer_for_park(state);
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
/// passes it, so the peer sees a truncated stream, not a clean end. Mio has one
/// close path, which attempts the alert either way.
pub(crate) fn release_half(
    driver: &mut ActiveDriver,
    conn_index: u32,
    generation: u32,
    half: Half,
    #[allow(unused_variables)] abrupt: bool,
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
    #[cfg(has_io_uring)]
    if abrupt {
        driver.close_connection(conn_index);
    } else {
        driver.close_connection_graceful(conn_index);
    }
    #[cfg(not(has_io_uring))]
    driver.close_connection(conn_index);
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

/// Future returned by [`RecvHalf::forward_to_conn`].
///
/// Parks on the source's recv waiter slot; the event loop resolves it by writing
/// into `Driver::forward_done` and calling `wake_recv`. Borrows the source and
/// sink halves for its lifetime.
///
/// `!Send`: its connection index names a slot in its worker's table.
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ringline::ForwardFuture<'static>>();
/// ```
#[cfg(not(has_io_uring))]
pub struct ForwardFuture<'a> {
    conn_index: u32,
    generation: u32,
    /// Set when the forward could not be installed at all (stale handle, or a
    /// forward already running); reported on the first poll.
    refused: Option<i32>,
    _borrow: PhantomData<&'a ()>,
    /// Makes the type `!Send`: a poll on another worker would index that
    /// worker's table.
    _not_send: PhantomData<*const ()>,
}

#[cfg(not(has_io_uring))]
impl Future for ForwardFuture<'_> {
    type Output = io::Result<usize>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let me = self.get_mut();
        if let Some(errno) = me.refused {
            return Poll::Ready(Err(io::Error::from_raw_os_error(errno)));
        }
        with_state(|driver, executor| {
            let idx = me.conn_index as usize;
            // The terminal result wins over a stale-handle check: the loop
            // records it before teardown releases the slot.
            if let Some(res) = driver.forward_done[idx].take() {
                return Poll::Ready(match res {
                    Ok(n) => Ok(n as usize),
                    Err(errno) => Err(io::Error::from_raw_os_error(errno)),
                });
            }
            if driver.connections.generation(me.conn_index) != me.generation {
                let forwarded = driver.forward_conn[idx].take().map_or(0, |st| st.forwarded);
                return Poll::Ready(Ok(forwarded as usize));
            }
            park_forward_waiter(executor, idx as u32);
            pending(cx)
        })
    }
}

#[cfg(not(has_io_uring))]
impl Drop for ForwardFuture<'_> {
    /// Cancel a forward that is dropped before it resolves.
    ///
    /// This matters more here than on io_uring, where writes only happen while
    /// the future is being polled. On mio the event loop relays autonomously
    /// once the forward is installed, so a `select!` or `timeout` that drops
    /// the future would otherwise leave bytes flowing to the sink with nobody
    /// waiting for the result. Whatever was already queued on the sink stays
    /// queued — it is on its way and cannot be recalled — but no further bytes
    /// are taken from the source.
    fn drop(&mut self) {
        // A refused future installed nothing, and a forward running on this
        // source belongs to another future.
        if self.refused.is_some() {
            return;
        }
        let _ = try_with_state(|driver, _executor| {
            let idx = self.conn_index as usize;
            if driver.connections.generation(self.conn_index) != self.generation {
                return;
            }
            if let Some(st) = driver.forward_conn[idx].take() {
                driver.forward_feeder[st.sink_index as usize] = None;
            }
            driver.forward_done[idx] = None;
        });
    }
}

/// Future returned by [`RecvHalf::forward_to_conn`]. Borrows the source and sink
/// halves for its lifetime.
///
/// `!Send`: its connection index names a slot in its worker's table.
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ringline::ForwardFuture<'static>>();
/// ```
#[cfg(has_io_uring)]
pub struct ForwardFuture<'a> {
    conn_index: u32,
    generation: u32,
    /// Set when the forward could not be installed at all — a forward already
    /// running (`EBUSY`), a stale source or sink slot (`EPIPE`), or a TLS sink
    /// (`EPROTOTYPE`). Reported on the first poll; nothing was mutated.
    refused: Option<i32>,
    /// The running forward; `None` once it resolved or if it was refused.
    direct: Option<DirectForward>,
    /// Ties the future to the source and sink the caller borrowed.
    _borrow: PhantomData<&'a ()>,
    /// Makes the type `!Send`: a poll on another worker would index that
    /// worker's table.
    _not_send: PhantomData<*const ()>,
}

/// State of a [`ForwardFuture`] that sends from its source's accumulator.
///
/// Each step takes the bytes the accumulator holds, up to what is left of
/// `len`, and sends them on the sink through its send queue under a guard:
/// zero-copy at or above `send_zc_threshold`, copied into a pool slot below
/// it. One send is in flight at a time. While it is, the source receives
/// into an empty accumulator, so at most one more chunk is buffered and the
/// source's TCP window closes when the sink falls behind.
#[cfg(has_io_uring)]
struct DirectForward {
    sink_index: u32,
    sink_generation: u32,
    len: u64,
    forwarded: u64,
    /// The send in flight and the chunk it carries.
    in_flight: Option<(SendCompletion, Bytes)>,
}

/// Mark the direct forward from `source` ended, so another may start.
#[cfg(has_io_uring)]
fn end_direct_forward(source: u32, generation: u32) {
    let _ = try_with_state(|driver, _| {
        if let Some(cs) = driver.connections.get_mut(source)
            && cs.generation == generation
        {
            cs.direct_forwarding = false;
        }
    });
}

/// One step of a direct forward, decided under the driver borrow.
#[cfg(has_io_uring)]
enum DirectStep {
    /// The source closed or finished receiving: resolve with the count.
    Done,
    /// Nothing buffered; a receive is armed.
    Park,
    /// A chunk went to the sink.
    Sent(SendCompletion, Bytes),
    Fail(io::Error),
}

#[cfg(has_io_uring)]
impl DirectForward {
    fn poll(
        &mut self,
        source: u32,
        generation: u32,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<usize>> {
        loop {
            if let Some((send, chunk)) = self.in_flight.as_mut() {
                match Pin::new(send).poll(cx) {
                    Poll::Pending => {
                        // Receive the next chunk while this one is sent.
                        with_state(|driver, executor| {
                            if driver
                                .connections
                                .get(source)
                                .is_some_and(|c| c.generation == generation && !c.recv_finished())
                                && driver.accumulators.is_empty(source)
                            {
                                park_recv(driver, executor, source, None);
                            }
                        });
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => {
                        let sink_gone = with_state(|driver, _| {
                            driver.connections.generation(self.sink_index) != self.sink_generation
                        });
                        self.in_flight = None;
                        return Poll::Ready(Err(if sink_gone {
                            io::Error::from_raw_os_error(libc::EPIPE)
                        } else {
                            e
                        }));
                    }
                    Poll::Ready(Ok(_)) => {
                        let chunk = chunk.clone();
                        self.forwarded += chunk.len() as u64;
                        self.in_flight = None;
                        // The next direct receive reuses the chunk's
                        // allocation if the guard has released it by then.
                        with_state(|driver, _| {
                            if driver.connections.generation(source) == generation
                                && is_recv_direct(driver, source)
                            {
                                driver.accumulators.keep_spent(source, chunk);
                            }
                        });
                    }
                }
            }
            if self.forwarded >= self.len {
                return Poll::Ready(Ok(self.forwarded as usize));
            }
            let step = with_state(|driver, executor| {
                match driver.connections.get(source) {
                    Some(c) if c.generation == generation => {}
                    _ => return DirectStep::Done,
                }
                if driver.connections.generation(self.sink_index) != self.sink_generation {
                    return DirectStep::Fail(io::Error::from_raw_os_error(libc::EPIPE));
                }
                if driver.accumulators.is_empty(source) {
                    if driver
                        .connections
                        .get(source)
                        .is_none_or(|c| c.recv_finished())
                    {
                        return DirectStep::Done;
                    }
                    park_recv(driver, executor, source, None);
                    return DirectStep::Park;
                }
                let frozen = driver.accumulators.take_frozen(source);
                let take = (frozen.len() as u64).min(self.len - self.forwarded) as usize;
                let chunk = frozen.slice(..take);
                if take < frozen.len() {
                    driver.accumulators.put_back(source, frozen.slice(take..));
                }
                driver.accumulators.note_consumed(source, take);
                let id = executor.register_send(self.sink_index);
                let token = ConnId::new(self.sink_index, self.sink_generation);
                let submitted = {
                    let mut ctx = send_ctx(driver, executor, self.sink_index);
                    // At `zero_copy_hold_cap` a guarded send is refused, so the
                    // chunk is copied into the send pool instead.
                    if ctx.zero_copy_over_cap(token) {
                        ctx.send_awaited(token, &chunk, id)
                    } else {
                        ctx.send_parts(token).and_then(|builder| {
                            builder
                                .guard(crate::guard::GuardBox::new(AccumulatorGuard(chunk.clone())))
                                .submit_awaited(id)
                        })
                    }
                };
                match submitted {
                    Ok(()) => DirectStep::Sent(
                        SendCompletion::pending(self.sink_index, self.sink_generation, id),
                        chunk,
                    ),
                    Err(e) => {
                        // Nothing was sent: the chunk goes back in front of
                        // whatever the accumulator still holds.
                        executor.withdraw_send(id);
                        driver.accumulators.prepend(source, &chunk);
                        DirectStep::Fail(e)
                    }
                }
            });
            match step {
                DirectStep::Done => return Poll::Ready(Ok(self.forwarded as usize)),
                DirectStep::Park => return pending(cx),
                DirectStep::Fail(e) => return Poll::Ready(Err(e)),
                DirectStep::Sent(send, chunk) => self.in_flight = Some((send, chunk)),
            }
        }
    }
}

#[cfg(has_io_uring)]
impl Drop for ForwardFuture<'_> {
    /// A chunk already submitted to the sink goes out; the rest stays
    /// buffered on the source.
    fn drop(&mut self) {
        if self.direct.is_some() {
            end_direct_forward(self.conn_index, self.generation);
        }
    }
}

#[cfg(has_io_uring)]
impl Future for ForwardFuture<'_> {
    type Output = io::Result<usize>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let me = self.get_mut();
        let Some(direct) = me.direct.as_mut() else {
            // Refused at the call, or polled again after resolving.
            let errno = me.refused.unwrap_or(libc::EPIPE);
            return Poll::Ready(Err(io::Error::from_raw_os_error(errno)));
        };
        let poll = direct.poll(me.conn_index, me.generation, cx);
        if poll.is_ready() {
            me.direct = None;
            end_direct_forward(me.conn_index, me.generation);
        }
        poll
    }
}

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

/// Future returned by [`SendHalf::writable`].
struct WritableFuture {
    conn_index: u32,
    /// See `WithDataFuture` for the role of `generation`.
    generation: u32,
    /// The future's task is registered as the connection's `writable_task`.
    waiting: bool,
    /// The future has started its wait on the socket, with nothing queued or
    /// waiting for room on the connection: on io_uring it armed or joined
    /// the connection's poll, or armed a probe; on mio it armed or joined
    /// the connection's `Writable`.
    armed: bool,
    /// io_uring: the future got `Recheck`: a send that waited for room, or
    /// one parked on a retry list, went into the kernel. Until the future
    /// next arms, a send in the kernel also blocks it, so that it arms no
    /// poll of its own while that send may get `EAGAIN` and wait again: the
    /// send then waits on the poll `wait_for_room` arms, multishot after a
    /// resubmit on `POLLOUT`, not on the future's one-shot poll, whose
    /// `POLLOUT` would resubmit it at once, and so on while the socket
    /// reports `POLLOUT` and refuses the send.
    #[cfg_attr(not(has_io_uring), allow(dead_code))]
    rechecking: bool,
    /// The task the future last registered, whose registration and event it
    /// may clear.
    task: Option<u32>,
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
    if state.close_submitted || !matches!(conn.lifecycle, crate::connection::Lifecycle::Open) {
        return Some(
            recorded_error(driver, executor, conn_index, generation).unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "connection closing")
            }),
        );
    }
    if conn.write != crate::connection::WriteHalf::Open {
        return Some(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "write half is shut down",
        ));
    }
    None
}

/// The error the connection recorded for its reader, copied and left in
/// place: on io_uring the error a hangup peek took from the socket, or the
/// failed send's error while the connection reads its socket before closing
/// (`Driver::abort_drains`), and on both backends the receive error
/// `fail_recv` stored for this generation, which outlives the slot's release
/// (`Executor::recv_errors`).
fn recorded_error(
    #[allow(unused_variables)] driver: &ActiveDriver,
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
    #[cfg(has_io_uring)]
    if let Some(conn) = driver.connections.get(conn_index)
        && conn.generation == generation
    {
        if conn.hangup_error != 0 {
            return Some(io::Error::from_raw_os_error(conn.hangup_error));
        }
        if conn.abort_draining
            && let Some(Some(drain)) = driver.abort_drains.get(conn_index as usize)
        {
            return Some(copy(&drain.err));
        }
    }
    match executor.recv_errors.get(conn_index as usize) {
        Some(Some((g, e))) if *g == generation => Some(copy(e)),
        _ => None,
    }
}

/// The error a `writable` future resolves with for `errno`, from a poll's
/// error, hangup or cancel: a refusal if the connection has one now, then
/// the error the connection recorded, then `errno`.
fn writable_error(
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
    fn register(
        &mut self,
        driver: &mut ActiveDriver,
        task: u32,
        #[allow(unused_variables)] blocked: bool,
    ) {
        let state = &mut driver.send_queues[self.conn_index as usize];
        state.writable_task = Some(task);
        #[cfg(has_io_uring)]
        {
            state.writable_blocked = blocked;
        }
        self.task = Some(task);
        self.waiting = true;
    }

    /// End the wait. The connection's registration and event are cleared
    /// only while they are still this future's task's, so that a second
    /// future on the connection keeps its own.
    fn stop_waiting(&mut self, driver: &mut ActiveDriver) {
        self.armed = false;
        self.rechecking = false;
        let task = self.task.take();
        if !std::mem::take(&mut self.waiting) {
            return;
        }
        if driver.connections.generation(self.conn_index) != self.generation {
            return;
        }
        let state = &mut driver.send_queues[self.conn_index as usize];
        if task.is_some() && state.writable_task == task {
            state.writable_task = None;
            #[cfg(has_io_uring)]
            {
                state.writable_blocked = false;
            }
        }
        #[cfg(has_io_uring)]
        if matches!(state.writable_event, Some((owner, _)) if Some(owner) == task) {
            state.writable_event = None;
        }
        #[cfg(not(has_io_uring))]
        {
            let conn = &mut driver.backend_conns[self.conn_index as usize];
            if matches!(conn.writable_event, Some((owner, _)) if Some(owner) == task) {
                conn.writable_event = None;
            }
        }
    }
}

/// The future of [`SendHalf::send_buffer_size`].
struct SendBufferSize {
    conn_index: u32,
    /// See `WithDataFuture` for the role of `generation`.
    generation: u32,
    /// io_uring: the install is in flight, and the task is registered as the
    /// connection's `send_buf_task`. mio: the connection's `SockOpt` is in
    /// flight, and the task is registered in its `send_buf_reads` entry.
    submitted: bool,
    _not_send: PhantomData<*const ()>,
}

impl Future for SendBufferSize {
    type Output = io::Result<usize>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        with_state(|driver, executor| {
            if let Some(e) = writable_refusal(driver, executor, this.conn_index, this.generation) {
                #[cfg(has_io_uring)]
                if std::mem::take(&mut this.submitted)
                    && driver.connections.generation(this.conn_index) == this.generation
                {
                    driver.send_queues[this.conn_index as usize].send_buf_task = None;
                }
                return Poll::Ready(Err(e));
            }
            #[cfg(has_io_uring)]
            {
                let task = CURRENT_TASK_ID.with(|c| c.get());
                let state = &mut driver.send_queues[this.conn_index as usize];
                if this.submitted {
                    if let Some(read) = state.send_buf_result.take() {
                        this.submitted = false;
                        return Poll::Ready(
                            read.map(|v| v as usize)
                                .map_err(io::Error::from_raw_os_error),
                        );
                    }
                    state.send_buf_task = Some(task);
                    return pending(cx);
                }
                state.send_buf_result = None;
                driver.submit_send_buf_install(this.conn_index);
                this.submitted = true;
                driver.send_queues[this.conn_index as usize].send_buf_task = Some(task);
                pending(cx)
            }
            #[cfg(not(has_io_uring))]
            {
                use crate::backend::completion_backend::CompletionBackend as _;
                let task = CURRENT_TASK_ID.with(|c| c.get());
                let idx = this.conn_index as usize;
                if this.submitted {
                    let read = &mut driver.send_buf_reads[idx];
                    if let Some(result) = read.result.take() {
                        this.submitted = false;
                        read.task = None;
                        return Poll::Ready(if result < 0 {
                            Err(io::Error::from_raw_os_error(-result))
                        } else {
                            Ok(result as usize)
                        });
                    }
                    read.task = Some(task);
                    return pending(cx);
                }
                let read = driver.send_buf_reads[idx];
                // A `SockOpt` a dropped future left in flight answers this
                // one: a connection has at most one in flight.
                if !(read.in_flight && read.generation == this.generation) {
                    let Some(fd) = driver.backend_conns[idx].fd else {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "no TCP socket on this connection",
                        )));
                    };
                    let op = crate::backend::completion_backend::Op::SockOpt {
                        fd,
                        level: libc::SOL_SOCKET,
                        name: libc::SO_SNDBUF,
                    };
                    let user_data = crate::backend::portable::driver::encode_user_data(
                        crate::backend::portable::driver::UD_SOCKOPT,
                        this.conn_index,
                        this.generation,
                    );
                    // SAFETY: the operation names no memory.
                    if let Err(e) = unsafe { driver.backend.submit(op, user_data) } {
                        return Poll::Ready(Err(e));
                    }
                }
                driver.send_buf_reads[idx] = crate::backend::portable::driver::SendBufRead {
                    generation: this.generation,
                    in_flight: true,
                    task: Some(task),
                    result: None,
                };
                this.submitted = true;
                pending(cx)
            }
        })
    }
}

impl Drop for SendBufferSize {
    fn drop(&mut self) {
        // The `SockOpt` may still be in flight: its completion finds no task
        // and is dropped, or answers the connection's next future.
        #[cfg(not(has_io_uring))]
        if self.submitted {
            let (conn_index, generation) = (self.conn_index, self.generation);
            let _ = try_with_state(|driver, _| {
                let read = &mut driver.send_buf_reads[conn_index as usize];
                if read.generation == generation {
                    read.task = None;
                    read.result = None;
                }
            });
        }
        #[cfg(has_io_uring)]
        if self.submitted {
            let (conn_index, generation) = (self.conn_index, self.generation);
            let _ = try_with_state(|driver, _| {
                if driver.connections.generation(conn_index) == generation {
                    let state = &mut driver.send_queues[conn_index as usize];
                    state.send_buf_task = None;
                    state.send_buf_result = None;
                    // An install still queued for a full SQ would otherwise
                    // be submitted for the next future on the connection.
                    driver
                        .pending_send_buf_installs
                        .retain(|&entry| entry != (conn_index, generation));
                }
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
            #[cfg(has_io_uring)]
            {
                use crate::handler::{SendPoll, WritableEvent};
                let ci = this.conn_index as usize;
                let state = &mut driver.send_queues[ci];
                let ours =
                    matches!(state.writable_event, Some((owner, _)) if Some(owner) == this.task);
                let event = if ours {
                    state.writable_event.take().map(|(_, event)| event)
                } else {
                    None
                };
                // An error, a hangup or a cancel ends the wait, whatever is
                // queued.
                if let Some(WritableEvent::Failed(errno)) = event {
                    let e =
                        writable_error(driver, executor, this.conn_index, this.generation, errno);
                    this.stop_waiting(driver);
                    return Poll::Ready(Err(e));
                }
                // A send was resubmitted on the `POLLOUT` and may take the
                // room: look again, from the check below, once it has left
                // the kernel (`rechecking`).
                if event == Some(WritableEvent::Recheck) {
                    this.armed = false;
                    this.rechecking = true;
                }
                // Bytes queued behind a send in the kernel, a send waiting
                // for room, or its resubmit parked on a retry list go first:
                // until they are in the kernel the connection is not
                // writable. After a `Recheck`, so does the send in the
                // kernel. The completion or push that leaves none wakes the
                // task. A `POLLOUT` meanwhile is no use.
                let state = &driver.send_queues[ci];
                if !state.queue.is_empty()
                    || state.waiting_send.is_some()
                    || state.resubmit_queued
                    || (this.rechecking && state.in_flight)
                {
                    this.armed = false;
                    this.register(driver, task, true);
                    return pending(cx);
                }
                if this.armed {
                    if event == Some(WritableEvent::Room) {
                        this.stop_waiting(driver);
                        return Poll::Ready(Ok(()));
                    }
                    this.register(driver, task, false);
                    return pending(cx);
                }
                // Start the wait on the socket. An event taken above came
                // before it and does not count.
                let poll = driver.send_queues[ci].send_poll;
                match poll {
                    SendPoll::None => driver.arm_send_poll(this.conn_index, false),
                    // A poll is armed, or queued for retry: its completion
                    // ends this wait too.
                    SendPoll::Pending | SendPoll::OneShot => {}
                    // It reports only changes: ask the socket now.
                    SendPoll::Multi => driver.arm_send_probe(this.conn_index),
                }
                this.armed = true;
                this.rechecking = false;
                this.register(driver, task, false);
                pending(cx)
            }
            #[cfg(not(has_io_uring))]
            {
                let ci = this.conn_index as usize;
                // Bytes queued or in flight go first: until the backend has
                // taken them the connection is not writable. The completion
                // that leaves none wakes the task. A `Writable` completion
                // this future took meanwhile came before those bytes and
                // does not count.
                if driver.sends_outstanding(ci) {
                    let state = &mut driver.backend_conns[ci];
                    if matches!(state.writable_event, Some((owner, _)) if Some(owner) == this.task)
                    {
                        state.writable_event = None;
                    }
                    this.armed = false;
                    this.register(driver, task, true);
                    return pending(cx);
                }
                let state = &mut driver.backend_conns[ci];
                let ours =
                    matches!(state.writable_event, Some((owner, _)) if Some(owner) == this.task);
                if ours && let Some((_, result)) = state.writable_event.take() {
                    this.stop_waiting(driver);
                    if result >= 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let e =
                        writable_error(driver, executor, this.conn_index, this.generation, -result);
                    return Poll::Ready(Err(e));
                }
                // The `Writable` this future armed or joined is still in
                // flight; its completion wakes the task.
                if this.armed
                    && driver.backend_conns[ci].send
                        == crate::backend::portable::driver::SendSide::Writable
                {
                    this.register(driver, task, false);
                    return pending(cx);
                }
                // Start the wait on the socket with a `Writable`, or join the
                // one in flight. A send-side operation that is not a send
                // (`ShutdownWrite`) ends the write half, which the refusal
                // above reports.
                if !driver.want_writable(this.conn_index) {
                    this.stop_waiting(driver);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "connection closed",
                    )));
                }
                this.armed = true;
                this.register(driver, task, false);
                pending(cx)
            }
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
/// waiter. Once it has resolved, the send is queued and its bytes go out in
/// order with the connection's other sends; dropping the [`SendCompletion`]
/// only discards the result.
///
/// # Errors
///
/// The refusals of [`BackpressuredSend`] that come before submission:
/// `InvalidInput` for a message that can never fit the pool, `BrokenPipe`
/// for a write half that is shut down, `ConnectionAborted` for a connection
/// that was aborted ([`SendHalf::abort`]) or released while waiting,
/// `NotConnected` for a send waiting when [`SendHalf::close`] is called, for
/// a TLS connection whose close_notify is queued and, on io_uring, for any
/// connection whose close was committed before or while it waited, and
/// anything the submission itself reports. Errors after
/// submission come from the [`SendCompletion`].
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
    /// Makes the type `!Send`: a poll on another worker would index that
    /// worker's tables.
    _not_send: PhantomData<*const ()>,
}

impl Admission<'_> {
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
fn send_ctx<'d>(
    driver: &'d mut ActiveDriver,
    executor: &Executor,
    conn_index: u32,
) -> crate::handler::DriverCtx<'d> {
    let waiting = executor.send_waiting_on(conn_index);
    #[cfg(has_io_uring)]
    let waiting = waiting || driver.sealed_waiting(conn_index);
    let mut ctx = driver.make_ctx();
    ctx.core.ticket_waiting = waiting;
    ctx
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
                    // After `abort`, or once the Close is committed, the
                    // refusal every send gets; ahead of the write-half and
                    // close_notify checks, which an abort can leave set.
                    if let Some(e) = driver.send_queues[this.conn_index as usize].closing_refusal()
                    {
                        return this.finish(Err(e));
                    }
                    // Waiting for capacity in order to write to a half-closed
                    // socket is never useful, and a doomed entry at the head
                    // of a shared FIFO delays every other connection on this
                    // worker. `WriteHalf`'s docs leave this policy open for
                    // plain sends; bounded sends decide it here.
                    if let Some(conn) = driver.connections.get(this.conn_index)
                        && conn.write != crate::connection::WriteHalf::Open
                    {
                        return this.finish(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "write half is shut down",
                        )));
                    }
                    // Likewise a TLS connection whose close_notify is queued:
                    // the send would be refused once it won capacity.
                    #[cfg(has_io_uring)]
                    if driver
                        .tls_table
                        .as_ref()
                        .is_some_and(|t| t.close_notify_sent(this.conn_index))
                    {
                        return this.finish(Err(crate::handler::close_notify_sent_error()));
                    }
                    #[cfg(not(has_io_uring))]
                    if driver.backend_conns[this.conn_index as usize].close_notify_queued {
                        return this.finish(Err(crate::handler::close_notify_sent_error()));
                    }
                    let needed = {
                        let ctx = driver.make_ctx();
                        crate::handler::bounded_send_slots(
                            ctx.core.send_copy_pool,
                            ctx.core.tls_table,
                            this.conn_index,
                            this.data.len(),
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
    fn poll_waiting(
        &mut self,
        driver: &mut ActiveDriver,
        executor: &mut Executor,
        id: SendId,
        first_poll: bool,
        cx: &Context<'_>,
    ) -> Poll<io::Result<SendCompletion>> {
        let Some(passing) = admission_decision(driver, executor, id, first_poll) else {
            return pending(cx);
        };
        let token = ConnId::new(self.conn_index, self.generation);
        let submit = {
            let mut ctx = driver.make_ctx();
            if passing.is_some() {
                ctx.core.send_copy_pool.begin_passing();
            }
            let submit = ctx.send_bounded(token, self.data, id);
            if passing.is_some() {
                ctx.core.send_copy_pool.end_passing();
            }
            submit
        };
        match submit {
            Ok(()) => {
                // Promotes this id to `InFlight` and wakes the new head. From
                // here the `SendCompletion` owns the id, and its `Drop`
                // cancels it.
                let mut sent = SendCompletion::pending(self.conn_index, self.generation, id);
                match passing {
                    None => executor.mark_send_submitted(id),
                    Some(slots) => {
                        executor.mark_send_passed(id, slots);
                        sent.passed_head = true;
                    }
                }
                self.finish(Ok(sent))
            }
            Err(e) => {
                // Nothing was queued and no completion is coming, so the id
                // has to leave the queue or it holds the head forever.
                executor.cancel_send(id);
                self.finish(Err(e))
            }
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
    #[cfg(has_io_uring)]
    driver.sync_sealed(executor);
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
///   guards alone joins no FIFO and is submitted on its first poll.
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
/// If it is shorter than `send_zc_threshold` and fits one slot, it is copied
/// into a free pool slot when there is one.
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

    fn new(token: ConnId, parts: Vec<crate::handler::SendPart<'a>>) -> Self {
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

/// The send-pool slots a waiting batch waits for, or why it is refused
/// before it waits. Reads the parts and consumes none.
fn batch_slots(
    driver: &mut ActiveDriver,
    conn_index: u32,
    parts: &[crate::handler::SendPart<'_>],
    total: usize,
) -> io::Result<usize> {
    let ctx = driver.make_ctx();
    #[cfg(has_io_uring)]
    if !batch_is_tls(&ctx, conn_index) {
        return ctx.batch_plain_slots(parts);
    }
    #[cfg(not(has_io_uring))]
    let _ = parts;
    crate::handler::bounded_send_slots(
        ctx.core.send_copy_pool,
        ctx.core.tls_table,
        conn_index,
        total,
    )
}

/// Whether `conn_index` is a TLS connection, whose batches are copied and
/// encrypted.
#[cfg(has_io_uring)]
fn batch_is_tls(ctx: &crate::handler::DriverCtx<'_>, conn_index: u32) -> bool {
    // SAFETY: read-only probe; see the `tls_table` field's contract.
    !ctx.core.tls_table.is_null() && unsafe { (*ctx.core.tls_table).has(conn_index) }
}

/// Submit an admitted batch's `parts` under `id`, and return how many were
/// submitted. On `Err`, `parts` holds every part: each check runs before a
/// part is consumed.
///
/// A plaintext io_uring batch goes through `SendBuilder` once
/// `batch_plain_ready` has checked everything `submit` refuses. Any other
/// batch is gathered into one buffer, borrowing the guards, and sent with
/// `send_bounded`; the parts are dropped once it is queued.
fn submit_batch_parts(
    ctx: &mut crate::handler::DriverCtx<'_>,
    token: ConnId,
    parts: &mut Vec<crate::handler::SendPart<'_>>,
    id: SendId,
) -> io::Result<usize> {
    use crate::handler::SendPart;
    #[cfg(has_io_uring)]
    if !batch_is_tls(ctx, token.index) {
        ctx.batch_plain_ready(token, parts)?;
        let n = parts.len();
        let mut builder = ctx.send_parts(token)?;
        for part in parts.drain(..) {
            builder = match part {
                SendPart::Copy(data) => builder.copy(data),
                SendPart::Guard(guard) => builder.guard(guard),
            };
        }
        let submitted = builder.submit_awaited(id);
        debug_assert!(
            submitted.is_ok(),
            "batch_plain_ready passed a batch that submit refused: {submitted:?}"
        );
        return submitted.map(|()| n);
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
                    if let Some(e) = driver.send_queues[this.conn_index as usize].closing_refusal()
                    {
                        return this.refuse(e);
                    }
                    if let Some(conn) = driver.connections.get(this.conn_index)
                        && conn.write != crate::connection::WriteHalf::Open
                    {
                        return this.refuse(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "write half is shut down",
                        ));
                    }
                    #[cfg(has_io_uring)]
                    if driver
                        .tls_table
                        .as_ref()
                        .is_some_and(|t| t.close_notify_sent(this.conn_index))
                    {
                        return this.refuse(crate::handler::close_notify_sent_error());
                    }
                    #[cfg(not(has_io_uring))]
                    if driver.backend_conns[this.conn_index as usize].close_notify_queued {
                        return this.refuse(crate::handler::close_notify_sent_error());
                    }
                    let total = total_part_len(&this.parts);
                    if total == 0 {
                        return this.refuse(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "empty send batch",
                        ));
                    }
                    let needed = match batch_slots(driver, this.conn_index, &this.parts, total) {
                        Ok(n) => n,
                        Err(e) => return this.refuse(e),
                    };
                    if needed == 0 {
                        // Guards alone take no pool slot: submit now, as
                        // `submit_batch` does.
                        let id = executor.register_send(this.conn_index);
                        #[cfg(has_io_uring)]
                        let unwinding = WithdrawUnlessDisarmed(Some(id));
                        let done = this.submit(driver, executor, id, false, None);
                        #[cfg(has_io_uring)]
                        unwinding.disarm();
                        return done;
                    }
                    let id = executor.enqueue_send_capacity(
                        this.conn_index,
                        this.generation,
                        needed,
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
/// A message that could never fit the pool — even empty — is rejected with
/// [`io::ErrorKind::InvalidInput`] before it joins the queue, because no
/// amount of waiting would help. On a TLS connection the cost is the
/// *ciphertext* bound, which is larger than `data.len()`.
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
/// # Errors
///
/// - [`InvalidInput`](io::ErrorKind::InvalidInput) — the message can never
///   fit this connection's send pool.
/// - [`BrokenPipe`](io::ErrorKind::BrokenPipe) — the write half is shut down,
///   or was shut down while this send was waiting.
/// - [`ConnectionAborted`](io::ErrorKind::ConnectionAborted) — the connection
///   was aborted ([`SendHalf::abort`]), or released while waiting or in flight.
/// - [`NotConnected`](io::ErrorKind::NotConnected) — `close()` was called
///   while this send waited for capacity; or the connection is TLS and its
///   close_notify is already queued (on io_uring by `close()`, a handler
///   return or a fatal encrypt error; on mio once the sends queued before
///   the close are written). On io_uring also: the connection's close was
///   committed before or while this send waited for capacity. A waiter in the
///   admission FIFO is neither in flight nor in the per-connection send queue,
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
    fn pending(conn_index: u32, generation: u32, id: SendId) -> Self {
        SendCompletion {
            conn_index,
            generation,
            state: SendCompletionState::Pending(id),
            waited_for_room: false,
            passed_head: false,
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
            _not_send: PhantomData,
        }
    }

    /// Whether the send has waited for room in its socket: a write on its
    /// connection found the socket full while the send was in flight, that
    /// is, admitted and not settled. On io_uring that is a send of the
    /// connection that came back short or with `EAGAIN`, including one
    /// that took no byte; on mio a `Send` or `SendV` of the connection
    /// that found the socket full, or that was submitted before a backend
    /// wait and was still in flight after it.
    /// Once true it stays true, and it can be read before the send settles.
    ///
    /// The flag is per connection at the moment of the write: every awaited
    /// send then in flight on the connection is marked, the one whose bytes
    /// met the full socket and the ones queued behind it. With one send in
    /// flight per connection, it is whether that send's own bytes waited.
    ///
    /// Read outside a task on the send's worker, it returns false until the
    /// future has resolved, and then the value taken with the result.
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
    /// [`SendAdmissionOrder::Strict`].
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
                    Poll::Ready(result)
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
            ConnectTarget::Unix { path } => ctx.start_connect_unix(path.as_path(), timeout),
        }
        .map_err(connect_setup_error)?;
        // A plaintext connection receives directly into its accumulator. A
        // TLS connection receives into its TLS engine's buffer.
        #[cfg(has_io_uring)]
        if !matches!(
            target,
            ConnectTarget::Tcp {
                server_name: Some(_),
                ..
            }
        ) && let Some(cs) = driver.connections.get_mut(token.index)
        {
            cs.recv_direct = true;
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
    #[cfg(has_io_uring)]
    if nvme {
        return crate::nvme::error_from_result(result);
    }
    let _ = nvme;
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

/// Close an NVMe device. Returns `Unsupported` on mio.
///
/// The handle is invalid at once, and a command already submitted finishes on
/// this device. The device's fixed-file slot is closed with `IORING_OP_CLOSE`
/// once no command on it is in flight, and its slot in the device table is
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
/// io_uring only: on mio this returns `Unsupported`. The open runs on the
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
/// `Unsupported` on the mio backend.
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
/// `Unsupported` on the mio backend.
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

    /// Receive the next datagram and invoke `f(payload, peer)` zero-copy.
    ///
    /// Unlike [`recv_from()`](Self::recv_from), this does not allocate a `Vec`
    /// for the payload. On the io_uring backend the callback runs over the
    /// kernel-provided buffer directly; on the mio backend it runs over the
    /// per-socket recv buffer. Either way, the buffer is released as soon as
    /// the callback returns, so any data the caller wants to keep must be
    /// copied out inside `f`.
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
    /// observed the datagram in user space (in the io_uring CQE
    /// handler on the io_uring backend, or in the `recv_from` poll
    /// on the mio backend). Use this to feed protocol drivers that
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
    /// datagram — before the future returns the count drained. This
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
    /// Same zero-copy semantics as [`with_datagram()`](Self::with_datagram):
    /// each invocation of `f` borrows directly from the kernel-provided
    /// buffer; the buffer is released back to the kernel after `f`
    /// returns and before the next datagram is dispatched.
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
    /// On the io_uring backend the future suspends until a send completion on
    /// this socket frees a socket slot, or any send on the worker, TCP and TLS
    /// included, returns a pool slot. On the mio backend sends are synchronous and this future is
    /// always immediately ready — callers can still use it to stay
    /// backend-agnostic.
    pub fn send_ready(&mut self) -> UdpSendReadyFuture<'_> {
        UdpSendReadyFuture {
            udp_index: self.udp_index,
            _borrow: PhantomData,
            #[cfg(not(has_io_uring))]
            yielded: false,
        }
    }

    /// Send a datagram to the given peer (fire-and-forget, copying).
    ///
    /// Copies `data` into the send pool and submits a send SQE; up to
    /// [`udp_send_slots`](crate::ConfigBuilder::udp_send_slots) sends can be in
    /// flight per socket.
    #[cfg(has_io_uring)]
    pub fn send_to(&self, peer: SocketAddr, data: &[u8]) -> Result<(), crate::error::UdpSendError> {
        with_state(|driver, _executor| driver.udp_send_to(self.udp_index, peer, data, None))
    }

    /// Send a datagram to the given peer (mio backend — synchronous non-blocking send).
    ///
    /// `WouldBlock` is surfaced as [`crate::error::UdpSendError::PoolExhausted`] so callers
    /// have a single "try again later" branch that matches the io_uring backend.
    #[cfg(not(has_io_uring))]
    pub fn send_to(&self, peer: SocketAddr, data: &[u8]) -> Result<(), crate::error::UdpSendError> {
        with_state(|driver, _executor| {
            let idx = self.udp_index as usize;
            if idx >= driver.udp_sockets.len() {
                return Err(crate::error::UdpSendError::Io(io::Error::other(
                    "invalid UDP socket index",
                )));
            }
            // A send to the configured peer goes out with `send`
            // (`try_send_to`'s `connected`); the backend sends it again
            // after a reported ICMP error.
            let fd = driver.udp_sockets[idx].fd;
            let connected = driver.udp_sockets[idx].peer == Some(peer);
            use crate::backend::completion_backend::CompletionBackend as _;
            match driver.backend.try_send_to(fd, data, &peer, connected) {
                Ok(_) => {
                    crate::metrics::UDP.increment(crate::metrics::udp::DATAGRAMS_SENT);
                    Ok(())
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    Err(crate::error::UdpSendError::PoolExhausted)
                }
                Err(e) => Err(crate::error::UdpSendError::Io(e)),
            }
        })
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
    /// On the io_uring backend this attaches the cmsg to the existing
    /// per-slot `msghdr` and submits one SQE — at high packet rates
    /// this is several times faster than calling `send_to` per
    /// datagram. On the mio backend (which doesn't have a built-in
    /// place to bolt on cmsgs), this falls back to calling the
    /// underlying `send_to` once per `segment_size` chunk; the
    /// observable behavior is identical to applications, just without
    /// the syscall savings.
    ///
    /// Errors:
    /// - `Io(InvalidInput)` if `data` is too large for the send pool
    ///   slot, or if `segment_size` is zero or larger than `data`.
    /// - `PoolExhausted` if no free slot is currently available — wait
    ///   on [`send_ready`](Self::send_ready) and retry.
    #[cfg(has_io_uring)]
    pub fn send_to_gso(
        &self,
        peer: SocketAddr,
        data: &[u8],
        segment_size: u16,
    ) -> Result<(), crate::error::UdpSendError> {
        with_state(|driver, _executor| {
            driver.udp_send_to(self.udp_index, peer, data, Some(segment_size))
        })
    }

    /// mio fallback for [`send_to_gso`](Self::send_to_gso): emits
    /// per-segment `send_to` calls. Same observable result, no syscall
    /// batching benefit.
    #[cfg(not(has_io_uring))]
    pub fn send_to_gso(
        &self,
        peer: SocketAddr,
        data: &[u8],
        segment_size: u16,
    ) -> Result<(), crate::error::UdpSendError> {
        if segment_size == 0 || (segment_size as usize) > data.len() {
            return Err(crate::error::UdpSendError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "GSO segment_size invalid for data length",
            )));
        }
        let mut offset = 0;
        while offset < data.len() {
            let end = (offset + segment_size as usize).min(data.len());
            self.send_to(peer, &data[offset..end])?;
            offset = end;
        }
        Ok(())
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
                        let bid = entry.bid_to_release();
                        #[cfg(has_io_uring)]
                        if let Some(bid) = bid {
                            driver.udp_pending_replenish.push((self.udp_index, bid));
                        }
                        #[cfg(not(has_io_uring))]
                        let _ = bid;
                    } else {
                        executor.udp_recv_queues[idx].push_front(entry);
                    }
                    let _ = &driver;
                    return Poll::Ready((seg, peer));
                }
                let bid = entry.bid_to_release();
                let owned = entry.into_owned();
                #[cfg(has_io_uring)]
                if let Some(bid) = bid {
                    driver.udp_pending_replenish.push((self.udp_index, bid));
                }
                #[cfg(not(has_io_uring))]
                let _ = (bid, driver);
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
/// Zero-copy alternative to [`UdpRecvHalf::recv_from()`]: the callback is invoked
/// over a borrowed slice into the kernel-provided buffer (io_uring) or the
/// owned recv buffer (mio), without ever allocating a `Vec` for the payload.
/// The buffer is released back to the kernel once the callback returns.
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
    #[cfg_attr(not(has_io_uring), allow(dead_code))]
    driver: &'a mut ActiveDriver,
    #[cfg_attr(not(has_io_uring), allow(dead_code))]
    udp_index: u32,
    /// `None` when the entry goes back on the queue, and on mio.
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
        #[cfg(has_io_uring)]
        if let Some(bid) = self.bid {
            self.driver
                .udp_pending_replenish
                .push((self.udp_index, bid));
        }
    }
}

/// Future returned by [`UdpRecvHalf::recv_batch()`].
///
/// Drains up to `max` queued datagrams on the first poll where at
/// least one is available. Returns the count of datagrams drained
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
                && let Some(entry) = executor.udp_recv_queues[idx].pop_front()
            {
                let _release = ReleaseUdpBuf::new(driver, this.udp_index, &entry);
                let peer = entry.peer;
                // One callback per datagram: GRO-coalesced entries fan out
                // into per-segment slices here. `drained` counts entries
                // (kernel recv completions), so the bid lifetime stays simple
                // — released once after the whole entry is consumed.
                entry.for_each_segment(|seg| f(seg, peer));
                drained += 1;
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
                && let Some(entry) = executor.udp_recv_queues[idx].pop_front()
            {
                let _release = ReleaseUdpBuf::new(driver, this.udp_index, &entry);
                let recv_at = entry.recv_at;
                let peer = entry.peer;
                // One callback per datagram; GRO-coalesced entries fan out
                // into per-segment slices, all sharing this entry's arrival
                // timestamp. `drained` counts entries, not segments.
                entry.for_each_segment(|seg| f(seg, peer, recv_at));
                drained += 1;
            }
            this.f.take();
            Poll::Ready(drained)
        })
    }
}

/// Future returned by [`UdpSendHalf::send_ready()`].
pub struct UdpSendReadyFuture<'a> {
    /// Mio: whether this future has yielded once (cooperative backoff).
    #[cfg(not(has_io_uring))]
    yielded: bool,
    /// Never read on the mio backend — the future resolves immediately
    /// without looking at any per-socket state.
    #[cfg_attr(not(has_io_uring), allow(dead_code))]
    udp_index: u32,
    /// Holds the half's borrow: the socket has one send waiter slot.
    _borrow: PhantomData<&'a mut UdpSendHalf>,
}

impl Future for UdpSendReadyFuture<'_> {
    type Output = ();

    #[cfg(has_io_uring)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        with_state(|driver, executor| {
            let idx = self.udp_index as usize;
            // `send_to` needs a socket send slot and a copy-pool slot; either
            // missing returns `PoolExhausted`. A copy-pool release wakes the
            // waiter (`wake_capacity_if_released`).
            if idx < driver.udp_sockets.len()
                && !driver.udp_sockets[idx].send_freelist.is_empty()
                && driver.send_copy_pool.free_count() > 0
            {
                return Poll::Ready(());
            }
            // `&mut self` allows one live future on this half. A dropped future
            // leaves its task id here, so an overwrite is correct.
            let task_id = CURRENT_TASK_ID.with(|c| c.get());
            if idx < executor.udp_send_ready_waiters.len() {
                executor.udp_send_ready_waiters[idx] = Some(task_id);
            }
            pending(cx)
        })
    }

    /// Mio backend: sends are synchronous `send_to` calls that never queue.
    /// Yield once before resolving: the documented retry pattern
    /// (`PoolExhausted`/`WouldBlock` → `send_ready().await` → retry) would
    /// otherwise be a hard busy-loop inside a single task poll,
    /// monopolizing the worker until the kernel drains the socket buffer.
    #[cfg(not(has_io_uring))]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if !self.yielded {
            self.yielded = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Poll::Ready(())
    }
}
