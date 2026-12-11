//! The 12 pthread functions AWS-LC calls with the cmake builder
//! (crypto/thread_pthread.c), for a Hermit image: newlib for Hermit declares
//! them in pthread.h and defines none of them (RINGLINE-80, run
//! 01a2667b-d8ea-717d-ca3e-d5a0663313e5), and neither does the kernel (run
//! 01a266ae-d929-718e-d9fc-8a3f745adf8c, the link arms without a pthread
//! implementation).
//!
//! Prototype quality. Mutexes, rwlocks and once-objects are keyed by their
//! address in a global table, so the shim never reads or writes the newlib
//! types' contents and does not depend on their layout; the -1 static
//! initialisers exist for mutexes and rwlocks only. Locks spin with
//! `yield_now`. Keys are numbered from a counter (`NEXT_KEY`) and their
//! values live in a thread-local map; key destructors are not run.

use std::collections::HashMap;
use std::ffi::{c_int, c_void};
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};
use std::sync::{Mutex, Once};

fn table<T: 'static + Sync>(
    m: &'static Mutex<Option<HashMap<usize, &'static T>>>,
    addr: usize,
    make: impl FnOnce() -> T,
) -> &'static T {
    let mut g = m.lock().unwrap();
    let map = g.get_or_insert_with(HashMap::new);
    map.entry(addr)
        .or_insert_with(|| Box::leak(Box::new(make())))
}

static ONCES: Mutex<Option<HashMap<usize, &'static Once>>> = Mutex::new(None);
static LOCKS: Mutex<Option<HashMap<usize, &'static AtomicIsize>>> = Mutex::new(None);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pthread_once(
    ctl: *mut c_void,
    f: Option<unsafe extern "C" fn()>,
) -> c_int {
    let once = table(&ONCES, ctl as usize, Once::new);
    once.call_once(|| {
        if let Some(f) = f {
            unsafe { f() }
        }
    });
    0
}

// A lock is an AtomicIsize: 0 free, n > 0 held by n readers, -1 held by a writer.
fn lock_of(p: *mut c_void) -> &'static AtomicIsize {
    table(&LOCKS, p as usize, || AtomicIsize::new(0))
}

fn read_lock(l: &AtomicIsize) {
    loop {
        let v = l.load(Ordering::Relaxed);
        if v >= 0
            && l.compare_exchange_weak(v, v + 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        {
            return;
        }
        std::thread::yield_now();
    }
}

fn write_lock(l: &AtomicIsize) {
    while l
        .compare_exchange_weak(0, -1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        std::thread::yield_now();
    }
}

fn unlock(l: &AtomicIsize) {
    if l.load(Ordering::Relaxed) == -1 {
        l.store(0, Ordering::Release);
    } else {
        l.fetch_sub(1, Ordering::Release);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn pthread_rwlock_init(l: *mut c_void, _attr: *const c_void) -> c_int {
    lock_of(l).store(0, Ordering::Release);
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn pthread_rwlock_destroy(_l: *mut c_void) -> c_int {
    // The entry stays: the address may be reused for another lock, which
    // pthread_rwlock_init resets.
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn pthread_rwlock_rdlock(l: *mut c_void) -> c_int {
    read_lock(lock_of(l));
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn pthread_rwlock_wrlock(l: *mut c_void) -> c_int {
    write_lock(lock_of(l));
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn pthread_rwlock_unlock(l: *mut c_void) -> c_int {
    unlock(lock_of(l));
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn pthread_mutex_lock(m: *mut c_void) -> c_int {
    write_lock(lock_of(m));
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn pthread_mutex_unlock(m: *mut c_void) -> c_int {
    unlock(lock_of(m));
    0
}

static NEXT_KEY: AtomicUsize = AtomicUsize::new(1);

thread_local! {
    static SPECIFIC: std::cell::RefCell<HashMap<usize, usize>> = std::cell::RefCell::new(HashMap::new());
}

/// Newlib for Hermit uses the pthreads-embedded types: `pthread_key_t` is a
/// pointer (run 01a26681-8605-7155-e77a-3a4f10ed013b, pthread-types.txt).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pthread_key_create(
    key: *mut usize,
    _dtor: Option<unsafe extern "C" fn(*mut c_void)>,
) -> c_int {
    unsafe { key.write(NEXT_KEY.fetch_add(1, Ordering::Relaxed)) };
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn pthread_key_delete(_key: usize) -> c_int {
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn pthread_getspecific(key: usize) -> *mut c_void {
    SPECIFIC.with(|m| m.borrow().get(&key).copied().unwrap_or(0) as *mut c_void)
}

#[unsafe(no_mangle)]
pub extern "C" fn pthread_setspecific(key: usize, value: *const c_void) -> c_int {
    SPECIFIC.with(|m| m.borrow_mut().insert(key, value as usize));
    0
}
