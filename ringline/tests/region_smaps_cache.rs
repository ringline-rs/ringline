//! `Runtime::register_region` keeps its read of `/proc/self/smaps` for later
//! regions in a mapping that holds a registered region (RINGLINE-143). These
//! check the two ways a registered region's memory may be unmapped under the
//! caller contract, after `unregister_region` returns and after the runtime
//! has shut down: a mapping advised `MADV_NOHUGEPAGE` is registered, then
//! replaced at the same address by one not advised, which `/proc/self/maps`
//! shows line for line as before. Registering the new mapping must find it
//! not in base pages.
//!
//! The decision is read through `Runtime::region_fixed_buffer_sends`, which
//! gives the probe's base-page result for a region in base pages and
//! `Runtime::fixed_buffer_sends` for one that is not. When the probe gave
//! the same result for both, the decision cannot be seen and a test returns
//! without checking it, as it does on a kernel without transparent huge
//! pages, where `MADV_NOHUGEPAGE` is not required.

#![cfg(all(target_os = "linux", any(has_io_uring, uring_engine_only)))]
#![allow(clippy::manual_async_fn)]

mod common;

use std::future::Future;
use std::path::Path;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ringline::{
    AsyncEventHandler, ConfigBuilder, Connection, FixedBufferSends, MemoryRegion, RegionId,
    RinglineBuilder, Runtime,
};

const LEN: usize = 256 << 10;

struct Idle;

impl AsyncEventHandler for Idle {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }
    fn create_for_worker(_id: usize) -> Self {
        Idle
    }
}

type Handles = Vec<JoinHandle<Result<(), ringline::Error>>>;

fn launch() -> (Runtime, Handles) {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(16)
        .send_pool(16, 16384)
        .max_registered_regions(4)
        .build()
        .expect("valid config");
    RinglineBuilder::new(config).launch::<Idle>().unwrap()
}

/// Register `ptr..ptr + LEN`, retrying for up to 5 s while the kernel
/// refuses it with ENOMEM or EFAULT, as `region_registry.rs` does (#589,
/// #656).
fn register(runtime: &Runtime, ptr: *mut u8) -> RegionId {
    // Safety: the test keeps the mapping until after the registration ends.
    let region = unsafe { MemoryRegion::new(ptr, LEN) };
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match runtime.register_region(region.clone()) {
            Ok(id) => return id,
            Err(e) => {
                let msg = e.to_string();
                let transient = msg.contains("(ENOMEM)") || msg.contains("(EFAULT)");
                assert!(
                    transient && Instant::now() < deadline,
                    "register_region: {e}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

/// `3 * LEN` bytes reserved `PROT_NONE`, whose middle third the test maps
/// and remaps. The `PROT_NONE` neighbours never merge with it, so each
/// mapping put there has the same line in `/proc/self/maps`.
struct Slot {
    reserved: *mut libc::c_void,
}

impl Slot {
    fn new() -> Self {
        // SAFETY: a new private anonymous reservation, checked, unmapped on
        // drop.
        let reserved = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                3 * LEN,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(reserved, libc::MAP_FAILED, "mmap");
        Slot { reserved }
    }

    fn middle(&self) -> *mut u8 {
        self.reserved.cast::<u8>().wrapping_add(LEN)
    }

    /// Replace the middle third with new private anonymous memory, advised
    /// `MADV_NOHUGEPAGE` before it is touched when `no_huge`, and touch it.
    fn map(&self, no_huge: bool) {
        let at = self.middle().cast::<libc::c_void>();
        // SAFETY: the middle third of the reservation, which no registered
        // region holds when this is called.
        unsafe {
            assert_eq!(libc::munmap(at, LEN), 0, "munmap");
            let ptr = libc::mmap(
                at,
                LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                -1,
                0,
            );
            assert_eq!(ptr, at, "mmap at the same address");
            if no_huge {
                assert_eq!(libc::madvise(at, LEN, libc::MADV_NOHUGEPAGE), 0);
            }
            std::ptr::write_bytes(at.cast::<u8>(), 1, LEN);
        }
    }

    fn maps_line(&self) -> String {
        let start = format!("{:x}-", self.middle() as usize);
        std::fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .find(|l| l.starts_with(&start))
            .unwrap_or_default()
            .to_string()
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        // SAFETY: the reservation made in `new`, no longer registered.
        unsafe { libc::munmap(self.reserved, 3 * LEN) };
    }
}

/// The base-page result for `id`, registered from base pages, when it
/// differs from the result for regions that are not, which is returned too.
fn distinct_results(runtime: &Runtime, id: RegionId) -> Option<FixedBufferSends> {
    let base = runtime.region_fixed_buffer_sends(id).expect("registered");
    let other = runtime.fixed_buffer_sends();
    let thp = Path::new("/sys/kernel/mm/transparent_hugepage/enabled").exists();
    if base == other || !thp {
        eprintln!("the decision cannot be seen ({base:?} either way, thp {thp}); not checked");
        return None;
    }
    Some(other)
}

/// After `unregister_region` the memory may be unmapped; a mapping put at
/// the same address is checked against a new read of smaps.
#[test]
fn a_mapping_replaced_after_unregister_is_read_again() {
    let (runtime, handles) = launch();
    let slot = Slot::new();
    slot.map(true);
    let line = slot.maps_line();
    let id = register(&runtime, slot.middle());
    let Some(other) = distinct_results(&runtime, id) else {
        runtime.unregister_region(id).unwrap();
        runtime.shutdown();
        common::join_workers(&runtime, handles);
        return;
    };
    runtime.unregister_region(id).unwrap();

    slot.map(false);
    assert_eq!(slot.maps_line(), line, "maps shows the same line");
    let id = register(&runtime, slot.middle());
    assert_eq!(
        runtime.region_fixed_buffer_sends(id),
        Some(other),
        "the replacing mapping, not advised, is not in base pages"
    );
    runtime.unregister_region(id).unwrap();
    runtime.shutdown();
    common::join_workers(&runtime, handles);
}

/// After a runtime has shut down its regions' memory may be unmapped
/// without `unregister_region`; a second runtime does not decide from what
/// the first kept.
#[test]
fn a_second_runtime_reads_smaps_again() {
    let slot = Slot::new();
    slot.map(true);
    let line = slot.maps_line();
    let (first, handles) = launch();
    let id = register(&first, slot.middle());
    let other = distinct_results(&first, id);
    // Shut down with the region still registered.
    first.shutdown();
    common::join_workers(&first, handles);
    drop(first);
    let Some(other) = other else {
        return;
    };

    slot.map(false);
    assert_eq!(slot.maps_line(), line, "maps shows the same line");
    let (second, handles) = launch();
    let id = register(&second, slot.middle());
    assert_eq!(
        second.region_fixed_buffer_sends(id),
        Some(other),
        "the replacing mapping, not advised, is not in base pages"
    );
    second.unregister_region(id).unwrap();
    second.shutdown();
    common::join_workers(&second, handles);
}
