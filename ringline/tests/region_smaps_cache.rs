//! `Runtime::register_region` keeps its read of `/proc/self/smaps` for later
//! regions in a mapping that holds a registered region (RINGLINE-143). A
//! later region is decided from the kept copy as in base pages only while
//! the kernel shows its mapping advised as the copy does and a scan of the
//! region finds no huge page. These check changes `/proc/self/maps` does
//! not show:
//!
//! - the two ways a registered region's memory may be unmapped under the
//!   caller contract, after `unregister_region` returns and after the
//!   runtime has shut down: a mapping advised `MADV_NOHUGEPAGE` is
//!   registered, then replaced at the same address by one not advised and
//!   not touched, with the same line in `/proc/self/maps`;
//! - `MADV_HUGEPAGE` over the whole of a mapping after part of it was
//!   registered, which changes its flags in place;
//! - `MADV_HUGEPAGE`, a touch that faults huge pages in, and
//!   `MADV_NOHUGEPAGE` again, over a part of the mapping not yet registered:
//!   the mapping splits and merges back with the same line and flags, now
//!   holding huge pages;
//! - huge pages moved into that part by `mremap(MREMAP_FIXED)`, and by
//!   `UFFDIO_MOVE`, neither of which allocates a huge page.
//!
//! Each reads the decision from the line ringline logs for each region,
//! `region N (L bytes, in base pages)` or `..., not shown to be in base
//! pages)`. The tests share a lock, since `cargo test` runs them on threads
//! of one process and one test's registrations would otherwise land between
//! another's.

#![cfg(all(target_os = "linux", any(has_io_uring, uring_engine_only)))]
#![allow(clippy::manual_async_fn)]

mod common;

use std::future::Future;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, Once};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ringline::{
    AsyncEventHandler, ConfigBuilder, Connection, MemoryRegion, RegionId, RinglineBuilder, Runtime,
};

/// The bytes of each test mapping: four 2 MiB blocks, so that at least two
/// whole PMD-aligned blocks lie in its last half.
const LEN: usize = 8 << 20;
/// The bytes of each registered region.
const REGION: usize = 2 << 20;

const THP: &str = "/sys/kernel/mm/transparent_hugepage";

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

/// Ringline's per-region lines, in the order logged.
static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct Capture;

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        let msg = record.args().to_string();
        if msg.starts_with("region ") {
            LINES.lock().unwrap_or_else(|e| e.into_inner()).push(msg);
        }
    }
    fn flush(&self) {}
}

/// Serializes the tests, and installs the logger once.
fn serial() -> MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    static LOGGER: Once = Once::new();
    let guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    LOGGER.call_once(|| {
        log::set_logger(&Capture).expect("set the logger");
        log::set_max_level(log::LevelFilter::Debug);
    });
    guard
}

/// Whether the decision can be seen here, by the kernel's settings and not
/// by ringline: transparent huge pages are configured, so `MADV_NOHUGEPAGE`
/// decides it, and no size of multi-page folio smaller than a PMD is
/// faulted in without `MADV_HUGEPAGE`, which makes no region in base pages.
fn decision_visible() -> bool {
    let read = |p: &str| std::fs::read_to_string(Path::new(THP).join(p)).ok();
    let selected = |text: Option<String>| {
        let text = text?;
        let start = text.find('[')? + 1;
        Some(text[start..start + text[start..].find(']')?].to_string())
    };
    let Some(pmd) = read("hpage_pmd_size").and_then(|s| s.trim().parse::<u64>().ok()) else {
        eprintln!("no transparent huge pages: the decision cannot be seen; not checked");
        return false;
    };
    let top = selected(read("enabled"));
    let small_always = std::fs::read_dir(THP)
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(kib) = name
                .strip_prefix("hugepages-")
                .and_then(|n| n.strip_suffix("kB"))
                .and_then(|n| n.parse::<u64>().ok())
            else {
                return false;
            };
            let setting = selected(read(&format!("{name}/enabled")));
            kib * 1024 < pmd
                && (setting.as_deref() == Some("always")
                    || (setting.as_deref() == Some("inherit") && top.as_deref() == Some("always")))
        });
    if small_always {
        eprintln!("small folios are faulted in always: no region is in base pages; not checked");
    }
    !small_always
}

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

/// Register `ptr..ptr + REGION`, retrying for up to 5 s while the kernel
/// refuses it with ENOMEM or EFAULT, as `region_registry.rs` does (#589,
/// #656), and return it with whether ringline logged it in base pages.
fn register(runtime: &Runtime, ptr: *mut u8) -> (RegionId, bool) {
    // Safety: the test keeps the mapping until after the registration ends.
    let region = unsafe { MemoryRegion::new(ptr, REGION) };
    let deadline = Instant::now() + Duration::from_secs(5);
    let mark = LINES.lock().unwrap().len();
    let id = loop {
        match runtime.register_region(region.clone()) {
            Ok(id) => break id,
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
    };
    let lines = LINES.lock().unwrap();
    let line = lines[mark..]
        .last()
        .unwrap_or_else(|| panic!("no region line logged for {id:?}"));
    let base = if line.contains(", in base pages)") {
        true
    } else if line.contains("not shown to be in base pages)") {
        false
    } else {
        panic!("unrecognized region line: {line}");
    };
    (id, base)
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

    /// The first `REGION` bytes of the middle third.
    fn head(&self) -> *mut u8 {
        self.middle()
    }

    /// The last two whole 2 MiB-aligned blocks of the middle third.
    fn tail(&self) -> *mut u8 {
        let end = (self.middle() as usize + LEN) & !((2 << 20) - 1);
        (end - 2 * REGION) as *mut u8
    }

    /// Replace the middle third with new private anonymous memory, advised
    /// `MADV_NOHUGEPAGE` before it is touched when `no_huge`, and touch its
    /// first `touch` bytes.
    fn map(&self, no_huge: bool, touch: usize) {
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
            std::ptr::write_bytes(at.cast::<u8>(), 1, touch);
        }
    }

    fn advise(&self, at: *mut u8, len: usize, advice: libc::c_int) {
        // SAFETY: inside the middle third.
        let rc = unsafe { libc::madvise(at.cast(), len, advice) };
        assert_eq!(
            rc,
            0,
            "madvise({advice}): {}",
            std::io::Error::last_os_error()
        );
    }

    /// The middle third's line in `/proc/self/maps`, and its `AnonHugePages`
    /// in `/proc/self/smaps` in KiB.
    fn maps_line(&self) -> String {
        let start = format!("{:x}-", self.middle() as usize);
        std::fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .find(|l| l.starts_with(&start))
            .unwrap_or_default()
            .to_string()
    }

    fn anon_huge_kib(&self) -> u64 {
        let start = format!("{:x}-", self.middle() as usize);
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut inside = false;
        for line in smaps.lines() {
            if line.split_once(' ').is_some_and(|(r, _)| r.contains('-'))
                && line.chars().next().is_some_and(|c| c.is_ascii_hexdigit())
            {
                inside = line.starts_with(&start);
            } else if inside && let Some(v) = line.strip_prefix("AnonHugePages:") {
                return v.trim().trim_end_matches("kB").trim().parse().unwrap_or(0);
            }
        }
        0
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        // SAFETY: the reservation made in `new`, no longer registered.
        unsafe { libc::munmap(self.reserved, 3 * LEN) };
    }
}

fn finish(runtime: Runtime, handles: Handles, ids: &[RegionId]) {
    for &id in ids {
        runtime.unregister_region(id).unwrap();
    }
    runtime.shutdown();
    common::join_workers(&runtime, handles);
}

/// After `unregister_region` the memory may be unmapped; a mapping put at
/// the same address is checked against a new read of smaps.
#[test]
fn a_mapping_replaced_after_unregister_is_read_again() {
    let _serial = serial();
    if !decision_visible() {
        return;
    }
    let (runtime, handles) = launch();
    let slot = Slot::new();
    slot.map(true, LEN);
    let line = slot.maps_line();
    let (id, base) = register(&runtime, slot.head());
    assert!(base, "the advised mapping is in base pages");
    runtime.unregister_region(id).unwrap();

    // Untouched, so the probe of its advice cannot be made (it fails on a
    // mapping no page of which has been touched, as on an advised one): only
    // the anchor rule sends it to a new read.
    slot.map(false, 0);
    assert_eq!(slot.maps_line(), line, "maps shows the same line");
    let (id, base) = register(&runtime, slot.head());
    assert!(
        !base,
        "the replacing mapping, not advised, is not in base pages"
    );
    finish(runtime, handles, &[id]);
}

/// After a runtime has shut down its regions' memory may be unmapped
/// without `unregister_region`; a second runtime does not decide from what
/// the first kept.
#[test]
fn a_second_runtime_reads_smaps_again() {
    let _serial = serial();
    if !decision_visible() {
        return;
    }
    let slot = Slot::new();
    slot.map(true, LEN);
    let line = slot.maps_line();
    let (first, handles) = launch();
    let (_, base) = register(&first, slot.head());
    assert!(base, "the advised mapping is in base pages");
    // Shut down with the region still registered.
    first.shutdown();
    common::join_workers(&first, handles);
    drop(first);

    // Untouched, so the probe of its advice cannot be made (it fails on a
    // mapping no page of which has been touched, as on an advised one): only
    // the anchor rule sends it to a new read.
    slot.map(false, 0);
    assert_eq!(slot.maps_line(), line, "maps shows the same line");
    let (second, handles) = launch();
    let (id, base) = register(&second, slot.head());
    assert!(
        !base,
        "the replacing mapping, not advised, is not in base pages"
    );
    finish(second, handles, &[id]);
}

/// `MADV_HUGEPAGE` over the whole of a mapping part of which is registered
/// changes its flags and not its line: a region registered after it is not
/// in base pages.
#[test]
fn advice_over_the_whole_mapping_is_seen() {
    let _serial = serial();
    if !decision_visible() {
        return;
    }
    let (runtime, handles) = launch();
    let slot = Slot::new();
    slot.map(true, LEN);
    let line = slot.maps_line();
    let (head, base) = register(&runtime, slot.head());
    assert!(base, "the advised mapping is in base pages");

    slot.advise(slot.middle(), LEN, libc::MADV_HUGEPAGE);
    assert_eq!(slot.maps_line(), line, "maps shows the same line");
    let (tail, base) = register(&runtime, slot.tail());
    assert!(!base, "a mapping no longer advised is not in base pages");
    finish(runtime, handles, &[head, tail]);
}

/// `MADV_HUGEPAGE`, a touch and `MADV_NOHUGEPAGE` over the part of a mapping
/// not yet registered leave its line and flags as they were, with huge pages
/// in it: a region registered after it is not in base pages.
#[test]
fn huge_pages_faulted_into_an_unregistered_part_are_seen() {
    let _serial = serial();
    if !decision_visible() {
        return;
    }
    let (runtime, handles) = launch();
    let slot = Slot::new();
    // Only the head is touched, so that the tail can fault huge pages in.
    slot.map(true, REGION);
    let line = slot.maps_line();
    let (head, base) = register(&runtime, slot.head());
    assert!(base, "the advised mapping is in base pages");

    slot.advise(slot.tail(), 2 * REGION, libc::MADV_HUGEPAGE);
    // SAFETY: inside the middle third, not registered.
    unsafe { std::ptr::write_bytes(slot.tail(), 2, 2 * REGION) };
    slot.advise(slot.tail(), 2 * REGION, libc::MADV_NOHUGEPAGE);
    assert_eq!(slot.maps_line(), line, "maps shows the same line");
    if slot.anon_huge_kib() == 0 {
        // The kernel had no free huge page to fault in: smaps shows the
        // mapping as before, and a region in it is in base pages.
        eprintln!("no huge page was faulted in; not checked");
        finish(runtime, handles, &[head]);
        return;
    }
    let (tail, base) = register(&runtime, slot.tail());
    assert!(!base, "a mapping holding huge pages is not in base pages");
    finish(runtime, handles, &[head, tail]);
}

/// Move `len` bytes of memory from `from` to `to` with
/// `mremap(MREMAP_MAYMOVE | MREMAP_FIXED)`.
fn move_memory(from: *mut u8, to: *mut u8, len: usize) {
    // SAFETY: both inside the middle thirds of test reservations, neither
    // registered.
    let moved = unsafe {
        libc::mremap(
            from.cast(),
            len,
            len,
            libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED,
            to.cast::<libc::c_void>(),
        )
    };
    assert_eq!(
        moved,
        to.cast(),
        "mremap: {}",
        std::io::Error::last_os_error()
    );
}

/// Huge pages moved by `mremap` into the part of a mapping not yet
/// registered, from a mapping advised as it is, leave its line and flags as
/// they were, and no huge page is allocated for it: a region registered
/// after it is not in base pages.
#[test]
fn huge_pages_moved_in_by_mremap_are_seen() {
    let _serial = serial();
    if !decision_visible() {
        return;
    }
    let (runtime, handles) = launch();
    let slot = Slot::new();
    let side = Slot::new();
    slot.map(true, REGION);
    let n = 2 * REGION;
    // Fault huge pages in at the side, under the advice the slot has after.
    move_memory(slot.tail(), side.tail(), n);
    side.advise(side.tail(), n, libc::MADV_HUGEPAGE);
    // SAFETY: the memory just moved to the side, not registered.
    unsafe { std::ptr::write_bytes(side.tail(), 2, n) };
    side.advise(side.tail(), n, libc::MADV_NOHUGEPAGE);
    // Fill the hole the move left, as the mapping was.
    // SAFETY: the hole in the slot's middle third.
    let filled = unsafe {
        libc::mmap(
            slot.tail().cast(),
            n,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
            -1,
            0,
        )
    };
    assert_eq!(filled, slot.tail().cast(), "mmap the hole");
    slot.advise(slot.tail(), n, libc::MADV_NOHUGEPAGE);
    let line = slot.maps_line();
    let (head, base) = register(&runtime, slot.head());
    assert!(base, "the advised mapping is in base pages");

    move_memory(side.tail(), slot.tail(), n);
    assert_eq!(slot.maps_line(), line, "maps shows the same line");
    if slot.anon_huge_kib() == 0 {
        eprintln!("no huge page was faulted in; not checked");
        finish(runtime, handles, &[head]);
        return;
    }
    let (tail, base) = register(&runtime, slot.tail());
    assert!(!base, "a mapping holding huge pages is not in base pages");
    finish(runtime, handles, &[head, tail]);
}

/// Huge pages moved by `UFFDIO_MOVE` (Linux 6.8) into the part of a mapping
/// not yet registered, from another mapping, leave its line and flags as
/// they were: a region registered after it is not in base pages.
#[test]
fn huge_pages_moved_in_by_userfaultfd_are_seen() {
    /// `_IOWR(0xAA, 0x3F, struct uffdio_api)`.
    const UFFDIO_API: u64 = 0xc018_aa3f;
    /// `_IOWR(0xAA, 0x00, struct uffdio_register)`.
    const UFFDIO_REGISTER: u64 = 0xc020_aa00;
    /// `_IOWR(0xAA, 0x05, struct uffdio_move)`.
    const UFFDIO_MOVE: u64 = 0xc028_aa05;
    const UFFD_API: u64 = 0xaa;
    const UFFD_FEATURE_MOVE: u64 = 1 << 16;
    const UFFD_USER_MODE_ONLY: libc::c_int = 1;
    const UFFDIO_REGISTER_MODE_MISSING: u64 = 1;

    let _serial = serial();
    if !decision_visible() {
        return;
    }
    let (runtime, handles) = launch();
    let slot = Slot::new();
    let side = Slot::new();
    slot.map(true, REGION);
    let n = 2 * REGION;
    side.map(false, 0);
    side.advise(side.tail(), n, libc::MADV_HUGEPAGE);
    // SAFETY: inside the side's middle third, not registered.
    unsafe { std::ptr::write_bytes(side.tail(), 2, n) };
    side.advise(side.middle(), LEN, libc::MADV_NOHUGEPAGE);
    let line = slot.maps_line();
    let (head, base) = register(&runtime, slot.head());
    assert!(base, "the advised mapping is in base pages");

    // SAFETY: a new userfaultfd, closed below; each ioctl's argument is a
    // local array laid out as the struct it names, and outlives the call.
    let moved = unsafe {
        let uffd = libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC | UFFD_USER_MODE_ONLY)
            as libc::c_int;
        let moved = uffd >= 0 && {
            let mut api = [UFFD_API, UFFD_FEATURE_MOVE, 0];
            let mut register = [
                slot.tail() as u64,
                n as u64,
                UFFDIO_REGISTER_MODE_MISSING,
                0,
            ];
            let mut mv = [slot.tail() as u64, side.tail() as u64, n as u64, 0, 0];
            libc::ioctl(uffd, UFFDIO_API as _, api.as_mut_ptr()) == 0
                && libc::ioctl(uffd, UFFDIO_REGISTER as _, register.as_mut_ptr()) == 0
                && libc::ioctl(uffd, UFFDIO_MOVE as _, mv.as_mut_ptr()) == 0
        };
        let error = std::io::Error::last_os_error();
        if uffd >= 0 {
            libc::close(uffd);
        }
        moved.then_some(()).ok_or(error)
    };
    if let Err(e) = moved {
        eprintln!("UFFDIO_MOVE cannot be used here ({e}); not checked");
        finish(runtime, handles, &[head]);
        return;
    }
    assert_eq!(slot.maps_line(), line, "maps shows the same line");
    if slot.anon_huge_kib() == 0 {
        eprintln!("no huge page was moved in; not checked");
        finish(runtime, handles, &[head]);
        return;
    }
    let (tail, base) = register(&runtime, slot.tail());
    assert!(!base, "a mapping holding huge pages is not in base pages");
    finish(runtime, handles, &[head, tail]);
}
