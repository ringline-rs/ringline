#![allow(clippy::manual_async_fn)]
//! Integration tests for NVMe passthrough (`open_nvme_device`, `nvme_lba_size`,
//! `nvme_read`, `nvme_write`, `nvme_flush`, `close_nvme_device`).
//!
//! Hardware tests run only when `RINGLINE_NVME_TEST_DEV` names an NVMe-generic
//! character device (e.g. `/dev/ng0n1`). Without it they skip cleanly so local
//! runs and CI never touch a host disk.
//!
//! Optional environment variables:
//! - `RINGLINE_NVME_TEST_NSID`: namespace ID (default `1`).
//! - `RINGLINE_NVME_TEST_WRITE_LBA`: starting LBA for the write-and-restore
//!   check (default `2048`). Original bytes are always written back before any
//!   assertion fails.
//! - `RINGLINE_NVME_TEST_BLOCK_DEV`: corresponding block device (defaults to
//!   `/dev/nvme<suffix>` when `RINGLINE_NVME_TEST_DEV` is `/dev/ng<suffix>`
//!   and that path can be opened with `O_RDONLY | O_DIRECT`; set to `""` to
//!   disable the cross-check). When set or auto-detected, read/write results
//!   are cross-checked against `pread(2)` on the block device at the target
//!   LBA so even a symmetric LBA shift in both `nvme_read` and `nvme_write`
//!   fails the test.

mod common;

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::OnceLock;

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, NvmeConfig, RinglineBuilder};

#[cfg(any(has_io_uring, uring_engine_only))]
mod hardware {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::{Duration, Instant};

    use ringline::buf::{AlignedBuf, IoBuf, IoBufMut};
    use ringline::{MemoryRegion, RegionId};

    const REGION_LEN: usize = 32768;

    static RESULT: OnceLock<Result<(), String>> = OnceLock::new();
    static REGION: OnceLock<(usize, RegionId)> = OnceLock::new();

    struct RegionSlice {
        ptr: *mut u8,
        cap: usize,
        init: usize,
        region: RegionId,
    }

    // SAFETY: `ptr..ptr + cap` is leaked page-aligned memory that outlives the
    // runtime, the pointer never moves, and nothing else accesses the slice
    // while ringline holds it.
    unsafe impl IoBuf for RegionSlice {
        fn stable_ptr(&self) -> *const u8 {
            self.ptr
        }
        fn bytes_init(&self) -> usize {
            self.init
        }
        fn region(&self) -> RegionId {
            self.region
        }
    }

    unsafe impl IoBufMut for RegionSlice {
        fn stable_mut_ptr(&mut self) -> *mut u8 {
            self.ptr
        }
        fn bytes_total(&self) -> usize {
            self.cap
        }
        unsafe fn set_init(&mut self, pos: usize) {
            self.init = self.init.max(pos);
        }
    }

    struct EnvConfig {
        dev: String,
        nsid: u32,
        write_lba: u64,
        block_dev: Option<String>,
    }

    fn can_open_direct(path: &str) -> bool {
        let Ok(c_path) = std::ffi::CString::new(path) else {
            return false;
        };
        // SAFETY: valid NUL-terminated path.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECT | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return false;
        }
        // SAFETY: `fd` is a fresh open descriptor owned exclusively here.
        unsafe { libc::close(fd) };
        true
    }

    fn read_env() -> Option<EnvConfig> {
        let dev = std::env::var("RINGLINE_NVME_TEST_DEV").ok()?;
        if dev.is_empty() {
            return None;
        }
        let nsid = std::env::var("RINGLINE_NVME_TEST_NSID")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        let write_lba = std::env::var("RINGLINE_NVME_TEST_WRITE_LBA")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(2048);
        let block_dev = match std::env::var("RINGLINE_NVME_TEST_BLOCK_DEV") {
            Ok(s) if s.is_empty() => None,
            Ok(s) => Some(s),
            Err(_) => dev
                .strip_prefix("/dev/ng")
                .map(|suffix| format!("/dev/nvme{suffix}"))
                .filter(|p| can_open_direct(p)),
        };
        Some(EnvConfig {
            dev,
            nsid,
            write_lba,
            block_dev,
        })
    }

    /// Read `len` bytes at byte `offset` from `path` with `O_DIRECT` so page
    /// cache cannot mask or lag behind NVMe passthrough writes.
    fn pread_direct(path: &str, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let c_path = std::ffi::CString::new(path)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in block path"))?;
        // SAFETY: valid NUL-terminated path.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECT | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh open descriptor owned exclusively here.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut buf = AlignedBuf::zeroed(len, 4096);
        let mut filled = 0;
        while filled < len {
            // SAFETY: `buf` is 4096-aligned and has `len` writable bytes.
            let r = unsafe {
                libc::pread(
                    owned.as_raw_fd(),
                    buf.as_mut_ptr().add(filled).cast(),
                    len - filled,
                    (offset + filled as u64) as libc::off_t,
                )
            };
            if r < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if r == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "short O_DIRECT pread on block device",
                ));
            }
            filled += r as usize;
        }
        Ok(buf[..len].to_vec())
    }

    async fn run_nvme_suite(cfg: EnvConfig) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let (region_base, region_id) = loop {
            if let Some(&r) = REGION.get() {
                break r;
            }
            if Instant::now() > deadline {
                return Err("registered region was not published".into());
            }
            ringline::sleep(Duration::from_millis(5)).await;
        };

        let device = ringline::open_nvme_device(&cfg.dev, cfg.nsid)
            .map_err(|e| format!("open_nvme_device({}, {}): {e}", cfg.dev, cfg.nsid))?;
        let bs = ringline::nvme_lba_size(device).map_err(|e| format!("nvme_lba_size: {e}"))?;
        if bs < 512 || !bs.is_power_of_two() {
            let _ = ringline::close_nvme_device(device);
            return Err(format!("unexpected LBA size: {bs}"));
        }

        let blocks: u16 = (4096 / bs).max(1) as u16;
        let len = blocks as usize * bs as usize;
        if len * 2 > REGION_LEN {
            let _ = ringline::close_nvme_device(device);
            return Err(format!("transfer len {len} exceeds test region"));
        }

        // 1. Reproducible read of LBA 0 (and block-device cross-check when present).
        let (r1, a) =
            ringline::nvme_read(device, 0, blocks, AlignedBuf::with_capacity(len, 4096)).await;
        let n1 = r1.map_err(|e| format!("nvme_read LBA 0 #1: {e}"))?;
        let (r2, b) =
            ringline::nvme_read(device, 0, blocks, AlignedBuf::with_capacity(len, 4096)).await;
        let n2 = r2.map_err(|e| format!("nvme_read LBA 0 #2: {e}"))?;
        if n1 != len || n2 != len || a.len() != len || b.len() != len {
            let _ = ringline::close_nvme_device(device);
            return Err(format!(
                "unexpected LBA 0 read lengths: {n1}, {n2}, {}, {} (expected {len})",
                a.len(),
                b.len()
            ));
        }
        if a[..] != b[..] {
            let _ = ringline::close_nvme_device(device);
            return Err("re-read of LBA 0 differed".into());
        }
        if let Some(ref bdev) = cfg.block_dev {
            let direct_lba0 = pread_direct(bdev, 0, len)
                .map_err(|e| format!("O_DIRECT pread {bdev} LBA 0: {e}"))?;
            if a[..] != direct_lba0[..] {
                let _ = ringline::close_nvme_device(device);
                return Err("nvme_read LBA 0 differed from O_DIRECT block device read".into());
            }
        }

        // 2. Unregistered buffer write -> flush -> read -> block-device verify -> restore.
        let write_offset = cfg.write_lba * u64::from(bs);
        let (r_orig, orig_buf) = ringline::nvme_read(
            device,
            cfg.write_lba,
            blocks,
            AlignedBuf::with_capacity(len, 4096),
        )
        .await;
        let n_orig = r_orig.map_err(|e| format!("nvme_read original: {e}"))?;
        if n_orig != len || orig_buf.len() != len {
            let _ = ringline::close_nvme_device(device);
            return Err(format!("short original read: {n_orig} (expected {len})"));
        }
        let original = orig_buf.freeze();
        if let Some(ref bdev) = cfg.block_dev {
            let direct_orig = pread_direct(bdev, write_offset, len)
                .map_err(|e| format!("O_DIRECT pread {bdev} original: {e}"))?;
            if original[..] != direct_orig[..] {
                let _ = ringline::close_nvme_device(device);
                return Err(format!(
                    "nvme_read at LBA {} differed from O_DIRECT block device read",
                    cfg.write_lba
                ));
            }
        }

        let mut pat = AlignedBuf::with_capacity(len, 4096);
        for (i, &byte) in original.iter().enumerate() {
            pat.extend_from_slice(&[byte ^ 0xa5 ^ ((i.wrapping_mul(31)) as u8)]);
        }
        let pattern = pat.freeze();

        let (r_w, _) = ringline::nvme_write(device, cfg.write_lba, blocks, pattern.clone()).await;
        let write_err = match r_w {
            Ok(n) if n == len => None,
            Ok(n) => Some(format!("short pattern write: {n} (expected {len})")),
            Err(e) => Some(format!("nvme_write pattern: {e}")),
        };
        let flush_err = if write_err.is_none() {
            match ringline::nvme_flush(device) {
                Ok(fut) => match fut.await {
                    Ok(0) => None,
                    Ok(v) => Some(format!("unexpected nvme_flush result: {v}")),
                    Err(e) => Some(format!("nvme_flush after pattern write: {e}")),
                },
                Err(e) => Some(format!("nvme_flush submit: {e}")),
            }
        } else {
            None
        };

        let mut verify_err: Option<String> = write_err.or(flush_err);
        if verify_err.is_none() {
            let (r_back, back) = ringline::nvme_read(
                device,
                cfg.write_lba,
                blocks,
                AlignedBuf::with_capacity(len, 4096),
            )
            .await;
            match r_back {
                Ok(n) if n == len && back[..] == pattern[..] => {}
                Ok(n) => {
                    verify_err = Some(format!(
                        "nvme_read after unregistered write did not match pattern (n={n})"
                    ));
                }
                Err(e) => verify_err = Some(format!("nvme_read after pattern write: {e}")),
            }
        }
        if verify_err.is_none()
            && let Some(ref bdev) = cfg.block_dev
        {
            match pread_direct(bdev, write_offset, len) {
                Ok(direct_back) if direct_back[..] == pattern[..] => {}
                Ok(_) => {
                    verify_err = Some(format!(
                        "O_DIRECT block device read at LBA {} did not match written pattern",
                        cfg.write_lba
                    ));
                }
                Err(e) => verify_err = Some(format!("O_DIRECT pread after write: {e}")),
            }
        }

        // Always restore original contents before returning any error.
        let (r_rest_w, _) =
            ringline::nvme_write(device, cfg.write_lba, blocks, original.clone()).await;
        let rest_w_ok = matches!(r_rest_w, Ok(n) if n == len);
        let rest_f_ok = match ringline::nvme_flush(device) {
            Ok(fut) => matches!(fut.await, Ok(0)),
            Err(_) => false,
        };
        if let Some(err) = verify_err {
            let _ = ringline::close_nvme_device(device);
            return Err(err);
        }
        if !rest_w_ok || !rest_f_ok {
            let _ = ringline::close_nvme_device(device);
            return Err(format!(
                "restore write/flush failed (write_ok={rest_w_ok}, flush_ok={rest_f_ok})"
            ));
        }

        let (r_rest, restored) = ringline::nvme_read(
            device,
            cfg.write_lba,
            blocks,
            AlignedBuf::with_capacity(len, 4096),
        )
        .await;
        let n_rest = r_rest.map_err(|e| format!("nvme_read restored: {e}"))?;
        if n_rest != len || restored[..] != original[..] {
            let _ = ringline::close_nvme_device(device);
            return Err("restored bytes differed from original".into());
        }

        // 3. Registered-region (`IORING_URING_CMD_FIXED`) write -> flush -> read -> restore.
        let base = region_base as *mut u8;
        let mut reg_pattern = vec![0u8; len];
        for (i, (&byte, dst)) in original.iter().zip(reg_pattern.iter_mut()).enumerate() {
            *dst = byte ^ 0x5c ^ ((i.wrapping_mul(17)) as u8);
        }
        // SAFETY: `base..base + len` is inside the leaked registered region.
        unsafe {
            std::ptr::copy_nonoverlapping(reg_pattern.as_ptr(), base, len);
        }
        let src = RegionSlice {
            ptr: base,
            cap: len,
            init: len,
            region: region_id,
        };
        let (r_rw, _) = ringline::nvme_write(device, cfg.write_lba, blocks, src).await;
        let mut reg_err = match r_rw {
            Ok(n) if n == len => None,
            Ok(n) => Some(format!("short fixed-buffer write: {n}")),
            Err(e) => Some(format!("fixed-buffer nvme_write: {e}")),
        };
        if reg_err.is_none() {
            match ringline::nvme_flush(device) {
                Ok(fut) => {
                    if let Err(e) = fut.await {
                        reg_err = Some(format!("nvme_flush after fixed-buffer write: {e}"));
                    }
                }
                Err(e) => reg_err = Some(format!("nvme_flush submit (fixed): {e}")),
            }
        }
        if reg_err.is_none() {
            // SAFETY: `base + len .. base + 2*len` is inside the leaked region.
            let dst_ptr = unsafe { base.add(len) };
            let dst = RegionSlice {
                ptr: dst_ptr,
                cap: len,
                init: 0,
                region: region_id,
            };
            let (r_rr, dst) = ringline::nvme_read(device, cfg.write_lba, blocks, dst).await;
            match r_rr {
                Ok(n) if n == len && dst.init == len => {
                    // SAFETY: `dst_ptr..dst_ptr + len` was filled by `nvme_read`.
                    let got = unsafe { std::slice::from_raw_parts(dst_ptr, len) };
                    if got != reg_pattern.as_slice() {
                        reg_err =
                            Some("fixed-buffer nvme_read did not match written pattern".into());
                    }
                }
                Ok(n) => reg_err = Some(format!("short fixed-buffer read: {n}")),
                Err(e) => reg_err = Some(format!("fixed-buffer nvme_read: {e}")),
            }
        }
        if reg_err.is_none()
            && let Some(ref bdev) = cfg.block_dev
        {
            match pread_direct(bdev, write_offset, len) {
                Ok(direct_back) if direct_back == reg_pattern => {}
                Ok(_) => {
                    reg_err = Some(format!(
                        "O_DIRECT block device read at LBA {} did not match fixed-buffer write",
                        cfg.write_lba
                    ));
                }
                Err(e) => reg_err = Some(format!("O_DIRECT pread (fixed): {e}")),
            }
        }

        // Restore original bytes unconditionally.
        let (r_rest2, _) =
            ringline::nvme_write(device, cfg.write_lba, blocks, original.clone()).await;
        let rest2_ok = matches!(r_rest2, Ok(n) if n == len);
        let flush2_ok = match ringline::nvme_flush(device) {
            Ok(fut) => matches!(fut.await, Ok(0)),
            Err(_) => false,
        };
        if let Some(err) = reg_err {
            let _ = ringline::close_nvme_device(device);
            return Err(err);
        }
        if !rest2_ok || !flush2_ok {
            let _ = ringline::close_nvme_device(device);
            return Err(format!(
                "restore after fixed-buffer test failed (write_ok={rest2_ok}, flush_ok={flush2_ok})"
            ));
        }

        // 4. Out-of-region buffer must be rejected with `InvalidInput`.
        let outside = AlignedBuf::zeroed(len, 4096);
        let bad_slice = RegionSlice {
            ptr: outside.as_ptr() as *mut u8,
            cap: len,
            init: len,
            region: region_id,
        };
        let (r_bad, _) = ringline::nvme_write(device, cfg.write_lba, blocks, bad_slice).await;
        match r_bad {
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {}
            other => {
                let _ = ringline::close_nvme_device(device);
                return Err(format!(
                    "expected InvalidInput for out-of-region nvme_write, got {other:?}"
                ));
            }
        }

        // 5. Close device and confirm stale handle is rejected.
        ringline::close_nvme_device(device).map_err(|e| format!("close_nvme_device: {e}"))?;
        if ringline::close_nvme_device(device).is_ok() {
            return Err("second close_nvme_device succeeded on stale handle".into());
        }
        if ringline::nvme_lba_size(device).is_ok() {
            return Err("nvme_lba_size succeeded on closed handle".into());
        }

        eprintln!(
            "nvme integration test PASS: backend={} dev={} nsid={} bs={} lba={} block_crosscheck={}",
            ringline::backend(),
            cfg.dev,
            cfg.nsid,
            bs,
            cfg.write_lba,
            cfg.block_dev.as_deref().unwrap_or("none")
        );
        Ok(())
    }

    struct NvmeTestHandler;

    impl AsyncEventHandler for NvmeTestHandler {
        fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
            async {}
        }

        fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
            let cfg = read_env();
            Some(Box::pin(async move {
                let res = match cfg {
                    Some(cfg) => run_nvme_suite(cfg).await,
                    None => Ok(()),
                };
                let _ = RESULT.set(res);
                ringline::request_shutdown().ok();
            }))
        }

        fn create_for_worker(_id: usize) -> Self {
            NvmeTestHandler
        }
    }

    #[test]
    fn nvme_read_write_flush_and_close_on_device() {
        let Some(_cfg) = read_env() else {
            eprintln!(
                "skipped: set RINGLINE_NVME_TEST_DEV=/dev/ngXnY to run NVMe passthrough tests"
            );
            return;
        };

        let backing: &'static mut AlignedBuf =
            Box::leak(Box::new(AlignedBuf::zeroed(REGION_LEN, 4096)));
        let base = backing.as_mut_ptr();
        // SAFETY: `backing` is leaked and unmoved for the test's life.
        let region = unsafe { MemoryRegion::new(base, REGION_LEN) };

        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .sq_entries(64)
            .max_connections(8)
            .send_pool(8, 16384)
            .no_fs()
            .nvme(NvmeConfig::default())
            .max_registered_regions(4)
            .build()
            .expect("valid config");
        let (runtime, handles) = RinglineBuilder::new(config)
            .launch::<NvmeTestHandler>()
            .expect("launch failed");

        let region_id = runtime
            .register_region(region)
            .expect("register_region failed");
        let _ = REGION.set((base as usize, region_id));

        common::join_workers(&runtime, handles);
        RESULT
            .get()
            .expect("the NVMe test task finished")
            .clone()
            .unwrap();
    }
}

#[cfg(not(any(has_io_uring, uring_engine_only)))]
mod unsupported {
    use super::*;

    static RESULT: OnceLock<Result<(), String>> = OnceLock::new();

    struct UnsupportedHandler;

    impl AsyncEventHandler for UnsupportedHandler {
        fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
            async {}
        }

        fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
            Some(Box::pin(async move {
                let res = match ringline::open_nvme_device("/dev/ng0n1", 1) {
                    Err(e) if e.kind() == io::ErrorKind::Unsupported => Ok(()),
                    other => Err(format!("expected Unsupported, got {other:?}")),
                };
                let _ = RESULT.set(res);
                ringline::request_shutdown().ok();
            }))
        }

        fn create_for_worker(_id: usize) -> Self {
            UnsupportedHandler
        }
    }

    #[test]
    fn nvme_calls_fail_with_unsupported_without_nvme_backend() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .sq_entries(64)
            .max_connections(8)
            .send_pool(8, 16384)
            .no_fs()
            .nvme(NvmeConfig::default())
            .build()
            .expect("valid config");
        let (runtime, handles) = RinglineBuilder::new(config)
            .launch::<UnsupportedHandler>()
            .expect("launch failed");
        common::join_workers(&runtime, handles);
        RESULT.get().expect("the task finished").clone().unwrap();
    }
}
