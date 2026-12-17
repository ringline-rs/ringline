#![allow(clippy::manual_async_fn)]
//! An open that fails on a path with an interior NUL leaves the file table as
//! it was, for fs, direct I/O and (io_uring and `ringline_uring_backend`)
//! NVMe: with two slots, three failed opens are followed by two that succeed.

mod common;

use std::future::Future;
use std::path::PathBuf;
use std::sync::OnceLock;

use ringline::direct_io::DirectIoConfig;
use ringline::{AsyncEventHandler, ConfigBuilder, Connection, RinglineBuilder};

static DIRECT_RESULT: OnceLock<Result<(), String>> = OnceLock::new();

/// A file in the working directory, so that it is not under the temp dir.
fn file_path(name: &str) -> PathBuf {
    std::env::current_dir()
        .unwrap()
        .join(format!(".krio_{name}_{}", std::process::id()))
}

fn config_builder() -> ConfigBuilder {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(8)
        .send_pool(8, 16384)
}

async fn direct_bad_paths(path: &str) -> Result<(), String> {
    for round in 0..3 {
        match ringline::direct_io::open("a\0b") {
            Ok(_) => return Err(format!("round {round}: a NUL path opened")),
            Err(e) if e.to_string() == "path contains null byte" => {}
            Err(e) => return Err(format!("round {round}: unexpected error: {e}")),
        }
    }
    let open = |which: &'static str| async move {
        ringline::direct_io::open(path)
            .map_err(|e| format!("{which} open: {e}"))?
            .await
            .map_err(|e| format!("{which} open: {e}"))
    };
    let a = open("first").await?;
    let b = open("second").await?;
    ringline::direct_io::close(a).map_err(|e| format!("close a: {e}"))?;
    ringline::direct_io::close(b).map_err(|e| format!("close b: {e}"))?;
    Ok(())
}

struct DirectHandler;

impl AsyncEventHandler for DirectHandler {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<std::pin::Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            let path = file_path("bad_path_direct_io");
            let result = direct_bad_paths(path.to_str().unwrap()).await;
            let _ = DIRECT_RESULT.set(result);
            ringline::request_shutdown().ok();
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        DirectHandler
    }
}

/// With two direct I/O slots, three opens refused for a NUL path are
/// followed by two that succeed. fs is off: direct I/O does not need it.
#[test]
fn a_nul_path_does_not_leak_a_direct_io_slot() {
    let path = file_path("bad_path_direct_io");
    std::fs::write(&path, [0u8; 4096]).unwrap();
    let config = config_builder()
        .no_fs()
        .direct_io(
            DirectIoConfig::default()
                .max_files(2)
                .max_commands_in_flight(8),
        )
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .launch::<DirectHandler>()
        .expect("launch failed");
    common::join_workers(&runtime, handles);
    let _ = std::fs::remove_file(&path);
    let result = DIRECT_RESULT.get().expect("the task finished").clone();
    if let Err(e) = &result
        && e.contains("Invalid argument")
    {
        eprintln!("skipping: O_DIRECT is not supported here ({e})");
        return;
    }
    result.unwrap();
}

static FS_RESULT: OnceLock<Result<(), String>> = OnceLock::new();

async fn fs_bad_paths(path: &str) -> Result<(), String> {
    let flags = ringline::fs::OpenFlags::READ;
    for round in 0..3 {
        match ringline::fs::open("a\0b", flags, 0) {
            Ok(_) => return Err(format!("round {round}: a NUL path opened")),
            Err(e) if e.to_string() == "path contains null byte" => {}
            Err(e) => return Err(format!("round {round}: unexpected error: {e}")),
        }
    }
    let open = |which: &'static str| async move {
        ringline::fs::open(path, flags, 0)
            .map_err(|e| format!("{which} open: {e}"))?
            .await
            .map_err(|e| format!("{which} open: {e}"))
    };
    let a = open("first").await?;
    let b = open("second").await?;
    ringline::fs::close(a).map_err(|e| format!("close a: {e}"))?;
    ringline::fs::close(b).map_err(|e| format!("close b: {e}"))?;
    Ok(())
}

struct FsHandler;

impl AsyncEventHandler for FsHandler {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<std::pin::Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            let path = file_path("bad_path_fs");
            let result = fs_bad_paths(path.to_str().unwrap()).await;
            let _ = FS_RESULT.set(result);
            ringline::request_shutdown().ok();
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        FsHandler
    }
}

/// With two fs slots, three opens refused for a NUL path are followed by two
/// that succeed.
#[test]
fn a_nul_path_does_not_leak_an_fs_slot() {
    let path = file_path("bad_path_fs");
    std::fs::write(&path, [0u8; 4096]).unwrap();
    let config = config_builder()
        .fs(ringline::fs::FsConfig::default()
            .max_files(2)
            .max_commands_in_flight(8))
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .launch::<FsHandler>()
        .expect("launch failed");
    common::join_workers(&runtime, handles);
    let _ = std::fs::remove_file(&path);
    FS_RESULT.get().expect("the task finished").clone().unwrap();
}

#[cfg(any(has_io_uring, uring_engine_only))]
static NVME_RESULT: OnceLock<Result<(), String>> = OnceLock::new();

/// A regular file stands in for a device: opening registers the fd and does
/// not check what it is.
#[cfg(any(has_io_uring, uring_engine_only))]
async fn nvme_bad_paths(path: &str) -> Result<(), String> {
    for round in 0..3 {
        match ringline::open_nvme_device("a\0b", 1) {
            Ok(_) => return Err(format!("round {round}: a NUL path opened")),
            Err(e) if e.to_string() == "invalid device path" => {}
            Err(e) => return Err(format!("round {round}: unexpected error: {e}")),
        }
    }
    let a = ringline::open_nvme_device(path, 1).map_err(|e| format!("first open: {e}"))?;
    let b = ringline::open_nvme_device(path, 1).map_err(|e| format!("second open: {e}"))?;
    ringline::close_nvme_device(a).map_err(|e| format!("close a: {e}"))?;
    ringline::close_nvme_device(b).map_err(|e| format!("close b: {e}"))?;
    Ok(())
}

#[cfg(any(has_io_uring, uring_engine_only))]
struct NvmeHandler;

#[cfg(any(has_io_uring, uring_engine_only))]
impl AsyncEventHandler for NvmeHandler {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<std::pin::Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            let path = file_path("bad_path_nvme");
            let result = nvme_bad_paths(path.to_str().unwrap()).await;
            let _ = NVME_RESULT.set(result);
            ringline::request_shutdown().ok();
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        NvmeHandler
    }
}

#[cfg(any(has_io_uring, uring_engine_only))]
#[test]
fn a_nul_path_does_not_leak_an_nvme_slot() {
    let path = file_path("bad_path_nvme");
    std::fs::write(&path, [0u8; 4096]).unwrap();
    let config = config_builder()
        .nvme(ringline::NvmeConfig::default().max_devices(2))
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .launch::<NvmeHandler>()
        .expect("launch failed");
    common::join_workers(&runtime, handles);
    let _ = std::fs::remove_file(&path);
    NVME_RESULT
        .get()
        .expect("the task finished")
        .clone()
        .unwrap();
}
