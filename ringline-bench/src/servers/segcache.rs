//! `bench-server --protocol segcache`: a read-heavy cache server.
//!
//! The server pre-populates a Segcache (vendored under `vendor/segcache`) with
//! `keys` values of `value_size` bytes. Every `value_size` bytes a connection
//! receives count as one GET request: the request bytes are ignored, the key
//! comes from a per-connection LCG over `0..keys`, and the response is the
//! stored value, also `value_size` bytes. `bench-client` sends and counts
//! fixed-size messages without checking their content, so it drives this mode
//! unchanged.
//!
//! A GET returns a [`segcache::ValueRef`] that borrows segment memory. The
//! ringline handler sends values of at least `zc_threshold` bytes from that
//! memory through a [`SendGuard`](ringline::SendGuard), one send per request,
//! and gathers smaller values into one copy send per batch of requests. The
//! tokio connection loop copies every value into its write buffer.
//!
//! Ported from the June 2026 benchmark branch that produced the segcache
//! figures in `BENCHMARKS.md`, without that branch's `--direct-respond` path,
//! which needed a runtime change.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use ringline::{AsyncEventHandler, Connection, GuardBox, ParseResult};

/// The pre-populated cache and the parameters every connection reads.
pub struct Store {
    keys: u64,
    value_size: usize,
    zc_threshold: usize,
    /// Most requests one gathered copy send carries: the send-pool slot size
    /// divided by the value size.
    gather_frames: usize,
    cache: segcache::SegCache,
}

static STORE: OnceLock<Store> = OnceLock::new();

/// GETs that found no value. The heap is sized so nothing is evicted, so a
/// nonzero count means the response stream fell short of what the client
/// waits for and the run is invalid.
static MISSES: AtomicU64 = AtomicU64::new(0);
/// Responses the ringline handler could not submit. Each one closes its
/// connection, which the client reports as an error.
static SEND_FAILED: AtomicU64 = AtomicU64::new(0);

/// Build and fill the cache. Call once, before launching either runtime.
///
/// `send_slot` is the ringline send-pool slot size, which bounds how many
/// values one gathered copy send can carry.
pub fn install(keys: u64, value_size: usize, zc_threshold: usize, send_slot: usize) {
    let keys = keys.max(1);
    let value_size = value_size.max(1);
    // About four times the stored bytes (value plus per-item overhead), and at
    // least 256 MiB, so no value is evicted during a run.
    let heap = ((keys as usize) * (value_size + 96) * 4).max(256 << 20);
    let cache = segcache::SegCache::builder()
        .heap_size(heap)
        .segment_size(4 << 20)
        .build()
        .expect("segcache build");
    let value = vec![0xCDu8; value_size];
    for key in 0..keys {
        cache
            .set(&key.to_le_bytes(), &value, Duration::from_secs(3600))
            .expect("segcache pre-populate");
    }
    let store = Store {
        keys,
        value_size,
        zc_threshold,
        gather_frames: (send_slot / value_size).max(1),
        cache,
    };
    if STORE.set(store).is_err() {
        panic!("segcache store installed twice");
    }
    eprintln!(
        "bench-server: protocol=segcache keys={keys} value={value_size}B heap={heap} \
         zc_threshold={zc_threshold}"
    );
}

fn store() -> &'static Store {
    STORE.get().expect("segcache::install runs before launch")
}

/// Print the miss and send-failure counts. Called at shutdown.
pub fn print_summary() {
    eprintln!(
        "bench-server: segcache_misses={} segcache_send_failed={}",
        MISSES.load(Relaxed),
        SEND_FAILED.load(Relaxed)
    );
}

/// The per-connection key sequence: an LCG over `0..keys`, seeded per
/// connection so connections do not walk the keys in step.
struct Keys {
    state: u64,
}

impl Keys {
    fn new(seed: u64) -> Self {
        Keys {
            state: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
        }
    }

    fn next(&mut self, keys: u64) -> u64 {
        self.state = self
            .state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (self.state >> 16) % keys
    }
}

/// Keeps a value's segment alive until ringline has finished sending from it
/// (on io_uring, until the zero-copy notification).
struct ValueRefGuard(segcache::ValueRef);

impl ringline::SendGuard for ValueRefGuard {
    fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
    fn region(&self) -> ringline::RegionId {
        ringline::RegionId::UNREGISTERED
    }
}

/// Seeds for [`Keys`], one per accepted connection on any worker.
static NEXT_SEED: AtomicU64 = AtomicU64::new(1);

/// The ringline handler.
pub struct SegcacheHandler;

impl AsyncEventHandler for SegcacheHandler {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, conn: Connection) -> impl std::future::Future<Output = ()> + 'static {
        async move { serve(conn).await }
    }

    fn create_for_worker(_id: usize) -> Self {
        SegcacheHandler
    }
}

async fn serve(conn: Connection) {
    let s = store();
    let unit = s.value_size;
    let mut keys = Keys::new(NEXT_SEED.fetch_add(1, Relaxed));
    let mut gathered: Vec<u8> = Vec::with_capacity(s.gather_frames * unit);
    let (mut tx, mut rx) = conn.split();
    let mut failed = false;
    loop {
        let n = rx
            .with_data(|data| {
                let frames = data.len() / unit;
                if frames == 0 {
                    return ParseResult::NeedMore;
                }
                if s.zc_threshold <= unit {
                    // One send per request, from segment memory.
                    for _ in 0..frames {
                        let key = keys.next(s.keys);
                        let Some(value) = s.cache.get_value_ref(&key.to_le_bytes()) else {
                            MISSES.fetch_add(1, Relaxed);
                            continue;
                        };
                        let guard = GuardBox::new(ValueRefGuard(value));
                        if tx.send_parts().build(|b| b.guard(guard).submit()).is_err() {
                            failed = true;
                            break;
                        }
                    }
                    ParseResult::Consumed(frames * unit)
                } else {
                    // Gather up to one send-pool slot of values into one copy
                    // send; `with_data` calls again for the rest.
                    let frames = frames.min(s.gather_frames);
                    gathered.clear();
                    for _ in 0..frames {
                        let key = keys.next(s.keys);
                        match s.cache.get_value_ref(&key.to_le_bytes()) {
                            Some(value) => gathered.extend_from_slice(value.as_slice()),
                            None => {
                                MISSES.fetch_add(1, Relaxed);
                            }
                        }
                    }
                    if !gathered.is_empty() && tx.send(&gathered).is_err() {
                        failed = true;
                    }
                    ParseResult::Consumed(frames * unit)
                }
            })
            .await;
        if failed {
            // The client waits for every response, so a dropped one would stall
            // the connection silently. Close it instead, which the client
            // reports.
            SEND_FAILED.fetch_add(1, Relaxed);
            tx.close();
            break;
        }
        if n == 0 {
            break;
        }
    }
}

/// The tokio connection loop: read, look up one value per `value_size` bytes
/// received, and write the gathered values. A partial request stays buffered
/// until the rest arrives.
pub async fn serve_tokio(mut stream: tokio::net::TcpStream) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let s = store();
    let unit = s.value_size;
    let mut keys = Keys::new(NEXT_SEED.fetch_add(1, Relaxed));
    // Same read quantum as the echo arm.
    let mut buf = vec![0u8; unit.next_power_of_two().max(4096).max(2 * unit)];
    let mut held = 0usize;
    let mut out: Vec<u8> = Vec::with_capacity(buf.len());
    loop {
        let n = match stream.read(&mut buf[held..]).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let avail = held + n;
        let frames = avail / unit;
        out.clear();
        for _ in 0..frames {
            let key = keys.next(s.keys);
            match s.cache.get_value_ref(&key.to_le_bytes()) {
                Some(value) => out.extend_from_slice(value.as_slice()),
                None => {
                    MISSES.fetch_add(1, Relaxed);
                }
            }
        }
        held = avail - frames * unit;
        buf.copy_within(frames * unit..avail, 0);
        if !out.is_empty() && stream.write_all(&out).await.is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Keys;

    #[test]
    fn keys_stay_in_range_and_vary() {
        let mut k = Keys::new(7);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..10_000 {
            let key = k.next(16_384);
            assert!(key < 16_384);
            seen.insert(key);
        }
        // An LCG over 16,384 keys should reach most of them in 10,000 draws;
        // a broken step (a constant, or a short cycle) reaches few.
        assert!(seen.len() > 4_000, "only {} distinct keys", seen.len());
    }
}
