//! The memory behind [`SendCopyPool`](super::send_copy::SendCopyPool).
//!
//! On Unix the pool has an anonymous mapping of its own, so that advice
//! given to it (`MADV_NOHUGEPAGE`) cannot land on allocator heap that outlives
//! the pool, and so that its pages are zero and non-resident until touched
//! (a recycled `calloc` allocation is written, and so resident, at once).
//! On Hermit, and any other non-Unix target, it is a `Vec`.

#[cfg(all(unix, not(target_os = "hermit")))]
mod imp {
    use std::ptr::NonNull;

    pub(crate) struct PoolMemory {
        ptr: NonNull<u8>,
        len: usize,
    }

    // SAFETY: the mapping belongs to the process, not to a thread; this value
    // owns it as a `Vec<u8>` owns its buffer.
    unsafe impl Send for PoolMemory {}

    impl PoolMemory {
        /// Map `len` zeroed bytes. A mapping failure aborts the process, as a
        /// failed `vec![0; len]` does.
        pub(crate) fn new(len: usize) -> Self {
            if len == 0 {
                return PoolMemory {
                    ptr: NonNull::dangling(),
                    len: 0,
                };
            }
            // SAFETY: an anonymous private mapping with no address hint.
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                std::alloc::handle_alloc_error(
                    std::alloc::Layout::from_size_align(len, 1).expect("pool layout"),
                );
            }
            PoolMemory {
                ptr: NonNull::new(ptr.cast::<u8>()).expect("mmap returned null"),
                len,
            }
        }

        /// Map `len` zeroed bytes rounded up to [`HUGE_PAGE`](super::HUGE_PAGE),
        /// starting on a `HUGE_PAGE` boundary, and advise the mapping
        /// `MADV_HUGEPAGE` (Linux), so transparent huge pages can back all of
        /// it and none of it shares a huge page with other memory. Maps
        /// `HUGE_PAGE` more than it keeps and unmaps the slack on both sides.
        /// A mapping failure aborts the process, as in [`new`](Self::new).
        #[allow(dead_code)] // used by the io_uring driver only
        pub(crate) fn new_huge(len: usize) -> Self {
            const HUGE: usize = super::HUGE_PAGE;
            if len == 0 {
                return Self::new(0);
            }
            let keep = len.next_multiple_of(HUGE);
            let over = keep + HUGE;
            // SAFETY: an anonymous private mapping with no address hint.
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    over,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                std::alloc::handle_alloc_error(
                    std::alloc::Layout::from_size_align(over, 1).expect("pool layout"),
                );
            }
            let addr = ptr as usize;
            let aligned = addr.next_multiple_of(HUGE);
            let head = aligned - addr;
            let tail = over - head - keep;
            // SAFETY: both ranges lie inside the mapping made above, on page
            // boundaries (mmap returns a page-aligned address and every length
            // here is a multiple of the page size), and nothing uses them.
            unsafe {
                if head != 0 {
                    libc::munmap(ptr, head);
                }
                if tail != 0 {
                    libc::munmap((aligned + keep) as *mut libc::c_void, tail);
                }
            }
            #[cfg(target_os = "linux")]
            // SAFETY: the kept range is mapped; the advice changes no contents.
            unsafe {
                libc::madvise(aligned as *mut libc::c_void, keep, libc::MADV_HUGEPAGE);
            }
            PoolMemory {
                ptr: NonNull::new(aligned as *mut u8).expect("mmap returned null"),
                len: keep,
            }
        }

        /// Leave the mapping in place for good.
        pub(crate) fn leak(&mut self) {
            self.len = 0;
            self.ptr = NonNull::dangling();
        }
    }

    impl Drop for PoolMemory {
        fn drop(&mut self) {
            if self.len != 0 {
                // SAFETY: mapped in `new` with this length.
                unsafe { libc::munmap(self.ptr.as_ptr().cast(), self.len) };
            }
        }
    }

    impl PoolMemory {
        pub(crate) fn as_ptr(&self) -> *const u8 {
            self.ptr.as_ptr()
        }
        pub(crate) fn as_mut_ptr(&mut self) -> *mut u8 {
            self.ptr.as_ptr()
        }
        pub(crate) fn len(&self) -> usize {
            self.len
        }
    }
}

#[cfg(not(all(unix, not(target_os = "hermit"))))]
mod imp {
    pub(crate) struct PoolMemory {
        buf: Vec<u8>,
    }

    impl PoolMemory {
        pub(crate) fn new(len: usize) -> Self {
            PoolMemory { buf: vec![0; len] }
        }
        #[allow(dead_code)]
        pub(crate) fn new_huge(len: usize) -> Self {
            Self::new(len)
        }
        pub(crate) fn leak(&mut self) {
            std::mem::forget(std::mem::take(&mut self.buf));
        }
        pub(crate) fn as_ptr(&self) -> *const u8 {
            self.buf.as_ptr()
        }
        pub(crate) fn as_mut_ptr(&mut self) -> *mut u8 {
            self.buf.as_mut_ptr()
        }
        pub(crate) fn len(&self) -> usize {
            self.buf.len()
        }
    }
}

pub(crate) use imp::PoolMemory;

/// The transparent huge page size the huge-page send pool is aligned to
/// (`ConfigBuilder::tls_send_zc_pool_huge_pages`): 2 MiB, the PMD size on
/// x86-64 and on arm64 with 4 KiB base pages.
pub(crate) const HUGE_PAGE: usize = 2 << 20;

impl PoolMemory {
    /// The whole memory, mutably.
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        let len = self.len();
        // SAFETY: `len` bytes at `as_mut_ptr` are mapped (or a dangling pointer
        // with length zero), and `&mut self` makes this the only reference.
        unsafe { std::slice::from_raw_parts_mut(self.as_mut_ptr(), len) }
    }
}
