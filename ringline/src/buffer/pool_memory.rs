//! The memory behind [`SendCopyPool`](super::send_copy::SendCopyPool).
//!
//! On Unix the pool has an anonymous mapping of its own, so that advice
//! given to it (`MADV_NOHUGEPAGE`) cannot land on allocator heap that outlives
//! the pool, and so that its pages are zero and non-resident until touched
//! (a recycled `calloc` allocation is written, and so resident, at once).
//! Elsewhere (Hermit, which is built without `mmap`) it is a `Vec`.

#[cfg(all(unix, not(target_os = "hermit")))]
mod imp {
    use std::ptr::NonNull;

    pub(crate) struct PoolMemory {
        ptr: NonNull<u8>,
        len: usize,
    }

    // SAFETY: the mapping is owned by this value and reached only through it.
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

impl PoolMemory {
    /// The whole memory.
    pub(crate) fn as_slice(&self) -> &[u8] {
        // SAFETY: `len` bytes at `as_ptr` are mapped (or a dangling pointer
        // with length zero), and `&self` excludes a writer.
        unsafe { std::slice::from_raw_parts(self.as_ptr(), self.len()) }
    }

    /// The whole memory, mutably.
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        let len = self.len();
        // SAFETY: as `as_slice`; `&mut self` makes this the only reference.
        unsafe { std::slice::from_raw_parts_mut(self.as_mut_ptr(), len) }
    }
}
