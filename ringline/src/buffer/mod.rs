pub mod fixed;
pub(crate) mod pool_memory;
pub(crate) mod prefault;
pub mod send_copy;
#[cfg(any(has_io_uring, uring_engine_only))]
#[cfg_attr(not(has_io_uring), allow(dead_code))]
pub mod send_slab;
