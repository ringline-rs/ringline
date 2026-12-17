//! The io_uring driver, and the ring and engine it runs on.
//!
//! With `uring_engine_only` (the `ringline_uring_backend` build) only the
//! ring, the engine and what they need are compiled, for
//! `backend::portable::uring::UringBackend`; the driver modules are not.

// Under `uring_engine_only` the ring's driver-specific submission helpers
// have no caller.
#![cfg_attr(uring_engine_only, allow(dead_code))]

pub(crate) mod abi;
#[cfg(all(test, any(has_io_uring, uring_engine_only)))]
mod close_tests;
#[cfg(has_io_uring)]
pub(crate) mod conn_io;
#[cfg(has_io_uring)]
pub(crate) mod connect_deadlines;
#[cfg(has_io_uring)]
pub(crate) mod ctx;
#[cfg(has_io_uring)]
pub(crate) mod driver;
pub(crate) mod engine;
#[cfg(has_io_uring)]
pub(crate) mod event_loop;
pub(crate) mod fixed_send;
// With `uring_engine_only`, only the kernel floor, memlock check, and probe
// memlock reservation.
pub(crate) mod launch;
pub mod provided;
pub(crate) mod ring;
pub(crate) mod ring_memory;
#[cfg(all(test, any(has_io_uring, uring_engine_only)))]
mod sockopt_tests;
pub(crate) mod sqe;
#[cfg(has_io_uring)]
pub(crate) mod wake;
