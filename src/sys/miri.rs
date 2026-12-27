//! Page operations on heap memory, for running the tests under Miri, which
//! cannot make the real system calls.
//!
//! Pages are uninitialized unless they are committed, so Miri reports a read
//! of any other page. Protection and locking do nothing.

use super::Protection;
use crate::error::{Result, ShroudError};
use core::mem::MaybeUninit;
use std::alloc::{alloc, dealloc, handle_alloc_error, Layout};

const PAGE_SIZE: usize = 4096;

fn layout(len: usize) -> Result<Layout> {
    Layout::from_size_align(len, PAGE_SIZE)
        .map_err(|e| ShroudError::AllocationFailed(e.to_string()))
}

pub fn page_size() -> usize {
    PAGE_SIZE
}

pub fn reserve(len: usize) -> Result<*mut u8> {
    let layout = layout(len)?;
    // SAFETY: No caller reserves zero bytes
    let ptr = unsafe { alloc(layout) };
    if ptr.is_null() {
        handle_alloc_error(layout);
    }
    Ok(ptr)
}

pub fn commit(ptr: *mut u8, len: usize) -> Result<()> {
    // SAFETY: The range belongs to the caller
    unsafe { ptr.write_bytes(0, len) };
    Ok(())
}

pub fn decommit(ptr: *mut u8, len: usize) {
    for i in 0..len {
        // SAFETY: The range belongs to the caller
        unsafe {
            ptr.add(i)
                .cast::<MaybeUninit<u8>>()
                .write(MaybeUninit::uninit())
        };
    }
}

pub fn release(ptr: *mut u8, len: usize) {
    if let Ok(layout) = layout(len) {
        // SAFETY: The range came from `reserve` with this length
        unsafe { dealloc(ptr, layout) };
    }
}

pub fn protect(_ptr: *mut u8, _len: usize, _protection: Protection) -> Result<()> {
    Ok(())
}

pub fn lock(_ptr: *mut u8, _len: usize) -> Result<()> {
    Ok(())
}

pub fn unlock(_ptr: *mut u8, _len: usize) {}

pub fn exclude_from_dumps(_ptr: *mut u8, _len: usize) -> Result<()> {
    Ok(())
}

pub fn on_fork(_before: extern "C" fn(), _parent: extern "C" fn(), _child: extern "C" fn()) {}
