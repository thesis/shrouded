//! Unix page operations: mmap, mlock and mprotect.
//!
//! Covers Linux, Android and macOS. Every `ptr` and `len` here must be
//! page-aligned and lie inside one live [`reserve`]d range.

use super::Protection;
use crate::error::{Result, ShroudError};
use std::io::Error;

/// Returns the system page size.
pub fn page_size() -> usize {
    // SAFETY: sysconf is safe to call
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}

/// Reserves address space that cannot be read or written until committed.
pub fn reserve(len: usize) -> Result<*mut u8> {
    // SAFETY: An anonymous mapping at an address the system picks
    let ptr = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            len,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return Err(ShroudError::AllocationFailed(format!(
            "mmap failed: {}",
            Error::last_os_error()
        )));
    }
    Ok(ptr as *mut u8)
}

/// Makes reserved pages readable and writable. Their contents are zero.
pub fn commit(ptr: *mut u8, len: usize) -> Result<()> {
    protect(ptr, len, Protection::ReadWrite)
}

/// Unmaps a whole reserved range.
pub fn release(ptr: *mut u8, len: usize) {
    // SAFETY: The range belongs to the caller, who gives it up
    unsafe { libc::munmap(ptr as *mut libc::c_void, len) };
}

/// Changes the protection of committed pages.
pub fn protect(ptr: *mut u8, len: usize, protection: Protection) -> Result<()> {
    let prot = match protection {
        Protection::None => libc::PROT_NONE,
        Protection::Read => libc::PROT_READ,
        Protection::ReadWrite => libc::PROT_READ | libc::PROT_WRITE,
    };
    // SAFETY: The range belongs to the caller
    if unsafe { libc::mprotect(ptr as *mut libc::c_void, len, prot) } != 0 {
        return Err(ShroudError::ProtectFailed(format!(
            "mprotect failed: {}",
            Error::last_os_error()
        )));
    }
    Ok(())
}

/// Locks committed pages into RAM.
pub fn lock(ptr: *mut u8, len: usize) -> Result<()> {
    // SAFETY: The range belongs to the caller
    if unsafe { libc::mlock(ptr as *const libc::c_void, len) } != 0 {
        return Err(ShroudError::LockFailed(format!(
            "mlock failed: {}",
            Error::last_os_error()
        )));
    }
    Ok(())
}

/// Unlocks pages. Locks do not nest: one call undoes any number of them.
pub fn unlock(ptr: *mut u8, len: usize) {
    // SAFETY: The range belongs to the caller
    unsafe { libc::munlock(ptr as *const libc::c_void, len) };
}

/// Keeps pages out of core dumps, where the system can do that.
pub fn exclude_from_dumps(ptr: *mut u8, len: usize) -> Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: The range belongs to the caller
        if unsafe { libc::madvise(ptr as *mut libc::c_void, len, libc::MADV_DONTDUMP) } != 0 {
            return Err(ShroudError::ProtectFailed(format!(
                "MADV_DONTDUMP failed: {}",
                Error::last_os_error()
            )));
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = (ptr, len);
    Ok(())
}
/// Returns committed pages to the reserved state. They must be unlocked:
/// Linux does not discard locked pages.
pub fn decommit(ptr: *mut u8, len: usize) {
    // SAFETY: The range belongs to the caller. A failure only keeps the
    // memory in use.
    unsafe { libc::madvise(ptr as *mut libc::c_void, len, libc::MADV_DONTNEED) };
    let _ = protect(ptr, len, Protection::None);
}

/// Has the system call these around every fork: the first just before it, and
/// then one in each process.
pub fn on_fork(before: extern "C" fn(), in_parent: extern "C" fn(), in_child: extern "C" fn()) {
    type Handler = Option<extern "C" fn()>;
    extern "C" {
        fn pthread_atfork(before: Handler, parent: Handler, child: Handler) -> libc::c_int;
    }
    // SAFETY: The handlers are functions, so they are always valid to call. A
    // failure only leaves forks unhandled.
    unsafe { pthread_atfork(Some(before), Some(in_parent), Some(in_child)) };
}
