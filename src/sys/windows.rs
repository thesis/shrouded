//! Windows page operations: VirtualAlloc, VirtualLock and VirtualProtect.
//!
//! Every `ptr` and `len` here must be page-aligned and lie inside one live
//! [`reserve`]d range.

use super::Protection;
use crate::error::{Result, ShroudError};

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, VirtualLock, VirtualProtect, VirtualUnlock, MEM_COMMIT, MEM_RELEASE,
    MEM_RESERVE, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

fn last_error(call: &str) -> String {
    // SAFETY: GetLastError is safe to call
    let code = unsafe { GetLastError() };
    format!("{call} failed: error code {code}")
}

/// Returns the system page size.
pub fn page_size() -> usize {
    // SAFETY: SYSTEM_INFO is plain data, valid when zeroed
    let mut info: SYSTEM_INFO = unsafe { core::mem::zeroed() };
    // SAFETY: `info` is a live local
    unsafe { GetSystemInfo(&mut info) };
    info.dwPageSize as usize
}

/// Whether pages can lose their lock while they are inaccessible. Windows
/// cannot lock `PAGE_NOACCESS` pages, and does not say what becomes of a lock
/// they already have.
pub const LOSES_LOCKS: bool = true;

/// Maps pages that are readable and writable at once.
pub fn allocate(len: usize) -> Result<*mut u8> {
    let kind = MEM_RESERVE | MEM_COMMIT;
    // SAFETY: A new range at an address the system picks
    let ptr = unsafe { VirtualAlloc(core::ptr::null(), len, kind, PAGE_READWRITE) };
    if ptr.is_null() {
        return Err(ShroudError::AllocationFailed(last_error("VirtualAlloc")));
    }
    Ok(ptr as *mut u8)
}

/// Reserves address space that cannot be read or written until committed.
pub fn reserve(len: usize) -> Result<*mut u8> {
    // SAFETY: A new range at an address the system picks
    let ptr = unsafe { VirtualAlloc(core::ptr::null(), len, MEM_RESERVE, PAGE_NOACCESS) };
    if ptr.is_null() {
        return Err(ShroudError::AllocationFailed(last_error("VirtualAlloc")));
    }
    Ok(ptr as *mut u8)
}

/// Makes reserved pages readable and writable. Their contents are zero.
pub fn commit(ptr: *mut u8, len: usize) -> Result<()> {
    // SAFETY: The range belongs to the caller
    let result = unsafe { VirtualAlloc(ptr as *const _, len, MEM_COMMIT, PAGE_READWRITE) };
    if result.is_null() {
        return Err(ShroudError::AllocationFailed(last_error("VirtualAlloc")));
    }
    Ok(())
}

/// Frees a whole reserved range.
pub fn release(ptr: *mut u8, _len: usize) {
    // SAFETY: `ptr` is the start of a range the caller gives up
    unsafe { VirtualFree(ptr as *mut _, 0, MEM_RELEASE) };
}

/// Changes the protection of committed pages.
pub fn protect(ptr: *mut u8, len: usize, protection: Protection) -> Result<()> {
    let prot = match protection {
        Protection::None => PAGE_NOACCESS,
        Protection::Read => PAGE_READONLY,
        Protection::ReadWrite => PAGE_READWRITE,
    };
    let mut old = 0u32;
    // SAFETY: The range belongs to the caller, and `old` is a live local
    if unsafe { VirtualProtect(ptr as *const _, len, prot, &mut old) } == 0 {
        return Err(ShroudError::ProtectFailed(last_error("VirtualProtect")));
    }
    Ok(())
}

/// Locks committed pages into RAM.
pub fn lock(ptr: *mut u8, len: usize) -> Result<()> {
    // SAFETY: The range belongs to the caller
    if unsafe { VirtualLock(ptr as *const _, len) } == 0 {
        return Err(ShroudError::LockFailed(last_error("VirtualLock")));
    }
    Ok(())
}

/// Unlocks pages. Locks do not nest: one call undoes any number of them.
pub fn unlock(ptr: *mut u8, len: usize) {
    // SAFETY: The range belongs to the caller
    unsafe { VirtualUnlock(ptr as *const _, len) };
}

/// Windows has no other way to write to protected pages.
pub fn wipe_protected(_ptr: *mut u8, _len: usize) -> bool {
    false
}

/// Windows has no way to keep pages out of a crash dump.
pub fn exclude_from_dumps(_ptr: *mut u8, _len: usize) -> Result<()> {
    Ok(())
}
