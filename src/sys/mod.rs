//! Platform-specific memory protection implementations.

use crate::error::Result;
use crate::policy::Policy;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

mod fallback;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

/// How many allocations the system refused to lock and the policy let through.
static LOCK_FAILURES: AtomicUsize = AtomicUsize::new(0);

/// Returns how many protected allocations this process has made that the
/// system refused to lock into RAM.
///
/// Under [`Policy::BestEffort`] such an allocation succeeds, and its secret
/// can be written to swap. The usual cause is a low `RLIMIT_MEMLOCK`. The
/// count only grows: an allocation still counts after it is dropped.
/// [`Policy::Strict`] returns an error for each and [`Policy::Disabled`] asks
/// for no lock, so neither counts here. Nor does a platform with no memory
/// lock, or a build without the `mlock` feature.
///
/// ```
/// let before = shrouded::lock_failures();
/// let key = shrouded::ShroudedString::new("hunter2".to_string()).unwrap();
/// if shrouded::lock_failures() > before {
///     eprintln!("this key can be swapped to disk");
/// }
/// ```
#[must_use]
pub fn lock_failures() -> usize {
    LOCK_FAILURES.load(Ordering::Relaxed)
}

/// Counts an allocation that stays unlocked.
#[cfg(any(unix, windows))]
fn count_lock_failure() {
    LOCK_FAILURES.fetch_add(1, Ordering::Relaxed);
}

/// Page size for the current platform.
#[allow(dead_code)]
pub fn page_size() -> usize {
    platform_impl::page_size()
}

/// Allocates a protected memory region.
///
/// The returned region will have:
/// - Memory locked to physical RAM (mlock) if enabled
/// - Guard pages before and after (if enabled)
/// - Core dump exclusion (MADV_DONTDUMP on Linux/Android)
#[allow(dead_code)]
pub fn allocate(size: usize, policy: Policy) -> Result<MemoryRegion> {
    allocate_aligned(size, 1, policy)
}

/// Allocates a protected memory region with the specified alignment.
///
/// # Arguments
/// * `size` - Size of the data region in bytes
/// * `alignment` - Required alignment in bytes (must be a power of 2 and <= page_size)
/// * `policy` - Memory protection policy
///
/// The returned region will have:
/// - Memory locked to physical RAM (mlock) if enabled
/// - Guard pages before and after (if enabled)
/// - Core dump exclusion (MADV_DONTDUMP on Linux/Android)
/// - Data pointer aligned to the requested alignment
pub fn allocate_aligned(size: usize, alignment: usize, policy: Policy) -> Result<MemoryRegion> {
    platform_impl::allocate_aligned(size, alignment, policy)
}

/// A protected memory region.
///
/// This struct manages the lifecycle of protected memory, including:
/// - Page-aligned allocation with optional guard pages
/// - Memory locking (mlock/VirtualLock)
/// - Core dump exclusion
/// - Zeroization and cleanup on drop
pub struct MemoryRegion {
    /// Pointer to the usable data area (after the leading guard page, if any).
    ptr: *mut u8,
    /// Size of the usable data area in bytes.
    len: usize,
    /// Pointer to the start of the entire allocation (including guard pages).
    alloc_ptr: *mut u8,
    /// Total size of the allocation (including guard pages).
    alloc_len: usize,
    /// Alignment of the allocation (used for deallocation on fallback platforms).
    alloc_align: usize,
    /// Whether memory is currently locked with mlock.
    is_locked: bool,
    /// Whether guard pages are present.
    #[allow(dead_code)]
    has_guard_pages: bool,
    /// The current page protection and who depends on it.
    access: Access,
}

/// The page protection of a region, and how many read guards depend on it.
struct Access {
    state: Mutex<AccessState>,
    /// Whether the pages are PROT_NONE. Written with `state` locked, and
    /// readable without it.
    is_protected: AtomicBool,
}

struct AccessState {
    protection: Protection,
    readers: usize,
    /// A guard has dropped, so the memory becomes inaccessible when nothing
    /// reads it.
    relock: bool,
    /// A plain reference was handed out. It may still be in use, so the
    /// memory stays readable until the next exclusive access.
    is_exposed: bool,
}

impl Access {
    /// The access of a fresh allocation: readable, writable and unguarded.
    fn new() -> Self {
        Self {
            state: Mutex::new(AccessState {
                protection: Protection::ReadWrite,
                readers: 0,
                relock: false,
                is_exposed: false,
            }),
            is_protected: AtomicBool::new(false),
        }
    }

    fn lock(&self) -> MutexGuard<'_, AccessState> {
        // Nothing panics while holding the lock.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

// SAFETY: MemoryRegion manages its own memory and synchronization.
// The data it points to is not shared across threads without external synchronization.
unsafe impl Send for MemoryRegion {}
unsafe impl Sync for MemoryRegion {}

impl MemoryRegion {
    /// Returns the pointer to the usable data area.
    #[inline]
    #[allow(dead_code)]
    pub fn as_ptr(&self) -> *const u8 {
        self.ptr
    }

    /// Returns a mutable pointer to the usable data area.
    #[inline]
    #[allow(dead_code)]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr
    }

    /// Returns the size of the usable data area in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns true if the region has zero length.
    #[inline]
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the data as a byte slice.
    ///
    /// # Safety
    /// The memory must not be protected (PROT_NONE). Use `make_readable()` first.
    #[inline]
    pub unsafe fn as_slice(&self) -> &[u8] {
        core::slice::from_raw_parts(self.ptr, self.len)
    }

    /// Returns the data as a mutable byte slice.
    ///
    /// # Safety
    /// The memory must not be protected (PROT_NONE). Use `make_writable()` first.
    #[inline]
    pub unsafe fn as_mut_slice(&mut self) -> &mut [u8] {
        core::slice::from_raw_parts_mut(self.ptr, self.len)
    }

    /// Returns whether the memory is currently set to PROT_NONE.
    #[inline]
    pub fn is_protected(&self) -> bool {
        self.access.is_protected.load(Ordering::Acquire)
    }

    /// Makes the memory readable until the matching [`end_read`].
    ///
    /// Any number of reads can overlap.
    ///
    /// [`end_read`]: Self::end_read
    pub fn begin_read(&self) -> Result<()> {
        let mut state = self.access.lock();
        if state.protection == Protection::None {
            self.set_protection(&mut state, Protection::Read)?;
        }
        state.readers = state.readers.saturating_add(1);
        Ok(())
    }

    /// Ends a read, asking with `relock` for the memory to become
    /// inaccessible. That happens when the last read ends, unless a plain
    /// reference may still be in use.
    pub fn end_read(&self, relock: bool) -> Result<()> {
        let mut state = self.access.lock();
        state.readers = state.readers.saturating_sub(1);
        state.relock |= relock;
        if state.readers == 0 && state.relock && !state.is_exposed {
            self.set_protection(&mut state, Protection::None)?;
        }
        Ok(())
    }

    /// Keeps the memory readable for a plain reference, until the next
    /// exclusive access. Returns false if the memory is inaccessible.
    pub fn expose(&self) -> bool {
        let mut state = self.access.lock();
        if state.protection == Protection::None {
            return false;
        }
        state.is_exposed = true;
        true
    }

    /// Makes the memory readable and writable.
    ///
    /// The exclusive borrow means no guard or plain reference is alive, so
    /// this forgets them.
    pub fn make_writable(&mut self) -> Result<()> {
        let mut state = self.access.lock();
        state.readers = 0;
        state.relock = false;
        state.is_exposed = false;
        self.set_protection(&mut state, Protection::ReadWrite)
    }

    /// Makes the memory inaccessible (PROT_NONE).
    pub fn make_inaccessible(&self) -> Result<()> {
        let mut state = self.access.lock();
        state.relock = true;
        self.set_protection(&mut state, Protection::None)
    }

    fn set_protection(&self, state: &mut AccessState, protection: Protection) -> Result<()> {
        if state.protection == protection {
            return Ok(());
        }
        platform_impl::protect(self.ptr, self.len, protection)?;
        state.protection = protection;
        self.access
            .is_protected
            .store(protection == Protection::None, Ordering::Release);
        Ok(())
    }

    /// Zeroizes the memory contents using volatile writes.
    fn zeroize(&mut self) {
        if self.len == 0 {
            return;
        }

        if self.make_writable().is_err() {
            // Failed to unprotect memory for zeroization.
            // This is a security concern but we can't do much about it.
            #[cfg(debug_assertions)]
            eprintln!("shrouded: WARNING - failed to unprotect memory for zeroization");
            return;
        }

        // Use volatile writes to prevent optimizer from eliding the zeroization
        unsafe {
            let slice = core::slice::from_raw_parts_mut(self.ptr, self.len);
            for byte in slice.iter_mut() {
                core::ptr::write_volatile(byte, 0);
            }
        }
        // Memory barrier to ensure the writes complete
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for MemoryRegion {
    fn drop(&mut self) {
        // 1. Zeroize the data
        self.zeroize();

        // 2. Unlock the memory (munlock)
        if self.is_locked {
            let _ = platform_impl::unlock(self.alloc_ptr, self.alloc_len);
        }

        // 3. Deallocate (munmap/VirtualFree)
        let _ = platform_impl::deallocate(self.alloc_ptr, self.alloc_len, self.alloc_align);
    }
}

/// Memory protection level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum Protection {
    /// No access allowed (PROT_NONE).
    None,
    /// Read-only access (PROT_READ).
    Read,
    /// Read and write access (PROT_READ | PROT_WRITE).
    ReadWrite,
}

// Select the appropriate platform implementation
#[cfg(unix)]
use unix as platform_impl;

#[cfg(windows)]
use windows as platform_impl;

#[cfg(not(any(unix, windows)))]
use fallback as platform_impl;
