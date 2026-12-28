//! Protected memory allocator.
//!
//! This module provides the core `ProtectedAlloc` type that manages
//! protected memory regions with automatic zeroization on drop.

use crate::error::{Result, ShroudError};
use crate::policy::Policy;
use crate::sys::{self, MemoryRegion};

/// A protected memory allocator managing a single memory region.
///
/// `ProtectedAlloc` wraps a `MemoryRegion` and provides safe access to
/// protected memory. It handles:
///
/// - Page-aligned allocation with optional guard pages
/// - Memory locking (mlock/VirtualLock) to prevent swapping
/// - Core dump exclusion (MADV_DONTDUMP on Linux)
/// - Automatic zeroization on drop
///
/// # Security Properties
///
/// - Memory is locked to RAM (if enabled) to prevent swapping to disk
/// - Guard pages catch buffer overflows/underflows (if enabled)
/// - Memory is excluded from core dumps on Linux
/// - Contents are zeroized using volatile writes before deallocation
pub struct ProtectedAlloc {
    region: MemoryRegion,
}

impl ProtectedAlloc {
    /// Creates a new protected allocation of the given size.
    ///
    /// The memory is allocated and protected according to the given policy.
    pub fn new(size: usize, policy: Policy) -> Result<Self> {
        Self::new_aligned(size, 1, policy)
    }

    /// Creates a new protected allocation of the given size with the specified alignment.
    ///
    /// The memory is allocated and protected according to the given policy.
    /// The alignment must be a power of 2 and not exceed the system page size.
    pub fn new_aligned(size: usize, alignment: usize, policy: Policy) -> Result<Self> {
        let region = sys::allocate_aligned(size, alignment, policy)?;
        Ok(Self { region })
    }

    /// Returns the size of the usable data area in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.region.len()
    }

    /// Returns true if the allocation has zero length.
    #[inline]
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.region.is_empty()
    }

    /// Returns true if the memory is currently protected (inaccessible).
    #[inline]
    #[allow(dead_code)]
    pub fn is_protected(&self) -> bool {
        self.region.is_protected()
    }

    /// Returns the data as a byte slice.
    ///
    /// # Panics
    /// Panics if the memory is protected. Call `begin_read()` first.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        assert!(
            !self.region.is_protected(),
            "cannot read protected memory - use expose_guarded() for safe access"
        );
        // SAFETY: We've verified the memory is not protected
        unsafe { self.region.as_slice() }
    }

    /// Returns the data as a mutable byte slice.
    ///
    /// # Panics
    /// Panics if the memory is protected. Use `write_guarded()` then.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.as_mut_ptr();
        // SAFETY: `as_mut_ptr` made the memory writable
        unsafe { self.region.as_mut_slice() }
    }

    /// Returns a pointer to the data, for reading and writing.
    ///
    /// # Panics
    /// Panics if the memory is protected.
    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        // A leaked read guard leaves the memory readable but not writable.
        let is_writable = !self.region.is_protected() && self.region.make_writable().is_ok();
        assert!(
            is_writable,
            "cannot write protected memory - use expose_guarded_mut() for safe access"
        );
        self.region.as_ptr()
    }

    /// Returns a pointer to the data without checking that it is readable.
    #[inline]
    pub fn as_ptr(&self) -> *mut u8 {
        self.region.as_ptr()
    }

    /// Keeps the memory writable while guards read it, for a value that can
    /// change behind a shared reference.
    pub fn allow_writes_while_reading(&mut self) {
        self.region.allow_writes_while_reading();
    }

    /// Makes the memory readable until the matching `end_read`. Reads can
    /// overlap.
    pub fn begin_read(&self) -> Result<()> {
        self.region.begin_read()
    }

    /// Ends a guard's read. The last read to end makes the memory
    /// inaccessible, unless `expose` was called since the last exclusive
    /// access.
    pub fn end_read(&self) {
        self.region.end_read(true);
    }

    /// Records that memory the value owns elsewhere could not be wiped.
    pub fn set_wipe_incomplete(&mut self) {
        self.region.set_wipe_incomplete();
    }

    /// Reads the data for a moment, whether or not it is protected, and
    /// leaves it as protected as it was.
    ///
    /// # Panics
    /// Panics if the memory cannot be made readable.
    pub fn read(&self) -> Read<'_> {
        let is_readable = self.begin_read().is_ok();
        assert!(is_readable, "cannot make protected memory readable");
        Read(self)
    }

    /// Returns the data for a plain reference, which may outlive any guard.
    ///
    /// # Panics
    /// Panics if the memory is protected.
    #[inline]
    pub fn expose(&self) -> &[u8] {
        self.expose_ptr();
        // SAFETY: The memory is readable, and stays so until it is borrowed
        // exclusively
        unsafe { self.region.as_slice() }
    }

    /// Like [`expose`](Self::expose), but returns a pointer, which is also
    /// valid for writes while nothing else reads the memory.
    #[inline]
    pub fn expose_ptr(&self) -> *mut u8 {
        assert!(
            self.region.expose(),
            "cannot read protected memory - use expose_guarded() for safe access"
        );
        self.region.as_ptr()
    }

    /// Makes the memory region readable and writable.
    pub fn make_writable(&mut self) -> Result<()> {
        self.region.make_writable()
    }

    /// Returns the data for a mutable guard, and what the guard must call when
    /// it drops to make the memory inaccessible again.
    ///
    /// The pointer is valid for reads and writes for as long as `self` stays
    /// borrowed, and nothing else uses the memory in that time.
    pub fn write_guarded(&mut self) -> Result<(*mut u8, impl FnOnce() + '_)> {
        self.region.begin_write()?;
        let region = &self.region;
        Ok((region.as_ptr(), move || region.end_write()))
    }

    /// Writes data from a source slice, zeroizing the source afterward.
    ///
    /// This is the recommended way to initialize protected memory from
    /// existing data, as it ensures the source is zeroized.
    pub fn write_and_zeroize_source(&mut self, source: &mut [u8]) -> Result<()> {
        if source.len() > self.len() {
            return Err(ShroudError::CapacityOverflow {
                requested: source.len(),
                maximum: self.len(),
            });
        }

        // Ensure memory is writable
        if self.region.is_protected() {
            self.make_writable()?;
        }

        // Copy the data
        let dest = self.as_mut_slice();
        dest[..source.len()].copy_from_slice(source);

        // Zeroize the source using volatile writes
        zeroize_slice(source);

        Ok(())
    }
}

/// A short read of a [`ProtectedAlloc`]. See [`ProtectedAlloc::read`].
pub struct Read<'a>(&'a ProtectedAlloc);

impl core::ops::Deref for Read<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl Drop for Read<'_> {
    fn drop(&mut self) {
        self.0.region.end_read(false);
    }
}

/// Zeroizes a slice using volatile writes to prevent optimizer elision.
#[inline]
pub(crate) fn zeroize_slice(data: &mut [u8]) {
    // Use volatile writes to prevent the optimizer from eliding the zeroization
    for byte in data.iter_mut() {
        // SAFETY: Volatile writes to valid memory are safe
        unsafe {
            core::ptr::write_volatile(byte, 0);
        }
    }
    // Memory barrier to ensure the writes complete before we return
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    // Asks for the alignment directly. A value aligned this far can overflow
    // the stack of a test on macOS and Windows.
    #[test]
    #[cfg(any(unix, windows))]
    fn test_alignment_over_a_page_is_an_error() {
        for size in [3, 5000] {
            for policy in [Policy::BestEffort, Policy::Strict, Policy::Disabled] {
                assert!(ProtectedAlloc::new_aligned(size, 1 << 20, policy).is_err());
            }
        }
    }

    #[test]
    fn test_new_allocation() {
        let alloc = ProtectedAlloc::new(100, Policy::BestEffort).unwrap();
        assert_eq!(alloc.len(), 100);
        assert!(!alloc.is_empty());
    }

    #[test]
    fn test_empty_allocation() {
        let alloc = ProtectedAlloc::new(0, Policy::BestEffort).unwrap();
        assert!(alloc.is_empty());
    }

    #[test]
    fn test_write_and_read() {
        let mut alloc = ProtectedAlloc::new(100, Policy::BestEffort).unwrap();

        {
            let data = alloc.as_mut_slice();
            data[0] = 42;
            data[99] = 255;
        }

        let data = alloc.as_slice();
        assert_eq!(data[0], 42);
        assert_eq!(data[99], 255);
    }

    #[test]
    fn test_write_and_zeroize_source() {
        let mut alloc = ProtectedAlloc::new(10, Policy::BestEffort).unwrap();
        let mut source = vec![1, 2, 3, 4, 5];

        alloc.write_and_zeroize_source(&mut source).unwrap();

        // Verify data was copied
        assert_eq!(&alloc.as_slice()[..5], &[1, 2, 3, 4, 5]);

        // Verify source was zeroized
        assert_eq!(source, vec![0, 0, 0, 0, 0]);
    }
}
