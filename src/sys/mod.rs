//! Platform-specific memory protection implementations.

use crate::error::Result;
#[cfg(any(unix, windows))]
use crate::error::ShroudError;
use crate::policy::Options;
#[cfg(any(unix, windows))]
use crate::policy::{Placement, Policy};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

#[cfg(any(unix, windows))]
mod arena;
#[cfg(any(unix, windows))]
mod dedicated;
#[cfg(not(any(unix, windows)))]
mod fallback;
#[cfg_attr(miri, path = "miri.rs")]
#[cfg_attr(all(unix, not(miri)), path = "unix.rs")]
#[cfg_attr(all(windows, not(miri)), path = "windows.rs")]
#[cfg(any(unix, windows))]
mod platform;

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

/// Bytes of memory this crate has locked and not unlocked.
static LOCKED_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Returns how many bytes of locked memory protected values take up.
///
/// This is in whole pages, as the system counts them against
/// `RLIMIT_MEMLOCK`. It includes one empty page kept ready for the next small
/// value. In a forked child it still counts the parent's locks, which the
/// child does not have.
///
/// ```
/// let key = shrouded::ShroudedArray::<32>::new().unwrap();
/// println!("{} bytes locked", shrouded::locked_bytes());
/// ```
#[must_use]
pub fn locked_bytes() -> usize {
    LOCKED_BYTES.load(Ordering::Relaxed)
}

/// What came of locking pages for a value.
#[cfg(any(unix, windows))]
enum Locking {
    Locked,
    /// The system refused and the policy lets that through.
    Refused(ShroudError),
    /// The `mlock` feature is off.
    Off,
}

#[cfg(any(unix, windows))]
impl Locking {
    /// Counts a refusal and, in debug builds, prints it. Call this without
    /// holding the arena's lock: another thread may hold stderr's lock while
    /// it waits for the arena.
    fn report(&self) {
        if let Locking::Refused(_e) = self {
            LOCK_FAILURES.fetch_add(1, Ordering::Relaxed);
            #[cfg(debug_assertions)]
            eprintln!("shrouded: {_e}, continuing without memory locking");
        }
    }
}

/// Locks pages for a value. A refusal is an error under [`Policy::Strict`].
#[cfg(any(unix, windows))]
fn lock_for(policy: Policy, ptr: *mut u8, len: usize) -> Result<Locking> {
    if !cfg!(feature = "mlock") {
        return Ok(Locking::Off);
    }
    match platform::lock(ptr, len) {
        Ok(()) => {
            LOCKED_BYTES.fetch_add(len, Ordering::Relaxed);
            Ok(Locking::Locked)
        }
        Err(e) => {
            // Linux can report a failure and still count the pages as locked.
            platform::unlock(ptr, len);
            if policy.is_strict() {
                Err(e)
            } else {
                Ok(Locking::Refused(e))
            }
        }
    }
}

/// Undoes a successful [`lock_for`].
#[cfg(any(unix, windows))]
fn unlock(ptr: *mut u8, len: usize) {
    platform::unlock(ptr, len);
    LOCKED_BYTES.fetch_sub(len, Ordering::Relaxed);
}

/// Allocates a zeroed, protected memory region.
///
/// `alignment` must be a power of 2. One larger than a page is an error.
pub fn allocate_aligned(size: usize, alignment: usize, options: Options) -> Result<MemoryRegion> {
    debug_assert!(alignment.is_power_of_two());
    let (ptr, backing) = if size == 0 {
        (core::ptr::NonNull::dangling().as_ptr(), Backing::Empty)
    } else {
        #[cfg(any(unix, windows))]
        {
            if alignment > platform::page_size() {
                return Err(ShroudError::AllocationFailed(format!(
                    "alignment of {alignment} is larger than a page"
                )));
            }
            let Options { policy, placement } = options;
            let is_shared = placement == Placement::Auto
                && policy.protection_enabled()
                && arena::fits(size, alignment);
            let slot = if is_shared {
                match arena::Slot::new(size, alignment, policy) {
                    // There may still be room for less than a whole chunk.
                    Err(ShroudError::AllocationFailed(_)) => None,
                    slot => Some(slot?),
                }
            } else {
                None
            };
            if let Some(slot) = slot {
                (slot.data(), Backing::Shared(slot))
            } else {
                let pages = dedicated::Dedicated::new(size, policy)?;
                (pages.data(), Backing::Dedicated(pages))
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = options;
            let heap = fallback::Heap::new(size, alignment)?;
            (heap.data(), Backing::Heap(heap))
        }
    };
    debug_assert!(size == 0 || (ptr as usize) % alignment == 0);
    Ok(MemoryRegion {
        ptr,
        len: size,
        access: Access::new(),
        backing,
    })
}

/// A protected memory region. Its contents are wiped on drop, before the
/// memory is given back.
pub struct MemoryRegion {
    ptr: *mut u8,
    len: usize,
    /// The current page protection and who depends on it.
    access: Access,
    backing: Backing,
}

/// Where a region's memory comes from. Dropping it gives the memory back.
enum Backing {
    /// A value of zero bytes.
    Empty,
    #[cfg(any(unix, windows))]
    Dedicated(dedicated::Dedicated),
    #[cfg(any(unix, windows))]
    Shared(#[allow(dead_code)] arena::Slot),
    #[cfg(not(any(unix, windows)))]
    Heap(#[allow(dead_code)] fallback::Heap),
}

impl Backing {
    /// Whether the value can be made inaccessible. Without pages of its own it
    /// always stays readable and writable.
    fn can_protect(&self) -> bool {
        #[cfg(any(unix, windows))]
        return matches!(self, Backing::Dedicated(_));
        #[cfg(not(any(unix, windows)))]
        return true;
    }

    fn protect(&self, protection: Protection) -> Result<()> {
        match self {
            #[cfg(any(unix, windows))]
            Backing::Dedicated(pages) => pages.protect(protection),
            _ => {
                let _ = protection;
                Ok(())
            }
        }
    }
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
        if state.protection == protection || !self.backing.can_protect() {
            return Ok(());
        }
        self.backing.protect(protection)?;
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
        // `backing` drops after this, and gives the memory back.
        self.zeroize();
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
