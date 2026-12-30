//! Platform-specific memory protection implementations.

use crate::error::{Result, ShroudError};
use crate::policy::Policy;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

#[cfg(any(unix, windows))]
mod dedicated;
#[cfg(not(any(unix, windows)))]
mod fallback;
#[cfg_attr(miri, path = "miri.rs")]
#[cfg_attr(all(unix, not(miri)), path = "unix.rs")]
#[cfg_attr(all(windows, not(miri)), path = "windows.rs")]
#[cfg(any(unix, windows))]
mod platform;

/// Counts of the protections the system refused and the policy let through.
struct Failures {
    lock: AtomicUsize,
    guard_pages: AtomicUsize,
    dump_exclusion: AtomicUsize,
    relock: AtomicUsize,
    wipe: AtomicUsize,
}

static FAILURES: Failures = Failures {
    lock: AtomicUsize::new(0),
    guard_pages: AtomicUsize::new(0),
    dump_exclusion: AtomicUsize::new(0),
    relock: AtomicUsize::new(0),
    wipe: AtomicUsize::new(0),
};

/// How often this process went without a protection because the system refused
/// it. Returned by [`protection_failures`].
///
/// The counts only grow: a value still counts after it is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct ProtectionFailures {
    /// Values that are not locked into RAM, and can be written to swap. The
    /// usual cause is a low `RLIMIT_MEMLOCK`.
    pub lock: usize,
    /// Values with no guard pages around them. The usual cause is a process
    /// that has called `mlockall(MCL_FUTURE)`, where guard pages count against
    /// `RLIMIT_MEMLOCK` too.
    pub guard_pages: usize,
    /// Values that a core dump would include, on a system that can leave them
    /// out.
    pub dump_exclusion: usize,
    /// Times a value stayed readable after its last guard dropped. This can
    /// happen under every policy, since dropping a guard cannot return an
    /// error.
    pub relock: usize,
    /// Values that could not be wiped before their memory was given back. This
    /// can happen under every policy.
    pub wipe: usize,
}

/// Returns how often this process went without a protection because the system
/// refused it.
///
/// [`Policy::BestEffort`] lets a refused lock, guard page or core dump
/// exclusion through. [`Policy::Strict`] returns an error for each instead.
/// A protection that the platform lacks, or that was compiled out, does not
/// count.
///
/// ```
/// let failures = shrouded::protection_failures();
/// if failures != Default::default() {
///     eprintln!("some secrets are less protected than usual: {failures:?}");
/// }
/// ```
#[must_use]
pub fn protection_failures() -> ProtectionFailures {
    let read = |count: &AtomicUsize| count.load(Ordering::Relaxed);
    ProtectionFailures {
        lock: read(&FAILURES.lock),
        guard_pages: read(&FAILURES.guard_pages),
        dump_exclusion: read(&FAILURES.dump_exclusion),
        relock: read(&FAILURES.relock),
        wipe: read(&FAILURES.wipe),
    }
}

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
/// [`protection_failures`] counts the other protections too.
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
    protection_failures().lock
}

/// Counts a protection that a value goes without. In debug builds, prints
/// `message` too.
fn report(count: &AtomicUsize, message: core::fmt::Arguments<'_>) {
    count.fetch_add(1, Ordering::Relaxed);
    if cfg!(debug_assertions) {
        use std::io::Write;
        // Unlike `eprintln!`, this does not panic if stderr is closed or full.
        let _ = writeln!(std::io::stderr(), "shrouded: {message}");
    }
}

/// Checks that this build has every protection `policy` insists on.
fn check_supported(policy: Policy) -> Result<()> {
    let missing = if !policy.is_strict() {
        return Ok(());
    } else if !cfg!(any(unix, windows)) {
        "this platform has no memory protection"
    } else if !cfg!(feature = "mlock") {
        "the `mlock` feature is off"
    } else if !cfg!(feature = "guard-pages") {
        "the `guard-pages` feature is off"
    } else {
        return Ok(());
    };
    Err(ShroudError::Unsupported(format!(
        "Policy::Strict needs every protection, but {missing}"
    )))
}

/// Allocates a zeroed, protected memory region.
///
/// `alignment` must be a power of 2. One larger than a page is an error where
/// values have pages of their own.
pub fn allocate_aligned(size: usize, alignment: usize, policy: Policy) -> Result<MemoryRegion> {
    debug_assert!(alignment.is_power_of_two());
    let (ptr, backing) = if size == 0 {
        (core::ptr::NonNull::dangling().as_ptr(), Backing::Empty)
    } else {
        check_supported(policy)?;
        #[cfg(any(unix, windows))]
        {
            if alignment > platform::page_size() {
                return Err(ShroudError::AllocationFailed(format!(
                    "alignment of {alignment} is larger than a page"
                )));
            }
            let pages = dedicated::Dedicated::new(size, policy)?;
            (pages.data(), Backing::Dedicated(pages))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let heap = fallback::Heap::new(size, alignment)?;
            (heap.data(), Backing::Heap(heap))
        }
    };
    debug_assert!(size == 0 || (ptr as usize) % alignment == 0);
    Ok(MemoryRegion {
        ptr,
        len: size,
        is_wipe_incomplete: false,
        read_protection: Protection::Read,
        access: Access::new(),
        backing,
    })
}

/// A protected memory region. Its contents are wiped on drop, before the
/// memory is given back.
pub struct MemoryRegion {
    ptr: *mut u8,
    len: usize,
    /// Memory that the value owns elsewhere could not be wiped.
    is_wipe_incomplete: bool,
    /// The protection while a guard reads the memory.
    read_protection: Protection,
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
    #[cfg(not(any(unix, windows)))]
    Heap(#[allow(dead_code)] fallback::Heap),
}

impl Backing {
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

    fn restore_lock(&self) -> Result<()> {
        match self {
            #[cfg(any(unix, windows))]
            Backing::Dedicated(pages) => pages.restore_lock(),
            _ => Ok(()),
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
    pub fn as_ptr(&self) -> *mut u8 {
        self.ptr
    }

    /// Keeps the memory writable while guards read it. A value that can change
    /// behind a shared reference, such as an atomic, needs that.
    pub fn allow_writes_while_reading(&mut self) {
        self.read_protection = Protection::ReadWrite;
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
            self.set_protection(&mut state, self.read_protection)?;
            if let Err(e) = self.backing.restore_lock() {
                self.relock(&mut state);
                return Err(e);
            }
        }
        state.readers = state.readers.saturating_add(1);
        Ok(())
    }

    /// Ends a read, asking with `relock` for the memory to become
    /// inaccessible. That happens when the last read ends, unless a plain
    /// reference may still be in use.
    pub fn end_read(&self, relock: bool) {
        let mut state = self.access.lock();
        state.readers = state.readers.saturating_sub(1);
        state.relock |= relock;
        if state.readers == 0 && state.relock && !state.is_exposed {
            self.relock(&mut state);
        }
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
        // Does not wait for the lock. In a forked child, a thread that no
        // longer exists may hold it.
        let state = self.access.state.get_mut();
        let state = state.unwrap_or_else(PoisonError::into_inner);
        state.readers = 0;
        state.relock = false;
        state.is_exposed = false;
        apply(
            &self.backing,
            &self.access.is_protected,
            state,
            Protection::ReadWrite,
        )
    }

    /// Makes the memory readable and writable for a mutable guard.
    pub fn begin_write(&mut self) -> Result<()> {
        self.make_writable()?;
        let restored = self.backing.restore_lock();
        if restored.is_err() {
            self.end_write();
        }
        restored
    }

    /// Makes the memory inaccessible (PROT_NONE) after a mutable guard.
    pub fn end_write(&self) {
        let mut state = self.access.lock();
        state.relock = true;
        self.relock(&mut state);
    }

    fn set_protection(&self, state: &mut AccessState, protection: Protection) -> Result<()> {
        apply(&self.backing, &self.access.is_protected, state, protection)
    }

    /// Makes the memory inaccessible. A guard that drops cannot return an
    /// error, so this counts a refusal.
    fn relock(&self, state: &mut AccessState) {
        if let Err(e) = self.set_protection(state, Protection::None) {
            report(
                &FAILURES.relock,
                format_args!("{e}, so a secret stays readable"),
            );
        }
    }

    /// Records that memory the value owns elsewhere could not be wiped, to be
    /// counted when this drops.
    pub fn set_wipe_incomplete(&mut self) {
        self.is_wipe_incomplete = true;
    }

    /// Zeroizes the memory contents using volatile writes.
    fn zeroize(&mut self) {
        if self.len == 0 {
            return;
        }

        if let Err(e) = self.make_writable() {
            #[cfg(any(unix, windows))]
            let is_wiped = platform::wipe_protected(self.ptr, self.len);
            #[cfg(not(any(unix, windows)))]
            let is_wiped = false;
            if !is_wiped || self.is_wipe_incomplete {
                report(
                    &FAILURES.wipe,
                    format_args!("{e}, so a secret was not wiped"),
                );
            }
            return;
        }
        if self.is_wipe_incomplete {
            report(
                &FAILURES.wipe,
                format_args!("a secret's heap memory was not wiped"),
            );
        }

        // Use volatile writes to prevent optimizer from eliding the zeroization
        for i in 0..self.len {
            // SAFETY: The memory is writable, and nothing borrows it
            unsafe { self.ptr.add(i).write_volatile(0) };
        }
        // Memory barrier to ensure the writes complete
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

fn apply(
    backing: &Backing,
    is_protected: &AtomicBool,
    state: &mut AccessState,
    protection: Protection,
) -> Result<()> {
    if state.protection == protection {
        return Ok(());
    }
    // Another thread may fork at any point here, and the child then has to drop
    // the value with what it finds. So the state never claims more access than
    // the pages allow: it changes before they close and after they open. The
    // writes are volatile to keep them in that order.
    let current = &mut state.protection;
    let previous = *current;
    let closes = protection == Protection::None;
    if closes {
        // SAFETY: `current` is a live reference, here and below
        unsafe { core::ptr::write_volatile(current, protection) };
    }
    if let Err(e) = backing.protect(protection) {
        unsafe { core::ptr::write_volatile(current, previous) };
        return Err(e);
    }
    is_protected.store(closes, Ordering::Release);
    unsafe { core::ptr::write_volatile(current, protection) };
    Ok(())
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
