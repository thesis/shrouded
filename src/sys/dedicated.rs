//! A mapping of its own for one value, with a guard page at each end.

use super::{platform, report, FAILURES};
use crate::error::{Result, ShroudError};
use crate::policy::Policy;
use core::sync::atomic::{AtomicBool, Ordering};

/// Pages that hold one value.
pub struct Dedicated {
    base: *mut u8,
    total: usize,
    data: *mut u8,
    data_len: usize,
    is_locked: AtomicBool,
    policy: Policy,
}

impl Dedicated {
    /// Maps enough whole pages for `size` bytes, zeroed. `size` must not be
    /// zero.
    pub fn new(size: usize, policy: Policy) -> Result<Self> {
        let has_guards = cfg!(feature = "guard-pages") && policy.protection_enabled();
        let pages = match Self::map(size, has_guards, policy) {
            Err(e) if has_guards && !policy.is_strict() => {
                // Near a limit there may still be room for the value alone.
                let pages = Self::map(size, false, policy)?;
                // Do not take the last map that the system allows. Every other
                // allocation in the process would fail until it is freed.
                let page = platform::page_size();
                platform::release(platform::reserve(page)?, page);
                report(
                    &FAILURES.guard_pages,
                    format_args!("{e}, continuing without guard pages"),
                );
                pages
            }
            pages => pages?,
        };
        if !policy.protection_enabled() {
            return Ok(pages);
        }

        if cfg!(feature = "mlock") {
            match platform::lock(pages.data, pages.data_len) {
                Ok(()) => pages.is_locked.store(true, Ordering::Relaxed),
                Err(e) => {
                    // Linux can report a failure and still count the pages as
                    // locked.
                    platform::unlock(pages.data, pages.data_len);
                    pages.lock_refused(e)?;
                }
            }
        }
        if let Err(e) = platform::exclude_from_dumps(pages.data, pages.data_len) {
            if policy.is_strict() {
                return Err(e);
            }
            report(
                &FAILURES.dump_exclusion,
                format_args!("{e}, so core dumps include this secret"),
            );
        }
        Ok(pages)
    }

    /// Maps the pages, readable and writable, with or without guard pages.
    fn map(size: usize, has_guards: bool, policy: Policy) -> Result<Self> {
        let page = platform::page_size();
        let guard = if has_guards { page } else { 0 };
        let sizes = size.checked_next_multiple_of(page).and_then(|data_len| {
            let total = data_len.checked_add(guard)?.checked_add(guard)?;
            // The longest a slice can be.
            isize::try_from(total).ok()?;
            Some((data_len, total))
        });
        let (data_len, total) = sizes.ok_or_else(|| {
            ShroudError::AllocationFailed("size calculation overflow".to_string())
        })?;

        let base = if has_guards {
            platform::reserve(total)?
        } else {
            platform::allocate(total)?
        };
        // From here on, dropping `pages` cleans up.
        let pages = Self {
            base,
            total,
            // SAFETY: `guard` is less than `total`
            data: unsafe { base.add(guard) },
            data_len,
            is_locked: AtomicBool::new(false),
            policy,
        };
        if has_guards {
            platform::commit(pages.data, data_len)?;
        }
        Ok(pages)
    }

    /// Returns or counts a refused lock, as the policy says.
    fn lock_refused(&self, e: ShroudError) -> Result<()> {
        if self.policy.is_strict() {
            return Err(e);
        }
        report(
            &FAILURES.lock,
            format_args!("{e}, continuing without memory locking"),
        );
        Ok(())
    }

    /// The first usable byte. It is page-aligned.
    pub fn data(&self) -> *mut u8 {
        self.data
    }

    /// Changes the protection of the whole value.
    pub fn protect(&self, protection: super::Protection) -> Result<()> {
        platform::protect(self.data, self.data_len, protection)
    }

    /// Locks the pages again after they were inaccessible, on a system that
    /// may have dropped the lock. Does nothing if they were not locked.
    pub fn restore_lock(&self) -> Result<()> {
        if !platform::LOSES_LOCKS || !self.is_locked.load(Ordering::Relaxed) {
            return Ok(());
        }
        platform::lock(self.data, self.data_len).or_else(|e| {
            self.lock_refused(e)?;
            self.is_locked.store(false, Ordering::Relaxed);
            Ok(())
        })
    }
}

impl Drop for Dedicated {
    fn drop(&mut self) {
        if *self.is_locked.get_mut() {
            platform::unlock(self.data, self.data_len);
        }
        platform::release(self.base, self.total);
    }
}
