//! A mapping of its own for one value, with a guard page at each end.

use super::{platform, Locking};
use crate::error::{Result, ShroudError};
use crate::policy::Policy;

/// Pages that hold one value.
pub struct Dedicated {
    base: *mut u8,
    total: usize,
    data: *mut u8,
    data_len: usize,
    is_locked: bool,
}

impl Dedicated {
    /// Maps enough whole pages for `size` bytes, zeroed. `size` must not be
    /// zero.
    pub fn new(size: usize, policy: Policy) -> Result<Self> {
        let page = platform::page_size();
        let guard = if cfg!(feature = "guard-pages") && policy.protection_enabled() {
            page
        } else {
            0
        };
        let sizes = size.checked_next_multiple_of(page).and_then(|data_len| {
            let total = data_len.checked_add(guard)?.checked_add(guard)?;
            Some((data_len, total))
        });
        let (data_len, total) = sizes.ok_or_else(|| {
            ShroudError::AllocationFailed("size calculation overflow".to_string())
        })?;

        let base = platform::reserve(total)?;
        // From here on, dropping `pages` cleans up.
        let mut pages = Self {
            base,
            total,
            // SAFETY: `guard` is less than `total`
            data: unsafe { base.add(guard) },
            data_len,
            is_locked: false,
        };
        platform::commit(pages.data, data_len)?;

        if policy.protection_enabled() {
            let mut locking = super::lock_for(policy, pages.data, data_len);
            let is_refused = matches!(locking, Err(_) | Ok(Locking::Refused(_)));
            if is_refused && super::arena::release_spare() {
                locking = super::lock_for(policy, pages.data, data_len);
            }
            let locking = locking?;
            locking.report();
            pages.is_locked = matches!(locking, Locking::Locked);
        }
        let excluded = platform::exclude_from_dumps(pages.data, data_len);
        if policy.is_strict() {
            excluded?;
        }
        Ok(pages)
    }

    /// The first usable byte. It is page-aligned.
    pub fn data(&self) -> *mut u8 {
        self.data
    }

    /// Changes the protection of the whole value.
    pub fn protect(&self, protection: super::Protection) -> Result<()> {
        platform::protect(self.data, self.data_len, protection)
    }
}

impl Drop for Dedicated {
    fn drop(&mut self) {
        if self.is_locked {
            super::unlock(self.data, self.data_len);
        }
        platform::release(self.base, self.total);
    }
}
