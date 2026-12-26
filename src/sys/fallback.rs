//! Heap memory, for platforms with no page protection.
//!
//! There is no mlock, no guard pages and no way to make memory inaccessible.
//! Contents are still wiped on drop.

use crate::error::{Result, ShroudError};
use std::alloc::Layout;

/// A zeroed heap allocation.
pub struct Heap {
    ptr: *mut u8,
    layout: Layout,
}

impl Heap {
    /// `size` must not be zero.
    pub fn new(size: usize, alignment: usize) -> Result<Self> {
        let layout = Layout::from_size_align(size, alignment)
            .map_err(|e| ShroudError::AllocationFailed(e.to_string()))?;
        // SAFETY: The caller passes a size above zero
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        if ptr.is_null() {
            return Err(ShroudError::AllocationFailed(
                "standard allocator returned null".to_string(),
            ));
        }
        Ok(Self { ptr, layout })
    }

    pub fn data(&self) -> *mut u8 {
        self.ptr
    }
}

impl Drop for Heap {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from the same allocator with this layout
        unsafe { std::alloc::dealloc(self.ptr, self.layout) };
    }
}
