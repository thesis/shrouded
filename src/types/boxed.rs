//! Generic protected box for any Zeroize type.

use crate::alloc::ProtectedAlloc;
use crate::error::{Result, ShroudError};
use crate::policy::Policy;
use crate::traits::{
    Expose, ExposeGuard, ExposeGuardMut, ExposeGuarded, ExposeGuardedMut, ExposeMut,
};
use core::fmt;
use core::mem;
use zeroize::Zeroize;

/// A generic protected box for any type implementing `Zeroize`.
///
/// `Shroud<T>` stores a value of type `T` in protected memory that is:
/// - Locked to RAM (prevents swapping to disk)
/// - Optionally surrounded by guard pages (catches buffer overflows)
/// - Excluded from core dumps (on Linux)
/// - Automatically zeroized on drop (via `Zeroize` trait)
///
/// # Heap Limitations
///
/// The value is moved into protected memory. If the value was originally
/// on the heap (e.g., `Vec`, `String`), the original heap allocation may
/// still contain remnants of the data. For maximum security with heap types,
/// prefer:
/// - `ShroudedBytes` for byte vectors
/// - `ShroudedString` for strings
/// - `ShroudedArray<N>` for fixed-size data
///
/// `Shroud<T>` is best for stack-allocated types like:
/// - Fixed-size arrays: `[u8; 32]`
/// - Structs containing only stack data
/// - Primitive types
///
/// # Example
///
/// ```
/// use shrouded::{Shroud, Expose};
/// use zeroize::Zeroize;
///
/// #[derive(Zeroize)]
/// struct SecretKey {
///     key: [u8; 32],
///     nonce: [u8; 12],
/// }
///
/// let secret = Shroud::new(SecretKey {
///     key: [0x42; 32],
///     nonce: [0x00; 12],
/// }).unwrap();
///
/// assert_eq!(secret.expose().key[0], 0x42);
/// ```
pub struct Shroud<T: Zeroize> {
    alloc: ProtectedAlloc,
    #[allow(dead_code)]
    policy: Policy,
    _marker: core::marker::PhantomData<T>,
}

impl<T: Zeroize> Shroud<T> {
    /// Creates a new `Shroud<T>` containing the given value.
    ///
    /// The value is moved into protected memory. The caller's copy on the
    /// stack is not wiped. If this fails, the value is wiped and dropped. See struct documentation for heap limitations.
    pub fn new(value: T) -> Result<Self> {
        Self::new_with_policy(value, Policy::default())
    }

    /// Creates a new `Shroud<T>` with a specific policy.
    pub fn new_with_policy(mut value: T, policy: Policy) -> Result<Self> {
        let mut alloc = match Self::allocate(policy) {
            Ok(alloc) => alloc,
            Err(e) => {
                value.zeroize();
                return Err(e);
            }
        };
        // Written from here, with no moves in between that would copy it to
        // other parts of the stack.
        // SAFETY: alloc is properly sized and aligned for T
        unsafe { alloc.as_mut_ptr().cast::<T>().write(value) };

        Ok(Self {
            alloc,
            policy,
            _marker: core::marker::PhantomData,
        })
    }

    /// Allocates memory for a `T`, without a value in it yet.
    fn allocate(policy: Policy) -> Result<ProtectedAlloc> {
        let size = mem::size_of::<T>();
        if size == 0 {
            return Err(ShroudError::AllocationFailed(
                "cannot shroud zero-sized types".to_string(),
            ));
        }
        let mut alloc = ProtectedAlloc::new_aligned(size, mem::align_of::<T>(), policy)?;
        // A `Cell` or an atomic can change through a shared reference.
        alloc.allow_writes_while_reading();
        Ok(alloc)
    }

    /// Creates a new `Shroud<T>` initialized with a closure.
    ///
    /// The closure runs once the memory is ready, and does not run if that
    /// fails. The value it returns still passes through the stack on its way
    /// into protected memory, and this cannot wipe that copy. To write a
    /// secret straight into protected memory, use
    /// [`ShroudedArray::new_with`](crate::ShroudedArray::new_with) or
    /// [`ShroudedBytes::new_with`](crate::ShroudedBytes::new_with).
    ///
    /// # Example
    ///
    /// ```
    /// use shrouded::Shroud;
    /// use zeroize::Zeroize;
    ///
    /// #[derive(Zeroize, Default)]
    /// struct Key([u8; 32]);
    ///
    /// let secret = Shroud::new_with(|| Key([0x42; 32])).unwrap();
    /// ```
    pub fn new_with<F>(f: F) -> Result<Self>
    where
        F: FnOnce() -> T,
    {
        Self::new_with_policy_and_init(Policy::default(), f)
    }

    /// Creates a new `Shroud<T>` with a specific policy, initialized with a closure.
    pub fn new_with_policy_and_init<F>(policy: Policy, f: F) -> Result<Self>
    where
        F: FnOnce() -> T,
    {
        let mut alloc = Self::allocate(policy)?;
        let value = f();
        // SAFETY: alloc is properly sized and aligned for T
        unsafe { alloc.as_mut_ptr().cast::<T>().write(value) };

        Ok(Self {
            alloc,
            policy,
            _marker: core::marker::PhantomData,
        })
    }

    /// Returns the size of the contained type in bytes.
    #[inline]
    pub const fn size(&self) -> usize {
        mem::size_of::<T>()
    }

    /// Performs a constant-time byte comparison of the underlying memory.
    ///
    /// This is safe for types where byte equality implies value equality
    /// (e.g., arrays, simple structs without padding). For types with padding
    /// or non-trivial representations, use the `PartialEq` implementation instead.
    ///
    /// # Warning
    /// This must not be used for a type with padding. Padding bytes are not
    /// initialized, so equal values can compare as different, and reading them
    /// is undefined behavior.
    #[deprecated(
        since = "0.2.3",
        note = "unsound for a type with padding; compare the bytes of its fields instead"
    )]
    pub fn ct_eq(&self, other: &Self) -> subtle::Choice {
        use subtle::ConstantTimeEq;
        self.alloc.read().ct_eq(&other.alloc.read())
    }
}

impl<T: Zeroize> Expose for Shroud<T> {
    type Target = T;

    #[inline]
    fn expose(&self) -> &T {
        // SAFETY: The memory was properly initialized with a T value
        unsafe { &*self.alloc.expose_ptr().cast::<T>() }
    }
}

impl<T: Zeroize> ExposeMut for Shroud<T> {
    #[inline]
    fn expose_mut(&mut self) -> &mut T {
        // SAFETY: The memory was properly initialized with a T value
        unsafe { &mut *self.alloc.as_mut_ptr().cast::<T>() }
    }
}

impl<T: Zeroize> ExposeGuarded for Shroud<T> {
    fn expose_guarded(&self) -> Result<ExposeGuard<'_, T>> {
        if self.policy.protection_enabled() {
            self.alloc.begin_read()?;
            let alloc_ref = &self.alloc;
            // SAFETY: The memory was properly initialized with a T value
            let value_ref = unsafe { &*self.alloc.as_ptr().cast::<T>() };

            Ok(ExposeGuard::new(value_ref, move || {
                alloc_ref.end_read();
            }))
        } else {
            // SAFETY: The memory was properly initialized with a T value
            let value_ref = unsafe { &*self.alloc.as_ptr().cast::<T>() };
            Ok(ExposeGuard::unguarded(value_ref))
        }
    }
}

impl<T: Zeroize> ExposeGuardedMut for Shroud<T> {
    fn expose_guarded_mut(&mut self) -> Result<ExposeGuardMut<'_, T>> {
        if self.policy.protection_enabled() {
            let (data, relock) = self.alloc.write_guarded()?;
            // SAFETY: The memory holds an initialized T, and is valid while
            // the guard borrows `self`
            let value_ref = unsafe { &mut *data.cast::<T>() };

            Ok(ExposeGuardMut::new(value_ref, relock))
        } else {
            // SAFETY: The memory was properly initialized with a T value
            let value_ref = unsafe { &mut *self.alloc.as_mut_ptr().cast::<T>() };
            Ok(ExposeGuardMut::unguarded(value_ref))
        }
    }
}

impl<T: Zeroize> Drop for Shroud<T> {
    fn drop(&mut self) {
        // Guarded access leaves the memory inaccessible.
        if self.alloc.make_writable().is_err() {
            if mem::needs_drop::<T>() {
                self.alloc.set_wipe_incomplete();
            }
            return;
        }
        // Wipe the value, then drop it to free anything it owns. The
        // ProtectedAlloc wipes the raw bytes after this.
        // SAFETY: The memory contains a valid T value, which is not used again
        unsafe {
            let ptr = self.alloc.as_mut_ptr().cast::<T>();
            (*ptr).zeroize();
            core::ptr::drop_in_place(ptr);
        }
    }
}

impl<T: Zeroize> fmt::Debug for Shroud<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shroud")
            .field("type", &core::any::type_name::<T>())
            .field("size", &mem::size_of::<T>())
            .field("data", &"[REDACTED]")
            .finish()
    }
}

// Explicitly do NOT implement Clone - cloning secrets should be deliberate
// Explicitly do NOT implement Display - force users to use .expose()

/// Compares the values with `T`'s own `PartialEq`, which is usually not
/// constant-time.
impl<T: Zeroize + PartialEq> PartialEq for Shroud<T> {
    fn eq(&self, other: &Self) -> bool {
        let _reads = (self.alloc.read(), other.alloc.read());
        // SAFETY: Both hold an initialized T, readable while `_reads` lives
        let (a, b) = unsafe {
            (
                &*self.alloc.as_ptr().cast::<T>(),
                &*other.alloc.as_ptr().cast::<T>(),
            )
        };
        a == b
    }
}

impl<T: Zeroize + Eq> Eq for Shroud<T> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Zeroize, PartialEq, Eq, Debug)]
    struct TestKey {
        data: [u8; 32],
    }

    #[test]
    fn test_new() {
        let key = TestKey { data: [0x42; 32] };
        let secret = Shroud::new(key).unwrap();

        assert_eq!(secret.expose().data[0], 0x42);
        assert_eq!(secret.size(), mem::size_of::<TestKey>());
    }

    #[test]
    fn test_new_with() {
        let secret = Shroud::new_with(|| TestKey { data: [0x42; 32] }).unwrap();
        assert_eq!(secret.expose().data[0], 0x42);
    }

    #[test]
    fn test_expose_mut() {
        let mut secret = Shroud::new(TestKey { data: [0x00; 32] }).unwrap();
        secret.expose_mut().data[0] = 0x99;
        assert_eq!(secret.expose().data[0], 0x99);
    }

    #[test]
    fn test_debug_redacted() {
        let secret = Shroud::new(TestKey { data: [0x42; 32] }).unwrap();
        let debug_str = format!("{:?}", secret);

        assert!(debug_str.contains("[REDACTED]"));
        assert!(debug_str.contains("TestKey"));
    }

    #[test]
    fn test_equality() {
        let a = Shroud::new(TestKey { data: [0x42; 32] }).unwrap();
        let b = Shroud::new(TestKey { data: [0x42; 32] }).unwrap();
        let c = Shroud::new(TestKey { data: [0x00; 32] }).unwrap();

        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn test_primitive_array() {
        let secret: Shroud<[u8; 16]> = Shroud::new([0x42u8; 16]).unwrap();
        assert_eq!(secret.expose()[0], 0x42);
    }
}
