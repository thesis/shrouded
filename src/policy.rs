//! Memory protection policy configuration.

/// Policy controlling how memory protection failures are handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Policy {
    /// Best effort: attempt protection, fall back gracefully on failure.
    ///
    /// This is the recommended default for most applications. If the system
    /// refuses to lock a secret, surround it with guard pages or keep it out of
    /// core dumps, the secret is created without that protection.
    /// [`protection_failures`](crate::protection_failures) counts these, and
    /// debug builds print a diagnostic. On Android, `RLIMIT_MEMLOCK` is
    /// typically 64 KB, so locking fails once that budget is exhausted.
    ///
    /// Creating a secret still returns an error if there is no memory for it.
    /// On Linux that includes reaching the limit on memory maps
    /// (`vm.max_map_count`), at about 32,000 secrets by default. Handle that
    /// error: the secret was not stored.
    #[default]
    BestEffort,

    /// Strict: require all protection features to succeed.
    ///
    /// Operations will return an error if memory cannot be locked, guard
    /// pages cannot be created, or memory cannot be kept out of core dumps on
    /// a platform that can do that. Use this in high-security contexts where
    /// degraded protection is unacceptable.
    ///
    /// Creating a secret is an
    /// [`Unsupported`](crate::ShroudError::Unsupported) error if the `mlock`
    /// or `guard-pages` feature is off, or if the platform has neither.
    ///
    /// Two things are outside its reach. macOS and Windows cannot keep memory
    /// out of a core dump. And dropping a guard cannot return an error, so if
    /// the system refuses to make the memory inaccessible again, that only
    /// shows in [`protection_failures`](crate::protection_failures).
    Strict,

    /// Disabled: skip all platform-specific protection.
    ///
    /// Memory is still zeroized on drop, but mlock, guard pages, and
    /// MADV_DONTDUMP are not used, and guards do not make memory inaccessible. This is useful for testing or when
    /// running in restricted environments like WASM.
    Disabled,
}

impl Policy {
    /// Returns true if protection failures should be treated as errors.
    #[inline]
    pub fn is_strict(self) -> bool {
        matches!(self, Policy::Strict)
    }

    /// Returns true if memory protection should be attempted.
    #[inline]
    pub fn protection_enabled(self) -> bool {
        !matches!(self, Policy::Disabled)
    }
}
