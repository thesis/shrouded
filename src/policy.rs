//! Memory protection policy configuration.

/// Policy controlling how memory protection failures are handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Policy {
    /// Best effort: attempt protection, fall back gracefully on failure.
    ///
    /// This is the recommended default for most applications. Memory will be
    /// protected when possible, but the application will continue to function
    /// even if mlock or guard pages are unavailable (e.g., due to resource
    /// limits or platform restrictions). On Android, `RLIMIT_MEMLOCK` is
    /// typically 64 KB, so mlock will fail once that budget is exhausted.
    /// In debug builds, a diagnostic is printed when mlock fails.
    /// [`lock_failures`](crate::lock_failures) counts these.
    #[default]
    BestEffort,

    /// Strict: require all protection features to succeed.
    ///
    /// Operations will return an error if memory cannot be locked or guard
    /// pages cannot be created. Use this in high-security contexts where
    /// degraded protection is unacceptable.
    Strict,

    /// Disabled: skip all platform-specific protection.
    ///
    /// Memory is still zeroized on drop, but mlock, guard pages, and
    /// MADV_DONTDUMP are not used. This is useful for testing or when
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

/// Where a value is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Placement {
    /// In a page shared with other small values, if it fits in half a page,
    /// and in pages of its own if not.
    ///
    /// The system limits how many pages a process can lock, so sharing lets
    /// many more small values be locked. Two protections do not apply to a
    /// value in a shared page: no guard page separates it from its
    /// neighbours, and it stays readable after an
    /// [`expose_guarded()`](crate::ExposeGuarded::expose_guarded) guard drops.
    #[default]
    Auto,

    /// Always in pages of its own, between guard pages.
    ///
    /// Costs at least one whole page of the lock limit. Use it for a few
    /// long-lived or high-value secrets. [`Policy::Disabled`] still means no
    /// guard pages.
    Dedicated,
}

/// How a value is protected and where it is kept.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Options {
    pub policy: Policy,
    pub placement: Placement,
}

impl From<Policy> for Options {
    fn from(policy: Policy) -> Self {
        Self {
            policy,
            placement: Placement::default(),
        }
    }
}
