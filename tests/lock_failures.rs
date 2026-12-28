//! `lock_failures`, in a process of its own: the test sets the process's
//! memory lock limit, and any other allocation would change the count.
#![cfg(all(
    any(target_os = "linux", target_os = "android"),
    feature = "mlock",
    feature = "guard-pages"
))]

use shrouded::{lock_failures, Policy, ShroudBuilder, ShroudError};

fn build(policy: Policy) -> shrouded::Result<shrouded::ShroudedString> {
    ShroudBuilder::new()
        .policy(policy)
        .build_string("secret".to_string())
}

#[test]
fn counts_each_allocation_the_system_refused_to_lock() {
    let no_locks = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: the limit is a live local.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &no_locks) };
    assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
    // A process with CAP_IPC_LOCK, such as one root runs, has no limit.
    if build(Policy::Strict).is_ok() {
        eprintln!("skipped: this process may lock memory without a limit");
        return;
    }

    assert!(matches!(
        build(Policy::Strict),
        Err(ShroudError::LockFailed(_))
    ));
    build(Policy::Disabled).unwrap();
    assert_eq!(lock_failures(), 0);

    let kept = build(Policy::BestEffort).unwrap();
    drop(build(Policy::BestEffort).unwrap());
    assert_eq!(lock_failures(), 2);
    drop(kept);
    assert_eq!(lock_failures(), 2);
}
