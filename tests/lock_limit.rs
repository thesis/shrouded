//! Many small values under a small lock limit. In a process of its own: the
//! test sets the process's limit.
#![cfg(all(
    not(miri),
    any(target_os = "linux", target_os = "android"),
    feature = "mlock"
))]

use shrouded::{lock_failures, Placement, Policy, ShroudBuilder, ShroudedArray, ShroudedBytes};

const LIMIT: usize = 64 * 1024;

fn key(policy: Policy) -> shrouded::Result<ShroudedArray<32>> {
    ShroudBuilder::new()
        .policy(policy)
        .build_array_with(|b| b.fill(7))
}

#[test]
fn many_small_values_fit_a_small_limit() {
    let limit = libc::rlimit {
        rlim_cur: LIMIT as libc::rlim_t,
        rlim_max: LIMIT as libc::rlim_t,
    };
    // SAFETY: the limit is a live local.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) };
    assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
    let too_big = |b: &mut [u8]| b.fill(1);
    let strict = ShroudBuilder::new().policy(Policy::Strict);
    if strict.build_bytes_with(2 * LIMIT, too_big).is_ok() {
        eprintln!("skipped: this process may lock memory without a limit");
        return;
    }

    // Every byte of the limit holds keys.
    let mut keys: Vec<_> = (0..LIMIT / 32)
        .map(|_| key(Policy::Strict).unwrap())
        .collect();
    assert!(key(Policy::Strict).is_err());
    assert_eq!(lock_failures(), 0);

    // Past the limit, best effort still works and says so.
    let unlocked = key(Policy::BestEffort).unwrap();
    assert_eq!(lock_failures(), 1);

    // A freed slot in a locked page is used first.
    keys.pop();
    let locked = key(Policy::BestEffort).unwrap();
    assert_eq!(lock_failures(), 1);

    // Once the limit has room, the page left unlocked is locked and filled up.
    drop((keys, locked));
    let refill: Vec<_> = (0..LIMIT / 32 - 1)
        .map(|_| key(Policy::Strict).unwrap())
        .collect();
    assert_eq!(lock_failures(), 1);
    assert!(key(Policy::Strict).is_err());
    drop((refill, unlocked));

    // The arena gives up its empty page when a large value needs the room.
    let whole_limit = ShroudBuilder::new()
        .policy(Policy::Strict)
        .build_bytes_with(LIMIT, |_| {});
    assert!(whole_limit.is_ok());
    drop(whole_limit);

    // Values with pages of their own use the limit up at once.
    let dedicated: Vec<shrouded::Result<ShroudedBytes>> = (0..LIMIT / 32)
        .map(|_| {
            ShroudBuilder::new()
                .policy(Policy::Strict)
                .placement(Placement::Dedicated)
                .build_bytes_with(32, |_| {})
        })
        .collect();
    assert!(dedicated.iter().filter(|v| v.is_ok()).count() <= LIMIT / 4096);
}
