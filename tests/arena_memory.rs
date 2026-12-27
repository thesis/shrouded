//! What the arena does with its pages. One test, in a process of its own, so
//! no other allocation moves things around.
#![cfg(all(
    not(miri),
    target_os = "linux",
    feature = "mlock",
    feature = "guard-pages"
))]

use shrouded::{locked_bytes, Expose, Policy, ShroudBuilder, ShroudedBytes};

fn value(size: usize) -> ShroudedBytes {
    ShroudBuilder::new()
        .policy(Policy::Strict)
        .build_bytes_with(size, |b| b.fill(7))
        .unwrap()
}

/// Locked memory as the kernel counts it, in bytes.
fn kernel_locked() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmLck:")).unwrap();
    let kib = line.split_whitespace().nth(1).unwrap();
    kib.parse::<usize>().unwrap() * 1024
}

/// Runs `f` in a forked child and returns its wait status.
fn in_child(f: impl FnOnce() -> bool) -> libc::c_int {
    // SAFETY: No other thread uses the arena.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        let code = if f() { 0 } else { 1 };
        // SAFETY: Ends the child without running the test harness's exit code.
        unsafe { libc::_exit(code) };
    }
    let mut status = 0;
    // SAFETY: `pid` is our child and `status` a live local.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    status
}

fn segfaults_reading(address: *const u8) -> bool {
    let status = in_child(|| {
        // SAFETY: None. Reading it is meant to end this child.
        unsafe { address.read_volatile() };
        true
    });
    libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSEGV
}

#[test]
fn pages_are_locked_guarded_wiped_and_given_back() {
    // SAFETY: sysconf is safe to call.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    assert_eq!(locked_bytes(), 0);

    // Values share one locked page, and the memory before it is off limits.
    let first = value(32);
    let second = value(32);
    let start = first.expose().as_ptr();
    assert_eq!(second.expose().as_ptr() as usize - start as usize, 32);
    assert_eq!((locked_bytes(), kernel_locked()), (page, page));
    assert!(segfaults_reading(start.wrapping_sub(1)));

    // Freeing one wipes it at once and leaves its neighbour locked.
    drop(first);
    // SAFETY: `second` keeps the page mapped.
    let freed = unsafe { std::slice::from_raw_parts(start, 32) };
    assert_eq!(freed, [0; 32]);
    assert_eq!(second.expose(), [7; 32]);
    assert_eq!((locked_bytes(), kernel_locked()), (page, page));

    // A forked child gets the values but not the locks, so a strict value
    // there needs a newly locked page.
    let status = in_child(|| {
        let inherited = kernel_locked();
        let new = value(32);
        let is_ok = inherited == 0 && kernel_locked() == page && second.expose() == [7; 32];
        drop(new);
        drop(second.try_clone());
        is_ok
    });
    assert_eq!(status, 0);

    // Past the last page of a full chunk is off limits too.
    drop(second);
    let many: Vec<_> = (0..32).map(|_| value(page / 2)).collect();
    let end = many
        .iter()
        .map(|v| v.expose().as_ptr_range().end)
        .max()
        .unwrap();
    assert_eq!(end as usize - start as usize, 16 * page);
    assert!(segfaults_reading(end));

    // All but one spare page is unlocked and given back.
    assert_eq!(kernel_locked(), 16 * page);
    drop(many);
    assert_eq!((locked_bytes(), kernel_locked()), (page, page));

    // The fork and the churn left the arena usable.
    assert_eq!(value(100).expose(), [7; 100]);
}
