//! Dropping a secret in a forked child.
#![cfg(all(not(miri), unix))]

use shrouded::{ExposeGuarded, ShroudedString};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Waits for a child to exit, and returns whether it did so cleanly. Kills one
/// that hangs.
fn finishes(child: libc::pid_t) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut status = 0;
    loop {
        // SAFETY: `child` is a child of this process, not yet waited for.
        if unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) } != 0 {
            return status == 0;
        }
        if Instant::now() > deadline {
            // SAFETY: As above.
            unsafe {
                libc::kill(child, libc::SIGKILL);
                libc::waitpid(child, &mut status, 0);
            }
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A thread that uses a guard during the fork does not exist in the child, and
/// may have held the value's lock.
#[test]
fn a_child_can_drop_a_secret_that_another_thread_was_using() {
    let secret = ShroudedString::from_str("hunter2").unwrap();
    let is_done = AtomicBool::new(false);
    let is_clean = std::thread::scope(|s| {
        s.spawn(|| {
            while !is_done.load(Ordering::Relaxed) {
                drop(secret.expose_guarded().unwrap());
            }
        });
        let is_clean = (0..100).all(|_| {
            // SAFETY: The child only drops its own copy of the secret, which
            // makes system calls, and exits.
            let child = unsafe { libc::fork() };
            assert!(child >= 0);
            if child == 0 {
                unsafe {
                    drop(std::ptr::read(&secret));
                    libc::_exit(0);
                }
            }
            finishes(child)
        });
        is_done.store(true, Ordering::Relaxed);
        is_clean
    });
    assert!(is_clean, "a child hung or crashed");
}
