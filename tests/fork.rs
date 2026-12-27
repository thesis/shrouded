//! Forking while another thread is creating secrets.
#![cfg(all(unix, not(miri)))]

use shrouded::{Expose, ShroudedArray};
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn a_child_can_use_secrets_while_the_parent_is_busy() {
    let is_done = AtomicBool::new(false);
    let mut failures = 0;
    std::thread::scope(|s| {
        s.spawn(|| {
            while !is_done.load(Ordering::Relaxed) {
                drop(ShroudedArray::<32>::new());
            }
        });
        for _ in 0..300 {
            let secret = ShroudedArray::<32>::new_with(|b| b.fill(7)).unwrap();
            // SAFETY: The child only uses secrets, and then exits.
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                // SAFETY: Ends the child if it hangs.
                unsafe { libc::alarm(5) };
                let is_ok = secret.expose() == &[7; 32];
                drop(secret);
                let is_ok = is_ok && ShroudedArray::<32>::new().is_ok();
                // SAFETY: Ends the child without running the test harness.
                unsafe { libc::_exit(if is_ok { 0 } else { 1 }) };
            }
            let mut status = 0;
            // SAFETY: `pid` is our child and `status` a live local.
            unsafe { libc::waitpid(pid, &mut status, 0) };
            if status != 0 {
                failures += 1;
                break;
            }
        }
        is_done.store(true, Ordering::Relaxed);
    });
    assert_eq!(failures, 0);
}
