//! Small secrets when every new mapping counts against the lock limit. In a
//! process of its own: the test changes how the whole process locks memory.
#![cfg(all(not(miri), target_os = "linux", feature = "mlock"))]

use shrouded::{Expose, ShroudedArray};

#[test]
fn small_secrets_work_without_room_for_a_whole_chunk() {
    let limit = libc::rlimit {
        rlim_cur: 64 * 1024,
        rlim_max: 64 * 1024,
    };
    // SAFETY: the limit is a live local, and mlockall takes only flags.
    let rc = unsafe {
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit);
        libc::mlockall(libc::MCL_FUTURE)
    };
    assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());

    let secret = ShroudedArray::<32>::new_with(|b| b.fill(7)).map(|s| *s.expose());
    // SAFETY: No arguments. The test harness needs more memory to finish.
    unsafe { libc::munlockall() };
    assert_eq!(secret.unwrap(), [7; 32]);
}
