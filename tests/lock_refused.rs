//! A refused lock while other threads use stderr. In a process of its own:
//! the test sets the process's memory lock limit.
#![cfg(all(
    not(miri),
    any(target_os = "linux", target_os = "android"),
    feature = "mlock"
))]

use shrouded::ShroudedArray;
use std::time::Duration;

#[test]
fn secrets_can_be_made_while_holding_stderr() {
    // The harness captures `eprintln!`, so run this test again without it.
    const IS_CHILD: &str = "SHROUDED_TEST_IS_CHILD";
    if std::env::var_os(IS_CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--nocapture")
            .env(IS_CHILD, "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        assert!(status.unwrap().success(), "the threads wait for each other");
        return;
    }

    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: the limit is a live local.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) };
    assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());

    let (done, is_done) = std::sync::mpsc::channel();
    for _ in 0..2 {
        let done = done.clone();
        std::thread::spawn(move || {
            for _ in 0..1000 {
                let stderr = std::io::stderr().lock();
                let secret = ShroudedArray::<32>::new().unwrap();
                drop(stderr);
                drop(secret);
                drop(ShroudedArray::<32>::new().unwrap());
            }
            done.send(()).unwrap();
        });
    }
    for _ in 0..2 {
        let finished = is_done.recv_timeout(Duration::from_secs(20));
        assert!(finished.is_ok());
    }
}
