//! Guarded access: what a value allows while guards are held and after they
//! drop. A regression here can end the process with a segfault rather than a
//! failed assertion.

use shrouded::{
    Expose, ExposeGuarded, ExposeGuardedMut, ExposeMut, Shroud, ShroudError, ShroudedArray,
    ShroudedBytes, ShroudedString,
};
use std::sync::Barrier;

#[test]
fn a_shroud_drops_after_guarded_access() {
    let mut secret = Shroud::new([7u8; 32]).unwrap();
    assert_eq!(secret.expose_guarded().unwrap()[0], 7);
    secret.expose_guarded_mut().unwrap()[0] = 8;
    assert_eq!(secret.expose_guarded().unwrap()[0], 8);
    drop(secret);
}

#[test]
fn a_value_stays_readable_until_its_last_guard_drops() {
    let secret = ShroudedString::from_str("hunter2").unwrap();
    let first = secret.expose_guarded().unwrap();
    let second = secret.expose_guarded().unwrap();

    drop(first);
    assert!(secret.try_clone().is_ok());
    assert_eq!(&*second, "hunter2");

    drop(second);
    assert!(matches!(secret.try_clone(), Err(ShroudError::RegionLocked)));
}

#[test]
fn threads_can_hold_guards_on_one_value() {
    const THREADS: usize = 8;
    let secret = ShroudedArray::<32>::new_with(|b| b.fill(7)).unwrap();
    let start = Barrier::new(THREADS);
    std::thread::scope(|s| {
        for _ in 0..THREADS {
            s.spawn(|| {
                start.wait();
                for _ in 0..2_000 {
                    assert_eq!(*secret.expose_guarded().unwrap(), [7u8; 32]);
                }
            });
        }
    });
}

/// A leaked guard leaves the value readable. The value must still take
/// writes, lock after the next mutable guard, and drop.
#[test]
fn a_leaked_guard_does_not_break_the_value() {
    let mut secret = ShroudedBytes::new_with(4, |b| b.fill(1)).unwrap();
    drop(secret.expose_guarded().unwrap());
    std::mem::forget(secret.expose_guarded().unwrap());
    assert_eq!(secret.expose(), [1; 4]);

    secret.expose_guarded_mut().unwrap().fill(2);
    assert!(matches!(secret.try_clone(), Err(ShroudError::RegionLocked)));
    assert_eq!(*secret.expose_guarded().unwrap(), [2; 4]);

    std::mem::forget(secret.expose_guarded().unwrap());
    drop(secret);
}

#[test]
fn a_leaked_guard_leaves_the_value_writable() {
    let mut secret = ShroudedBytes::new_with(4, |b| b.fill(1)).unwrap();
    drop(secret.expose_guarded().unwrap());
    std::mem::forget(secret.expose_guarded().unwrap());
    secret.expose_mut().fill(3);
    assert_eq!(secret.expose(), [3; 4]);
}
