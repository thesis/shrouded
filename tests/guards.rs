//! Guarded access: what a value allows while guards are held and after they
//! drop. A regression here can end the process with a segfault rather than a
//! failed assertion.

use shrouded::{
    Expose, ExposeGuarded, ExposeGuardedMut, ExposeMut, Shroud, ShroudError, ShroudedArray,
    ShroudedBytes, ShroudedString,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Barrier;

/// How often threads repeat an access to race each other. Miri is slow, and
/// finds a race without the luck.
const ROUNDS: usize = if cfg!(miri) { 20 } else { 5_000 };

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
                for _ in 0..ROUNDS {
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

fn is_locked(secret: &ShroudedString) -> bool {
    matches!(secret.try_clone(), Err(ShroudError::RegionLocked))
}

#[test]
fn a_plain_reference_outlives_a_guard() {
    let string = ShroudedString::from_str("hunter2").unwrap();
    let (text, bytes) = (string.expose(), string.as_bytes());
    let array = ShroudedArray::<4>::new_with(|b| b.fill(1)).unwrap();
    let exposed_array = array.expose();
    let shroud = Shroud::new([2u8; 4]).unwrap();
    let exposed_shroud = shroud.expose();

    drop(string.expose_guarded().unwrap());
    drop(array.expose_guarded().unwrap());
    drop(shroud.expose_guarded().unwrap());

    assert_eq!(text, "hunter2");
    assert_eq!(bytes, b"hunter2");
    assert_eq!(exposed_array, &[1; 4]);
    assert_eq!(exposed_shroud, &[2; 4]);
}

#[test]
fn guards_lock_again_after_exclusive_access() {
    let mut secret = ShroudedString::from_str("hunter2").unwrap();
    assert_eq!(secret.expose(), "hunter2");
    drop(secret.expose_guarded().unwrap());
    assert!(!is_locked(&secret));

    drop(secret.expose_guarded_mut().unwrap());
    assert!(is_locked(&secret));
    drop(secret.expose_guarded().unwrap());
    assert!(is_locked(&secret));
}

#[test]
fn comparing_and_cloning_do_not_stop_guards_from_locking() {
    let a = ShroudedString::from_str("hunter2").unwrap();
    let b = a.try_clone().unwrap();
    assert_eq!(a, b);
    assert!(!is_locked(&a));

    drop(a.expose_guarded().unwrap());
    assert!(is_locked(&a));
}

#[test]
fn locked_values_can_be_compared_and_stay_locked() {
    let a = ShroudedString::from_str("hunter2").unwrap();
    let b = a.try_clone().unwrap();
    drop(a.expose_guarded().unwrap());

    assert_eq!(a, b);
    assert_eq!(a, a);
    assert!(is_locked(&a));
    assert!(!is_locked(&b));
}

/// A value that changes through a shared reference must be able to, under a
/// guard as well.
#[test]
fn values_can_change_behind_a_guard() {
    #[derive(zeroize::Zeroize)]
    struct Counter(#[zeroize(skip)] AtomicUsize);

    let secret = Shroud::new(Counter(AtomicUsize::new(0))).unwrap();
    for _ in 0..3 {
        secret
            .expose_guarded()
            .unwrap()
            .0
            .fetch_add(1, Ordering::Relaxed);
    }
    assert_eq!(
        secret.expose_guarded().unwrap().0.load(Ordering::Relaxed),
        3
    );

    let secret = Shroud::new(Counter(AtomicUsize::new(0))).unwrap();
    secret.expose().0.store(7, Ordering::Relaxed);
    assert_eq!(secret.expose().0.load(Ordering::Relaxed), 7);
}

#[test]
fn threads_can_compare_and_clone_while_others_hold_guards() {
    let secret = ShroudedString::from_str("hunter2").unwrap();
    let same = secret.try_clone().unwrap();
    std::thread::scope(|s| {
        s.spawn(|| {
            for _ in 0..ROUNDS {
                assert_eq!(&*secret.expose_guarded().unwrap(), "hunter2");
            }
        });
        s.spawn(|| {
            for _ in 0..ROUNDS {
                assert!(secret == same);
                match secret.try_clone() {
                    Ok(clone) => assert!(clone == same),
                    Err(e) => assert!(matches!(e, ShroudError::RegionLocked)),
                }
            }
        });
    });
}
