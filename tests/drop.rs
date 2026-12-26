//! Dropping a `Shroud` runs the destructor of the value inside.

use shrouded::{ExposeGuarded, Shroud};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use zeroize::Zeroize;

/// Records whether it was wiped, and counts drops.
struct Tracked {
    is_wiped: bool,
    wiped_drops: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
}

impl Zeroize for Tracked {
    fn zeroize(&mut self) {
        self.is_wiped = true;
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::Relaxed);
        if self.is_wiped {
            self.wiped_drops.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[test]
fn the_value_is_wiped_and_then_dropped_once() {
    let drops = Arc::new(AtomicUsize::new(0));
    let wiped_drops = Arc::new(AtomicUsize::new(0));
    let tracked = || Tracked {
        is_wiped: false,
        wiped_drops: wiped_drops.clone(),
        drops: drops.clone(),
    };

    let secret = Shroud::new(tracked()).unwrap();
    assert_eq!(drops.load(Ordering::Relaxed), 0);
    drop(secret);
    assert_eq!(drops.load(Ordering::Relaxed), 1);

    let secret = Shroud::new_with(tracked).unwrap();
    drop(secret.expose_guarded().unwrap());
    assert_eq!(drops.load(Ordering::Relaxed), 1);
    drop(secret);
    assert_eq!(drops.load(Ordering::Relaxed), 2);

    assert_eq!(wiped_drops.load(Ordering::Relaxed), 2);
}
