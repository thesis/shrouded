//! Small values that share pages do not disturb each other.

use proptest::prelude::*;
use shrouded::{Expose, ExposeMut, Shroud, ShroudedBytes};

const MAX_SIZE: usize = if cfg!(miri) { 5_000 } else { 20_000 };

#[derive(Debug, Clone)]
enum Step {
    Add(usize, u8),
    Fill(usize, u8),
    Remove(usize),
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    // Sizes on both sides of half a page.
    let size = prop_oneof![8 => 1..200usize, 1 => 1_900..2_200usize, 1 => 4_000..MAX_SIZE];
    let step = prop_oneof![
        3 => (size, 1..=255u8).prop_map(|(size, byte)| Step::Add(size, byte)),
        1 => (any::<usize>(), 1..=255u8).prop_map(|(i, byte)| Step::Fill(i, byte)),
        2 => any::<usize>().prop_map(Step::Remove),
    ];
    proptest::collection::vec(step, 1..if cfg!(miri) { 30 } else { 150 })
}

proptest! {
    #![proptest_config(ProptestConfig {
        // Miri is a few hundred times slower.
        cases: if cfg!(miri) { 4 } else { 64 },
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn values_keep_their_contents(steps in steps()) {
        let mut values: Vec<(ShroudedBytes, u8)> = Vec::new();
        for step in steps {
            match step {
                Step::Add(size, byte) => {
                    let mut was_zero = false;
                    let value = ShroudedBytes::new_with(size, |b| {
                        was_zero = b.iter().all(|&b| b == 0);
                        b.fill(byte);
                    }).unwrap();
                    prop_assert!(was_zero, "new memory held old data");
                    values.push((value, byte));
                }
                Step::Fill(i, new) if !values.is_empty() => {
                    let i = i % values.len();
                    let (value, byte) = &mut values[i];
                    value.expose_mut().fill(new);
                    *byte = new;
                }
                Step::Remove(i) if !values.is_empty() => {
                    values.swap_remove(i % values.len());
                }
                _ => {}
            }
            for (value, byte) in &values {
                prop_assert!(value.expose().iter().all(|b| b == byte));
            }
        }
    }
}

#[test]
fn threads_can_allocate_at_once() {
    std::thread::scope(|s| {
        for thread in 1..=8u8 {
            s.spawn(move || {
                let mut kept = Vec::new();
                for round in 0..if cfg!(miri) { 30 } else { 500usize } {
                    let size = 1 + (round * 37) % 300;
                    kept.push(ShroudedBytes::new_with(size, |b| b.fill(thread)).unwrap());
                    if round % 3 == 0 {
                        kept.swap_remove(round % kept.len());
                    }
                }
                for value in &kept {
                    assert!(value.expose().iter().all(|&b| b == thread));
                }
            });
        }
    });
}

#[test]
fn alignment_is_kept() {
    #[derive(zeroize::Zeroize)]
    #[repr(align(64))]
    struct Aligned64([u8; 70]);
    #[derive(zeroize::Zeroize)]
    #[repr(align(1024))]
    struct Aligned1024([u8; 3]);

    let mut kept = Vec::new();
    for _ in 0..20 {
        let _shift = ShroudedBytes::new_with(5, |b| b.fill(1)).unwrap();
        let a = Shroud::new(Aligned64([2; 70])).unwrap();
        let b = Shroud::new(Aligned1024([3; 3])).unwrap();
        kept.push((a, b));
    }
    for (a, b) in &kept {
        assert_eq!(a.expose() as *const _ as usize % 64, 0);
        assert_eq!(b.expose() as *const _ as usize % 1024, 0);
        assert_eq!(a.expose().0, [2; 70]);
        assert_eq!(b.expose().0, [3; 3]);
    }
}

#[test]
fn a_large_alignment_is_kept_or_refused() {
    // More than a page on most systems. Much more overflows the test's stack.
    #[derive(zeroize::Zeroize)]
    #[repr(align(32768))]
    struct Large([u8; 3]);

    let kept: Vec<_> = (0..4)
        .map_while(|_| Shroud::new(Large([1; 3])).ok())
        .collect();
    for value in &kept {
        assert_eq!(value.expose() as *const _ as usize % 32768, 0);
    }
    #[cfg(target_arch = "x86_64")]
    assert!(kept.is_empty(), "pages are 4 KiB here");
}
