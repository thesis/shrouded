//! Alignments larger than a page.

use shrouded::{Expose, Shroud};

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
