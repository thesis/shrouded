//! Turning a filled buffer into a string.

use shrouded::{Expose, ExposeMut, ShroudError, ShroudedBytes, ShroudedString};

#[test]
fn a_buffer_becomes_a_string_in_place() {
    let mut buffer =
        ShroudedBytes::new_with(1024, |b| b[..9].copy_from_slice(b"hunter2..")).unwrap();
    buffer.truncate(7);
    let address = buffer.expose().as_ptr();
    let string = ShroudedString::from_utf8(buffer).unwrap();
    assert_eq!(string.expose(), "hunter2");
    assert_eq!(string.expose().as_ptr(), address);
}

#[test]
fn truncating_wipes_the_rest() {
    let mut buffer = ShroudedBytes::new_with(8, |b| b.fill(7)).unwrap();
    let start = buffer.expose_mut().as_mut_ptr();
    buffer.truncate(3);
    // SAFETY: The value keeps all 8 of its bytes.
    let all = unsafe { std::slice::from_raw_parts(start, 8) };
    assert_eq!(all, [7, 7, 7, 0, 0, 0, 0, 0]);

    buffer.truncate(5);
    assert_eq!(buffer.expose(), [7; 3]);
    let clone = buffer.try_clone().unwrap();
    assert_eq!(clone, buffer);
}

#[test]
fn bytes_that_are_not_utf8_are_refused() {
    let buffer = ShroudedBytes::new_with(2, |b| b.fill(0xff)).unwrap();
    assert!(matches!(
        ShroudedString::from_utf8(buffer),
        Err(ShroudError::InvalidUtf8(_))
    ));
}
