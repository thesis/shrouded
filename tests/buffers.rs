//! Turning a filled buffer into a string.

use shrouded::{Expose, ShroudError, ShroudedBytes, ShroudedString};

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
fn a_shortened_buffer_stays_short() {
    let mut buffer = ShroudedBytes::new_with(8, |b| b.fill(7)).unwrap();
    buffer.truncate(3);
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
