//! Memory locks on Windows, across guarded access.
#![cfg(all(windows, feature = "mlock", feature = "guard-pages"))]

use shrouded::{Expose, ExposeGuarded, ExposeGuardedMut, Policy, ShroudBuilder, ShroudedArray};
use windows_sys::Win32::System::ProcessStatus::{
    QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// The bit of `VirtualAttributes` that says a page is locked.
const LOCKED: usize = 1 << 22;

fn is_locked(address: *const u8) -> bool {
    // SAFETY: The struct is plain data, valid when zeroed.
    let mut info: PSAPI_WORKING_SET_EX_INFORMATION = unsafe { std::mem::zeroed() };
    info.VirtualAddress = address as *mut _;
    let size = std::mem::size_of_val(&info) as u32;
    // SAFETY: `info` is a live local of that size.
    let is_ok = unsafe {
        QueryWorkingSetEx(
            GetCurrentProcess(),
            std::ptr::addr_of_mut!(info).cast(),
            size,
        )
    };
    assert_ne!(is_ok, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: Every field of the union is the same plain bits.
    let attributes = unsafe { info.VirtualAttributes.Flags };
    attributes & 1 == 1 && attributes & LOCKED != 0
}

#[test]
fn a_secret_is_locked_whenever_it_can_be_read() {
    let mut secret: ShroudedArray<32> = ShroudBuilder::new()
        .policy(Policy::Strict)
        .build_array_with(|b| b.fill(7))
        .unwrap();
    assert!(is_locked(secret.expose().as_ptr()));

    for _ in 0..3 {
        let guard = secret.expose_guarded_mut().unwrap();
        let address = guard.as_ptr();
        assert!(is_locked(address), "under a mutable guard");
        drop(guard);
        println!("locked while closed: {}", is_locked(address));

        let guard = secret.expose_guarded().unwrap();
        assert!(is_locked(guard.as_ptr()), "under a guard");
    }
}
