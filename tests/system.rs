//! What reaches the system, and what happens when the system refuses.
//!
//! This binary defines the memory calls itself, so the crate calls these. They
//! pass everything on, except that a test can make one fail or look at memory
//! as it is given back.
#![cfg(all(
    not(miri),
    target_os = "linux",
    target_env = "gnu",
    feature = "mlock",
    feature = "guard-pages"
))]

use libc::{c_int, c_long, c_void, size_t};
use shrouded::{
    protection_failures, Expose, ExposeGuarded, ExposeGuardedMut, Policy, ProtectionFailures,
    Shroud, ShroudBuilder, ShroudError, ShroudedArray, ShroudedBytes, ShroudedString,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::{Mutex, MutexGuard, PoisonError};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Call {
    Lock,
    ExcludeFromDumps,
    /// Opening closed pages for writing: when a value is made, and when a
    /// closed one is wiped.
    MakeWritable,
    Close,
}

thread_local! {
    /// The call that fails on this thread.
    static FAILING: Cell<Option<Call>> = const { Cell::new(None) };
    /// The first and last byte of a value, and whether it was all zero when it
    /// was unmapped.
    static WATCHED: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
    static WAS_WIPED: Cell<Option<bool>> = const { Cell::new(None) };
    /// A secret for a forked child to drop, right after each change of
    /// protection, and how many children did so cleanly.
    static FORK_WITH: Cell<*const Shroud<[u8; 32]>> = const { Cell::new(std::ptr::null()) };
    static CLEAN_CHILDREN: Cell<usize> = const { Cell::new(0) };
    /// How many more maps the system allows, if there is a limit.
    static MAPS_LEFT: Cell<Option<usize>> = const { Cell::new(None) };
    /// Bytes mapped less bytes unmapped.
    static MAPPED: Cell<isize> = const { Cell::new(0) };
    /// Whether to look for `NEEDLE` in freed heap memory, and if it was there.
    static IS_SEARCHING: Cell<bool> = const { Cell::new(false) };
    static FOUND: Cell<bool> = const { Cell::new(false) };
}

fn refuses(call: Call) -> bool {
    let is_failing = FAILING.with(|f| f.get() == Some(call));
    if is_failing {
        // SAFETY: This is the current thread's errno.
        unsafe { *libc::__errno_location() = libc::ENOMEM };
    }
    is_failing
}

unsafe fn pass_on(number: c_long, ptr: *mut c_void, len: size_t, arg: c_int) -> c_int {
    libc::syscall(number, ptr, len, arg as c_long) as c_int
}

/// # Safety
/// As the system's own, like each of these.
#[no_mangle]
pub unsafe extern "C" fn mlock(ptr: *mut c_void, len: size_t) -> c_int {
    if refuses(Call::Lock) {
        return -1;
    }
    pass_on(libc::SYS_mlock, ptr, len, 0)
}

/// # Safety
/// See `mlock`.
#[no_mangle]
pub unsafe extern "C" fn madvise(ptr: *mut c_void, len: size_t, advice: c_int) -> c_int {
    if advice == libc::MADV_DONTDUMP && refuses(Call::ExcludeFromDumps) {
        return -1;
    }
    pass_on(libc::SYS_madvise, ptr, len, advice)
}

/// # Safety
/// See `mlock`.
#[no_mangle]
pub unsafe extern "C" fn mprotect(ptr: *mut c_void, len: size_t, protection: c_int) -> c_int {
    let is_refused = match protection {
        libc::PROT_NONE => refuses(Call::Close),
        libc::PROT_READ => false,
        _ => refuses(Call::MakeWritable),
    };
    if is_refused {
        return -1;
    }
    let result = pass_on(libc::SYS_mprotect, ptr, len, protection);
    let secret = FORK_WITH.with(Cell::get);
    if !secret.is_null() {
        let child = libc::fork();
        if child == 0 {
            FORK_WITH.with(|f| f.set(std::ptr::null()));
            drop(std::ptr::read(secret));
            libc::_exit(0);
        }
        let mut status = -1;
        libc::waitpid(child, &mut status, 0);
        if status == 0 {
            CLEAN_CHILDREN.with(|n| n.set(n.get() + 1));
        }
    }
    result
}

/// # Safety
/// See `mlock`.
#[no_mangle]
pub unsafe extern "C" fn mmap(
    ptr: *mut c_void,
    len: size_t,
    protection: c_int,
    flags: c_int,
    file: c_int,
    offset: libc::off_t,
) -> *mut c_void {
    let maps_left = MAPS_LEFT.try_with(Cell::get).unwrap_or(None);
    if maps_left == Some(0) {
        *libc::__errno_location() = libc::ENOMEM;
        return libc::MAP_FAILED;
    }
    let _ = MAPS_LEFT.try_with(|n| n.set(maps_left.map(|left| left - 1)));
    let _ = MAPPED.try_with(|n| n.set(n.get() + len as isize));
    libc::syscall(
        libc::SYS_mmap,
        ptr,
        len,
        protection as c_long,
        flags as c_long,
        file as c_long,
        offset,
    ) as *mut c_void
}

/// # Safety
/// See `mlock`.
#[no_mangle]
pub unsafe extern "C" fn munmap(ptr: *mut c_void, len: size_t) -> c_int {
    let _ = MAPS_LEFT.try_with(|n| n.set(n.get().map(|left| left + 1)));
    let _ = MAPPED.try_with(|n| n.set(n.get() - len as isize));
    let _ = WATCHED.try_with(|w| {
        let (first, last) = w.get();
        let start = ptr as usize;
        if first >= start && first != 0 && last < start + len {
            pass_on(libc::SYS_mprotect, ptr, len, libc::PROT_READ);
            let is_zero = (first..=last).all(|byte| (byte as *const u8).read_volatile() == 0);
            WAS_WIPED.with(|z| z.set(Some(is_zero)));
            w.set((0, 0));
        }
    });
    pass_on(libc::SYS_munmap, ptr, len, 0)
}

const NEEDLE: &[u8] = b"correct horse battery staple";

/// Looks for `NEEDLE` in heap memory as it is freed.
struct Searching;

unsafe impl GlobalAlloc for Searching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed, so that a search never reads uninitialized memory.
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if IS_SEARCHING.try_with(Cell::get).unwrap_or(false) {
            let bytes = std::slice::from_raw_parts(ptr, layout.size());
            if bytes.windows(NEEDLE.len()).any(|w| w == NEEDLE) {
                FOUND.with(|f| f.set(true));
            }
        }
        System.dealloc(ptr, layout);
    }
}

#[global_allocator]
static ALLOCATOR: Searching = Searching;

/// Whether `f` frees heap memory that still holds `NEEDLE`.
fn frees_needle(f: impl FnOnce()) -> bool {
    FOUND.with(|found| found.set(false));
    IS_SEARCHING.with(|s| s.set(true));
    f();
    IS_SEARCHING.with(|s| s.set(false));
    FOUND.with(Cell::get)
}

fn needle() -> String {
    String::from_utf8(NEEDLE.to_vec()).unwrap()
}

/// The failure counts cover the whole process, so these tests take turns.
fn take_turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

fn while_failing<T>(call: Call, f: impl FnOnce() -> T) -> T {
    FAILING.with(|c| c.set(Some(call)));
    let result = f();
    FAILING.with(|c| c.set(None));
    result
}

fn key(policy: Policy) -> shrouded::Result<ShroudedArray<32>> {
    ShroudBuilder::new()
        .policy(policy)
        .build_array_with(|b| b.fill(7))
}

/// Drops a value and returns whether it was zero when it was unmapped.
/// `first` is the address of its first byte.
fn is_wiped_on_drop<T>(value: T, first: *const u8, len: usize) -> bool {
    let first = first as usize;
    WAS_WIPED.with(|z| z.set(None));
    WATCHED.with(|w| w.set((first, first + len - 1)));
    drop(value);
    WAS_WIPED
        .with(Cell::take)
        .expect("the value was not unmapped")
}

struct Map {
    start: usize,
    end: usize,
    permissions: String,
    flags: Vec<String>,
}

/// The kernel's view of this process's memory.
fn maps() -> Vec<Map> {
    let mut maps = Vec::<Map>::new();
    for line in std::fs::read_to_string("/proc/self/smaps").unwrap().lines() {
        let mut words = line.split_whitespace();
        let first = words.next().unwrap();
        if first == "VmFlags:" {
            maps.last_mut().unwrap().flags = words.map(String::from).collect();
        } else if !first.ends_with(':') {
            let (start, end) = first.split_once('-').unwrap();
            maps.push(Map {
                start: usize::from_str_radix(start, 16).unwrap(),
                end: usize::from_str_radix(end, 16).unwrap(),
                permissions: words.next().unwrap().to_string(),
                flags: Vec::new(),
            });
        }
    }
    maps
}

fn permissions(address: usize) -> String {
    let maps = maps();
    let map = maps.iter().find(|m| m.start <= address && address < m.end);
    map.expect("the address is not mapped").permissions.clone()
}

#[test]
fn a_secret_is_locked_guarded_and_kept_out_of_dumps() {
    let _turn = take_turn();
    let secret = key(Policy::Strict).unwrap();
    let address = secret.expose().as_ptr() as usize;
    let maps = maps();
    let map = maps
        .iter()
        .find(|m| m.start <= address && address < m.end)
        .unwrap();

    assert!(map.permissions.starts_with("rw-p"), "{}", map.permissions);
    for flag in ["lo", "dd"] {
        assert!(map.flags.iter().any(|f| f == flag), "{flag} is missing");
    }
    // The pages on both sides of the value are closed.
    for beside in [map.start - 1, map.end] {
        assert_eq!(permissions(beside), "---p");
    }
    assert_eq!(address, map.start);
}

#[test]
fn guards_open_and_close_the_pages() {
    let _turn = take_turn();
    let mut secret = ShroudedArray::<32>::new_with(|b| b.fill(7)).unwrap();
    let guard = secret.expose_guarded().unwrap();
    let address = guard.as_ptr() as usize;
    drop(guard);
    assert_eq!(permissions(address), "---p");

    let guard = secret.expose_guarded().unwrap();
    assert_eq!(permissions(address), "r--p");
    drop(guard);
    let guard = secret.expose_guarded_mut().unwrap();
    assert_eq!(permissions(address), "rw-p");
    drop(guard);
    assert_eq!(permissions(address), "---p");
}

#[test]
fn every_type_is_wiped_before_its_memory_is_given_back() {
    let _turn = take_turn();
    for is_closed in [false, true] {
        macro_rules! check {
            ($secret:expr, $len:expr) => {{
                let secret = $secret.unwrap();
                let guard = secret.expose_guarded().unwrap();
                let first = std::ptr::addr_of!(*guard).cast::<u8>();
                if is_closed {
                    drop(guard);
                } else {
                    std::mem::forget(guard);
                }
                assert!(is_wiped_on_drop(secret, first, $len));
            }};
        }
        check!(ShroudedString::new(needle()), NEEDLE.len());
        check!(ShroudedBytes::new_with(9000, |b| b.fill(7)), 9000);
        check!(key(Policy::BestEffort), 32);
        check!(key(Policy::Strict), 32);
        check!(key(Policy::Disabled), 32);
        check!(Shroud::new([7u64; 4]), 32);
    }
}

#[test]
fn a_secret_that_cannot_be_reopened_is_still_wiped() {
    let _turn = take_turn();
    // More than one page, to check that every one of them is wiped.
    let secret = ShroudedBytes::new_with(9000, |b| b.fill(7)).unwrap();
    let first = secret.expose_guarded().unwrap().as_ptr();
    let before = protection_failures();
    let is_wiped = while_failing(Call::MakeWritable, || is_wiped_on_drop(secret, first, 9000));
    assert!(is_wiped);
    assert_eq!(protection_failures(), before);
}

#[test]
fn heap_memory_that_cannot_be_wiped_is_counted() {
    let _turn = take_turn();
    let secret = Shroud::new(needle()).unwrap();
    drop(secret.expose_guarded().unwrap());
    let before = protection_failures().wipe;
    while_failing(Call::MakeWritable, || drop(secret));
    assert_eq!(protection_failures().wipe, before + 1);
}

/// A thread can fork while another is part of the way through opening or
/// closing a value.
#[test]
fn a_child_can_drop_a_secret_whose_pages_were_changing() {
    let _turn = take_turn();
    let mut secret = Shroud::new([7u8; 32]).unwrap();
    CLEAN_CHILDREN.with(|n| n.set(0));
    FORK_WITH.with(|f| f.set(&secret));
    drop(secret.expose_guarded().unwrap());
    drop(secret.expose_guarded().unwrap());
    FORK_WITH.with(|f| f.set(std::ptr::null()));
    // Closed, opened and closed again.
    assert_eq!(CLEAN_CHILDREN.with(Cell::get), 3);
    assert_eq!(secret.expose_guarded_mut().unwrap()[0], 7);
}

#[test]
fn strict_refuses_a_secret_it_cannot_protect() {
    let _turn = take_turn();
    let before = protection_failures();
    let mapped = MAPPED.with(Cell::get);
    for call in [Call::Lock, Call::ExcludeFromDumps, Call::MakeWritable] {
        let result = while_failing(call, || key(Policy::Strict).err());
        match call {
            Call::Lock => assert!(matches!(result, Some(ShroudError::LockFailed(_)))),
            _ => assert!(matches!(result, Some(ShroudError::ProtectFailed(_)))),
        }
    }
    assert_eq!(MAPPED.with(Cell::get), mapped);
    assert_eq!(protection_failures(), before);
}

#[test]
fn best_effort_goes_on_and_counts_what_is_missing() {
    let _turn = take_turn();
    let mapped = MAPPED.with(Cell::get);
    let check = |call, count: fn(&ProtectionFailures) -> usize| {
        let before = protection_failures();
        let secret = while_failing(call, || key(Policy::BestEffort)).unwrap();
        let after = protection_failures();
        assert_eq!(secret.expose(), &[7; 32]);
        assert_eq!(count(&after), count(&before) + 1, "{call:?}");
        let total = |f: &ProtectionFailures| f.lock + f.guard_pages + f.dump_exclusion;
        assert_eq!(total(&after), total(&before) + 1, "{call:?}");
    };
    check(Call::Lock, |f| f.lock);
    check(Call::ExcludeFromDumps, |f| f.dump_exclusion);
    check(Call::MakeWritable, |f| f.guard_pages);
    assert_eq!(MAPPED.with(Cell::get), mapped);
}

#[test]
fn best_effort_leaves_the_last_map_to_the_process() {
    let _turn = take_turn();
    let before = protection_failures();
    let mapped = MAPPED.with(Cell::get);
    // Opening the pages between two guards fails, as it does at the limit.
    let build = |maps_left| {
        MAPS_LEFT.with(|n| n.set(Some(maps_left)));
        let secret = while_failing(Call::MakeWritable, || key(Policy::BestEffort));
        (secret, MAPS_LEFT.with(Cell::take))
    };

    let (secret, left) = build(1);
    assert!(matches!(secret, Err(ShroudError::AllocationFailed(_))));
    assert_eq!(left, Some(1));
    assert_eq!(MAPPED.with(Cell::get), mapped);
    assert_eq!(protection_failures(), before);

    let (secret, left) = build(2);
    assert_eq!(secret.unwrap().expose(), &[7; 32]);
    assert_eq!(left, Some(1));
}

#[test]
fn a_guard_that_cannot_close_the_pages_is_counted() {
    let _turn = take_turn();
    let mut secret = key(Policy::Strict).unwrap();
    let before = protection_failures().relock;
    while_failing(Call::Close, || drop(secret.expose_guarded().unwrap()));
    assert_eq!(protection_failures().relock, before + 1);
    while_failing(Call::Close, || drop(secret.expose_guarded_mut().unwrap()));
    assert_eq!(protection_failures().relock, before + 2);

    // The next guard closes them.
    let guard = secret.expose_guarded().unwrap();
    let address = guard.as_ptr() as usize;
    drop(guard);
    assert_eq!(permissions(address), "---p");
}

#[test]
fn a_length_close_to_the_maximum_is_an_error() {
    let _turn = take_turn();
    for policy in [Policy::BestEffort, Policy::Strict, Policy::Disabled] {
        for len in [
            usize::MAX,
            usize::MAX - 4095,
            usize::MAX - 8192,
            1 << (usize::BITS - 1),
        ] {
            let result = ShroudBuilder::new()
                .policy(policy)
                .build_bytes_with(len, |_| panic!("there is no memory to fill"));
            assert!(result.is_err());
        }
    }
}

#[test]
fn a_string_is_wiped_whether_or_not_it_can_be_protected() {
    let _turn = take_turn();
    assert!(frees_needle(|| drop(needle())), "the search does not work");

    let strict = || ShroudBuilder::new().policy(Policy::Strict);
    let build = || strict().build_string(needle());
    assert!(!frees_needle(|| assert!(build().is_ok())));
    assert!(!frees_needle(|| {
        assert!(while_failing(Call::Lock, build).is_err());
    }));
    assert!(!frees_needle(|| {
        let value = NEEDLE.to_vec();
        let result = while_failing(Call::Lock, || {
            Shroud::new_with_policy(value, Policy::Strict)
        });
        assert!(result.is_err());
    }));
}

#[cfg(feature = "serde")]
#[test]
fn deserializing_leaves_no_copy_of_an_owned_string() {
    use serde::de::{value, IntoDeserializer};
    let _turn = take_turn();
    let owned = || -> value::StringDeserializer<value::Error> { needle().into_deserializer() };
    assert!(!frees_needle(|| {
        assert!(shrouded::serde::deserialize_string(owned()).is_ok());
        assert!(shrouded::serde::deserialize_bytes(owned()).is_ok());
    }));
}

#[cfg(feature = "sha2")]
#[test]
fn a_hasher_applies_its_policy_to_its_hashes() {
    let _turn = take_turn();
    let mut hasher = shrouded::ShroudedSha256::new_with_policy(Policy::Strict).unwrap();
    while_failing(Call::Lock, || {
        assert!(hasher.finalize_reset().is_err());
        assert!(hasher.finalize_reset_array::<32>().is_err());
    });
}
