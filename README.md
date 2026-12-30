# shrouded

[![crates.io](https://img.shields.io/crates/v/shrouded)](https://crates.io/crates/shrouded)
[![docs.rs](https://img.shields.io/docsrs/shrouded)](https://docs.rs/shrouded)
[![CI](https://img.shields.io/github/actions/workflow/status/thesis/shrouded/ci.yml?branch=main&label=CI)](https://github.com/thesis/shrouded/actions/workflows/ci.yml)
[![MSRV](https://img.shields.io/badge/MSRV-1.77-blue)](https://github.com/thesis/shrouded)

> It is my eternal curse, that each thing I learn sloughs off me.

— Adrian Tchaikovsky,
[Shroud](<https://en.wikipedia.org/wiki/Shroud_(Tchaikovsky_novel)>)

Secure memory management for the paranoid. Built with `mlock`, guard pages,
automatic zeroization, and a healthy dose of humility.

## Overview

Types and utilities for storing secrets in protected memory that is:

- **Locked to RAM** (`mlock`/`VirtualLock`) to prevent swapping to disk.
  - _Why?_ See the
    [KeePass password dump (2023)](https://github.com/vdohney/keepass-password-dumper).
- **Guard-paged** to stop overflows that run off the end of a secret's pages.
  - _Why?_ See [Heartbleed (2014)](https://www.heartbleed.com/) and
    [Cloudbleed (2017)](https://blog.cloudflare.com/quantifying-the-impact-of-cloudbleed/)
- **Excluded from core dumps** on Linux and Android, to avoid writes to disk.
  - _Why?_ See
    [Storm-0558 (2023)](https://msrc.microsoft.com/blog/2023/09/results-of-major-technical-investigations-for-storm-0558-key-acquisition/)
    and [Bitcoin Core (2019)](https://github.com/bitcoin/bitcoin/pull/15600).
- **Automatically zeroized** on drop using volatile writes and never logged.
  - _Why?_ See
    [Facebook (2019)](https://krebsonsecurity.com/2019/03/facebook-stored-hundreds-of-millions-of-user-passwords-in-plain-text-for-years/),
    [Github (2018)](https://www.bleepingcomputer.com/news/security/github-accidentally-recorded-some-plaintext-passwords-in-its-internal-logs/),
    and
    [cold-boot attacks](https://www.usenix.org/legacy/event/sec08/tech/full_papers/halderman/halderman.pdf).

## Design goals

1. **`secrecy`-style ergonomics**: Simple `.expose()` API to access protected
   data
2. **`memsec`-level protection**: Platform-specific memory protection with
   graceful degradation
3. **Defense in depth**: Multiple layers of protection (mlock + guard pages +
   zeroization)
4. **Explicit operations**: No automatic `Clone`, `Display`, or `Serialize`.
   `Debug` prints `[REDACTED]`.
5. **Configurable policy**: Choose strict, best-effort, or disabled memory
   protection per allocation

## Types

| Type                | Description                                                      |
| ------------------- | ---------------------------------------------------------------- |
| `ShroudedBytes`     | Dynamic-size protected byte buffer                               |
| `ShroudedString`    | UTF-8 string with protected storage                              |
| `ShroudedArray<N>`  | Fixed-size protected array                                       |
| `Shroud<T>`         | Generic protected box for any `Zeroize` type                     |
| `ShroudedHasher<D>` | Hasher with protected internal state (requires `digest` feature) |

## Usage

```rust
use shrouded::{ShroudedString, ShroudedBytes, ShroudedArray, Expose};

// Strings - original is consumed and zeroized
let password = String::from("hunter2");
let secret = ShroudedString::new(password).unwrap();
assert_eq!(secret.expose(), "hunter2");

// Bytes - source slice is zeroized
let mut key_data = vec![0x42u8; 32];
let key = ShroudedBytes::from_slice(&mut key_data).unwrap();
assert!(key_data.iter().all(|&b| b == 0)); // Source zeroized

// Fixed arrays - initialized in protected memory
let nonce: ShroudedArray<12> = ShroudedArray::new_with(|buf| {
    // Initialize directly in protected memory
    getrandom::getrandom(buf).unwrap();
}).unwrap();
```

## Threat model

### What this library aims to protect against

- **Swap attacks**: Secrets locked to RAM cannot be swapped to disk
- **Core dump leaks**: Secrets excluded from core dumps on Linux and Android
- **Buffer overflows**: Guard pages crash the process when an access runs past
  the first or last page of a secret. A secret starts at the beginning of a
  page, so an overrun that stays within its last page goes unnoticed
- **Memory remnants**: Volatile zeroization prevents optimizer from eliding
  cleanup
- **Accidental logging**: Debug output shows `[REDACTED]`
- **Accidental serialization**: No `Serialize` impl (only `Deserialize`)

### What this library does NOT protect against

- **Root access**: A privileged attacker can read process memory directly
- **Memory snapshots**: VM snapshots or hibernation may capture secrets
- **Side channels**: Timing attacks, speculative execution, etc.
- **Heap remnants**: For heap types like `Vec`, consider using `ShroudedBytes`
  directly
- **Stack remnants**: A value passed to `Shroud::new` or
  `ShroudedArray::from_array` crosses the stack, and so does what
  `Shroud::new_with` returns. `ShroudedArray::new_with` and
  `ShroudedBytes::new_with` write straight into protected memory
- **Forked children**: After `fork`, the child has its own copy of every secret,
  and that copy is not locked into RAM. Wiping the secret in the parent does not
  wipe it. Do not use a secret in the child if another thread may have held a
  guard on it during the fork: that can hang. Dropping it is safe

## Features

| Feature       | Default | Description                                                                     |
| ------------- | ------- | ------------------------------------------------------------------------------- |
| `mlock`       | ✓       | Enable memory locking                                                           |
| `guard-pages` | ✓       | Enable guard pages                                                              |
| `serde`       | ✗       | Enable deserialize support (never serialize)                                    |
| `digest`      | ✗       | Enable `ShroudedHasher<D>` for custom digest algorithms                         |
| `sha1`        | ✗       | Enable `ShroudedSha1` (includes `digest`)                                       |
| `sha2`        | ✗       | Enable `ShroudedSha256`, `ShroudedSha384`, `ShroudedSha512` (includes `digest`) |

## Platform support

| Platform   | Zero on drop | mlock | Guard pages | Core dump exclusion                                                         | Notes                               |
| ---------- | ------------ | ----- | ----------- | --------------------------------------------------------------------------- | ----------------------------------- |
| Linux      | ✓            | ✓     | ✓           | ✓ ([`MADV_DONTDUMP`](https://man7.org/linux/man-pages/man2/madvise.2.html)) |                                     |
| Android    | ✓            | ✓\*   | ✓           | ✓ (`MADV_DONTDUMP`)                                                         | \*`RLIMIT_MEMLOCK` ≈ 64 KB on stock |
| macOS      | ✓            | ✓     | ✓           | ✗                                                                           |                                     |
| Windows    | ✓            | ✓     | ✓           | ✗                                                                           |                                     |
| WASM/Other | ✓            | ✗     | ✗           | ✗                                                                           |                                     |

`Policy::Strict` returns an error where the platform has no `mlock` or guard
pages, or where the `mlock` or `guard-pages` feature is off. It accepts the lack
of core dump exclusion on macOS and Windows.

**Windows notes:** Windows cannot lock pages that are inaccessible, and does not
document whether pages keep a lock they already have. `shrouded` locks a secret
again each time a guard opens it, but a secret may be unlocked between guards.

**Android notes:** Android uses the Linux kernel, so all primitives work. The
main constraint is `RLIMIT_MEMLOCK`, which is typically 64 KB on stock devices.
`mlock` will succeed for small secrets (keys, passwords) but fail once the limit
is reached. The `BestEffort` policy handles this gracefully: it prints a message
in debug builds, and `shrouded::protection_failures()` returns how many secrets
went without each protection. Notably on Android, because
[`mlock` prevents paging to swap](https://man7.org/linux/man-pages/man2/mlock.2.html)
and Android's compressed RAM
([zRAM](https://docs.kernel.org/admin-guide/blockdev/zram.html)) is implemented
as a swap device, mlocked pages cannot be compressed.

## Comparison with similar crates

| Feature                           | shrouded    | secrecy            | memsec | secstr        |
| --------------------------------- | ----------- | ------------------ | ------ | ------------- |
| Zeroize on drop                   | yes         | yes                | manual | yes           |
| `mlock`                           | yes         | no                 | yes    | Unix only     |
| Guard pages                       | yes         | no                 | yes    | no            |
| `mprotect` (re-lock after access) | yes         | no                 | manual | no            |
| Core dump exclusion               | Linux       | no                 | Linux  | Linux         |
| Expose-style API                  | `.expose()` | `.expose_secret()` | —      | `.unsecure()` |
| Policy control                    | yes         | no                 | no     | no            |
| Debug redaction                   | yes         | yes                | N/A    | yes           |
| No implicit `Serialize`           | yes         | yes                | N/A    | N/A           |
| Optional serde                    | deser only  | ser + deser        | no     | ser + deser   |
| Fixed-size array type             | yes         | no                 | no     | no            |
| Windows support                   | yes         | yes                | yes    | no `mlock`    |

Migrating from another crate? See the [migration guide](docs/migration.md).

## Performance

`shrouded` prioritizes security over performance. Each allocation uses `mmap`
(not `malloc`) to obtain page-aligned memory for guard pages, making allocation
significantly slower than a normal heap allocation. With guard pages enabled, a
single-byte secret occupies at least 3 memory pages (~12KB on most systems).

This also affects `mlock` budgets. The kernel limits locked memory per process
([`RLIMIT_MEMLOCK`](https://man7.org/linux/man-pages/man2/getrlimit.2.html)),
and each secret locks at least one whole page. With 4 KiB pages, that allows:

| Limit                                          | Secrets |
| ---------------------------------------------- | ------- |
| 64 KiB (Linux 5.15 and older, stock Android)   | 16      |
| 8 MiB (Linux 5.16 and newer, systemd services) | 2,048   |

Some distributions raise the limit. Guard pages are not locked, so they only
count against it in a process that has called `mlockall(MCL_FUTURE)`. There,
each secret takes three pages.

Linux also limits how many memory maps a process has (`vm.max_map_count`, 65,530
by default). Each secret takes about two, so that runs out at about 32,000
secrets. Past the lock limit, `BestEffort` goes on with less protection, and
`shrouded::protection_failures()` counts what is missing. Creating a secret
returns an error when there are no memory maps left, or no memory. **Handle that
error.** Turning it into an empty value with `.ok()` can lose the secret for
good.

`expose_guarded()` adds two `mprotect` syscalls per access; `expose()` avoids
this at the cost of keeping memory readable between accesses.

We believe these costs are worthwhile in the typical case, handling a handful of
API keys or passwords. If you're handling many secrets concurrently, though, or
create them in a hot loop, the performance cost is real.

## Usage notes

Some behaviors may be surprising if you're used to standard Rust types:

1. **No `Clone` trait**: Use `try_clone()` explicitly to copy protected values.
   This returns `Result` because each clone allocates new protected memory (with
   mlock).

2. **No `Serialize` trait**: Only `Deserialize` is implemented. To serialize,
   explicitly call `.expose()` and serialize the inner value. This prevents
   accidental serialization of secrets.

3. **`expose()` vs `expose_guarded()` - why one is fallible**:
   - `expose()` returns a direct reference without changing memory permissions.
     Memory is allocated with read/write access by default. Once a guard has
     dropped, the memory is inaccessible and `expose()` **panics**, so use one
     style of access per value.

   - `expose_guarded()` **returns `Result`** because it must call
     [`mprotect()`](https://man7.org/linux/man-pages/man2/mprotect.2.html) to
     change permissions from `PROT_NONE` to readable, then back to `PROT_NONE`
     when the guard is dropped. System calls can fail.

   ```rust
   // Quick access (memory stays accessible)
   let value = password.expose();

   // Guarded access (memory locked except during access)
   let guard = password.expose_guarded()?;
   do_something(guard.as_bytes());
   // Memory automatically re-locked when guard is dropped
   ```

   Use `expose()` for convenience; use `expose_guarded()` for maximum security
   when you want memory inaccessible except during brief access windows. Guards
   on one value can overlap: the memory is re-locked when the last one drops.
   Calling `expose()` on a value stops guards from re-locking it until the next
   `&mut` access, because that reference may still be in use.

4. **Constant-time comparison**: `PartialEq` on `ShroudedString`,
   `ShroudedBytes` and `ShroudedArray` takes the same time wherever the contents
   differ. It returns early if the lengths differ. `Shroud<T>` uses `T`'s own
   `PartialEq`, which is usually not constant-time.

5. **`try_clone()` allocates new protected memory**: Each clone gets its own
   mlock'd region with guard pages. This is intentional for security but has
   performance implications.

6. **Source data is zeroized**: When creating a `ShroudedString` from a
   `String`, the original `String` is zeroized. The data now lives only in
   protected memory. `ShroudedString::from_str` and `Deserialize` cannot wipe
   what they copy from.

## License

Licensed under either [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at
your option.

## Contributing

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

### Pre-commit hooks

Consider installing the commit hooks before your first commit:

```sh
git config core.hooksPath .githooks
```

The pre-commit hook formats the Rust and Markdown files in the commit. If that
changes any, it stops so that you can commit again. The Markdown part needs
[Node.js](https://nodejs.org).
