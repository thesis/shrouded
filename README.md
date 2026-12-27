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
- **Guard-paged** to catch buffer overflows/underflows. Small secrets share
  pages by default, with guards around the group; see [placement](#placement).
  - _Why?_ See [Heartbleed (2014)](https://www.heartbleed.com/) and
    [Cloudbleed (2017)](https://blog.cloudflare.com/quantifying-the-impact-of-cloudbleed/)
- **Excluded from core dumps** to avoid writes to disk.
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

### Placement

The system limits how much memory a process can lock, and counts it in whole
pages. Secrets of up to half a page therefore share locked pages: a 64 KiB limit
holds 2,048 32-byte keys, rather than 16.

|                                               | Shared (default for small secrets) | `Placement::Dedicated` |
| --------------------------------------------- | ---------------------------------- | ---------------------- |
| Locked memory for a 32-byte key               | 32 bytes                           | one page               |
| Swap and core dump protection                 | yes                                | yes                    |
| Wiped on drop                                 | yes                                | yes                    |
| Guard pages                                   | around a group of pages            | around each secret     |
| Inaccessible between `expose_guarded()` calls | no                                 | yes                    |

In a shared page, a memory bug in `unsafe` code or a C library can reach
further:

- Running past the end of one secret can read or overwrite another.
- `expose_guarded()` does not make the secret inaccessible when its guard drops,
  so a stray read can find it at any time.
- Using a secret after it is freed may not crash. It reads zeros, or a newer
  secret in the same place.

Safe Rust cannot cause any of these. `Placement::Dedicated` protects against the
first two, and makes the third crash unless the address has been reused. Use it
for a few high-value or long-lived secrets, and for those you pass to C:

```rust
use shrouded::{Placement, ShroudBuilder};

let key = ShroudBuilder::new()
    .placement(Placement::Dedicated)
    .build_bytes(&mut key_data)?;
```

`shrouded::locked_bytes()` returns how much memory is locked, and
`shrouded::lock_failures()` how many secrets could not be.

## Threat model

### What this library aims to protect against

- **Swap attacks**: Secrets locked to RAM cannot be swapped to disk
- **Core dump leaks**: Secrets excluded from core dumps on Linux
- **Buffer overflows**: Guard pages cause immediate crash on out-of-bounds
  access. Between small secrets that share a page there is no guard page, unless
  they use `Placement::Dedicated`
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

**Android notes:** Android uses the Linux kernel, so all primitives work. The
main constraint is `RLIMIT_MEMLOCK`, which is typically 64 KB on stock devices.
`mlock` will succeed for small secrets (keys, passwords) but fail once the limit
is reached. The `BestEffort` policy handles this gracefully: it prints a message
in debug builds, and `shrouded::lock_failures()` returns how many allocations
stayed unlocked. Notably on Android, because
[`mlock` prevents paging to swap](https://man7.org/linux/man-pages/man2/mlock.2.html)
and Android's compressed RAM
([zRAM](https://docs.kernel.org/admin-guide/blockdev/zram.html)) is implemented
as a swap device, mlocked pages cannot be compressed.

## Comparison with similar crates

| Feature                           | shrouded    | secrecy            | memsec | secstr        |
| --------------------------------- | ----------- | ------------------ | ------ | ------------- |
| Zeroize on drop                   | yes         | yes                | yes    | yes           |
| `mlock`                           | yes         | no                 | yes    | yes           |
| Guard pages                       | yes         | no                 | yes    | no            |
| `mprotect` (re-lock after access) | yes         | no                 | no     | no            |
| Core dump exclusion               | yes         | no                 | no     | yes           |
| Expose-style API                  | `.expose()` | `.expose_secret()` | —      | `.unsecure()` |
| Policy control                    | yes         | no                 | no     | no            |
| Debug redaction                   | yes         | yes                | no     | no            |
| No implicit `Serialize`           | yes         | yes                | N/A    | N/A           |
| Optional serde                    | deser only  | ser + deser        | no     | ser + deser   |
| Fixed-size array type             | yes         | no                 | yes    | no            |
| Windows support                   | yes         | yes                | no     | yes           |

Migrating from another crate? See the [migration guide](docs/migration.md).

## Performance

`shrouded` prioritizes security over performance. A secret over half a page, or
with `Placement::Dedicated`, gets its own mapping: several system calls and at
least 3 pages of address space. Smaller secrets share pages and seldom need a
system call.

This also affects `mlock` budgets. The kernel limits locked memory per process
([`RLIMIT_MEMLOCK`](https://www.rdocumentation.org/packages/RAppArmor/versions/0.8.3/topics/rlimit_memlock),
often 64–256KB by default), in whole pages. Guard pages are not locked, so they
only count against the limit in a process that has called
`mlockall(MCL_FUTURE)`. On a dedicated secret, `expose_guarded()` adds two
`mprotect` syscalls per access; `expose()` avoids this at the cost of keeping
memory readable between accesses.

After `fork` without `exec`, a child has its parent's secrets but not the locks.
New secrets in the child are locked afresh. As with any lock, a child forked
from a multithreaded process must not create or drop secrets before `exec`.

## Usage notes

Some behaviors may be surprising if you're used to standard Rust types:

1. **No `Clone` trait**: Use `try_clone()` explicitly to copy protected values.
   This returns `Result` because each clone allocates new protected memory (with
   mlock).

2. **No `Serialize` trait**: Only `Deserialize` is implemented. To serialize,
   explicitly call `.expose()` and serialize the inner value. This prevents
   accidental serialization of secrets.

3. **`expose()` vs `expose_guarded()` - why one is fallible**:
   - `expose()` is **infallible** because it returns a direct reference without
     changing memory permissions. Memory is allocated with read/write access by
     default.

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
   when you want memory inaccessible except during brief access windows. That
   needs `Placement::Dedicated`: a secret in a shared page stays readable.
   Guards on one value can overlap: the memory is re-locked when the last one
   drops. Calling `expose()` on a value stops guards from re-locking it until
   the next `&mut` access, because that reference may still be in use.

4. **Constant-time comparison**: `PartialEq` uses constant-time comparison to
   prevent timing attacks. Comparing two `ShroudedString` values is safe.

5. **`try_clone()` allocates new protected memory**: A clone has the same
   placement and policy as the original.

6. **Source data is zeroized**: When creating a `ShroudedString` from a
   `String`, the original `String` is zeroized. The data now lives only in
   protected memory.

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

The pre-commit hook runs `cargo fmt` and `prettier` on Markdown files. You'll
need [Node.js](https://nodejs.org) available for the latter.
