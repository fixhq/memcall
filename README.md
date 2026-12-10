# memcall

[![CI](https://github.com/fixhq/memcall/actions/workflows/ci.yml/badge.svg)](https://github.com/fixhq/memcall/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/fixhq/memcall.svg)](https://pkg.go.dev/github.com/fixhq/memcall)

memcall is a small Go package for holding secrets in memory. It wraps the
system calls that allocate memory outside the Go heap, keep it out of swap,
change its protection, and wipe and release it, behind the same six functions
on every supported platform.

It is a fork of [awnumar/memcall](https://github.com/awnumar/memcall), made
stricter: see [Differences from upstream](#differences-from-upstream). Most
programs should use [memguard](https://github.com/fixhq/memguard), which builds
guard pages, canaries and encrypted enclaves on top of this package. Use
memcall directly when you need the raw calls.

```sh
go get github.com/fixhq/memcall
```

## Usage

```go
// Stop the kernel writing a core file for this process.
if err := memcall.DisableCoreDumps(); err != nil {
	return err
}

// Only memory from Alloc is accepted by the other calls.
secret, err := memcall.Alloc(os.Getpagesize())
if err != nil {
	return err
}

// Keep the buffer out of swap, then fill it.
if err := memcall.Lock(secret); err != nil {
	return err
}
copy(secret, key)

// Make it read-only. A write to it now stops the program.
if err := memcall.Protect(secret, memcall.ReadOnly()); err != nil {
	return err
}

// Free wipes the buffer, unlocks it, and returns the memory.
return memcall.Free(secret)
```

The same sequence is a runnable example in `example_test.go`.

| Function             | What it does                                             |
| -------------------- | -------------------------------------------------------- |
| `Alloc(n)`           | Maps `n` bytes of zeroed memory outside the Go heap.     |
| `Lock(b)`            | Keeps `b` out of swap.                                   |
| `Unlock(b)`          | Lets `b` be swapped again.                               |
| `Protect(b, flag)`   | Sets `b` to `ReadWrite()`, `ReadOnly()` or `NoAccess()`. |
| `Free(b)`            | Wipes `b`, unlocks it, and unmaps it.                    |
| `DisableCoreDumps()` | Stops per-process core files for the whole process.      |
| `DisableTracing()`   | Opt-in. Stops debugger attachment; see below.            |

## Rules

memcall enforces these. Breaking one returns an error and changes nothing.

- **Only memory from `Alloc`.** `Lock`, `Unlock` and `Protect` take a buffer
  from `Alloc`, or a range inside one that starts on a page boundary. A Go
  slice, memory mapped some other way, or a freed buffer is refused with
  `ErrNotAllocated`. A range that starts mid-page is refused with
  `ErrUnaligned`.
- **Never empty.** A nil or zero-length buffer is refused with
  `ErrEmptyBuffer`, and `Alloc` of a size that is not positive with
  `ErrInvalidSize`.
- **Unlock only what is locked.** `Unlock` returns `ErrNotLocked` unless every
  page it is given was locked by `Lock` and not unlocked since. Locks are not
  counted: one `Unlock` undoes any number of `Lock` calls on the same pages.
- **Free the whole buffer, once.** `Free` takes exactly what `Alloc` returned.
  A part of a buffer, or a second `Free`, is refused with `ErrNotAllocated`.

Two rules memcall cannot enforce:

- **Lock before you protect.** Linux and Windows refuse to lock a buffer that
  is set to `NoAccess`.
- **Do not keep a slice after freeing it.** If `Alloc` later hands out the same
  address and length, memcall cannot tell the stale slice from the live one.

These calls act on whole pages. A range that ends mid-page also covers the rest
of that page, which always belongs to the same buffer.

## Errors

- The `Err…` names are string constants. Compare them with `err.Error()`.
- A failure reported by the operating system wraps the system error, so
  `errors.Is(err, unix.ENOMEM)` and the like work. Test the cause that way, not
  by matching the message.
- A failed `Lock` says what the error means on that platform when that is
  documented, for example that the process needs `CAP_IPC_LOCK` on Linux.
- Messages do not contain the buffer's address. Building with the
  `memcall_debug` tag puts the address back in, for debugging. Do not ship a
  build with that tag: addresses of secret buffers would reach your logs.

## Platforms

| Platform         | Kept out of swap by                     | Kept out of core dumps, per buffer     | A forked child sees                             | Tested                          |
| ---------------- | --------------------------------------- | -------------------------------------- | ----------------------------------------------- | ------------------------------- |
| Linux, Android   | `mlock`                                 | yes, from `Alloc` on (`MADV_DONTDUMP`) | zeros (`MADV_WIPEONFORK`, kernel 4.14 or later) | CI; kernels 7.0 and 5.4 by hand |
| macOS, iOS       | `mlock`, retried on a transient failure | no                                     | a copy                                          | CI                              |
| FreeBSD          | `mlock`                                 | yes, from `Alloc` on (`MAP_NOCORE`)    | a copy                                          | FreeBSD 15.1 by hand            |
| DragonFly        | `mlock`                                 | yes, from `Alloc` on (`MAP_NOCORE`)    | a copy                                          | compiled only                   |
| OpenBSD          | `mlock`                                 | yes, from `Alloc` on (`MAP_CONCEAL`)   | a copy                                          | compiled only                   |
| NetBSD           | `mlock`                                 | no                                     | a copy                                          | compiled only                   |
| Solaris, illumos | `mlock`                                 | no                                     | a copy                                          | compiled only                   |
| AIX              | `mlock`                                 | no                                     | a copy                                          | compiled only                   |
| Windows          | `VirtualLock`                           | no                                     | not applicable                                  | CI                              |

"Compiled only" means CI builds and vets the code for that platform and nothing
has ever executed it. For those rows the table says what the code asks the
kernel for, not what has been observed. Android and iOS build the Linux and
macOS code and are compiled only as well. Any other target fails to build, with
`memcall_does_not_support_this_operating_system` in the compiler's message.

Where the per-buffer column says no, `DisableCoreDumps` is the only thing
between a buffer and a core file.

### Privileges and limits

- **Linux:** an unprivileged process may lock up to `RLIMIT_MEMLOCK`. With that
  limit at zero, `Lock` fails unless the process has `CAP_IPC_LOCK`.
- **FreeBSD:** the limit applies to root as well. With the
  `security.bsd.unprivileged_mlock` sysctl at 0, only root may lock.
- **AIX and, by its manual, DragonFly:** only root may lock.
- **Solaris, illumos:** locking needs the `PRIV_PROC_LOCK_MEMORY` privilege.
- **Windows:** a process may lock only a small number of pages unless it
  raises its working-set size with `SetProcessWorkingSetSize`.

### What DisableCoreDumps does not cover

- **Linux:** a `core_pattern` that pipes dumps to a program, which is how
  systemd-coredump and apport are set up, ignores the limit this call sets.
  Buffers from `Alloc` stay out of such a dump. A secret copied anywhere else
  does not. `DisableTracing` closes this.
- **illumos:** a global core file enabled with `coreadm` is not documented as
  covered.
- **Windows:** the call excludes the program from Windows Error Reporting. It
  does not stop crash dumps configured by system policy. It also has two
  effects beyond the process: every program of the current user with the same
  file name is excluded, and the registry entry it writes stays after exit.

On Unix the call lowers the hard limit, so an unprivileged process cannot undo
it, and child processes inherit it.

### DisableTracing

`DisableTracing` is a separate, opt-in call for a process that holds secrets
outside `Alloc` buffers, or that does not trust other processes of the same
user. Nothing in memcall or memguard calls it, because it also stops a
developer attaching a debugger.

| Platform         | What it does                                                                                                                                                                                                  | Checked                                                                                                                                                                                  |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Linux, Android   | Marks the process not dumpable. No core dump is produced at all, including one piped to systemd-coredump or apport. An unprivileged process cannot attach with ptrace, and `/proc/<pid>/mem` belongs to root. | On kernels 7.0 and 5.4 the kernel reports the setting and the file's new owner. On 7.0, a crash reached a piped handler with `DisableCoreDumps` alone and did not with `DisableTracing`. |
| FreeBSD (64-bit) | Disables tracing of the process: ptrace, ktrace and core dumps.                                                                                                                                               | On FreeBSD 15.1 the kernel reports tracing as disabled.                                                                                                                                  |
| macOS, iOS       | Asks the kernel to refuse debugger attachment. It cannot be undone, and it ends a process that is already being debugged.                                                                                     | Only that the kernel accepts the request.                                                                                                                                                |
| Everything else  | Returns `ErrUnsupported`.                                                                                                                                                                                     |                                                                                                                                                                                          |

On Linux and FreeBSD the setting is reset when the process executes a new
program.

## Differences from upstream

Code written for awnumar/memcall may see these changes in behavior:

- An empty buffer is an error. Upstream passed it to the kernel.
- Memory that did not come from `Alloc` is an error.
- `Unlock` of a buffer that is not locked is an error.
- A second `Free`, or `Free` of part of a buffer, is an error.
- System errors are wrapped, and error messages no longer contain addresses.

And these additions:

- Linux gives a forked child zeros in place of a buffer.
- macOS retries `Lock` when the kernel reports a transient failure.
- Windows registers a Windows Error Reporting exclusion in `DisableCoreDumps`.
- `DisableTracing`, an opt-in call that stops debugger attachment and, on
  Linux and FreeBSD, every core dump.
- Unsupported targets fail to build.

## License

Apache License 2.0. See [LICENSE](LICENSE).
