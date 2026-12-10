// Package memcall provides a cross-platform wrapper over some common
// memory-related system calls.
//
// To keep sensitive data out of core dumps, callers should both Lock each
// buffer and call DisableCoreDumps. Per-mapping dump exclusion is not available
// on every platform (notably macOS, NetBSD, Solaris, AIX, and Windows), so Lock
// alone is not sufficient everywhere. On Windows, DisableCoreDumps excludes the
// process from Windows Error Reporting but cannot prevent policy-configured
// full-memory crash dumps. See the README for the per-platform details.
//
// Only memory from Alloc: Lock, Unlock, and Protect operate on whole memory
// pages, and the kernel rounds the start address down and the end up to page
// boundaries. On memory that shares its pages with anything else, Unlock could
// silently make a neighboring locked secret swappable (mlock is not
// reference-counted), and Protect could strip protection from, or fault the
// runtime on, neighboring objects. memcall therefore keeps a record of every
// live buffer Alloc has returned and refuses the rest with ErrNotAllocated: a
// Go heap slice, memory mapped some other way, or a buffer that was already
// freed. Lock, Unlock, and Protect take any range inside a live Alloc buffer
// that starts on a page boundary. Free takes only the whole buffer, once.
//
// The record cannot tell a stale slice from a live one when a freed buffer's
// address and length have since been handed out again by Alloc. Do not keep a
// slice after freeing it.
//
// Platform differences: the same sequence of calls does not behave the same
// everywhere, so write to the strictest platform.
//
//   - Lock on a buffer set to NoAccess fails on Linux (ENOMEM) and on Windows,
//     and succeeds on macOS. Lock a buffer before protecting it.
//   - Lock needs root on AIX and, by its manual, on DragonFly, and the
//     PRIV_PROC_LOCK_MEMORY privilege on Solaris. Elsewhere an unprivileged
//     process may lock up to a limit: RLIMIT_MEMLOCK on the Unix platforms, a
//     small working-set quota on Windows.
//   - DisableCoreDumps stops the per-process core file. It does not stop a
//     Linux core_pattern that pipes dumps to a program, an illumos global core
//     file, or a Windows crash dump configured by system policy.
//   - DisableTracing is opt-in and goes further where the platform allows: on
//     Linux and FreeBSD it stops every core dump, piped ones included, and
//     debugger attachment by an unprivileged process; on macOS it refuses
//     debugger attachment. Elsewhere it returns ErrUnsupported.
//
// Lock state: memcall records which pages of each buffer Lock has locked.
// Unlock returns ErrNotLocked, and unlocks nothing, unless every page it is
// given is on that record. This is the same on every platform. Locks are not
// counted, so one Unlock undoes any number of Lock calls on the same pages.
//
// Empty input is refused: Lock, Unlock, Protect, and Free return ErrEmptyBuffer
// for a nil or zero-length buffer, and Alloc returns ErrInvalidSize for a size
// that is not positive. None of them reaches the kernel.
//
// Errors: a failure reported by the operating system wraps the underlying
// errno, so callers can branch on the cause with errors.Is (for example
// errors.Is(err, unix.ENOMEM)) instead of matching message text.
package memcall

import (
	"errors"
	"os"
	"runtime"
	"unsafe"
)

// MemoryProtectionFlag specifies some particular memory protection flag.
type MemoryProtectionFlag struct {
	// NOACCESS  := 1 (0001)
	// READ      := 2 (0010)
	// WRITE     := 4 (0100) // unused
	// READWRITE := 6 (0110)

	flag byte
}

// NoAccess specifies that the memory should be marked unreadable and immutable.
func NoAccess() MemoryProtectionFlag {
	return MemoryProtectionFlag{flag: 1}
}

// ReadOnly specifies that the memory should be marked read-only (immutable).
func ReadOnly() MemoryProtectionFlag {
	return MemoryProtectionFlag{flag: 2}
}

// ReadWrite specifies that the memory should be made readable and writable.
func ReadWrite() MemoryProtectionFlag {
	return MemoryProtectionFlag{flag: 6}
}

// ErrInvalidFlag indicates that a given memory protection flag is undefined.
const ErrInvalidFlag = "<memcall> memory protection flag is undefined"

// ErrUnaligned indicates that a buffer passed to Lock, Unlock, or Protect does
// not start on a page boundary. These calls act at page granularity, so a
// non-page-aligned buffer would reach unrelated data sharing its first page;
// memcall rejects it rather than corrupt a bystander mapping.
const ErrUnaligned = "<memcall> buffer is not page-aligned; pass a buffer returned by Alloc"

// ErrEmptyBuffer indicates that a nil or zero-length buffer was passed to Lock,
// Unlock, Protect, or Free. There is no memory to act on, so memcall refuses
// the call before any syscall instead of reporting a success that covers
// nothing.
const ErrEmptyBuffer = "<memcall> buffer is empty; pass a buffer returned by Alloc"

// ErrInvalidSize indicates that Alloc was asked for zero or a negative number
// of bytes.
const ErrInvalidSize = "<memcall> allocation size must be positive"

// ErrNotAllocated indicates that a buffer passed to Lock, Unlock, Protect, or
// Free is not memory that Alloc handed out and that is still live. Lock,
// Unlock, and Protect accept any page-aligned range inside a live Alloc buffer.
// Free accepts only the whole buffer, exactly as Alloc returned it, and only
// once.
const ErrNotAllocated = "<memcall> buffer is not a live buffer from Alloc"

// ErrNotLocked indicates that Unlock was given a range with at least one page
// that Lock has not locked, or that has been unlocked since. Nothing is
// unlocked in that case.
const ErrNotLocked = "<memcall> buffer is not locked; Unlock only what Lock has locked"

// ErrUnsupported indicates that a call has no implementation on this platform.
// Only DisableTracing returns it.
const ErrUnsupported = "<memcall> not supported on this platform"

// wipe zeroes a byte slice. Declared as a variable so the compiler cannot
// inline the call or prove the stores are dead, preventing the zeroing
// loop from being optimized away.
var wipe = func(buf []byte) {
	for i := range buf {
		buf[i] = 0
	}
	// Keep the buffer alive past the zeroing loop so a future compiler cannot
	// prove the stores dead and eliminate them.
	runtime.KeepAlive(buf)
}

// Placeholder variable for when we need a valid pointer to zero bytes.
var _zero uintptr

// Auxiliary functions.
func _getStartPtr(b []byte) unsafe.Pointer {
	if len(b) > 0 {
		return unsafe.Pointer(&b[0]) // #nosec G103 -- pointer passed to OS memory syscalls
	}
	return unsafe.Pointer(&_zero) // #nosec G103 -- valid pointer to zero-length region for syscalls
}

// _checkBuffer is the gate in front of Lock, Unlock, and Protect. It returns
// ErrEmptyBuffer for an empty b, ErrUnaligned unless b begins on a page
// boundary, and ErrNotAllocated unless all of b lies inside one live buffer
// from Alloc.
//
// These calls act at page granularity. A buffer that starts mid-page would let
// the call reach whatever shares its first page, and memory that Alloc did not
// hand out may share its pages with anything. Inside an Alloc buffer the
// rounding is harmless: every Alloc buffer has its pages to itself. An empty
// buffer is refused rather than passed on: the syscall wrappers substitute the
// address of a package variable for it, and some kernels round that address
// out to the whole page it sits in.
func _checkBuffer(b []byte) error {
	if len(b) == 0 {
		return errors.New(ErrEmptyBuffer)
	}
	start, size := span(b)
	if start%uintptr(os.Getpagesize()) != 0 {
		return errors.New(ErrUnaligned)
	}
	if !contains(start, size) {
		return errors.New(ErrNotAllocated)
	}
	return nil
}
