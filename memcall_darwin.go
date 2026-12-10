//go:build darwin

package memcall

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

// mlock and lockSleep are variables so the ENOMEM retry in Lock is testable
// without real memory pressure or real sleeps.
var (
	mlock     = unix.Mlock
	lockSleep = time.Sleep
)

// lockAttempts bounds the ENOMEM retry in Lock. mlock faults the pages in as it
// wires them, so each retry brings back a page the system reclaimed between
// Alloc's wipe and the wire. The backoff doubles from lockFirstDelay, so the
// worst case adds about 31ms (1+2+4+8+16) before Lock gives up.
const (
	lockAttempts   = 6
	lockFirstDelay = time.Millisecond
)

// Lock is a wrapper for mlock(2).
//
// macOS cannot exclude a single mapping from core dumps, so Lock keeps b out of
// swap only; call DisableCoreDumps as well.
//
// b must be page-aligned and occupy its own dedicated pages — pass only buffers
// returned by Alloc. These calls act at page granularity, so a sub-slice or a
// heap-backed slice can disturb unrelated data sharing the same pages; see the
// package documentation.
//
// XNU's mlock maps KERN_RESOURCE_SHORTAGE (a wire limit: RLIMIT_MEMLOCK,
// vm.user_wire_limit, vm.global_user_wire_limit) to EAGAIN and every other
// failure to ENOMEM, including a page-in that was interrupted or failed under
// memory pressure. The latter is transient, and memguard purges its session on
// the first Lock error, so ENOMEM is retried up to lockAttempts times with a
// doubling backoff. EAGAIN and every other error fail on the first attempt.
//
// The returned error wraps the errno and reports the number of attempts. Its
// text says "wire limit reached" only for EAGAIN; test the cause with
// errors.Is rather than by matching the text.
//
// Lock never reads or writes b, on the first attempt or between retries: mlock
// faults the pages in itself as it wires them. Lock is therefore safe on a
// buffer that already holds data and on one set to ReadOnly or NoAccess.
func Lock(b []byte) error {
	if err := _checkBuffer(b); err != nil {
		return err
	}

	var err error
	attempt := 0
	delay := lockFirstDelay
	for attempt < lockAttempts {
		attempt++
		if err = mlock(b); err == nil {
			return nil
		}
		if !errors.Is(err, unix.ENOMEM) || attempt == lockAttempts {
			break
		}
		lockSleep(delay)
		delay *= 2
	}

	return fmt.Errorf("<memcall> could not acquire lock on %s%s [Err: %w, attempts: %d]", _addr(b), lockHint(err), err, attempt)
}

// lockHint returns text naming the cause of a failed lock, for the errors
// whose meaning mlock(2) on XNU documents, and "" for every other error.
// ENOMEM is every other failure there, so it gets no hint. The hint is for a
// person reading the message; code should test the wrapped error with
// errors.Is.
func lockHint(err error) string {
	if errors.Is(err, unix.EAGAIN) {
		return ", wire limit reached"
	}
	return ""
}

// Unlock is a wrapper for munlock(2).
//
// b must be page-aligned and occupy its own dedicated pages — pass only buffers
// returned by Alloc. Unlock acts at page granularity, so unlocking a buffer that
// shares a page with another locked secret can silently make that secret
// swappable; see the package documentation.
func Unlock(b []byte) error {
	if err := _checkBuffer(b); err != nil {
		return err
	}

	if err := unix.Munlock(b); err != nil {
		return fmt.Errorf("<memcall> could not free lock on %s [Err: %w]", _addr(b), err)
	}

	return nil
}

// Alloc allocates a byte slice of length n and returns it. n must be positive;
// any other size is refused with ErrInvalidSize before the kernel is asked.
func Alloc(n int) ([]byte, error) {
	if n <= 0 {
		return nil, errors.New(ErrInvalidSize)
	}

	// Allocate the memory.
	b, err := unix.Mmap(-1, 0, n, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		return nil, fmt.Errorf("<memcall> could not allocate [Err: %w]", err)
	}

	// Wipe it just in case there is some remnant data.
	wipe(b)

	// Return the allocated memory.
	return b, nil
}

// Free deallocates the byte slice specified. An empty buffer is refused with
// ErrEmptyBuffer before anything is wiped, unlocked, or unmapped.
func Free(b []byte) error {
	if len(b) == 0 {
		return errors.New(ErrEmptyBuffer)
	}

	// Best-effort restore to read/write so the wipe below can proceed. If this
	// fails we still wipe, unlock, and unmap rather than leave the secret sitting
	// in mapped memory: a restore failure on an Alloc-returned buffer indicates
	// caller misuse, where the pages are normally still writable. The failure is
	// surfaced once the cleanup has run.
	protectErr := Protect(b, ReadWrite())

	// Wipe the memory region while it is still locked, closing the window in
	// which a secret could be paged out to swap between the unlock and the wipe.
	wipe(b)

	// Unlock the memory to release mlock accounting. Ignore the error: the
	// buffer may never have been locked, and munmap releases the lock anyway.
	_ = Unlock(b)

	// Free the memory back to the kernel.
	if err := unix.Munmap(b); err != nil {
		return fmt.Errorf("<memcall> could not deallocate %s [Err: %w]", _addr(b), err)
	}

	// Surface the earlier restore failure, if any, now that cleanup has run.
	return protectErr
}

// Protect modifies the protection state for a specified byte slice.
//
// b must be page-aligned and occupy its own dedicated pages — pass only buffers
// returned by Alloc. Protect acts at page granularity, so changing protection on
// a sub-slice or heap-backed slice also reprotects unrelated data sharing the
// same pages; see the package documentation.
func Protect(b []byte, mpf MemoryProtectionFlag) error {
	if err := _checkBuffer(b); err != nil {
		return err
	}

	var prot int
	if mpf.flag == ReadWrite().flag {
		prot = unix.PROT_READ | unix.PROT_WRITE
	} else if mpf.flag == ReadOnly().flag {
		prot = unix.PROT_READ
	} else if mpf.flag == NoAccess().flag {
		prot = unix.PROT_NONE
	} else {
		return errors.New(ErrInvalidFlag)
	}

	// Change the protection value of the byte slice.
	if err := unix.Mprotect(b, prot); err != nil {
		return fmt.Errorf("<memcall> could not set %d on %s [Err: %w]", prot, _addr(b), err)
	}

	return nil
}

// DisableCoreDumps sets the RLIMIT_CORE soft and hard limits to zero, so no
// per-process core file is written for this process or for a child that
// inherits the limit. An unprivileged process cannot raise the hard limit again.
func DisableCoreDumps() error {
	// Disable core dumps.
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("<memcall> could not set rlimit [Err: %w]", err)
	}

	return nil
}
