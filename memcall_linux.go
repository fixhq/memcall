//go:build linux

package memcall

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// Lock is a wrapper for mlock(2). It first excludes the mapping from core dumps
// with MADV_DONTDUMP and fails if that is refused.
//
// Linux refuses to lock a buffer set to NoAccess (mlock returns ENOMEM), so lock
// a buffer before protecting it.
//
// b must be a buffer from Alloc, or a range inside one that starts on a page
// boundary. Anything else is refused: ErrNotAllocated for memory that Alloc did
// not hand out or that has been freed, ErrUnaligned for a range that starts
// mid-page. Lock acts on whole pages, so a range that ends mid-page also covers
// the rest of that page, which belongs to the same buffer.
func Lock(b []byte) error {
	if err := _checkBuffer(b); err != nil {
		return err
	}

	// Advise the kernel to exclude this mapping from core dumps. Surface a
	// failure rather than swallowing it, so a caller is never misled into
	// believing dump-exclusion is in effect when it is not.
	if err := unix.Madvise(b, unix.MADV_DONTDUMP); err != nil {
		return fmt.Errorf("<memcall> could not exclude %s from core dumps [Err: %w]", _addr(b), err)
	}

	// Call mlock.
	if err := unix.Mlock(b); err != nil {
		// A failed mlock can leave the range marked as locked in the kernel: it
		// sets the mark first and does not clear it when faulting the pages in
		// fails, as it does for a NoAccess buffer. Undo that for the pages this
		// package has no lock on record for, so a failed Lock changes nothing
		// and the record still matches the kernel. Pages locked by an earlier,
		// successful Lock are left alone.
		for _, part := range notLocked(b) {
			_ = unix.Munlock(part)
		}
		return fmt.Errorf("<memcall> could not acquire lock on %s%s [Err: %w]", _addr(b), lockHint(err), err)
	}

	// Record the pages as locked, so Unlock will accept them.
	markLocked(b)

	return nil
}

// lockHint returns text naming the cause of a failed lock, for the errors
// whose meaning is known on Linux, and "" for every other error. ENOMEM has
// three causes documented in mlock(2) and a fourth that is not: the kernel also
// returns it for a range it cannot fault in, which is what a NoAccess buffer
// is. EAGAIN is documented without a cause, so it gets no hint. The hint is for a
// person reading the message; code should test the wrapped error with
// errors.Is.
func lockHint(err error) string {
	switch {
	case errors.Is(err, unix.EPERM):
		return ", the process needs CAP_IPC_LOCK"
	case errors.Is(err, unix.ENOMEM):
		return ", RLIMIT_MEMLOCK reached, range not mapped or not accessible, or too many mappings"
	}
	return ""
}

// Unlock is a wrapper for munlock(2).
//
// b must be a buffer from Alloc, or a range inside one that starts on a page
// boundary. Anything else is refused: ErrNotAllocated for memory that Alloc did
// not hand out or that has been freed, ErrUnaligned for a range that starts
// mid-page. Unlock acts on whole pages, so a range that ends mid-page also covers
// the rest of that page, which belongs to the same buffer.
//
// Every page of b must have been locked by Lock and not unlocked since.
// Otherwise Unlock returns ErrNotLocked and unlocks nothing. Locks are not
// counted: one Unlock undoes any number of Lock calls on the same pages.
func Unlock(b []byte) error {
	if err := _checkBuffer(b); err != nil {
		return err
	}

	// Unlock only what Lock has locked. Every page of b must be on record as
	// locked; otherwise nothing is unlocked.
	if !isLocked(b) {
		return errors.New(ErrNotLocked)
	}

	if err := unix.Munlock(b); err != nil {
		return fmt.Errorf("<memcall> could not free lock on %s [Err: %w]", _addr(b), err)
	}

	markUnlocked(b)

	return nil
}

// Alloc allocates a byte slice of length n and returns it. n must be positive;
// any other size is refused with ErrInvalidSize before the kernel is asked.
func Alloc(n int) ([]byte, error) {
	if n <= 0 {
		return nil, errors.New(ErrInvalidSize)
	}

	// Allocate the memory.
	b, err := unix.Mmap(-1, 0, n, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return nil, fmt.Errorf("<memcall> could not allocate [Err: %w]", err)
	}

	// Exclude the mapping from core dumps at allocation time. Linux mmap has no
	// equivalent flag (unlike MAP_NOCORE/MAP_CONCEAL on the BSDs), so without
	// this a crash before the caller reaches Lock — or a caller that never Locks
	// because mlock limits were exhausted — would leak the buffer into a core
	// file. Lock advises this again as belt-and-braces. Fail loudly rather than
	// hand back a dumpable buffer.
	if err := unix.Madvise(b, unix.MADV_DONTDUMP); err != nil {
		_ = unix.Munmap(b)
		return nil, fmt.Errorf("<memcall> could not exclude %s from core dumps [Err: %w]", _addr(b), err)
	}

	// Present forked children with zero-filled pages for this mapping, so a cgo
	// fork() or exec cannot carry a copy of the secret: child copies are not
	// mlocked, and MADV_DONTDUMP is inherited but does not zero. This needs Linux
	// 4.14+; because the mapping is private and anonymous, an EINVAL here means
	// only that the kernel predates MADV_WIPEONFORK, which we tolerate. Any other
	// failure is surfaced rather than silently degrading.
	if err := unix.Madvise(b, unix.MADV_WIPEONFORK); err != nil && !errors.Is(err, unix.EINVAL) {
		_ = unix.Munmap(b)
		return nil, fmt.Errorf("<memcall> could not set wipe-on-fork on %s [Err: %w]", _addr(b), err)
	}

	// Wipe it just in case there is some remnant data.
	wipe(b)

	// Record the buffer as live, so the other calls accept it and nothing else.
	register(span(b))

	// Return the allocated memory.
	return b, nil
}

// Free wipes, unlocks, and deallocates the byte slice specified. b must be a
// whole buffer exactly as Alloc returned it. An empty buffer is refused with
// ErrEmptyBuffer, and anything else that is not a live Alloc buffer (a
// sub-slice, other memory, or a buffer already freed) with ErrNotAllocated. In
// both cases nothing is wiped, unlocked, or unmapped.
func Free(b []byte) error {
	if len(b) == 0 {
		return errors.New(ErrEmptyBuffer)
	}

	// Claim the buffer before touching it. If it is not in the registry it was
	// not returned by Alloc, or was already freed, and wiping or unmapping it
	// could destroy memory that belongs to something else. Once it is claimed,
	// Lock, Unlock, and Protect refuse it, so the cleanup below makes the system
	// calls directly.
	start, size := span(b)
	if !take(start, size) {
		return errors.New(ErrNotAllocated)
	}

	// Best-effort restore to read/write so the wipe below can proceed. If this
	// fails we still wipe, unlock, and unmap rather than leave the secret sitting
	// in mapped memory. The failure is surfaced once the cleanup has run.
	var protectErr error
	if err := unix.Mprotect(b, unix.PROT_READ|unix.PROT_WRITE); err != nil {
		protectErr = fmt.Errorf("<memcall> could not set %d on %s [Err: %w]", unix.PROT_READ|unix.PROT_WRITE, _addr(b), err)
	}

	// Wipe the memory region while it is still locked, closing the window in
	// which a secret could be paged out to swap between the unlock and the wipe.
	wipe(b)

	// Unlock the memory to release mlock accounting. Ignore the error: the
	// buffer may never have been locked, and munmap releases the lock anyway.
	_ = unix.Munlock(b)

	// Free the memory back to the kernel.
	if err := unix.Munmap(b); err != nil {
		// The mapping is still there, so it is still a live buffer.
		register(start, size)
		return fmt.Errorf("<memcall> could not deallocate %s [Err: %w]", _addr(b), err)
	}

	// Surface the earlier restore failure, if any, now that cleanup has run.
	return protectErr
}

// Protect modifies the protection state for a specified byte slice.
//
// b must be a buffer from Alloc, or a range inside one that starts on a page
// boundary. Anything else is refused: ErrNotAllocated for memory that Alloc did
// not hand out or that has been freed, ErrUnaligned for a range that starts
// mid-page. Protect acts on whole pages, so a range that ends mid-page also covers
// the rest of that page, which belongs to the same buffer.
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
//
// The limit does not apply when the system pipes core dumps to a program (a
// core_pattern that starts with "|", as systemd-coredump and apport set up):
// core(5) says RLIMIT_CORE is then ignored and the handler decides what to
// keep. Buffers returned by Alloc stay out of such a dump because they are
// marked MADV_DONTDUMP. A secret copied anywhere else does not.
func DisableCoreDumps() error {
	// Disable core dumps.
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("<memcall> could not set rlimit [Err: %w]", err)
	}

	return nil
}
