//go:build windows

package memcall

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Lock is a wrapper for VirtualLock.
//
// Windows cannot exclude a single mapping from crash dumps, so Lock keeps b out
// of the pagefile only; call DisableCoreDumps as well. VirtualLock refuses pages
// set to NoAccess, so lock a buffer before protecting it. A process may lock
// only a small number of pages unless it raises its working-set size with
// SetProcessWorkingSetSize.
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

	if err := windows.VirtualLock(uintptr(_getStartPtr(b)), uintptr(len(b))); err != nil {
		return fmt.Errorf("<memcall> could not acquire lock on %s%s [Err: %w]", _addr(b), lockHint(err), err)
	}

	// Record the pages as locked, so Unlock will accept them.
	markLocked(b)

	return nil
}

// lockHint returns text naming the cause of a failed lock, for the errors
// whose meaning VirtualLock documents, and "" for every other error. Microsoft
// documents no error code for VirtualLock, so only an error whose own name
// states the cause gets a hint. The hint is for a person reading the message;
// code should test the wrapped error with errors.Is.
func lockHint(err error) string {
	if errors.Is(err, windows.ERROR_WORKING_SET_QUOTA) {
		return ", working-set quota reached; see SetProcessWorkingSetSize"
	}
	return ""
}

// Unlock is a wrapper for VirtualUnlock.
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

	if err := windows.VirtualUnlock(uintptr(_getStartPtr(b)), uintptr(len(b))); err != nil {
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
	ptr, err := windows.VirtualAlloc(_zero, uintptr(n), windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return nil, fmt.Errorf("<memcall> could not allocate [Err: %w]", err)
	}

	// Convert this pointer to a slice.
	b := unsafe.Slice((*byte)(unsafe.Pointer(ptr)), n)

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
// both cases nothing is wiped, unlocked, or freed.
func Free(b []byte) error {
	if len(b) == 0 {
		return errors.New(ErrEmptyBuffer)
	}

	// Claim the buffer before touching it. If it is not in the registry it was
	// not returned by Alloc, or was already freed, and wiping or freeing it
	// could destroy memory that belongs to something else. Once it is claimed,
	// Lock, Unlock, and Protect refuse it, so the cleanup below makes the system
	// calls directly.
	start, size := span(b)
	if !take(start, size) {
		return errors.New(ErrNotAllocated)
	}

	// Best-effort restore to read/write so the wipe below can proceed. If this
	// fails we still wipe, unlock, and free rather than leave the secret sitting
	// in mapped memory. The failure is surfaced once the cleanup has run.
	var protectErr error
	var oldProtect uint32
	if err := windows.VirtualProtect(start, size, windows.PAGE_READWRITE, &oldProtect); err != nil {
		protectErr = fmt.Errorf("<memcall> could not set %d on %s [Err: %w]", windows.PAGE_READWRITE, _addr(b), err)
	}

	// Wipe the memory region while it is still locked, closing the window in
	// which a secret could be paged out to the pagefile between the unlock and
	// the wipe.
	wipe(b)

	// Unlock the memory to release lock accounting. Ignore the error: the
	// buffer may never have been locked, and VirtualFree releases the lock.
	_ = windows.VirtualUnlock(start, size)

	// Free the memory back to the kernel.
	if err := windows.VirtualFree(start, uintptr(0), windows.MEM_RELEASE); err != nil {
		// The region is still there, so it is still a live buffer.
		register(start, size)
		return fmt.Errorf("<memcall> could not deallocate %s [Err: %w]", _addr(b), err)
	}

	// Surface the earlier restore failure, if any, now that cleanup has run.
	return protectErr
}

// Protect modifies the memory protection flags for a specified byte slice.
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

	var prot uint32
	if mpf.flag == ReadWrite().flag {
		prot = windows.PAGE_READWRITE
	} else if mpf.flag == ReadOnly().flag {
		prot = windows.PAGE_READONLY
	} else if mpf.flag == NoAccess().flag {
		prot = windows.PAGE_NOACCESS
	} else {
		return errors.New(ErrInvalidFlag)
	}

	var oldProtect uint32
	if err := windows.VirtualProtect(uintptr(_getStartPtr(b)), uintptr(len(b)), prot, &oldProtect); err != nil {
		return fmt.Errorf("<memcall> could not set %d on %s [Err: %w]", prot, _addr(b), err)
	}

	return nil
}

var (
	modwer                        = windows.NewLazySystemDLL("wer.dll")
	procWerAddExcludedApplication = modwer.NewProc("WerAddExcludedApplication")
)

// DisableCoreDumps excludes this program from Windows Error Reporting, so that a
// crash does not produce a WER report or dump for it. It calls
// WerAddExcludedApplication for the current user, which needs no administrator
// rights, and returns an error if the exclusion cannot be registered or if WER
// is not present on the system.
//
// What the call does, beyond this process:
//
//   - WER keeps and matches its exclusion list by executable file name, without
//     the path. The name registered is the file name of the running program,
//     so every program of the current user with that file name is excluded.
//   - The entry is written to the registry under HKEY_CURRENT_USER and stays
//     there after the process exits. WerRemoveExcludedApplication removes it.
//
// This is best-effort hardening, not a complete guarantee. Windows has no
// process-wide equivalent of RLIMIT_CORE, and the exclusion does not stop WER
// LocalDumps configured under HKLM by system policy, which can still write
// full-memory minidumps — including locked, secret-holding buffers. Suppressing
// those remains a system-policy concern outside this library.
func DisableCoreDumps() error {
	// Call panics when the library or the procedure cannot be loaded. Resolve
	// it first, so a system without WER gets an error like any other failure.
	if err := procWerAddExcludedApplication.Find(); err != nil {
		return fmt.Errorf("<memcall> Windows Error Reporting is unavailable [Err: %w]", err)
	}

	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("<memcall> could not determine executable path [Err: %w]", err)
	}

	// Pass the file name alone. That is what the list holds and what WER
	// matches, and it does not rely on the function removing a path itself.
	name := filepath.Base(exe)
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return fmt.Errorf("<memcall> could not encode executable name [Err: %w]", err)
	}

	// bAllUsers = 0 registers the exclusion for the current user only, so no
	// administrator privileges are needed. The call returns an HRESULT; a
	// negative value indicates failure.
	r, _, _ := procWerAddExcludedApplication.Call(uintptr(unsafe.Pointer(name16)), 0)
	runtime.KeepAlive(name16)
	if int32(r) < 0 {
		return fmt.Errorf("<memcall> could not exclude %s from Windows Error Reporting [HRESULT: 0x%08x, Err: %w]", name, uint32(r), windows.Errno(uint32(r)))
	}

	return nil
}
