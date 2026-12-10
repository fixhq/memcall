//go:build linux

package memcall

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestLockHint checks the hint for each error this platform documents, and
// that every other error gets none.
func TestLockHint(t *testing.T) {
	checkLockHints(t, []lockHintCase{
		{name: "EPERM is a missing privilege", err: unix.EPERM, want: ", the process needs CAP_IPC_LOCK"},
		{name: "ENOMEM names every known cause", err: unix.ENOMEM, want: ", RLIMIT_MEMLOCK reached, range not mapped or not accessible, or too many mappings"},
		{name: "EAGAIN has no documented cause", err: unix.EAGAIN, want: ""},
		{name: "EINVAL", err: unix.EINVAL, want: ""},
		{name: "nil", err: nil, want: ""},
		{name: "unrelated error", err: errors.New("unrelated"), want: ""},
	})
}

// hasCapIPCLock reports whether this process holds CAP_IPC_LOCK, which lifts
// RLIMIT_MEMLOCK. It reads the effective set from /proc/self/status; being
// root is not the test, because a container can run root without the
// capability.
func hasCapIPCLock(t *testing.T) bool {
	t.Helper()
	const capIPCLock = 14

	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatalf("read /proc/self/status: %v", err)
	}
	for _, line := range strings.Split(string(status), "\n") {
		value, found := strings.CutPrefix(line, "CapEff:")
		if !found {
			continue
		}
		effective, err := strconv.ParseUint(strings.TrimSpace(value), 16, 64)
		if err != nil {
			t.Fatalf("parse %q: %v", line, err)
		}
		return effective&(1<<capIPCLock) != 0
	}
	t.Fatal("no CapEff line in /proc/self/status")
	return false
}

// TestLockHonorsMemlockLimit checks, against the real kernel, what Lock returns
// under RLIMIT_MEMLOCK. Without CAP_IPC_LOCK a limit of zero is EPERM and a
// limit smaller than the buffer is ENOMEM, each with its hint. With the
// capability no limit applies.
func TestLockHonorsMemlockLimit(t *testing.T) {
	ps := uint64(os.Getpagesize())

	if hasCapIPCLock(t) {
		checkMemlockLimit(t, []memlockCase{
			{name: "privileged, limit of zero", limit: 0, wantErr: nil, wantHint: ""},
			{name: "privileged, limit of one page", limit: ps, wantErr: nil, wantHint: ""},
			{name: "privileged, limit of sixteen pages", limit: 16 * ps, wantErr: nil, wantHint: ""},
		})
		return
	}
	checkMemlockLimit(t, []memlockCase{
		{name: "limit of zero", limit: 0, wantErr: unix.EPERM, wantHint: ", the process needs CAP_IPC_LOCK"},
		{name: "limit of one page", limit: ps, wantErr: unix.ENOMEM, wantHint: ", RLIMIT_MEMLOCK reached, range not mapped or not accessible, or too many mappings"},
		{name: "limit of sixteen pages", limit: 16 * ps, wantErr: nil, wantHint: ""},
	})
}

// TestLockOnProtectedBuffer checks, against the real kernel, what Lock returns
// for a buffer whose protection has already been changed. Linux locks a
// ReadOnly buffer and refuses a NoAccess one with ENOMEM, which is why the
// package documentation says to lock before protecting. Privilege makes no
// difference: the failure is a page fault, not a limit.
func TestLockOnProtectedBuffer(t *testing.T) {
	for _, tc := range []struct {
		wantErr  error
		name     string
		wantHint string
		flag     MemoryProtectionFlag
	}{
		{name: "ReadOnly is locked", flag: ReadOnly(), wantErr: nil, wantHint: ""},
		{name: "NoAccess is refused", flag: NoAccess(), wantErr: unix.ENOMEM, wantHint: ", RLIMIT_MEMLOCK reached, range not mapped or not accessible, or too many mappings"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := Alloc(2 * os.Getpagesize())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := Free(b); err != nil {
					t.Errorf("Free() = %v, want nil", err)
				}
			})
			if err := Protect(b, tc.flag); err != nil {
				t.Fatal(err)
			}

			err = Lock(b)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("Lock() = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Lock() = %v, want it to wrap %v", err, tc.wantErr)
			}
			if want := "<memcall> could not acquire lock on " + _addr(b) + tc.wantHint + " [Err: "; !strings.HasPrefix(err.Error(), want) {
				t.Errorf("Lock() error text = %q, want prefix %q", err, want)
			}
		})
	}
}
