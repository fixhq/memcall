//go:build darwin

package memcall

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// stubLock swaps mlock for a function that returns results in order (the last
// one repeats) and lockSleep for a recorder. It restores both on cleanup. The
// tests that use it must not run in parallel: they swap package variables.
func stubLock(t *testing.T, results ...error) (calls *int, sleeps *[]time.Duration) {
	t.Helper()
	origLock, origSleep := mlock, lockSleep
	t.Cleanup(func() { mlock, lockSleep = origLock, origSleep })

	n := 0
	var slept []time.Duration
	mlock = func(_ []byte) error {
		i := n
		n++
		if i >= len(results) {
			i = len(results) - 1
		}
		return results[i]
	}
	lockSleep = func(d time.Duration) { slept = append(slept, d) }
	return &n, &slept
}

func TestLockRetry(t *testing.T) {
	for _, tc := range []struct {
		name       string
		results    []error
		wantErr    error
		wantHint   string
		wantCalls  int
		wantSleeps int
	}{
		{name: "success first", results: []error{nil}, wantErr: nil, wantHint: "", wantCalls: 1, wantSleeps: 0},
		{name: "ENOMEM twice then success", results: []error{unix.ENOMEM, unix.ENOMEM, nil}, wantErr: nil, wantHint: "", wantCalls: 3, wantSleeps: 2},
		{name: "ENOMEM every time is not called a limit", results: []error{unix.ENOMEM}, wantErr: unix.ENOMEM, wantHint: "", wantCalls: lockAttempts, wantSleeps: lockAttempts - 1},
		{name: "EAGAIN is a limit, not retried", results: []error{unix.EAGAIN, nil}, wantErr: unix.EAGAIN, wantHint: ", wire limit reached", wantCalls: 1, wantSleeps: 0},
		{name: "EPERM not retried, not called a limit", results: []error{unix.EPERM, nil}, wantErr: unix.EPERM, wantHint: "", wantCalls: 1, wantSleeps: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, sleeps := stubLock(t, tc.results...)

			b, err := Alloc(32)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = Free(b) })

			err = Lock(b)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("Lock() = %v, want nil", err)
				}
			} else {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Lock() = %v, want it to wrap %v", err, tc.wantErr)
				}
				want := fmt.Sprintf("<memcall> could not acquire lock on %s%s [Err: %s, attempts: %d]", _addr(b), tc.wantHint, tc.wantErr, tc.wantCalls)
				if err.Error() != want {
					t.Errorf("Lock() error text = %q, want %q", err, want)
				}
				if isLimit := strings.Contains(err.Error(), "limit"); isLimit != (tc.wantHint != "") {
					t.Errorf("Lock() error %q mentions a limit = %t, want %t", err, isLimit, tc.wantHint != "")
				}
			}
			if *calls != tc.wantCalls {
				t.Errorf("mlock called %d times, want %d", *calls, tc.wantCalls)
			}
			if len(*sleeps) != tc.wantSleeps {
				t.Errorf("slept %d times (%v), want %d", len(*sleeps), *sleeps, tc.wantSleeps)
			}
		})
	}
}

func TestLockRetryBackoffDoubles(t *testing.T) {
	_, sleeps := stubLock(t, unix.ENOMEM)

	b, err := Alloc(32)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = Free(b) })

	if err := Lock(b); err == nil {
		t.Fatal("Lock() = nil, want an error after exhausting retries")
	}
	if len(*sleeps) != lockAttempts-1 {
		t.Fatalf("slept %d times (%v), want %d", len(*sleeps), *sleeps, lockAttempts-1)
	}
	want := lockFirstDelay
	var total time.Duration
	for i, d := range *sleeps {
		if d != want {
			t.Errorf("sleep %d = %v, want %v", i, d, want)
		}
		total += d
		want *= 2
	}
	// A delay that doubles from lockFirstDelay over lockAttempts-1 sleeps sums
	// to lockFirstDelay * (2^(lockAttempts-1) - 1).
	if bound := lockFirstDelay * time.Duration(1<<(lockAttempts-1)-1); total != bound {
		t.Errorf("total backoff = %v, want %v", total, bound)
	}
}

func TestLockRetryReportsAttempts(t *testing.T) {
	stubLock(t, unix.ENOMEM)

	b, err := Alloc(32)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = Free(b) })

	err = Lock(b)
	if want := fmt.Sprintf("attempts: %d]", lockAttempts); err == nil || !strings.HasSuffix(err.Error(), want) {
		t.Fatalf("Lock() = %v, want it to end with %q", err, want)
	}
}

// TestLockRetryPreservesData checks the retry leaves every byte of a buffer
// that already holds data untouched. The buffer spans three real pages so a
// write to the start of any page would be caught.
func TestLockRetryPreservesData(t *testing.T) {
	calls, _ := stubLock(t, unix.ENOMEM, unix.ENOMEM, nil)

	b, err := Alloc(3 * os.Getpagesize())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = Free(b) })

	for i := range b {
		b[i] = 0xAA
	}

	if err := Lock(b); err != nil {
		t.Fatal(err)
	}
	if *calls != 3 {
		t.Fatalf("mlock called %d times, want 3 (two retries)", *calls)
	}
	for i := range b {
		if b[i] != 0xAA {
			t.Fatalf("b[%d] = %#x after retry, want 0xaa", i, b[i])
		}
	}
}

// TestLockRetryOnProtectedBuffer checks the retry does not fault on a buffer
// that cannot be written or read, and leaves its contents intact. A write to
// the buffer between attempts would kill the test binary here.
func TestLockRetryOnProtectedBuffer(t *testing.T) {
	for _, tc := range []struct {
		name string
		flag MemoryProtectionFlag
	}{
		{name: "ReadOnly", flag: ReadOnly()},
		{name: "NoAccess", flag: NoAccess()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, _ := stubLock(t, unix.ENOMEM, unix.ENOMEM, nil)

			b, err := Alloc(3 * os.Getpagesize())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = Free(b) })

			for i := range b {
				b[i] = 0xAA
			}
			if err := Protect(b, tc.flag); err != nil {
				t.Fatal(err)
			}

			if err := Lock(b); err != nil {
				t.Fatalf("Lock() = %v, want nil", err)
			}
			if *calls != 3 {
				t.Fatalf("mlock called %d times, want 3 (two retries)", *calls)
			}

			if err := Protect(b, ReadWrite()); err != nil {
				t.Fatal(err)
			}
			for i := range b {
				if b[i] != 0xAA {
					t.Fatalf("b[%d] = %#x after retry, want 0xaa", i, b[i])
				}
			}
		})
	}
}

func TestLockRejectsUnaligned(t *testing.T) {
	calls, _ := stubLock(t, nil)

	b, err := Alloc(2 * os.Getpagesize())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = Free(b) })

	if err := Lock(b[1:]); err == nil {
		t.Fatal("Lock(unaligned) = nil, want an error")
	}
	if *calls != 0 {
		t.Errorf("mlock called %d times on an unaligned buffer, want 0", *calls)
	}
}

// TestLockHint checks the hint for each error this platform documents, and
// that every other error gets none.
func TestLockHint(t *testing.T) {
	checkLockHints(t, []lockHintCase{
		{name: "EAGAIN is a wire limit", err: unix.EAGAIN, want: ", wire limit reached"},
		{name: "ENOMEM is not a limit", err: unix.ENOMEM, want: ""},
		{name: "EPERM is not documented", err: unix.EPERM, want: ""},
		{name: "EINVAL", err: unix.EINVAL, want: ""},
		{name: "nil", err: nil, want: ""},
		{name: "unrelated error", err: errors.New("unrelated"), want: ""},
	})
}

// TestLockHonorsMemlockLimit checks, against the real kernel, that exceeding
// RLIMIT_MEMLOCK is reported as EAGAIN with the wire-limit hint and is not
// retried. Root is skipped: its behavior under the limit has not been checked.
func TestLockHonorsMemlockLimit(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: the limit's effect on root is not verified on macOS")
	}
	ps := uint64(os.Getpagesize())
	checkMemlockLimit(t, []memlockCase{
		{name: "limit of zero", limit: 0, wantErr: unix.EAGAIN, wantHint: ", wire limit reached"},
		{name: "limit of one page", limit: ps, wantErr: unix.EAGAIN, wantHint: ", wire limit reached"},
		{name: "limit of sixteen pages", limit: 16 * ps, wantErr: nil, wantHint: ""},
	})
}
