//go:build darwin

package memcall

import (
	"errors"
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
		wantCalls  int
		wantSleeps int
	}{
		{name: "success first", results: []error{nil}, wantErr: nil, wantCalls: 1, wantSleeps: 0},
		{name: "ENOMEM twice then success", results: []error{unix.ENOMEM, unix.ENOMEM, nil}, wantErr: nil, wantCalls: 3, wantSleeps: 2},
		{name: "ENOMEM every time", results: []error{unix.ENOMEM}, wantErr: unix.ENOMEM, wantCalls: lockAttempts, wantSleeps: lockAttempts - 1},
		{name: "EAGAIN is a limit, not retried", results: []error{unix.EAGAIN, nil}, wantErr: unix.EAGAIN, wantCalls: 1, wantSleeps: 0},
		{name: "EPERM not retried", results: []error{unix.EPERM, nil}, wantErr: unix.EPERM, wantCalls: 1, wantSleeps: 0},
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
				if !strings.HasPrefix(err.Error(), "<memcall> could not acquire lock on ") {
					t.Errorf("Lock() error text changed: %q", err)
				}
				if !strings.Contains(err.Error(), tc.wantErr.Error()) {
					t.Errorf("Lock() error %q does not mention %q", err, tc.wantErr.Error())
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
	want := lockFirstDelay
	var total time.Duration
	for i, d := range *sleeps {
		if d != want {
			t.Errorf("sleep %d = %v, want %v", i, d, want)
		}
		total += d
		want *= 2
	}
	if total > 31*time.Millisecond {
		t.Errorf("total backoff %v exceeds the 31ms bound", total)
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
	if err == nil || !strings.Contains(err.Error(), "attempts: 6") {
		t.Fatalf("Lock() = %v, want the attempt count in the error", err)
	}
}

// TestLockRetryKeepsBufferZeroed checks the page touch between attempts leaves
// a freshly allocated buffer zeroed.
func TestLockRetryKeepsBufferZeroed(t *testing.T) {
	stubLock(t, unix.ENOMEM, nil)

	b, err := Alloc(3 * 4096)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = Free(b) })

	if err := Lock(b); err != nil {
		t.Fatal(err)
	}
	for i := range b {
		if b[i] != 0 {
			t.Fatalf("b[%d] = %d after retry, want 0", i, b[i])
		}
	}
}

func TestLockRejectsUnaligned(t *testing.T) {
	calls, _ := stubLock(t, nil)

	b, err := Alloc(8192)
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
