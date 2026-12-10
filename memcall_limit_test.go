//go:build darwin || freebsd || linux

package memcall

import (
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The helpers below drive the real-kernel RLIMIT_MEMLOCK tests. They are built
// only on the platforms that have such a test: Solaris and AIX define no
// RLIMIT_MEMLOCK, and the other BSDs have no guest to run one in yet.

// setLimit assigns v to a resource-limit field. The field is uint64 on most
// platforms and int64 on FreeBSD and DragonFly, so the assignment is generic.
func setLimit[T ~int64 | ~uint64](dst *T, v uint64) {
	*dst = T(v)
}

// lowerMemlockLimit sets this process's RLIMIT_MEMLOCK soft limit to cur bytes
// and restores the original limit when the test ends. It reports false, and
// changes nothing, when the hard limit is already below cur: a soft limit
// cannot be raised past it.
func lowerMemlockLimit(t *testing.T, cur uint64) bool {
	t.Helper()

	var orig unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &orig); err != nil {
		t.Fatalf("getrlimit(RLIMIT_MEMLOCK): %v", err)
	}
	if uint64(orig.Max) < cur {
		return false
	}

	lowered := orig
	setLimit(&lowered.Cur, cur)
	if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &lowered); err != nil {
		t.Fatalf("setrlimit(RLIMIT_MEMLOCK, %d): %v", cur, err)
	}
	t.Cleanup(func() {
		if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &orig); err != nil {
			t.Errorf("restore RLIMIT_MEMLOCK: %v", err)
		}
	})
	return true
}

// memlockCase is one row of a platform's locked-memory limit test: with the
// soft limit at limit bytes, Lock of a two-page buffer must return wantErr (nil
// for success) and, on failure, carry wantHint in its message.
type memlockCase struct {
	wantErr  error
	name     string
	wantHint string
	limit    uint64
}

// checkMemlockLimit runs a platform's limit rows against the real kernel. It
// is the end-to-end counterpart of checkLockHints: the errno comes from an
// actual mlock call made under an actual limit, not from a table.
func checkMemlockLimit(t *testing.T, cases []memlockCase) {
	t.Helper()
	ps := os.Getpagesize()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !lowerMemlockLimit(t, tc.limit) {
				t.Skipf("hard RLIMIT_MEMLOCK is below %d bytes, so this limit cannot be set", tc.limit)
			}

			b, err := Alloc(2 * ps)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = Free(b) })

			err = Lock(b)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("Lock() with limit %d = %v, want nil", tc.limit, err)
				}
				if err := Unlock(b); err != nil {
					t.Errorf("Unlock() = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Lock() with limit %d = %v, want it to wrap %v", tc.limit, err, tc.wantErr)
			}
			if want := "<memcall> could not acquire lock on " + _addr(b) + tc.wantHint + " [Err: "; !strings.HasPrefix(err.Error(), want) {
				t.Errorf("Lock() error text = %q, want prefix %q", err, want)
			}
		})
	}
}
