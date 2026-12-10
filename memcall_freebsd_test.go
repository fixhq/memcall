//go:build freebsd

package memcall

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// TestLockHint checks the hint for each error this platform documents, and
// that every other error gets none.
func TestLockHint(t *testing.T) {
	checkLockHints(t, []lockHintCase{
		{name: "EPERM is a missing privilege", err: unix.EPERM, want: ", security.bsd.unprivileged_mlock is 0 and the caller is not root"},
		{name: "ENOMEM names all three documented causes", err: unix.ENOMEM, want: ", locked-memory limit reached, range not allocated, or page fault error"},
		{name: "EAGAIN is not documented", err: unix.EAGAIN, want: ""},
		{name: "EINVAL", err: unix.EINVAL, want: ""},
		{name: "nil", err: nil, want: ""},
		{name: "unrelated error", err: errors.New("unrelated"), want: ""},
	})
}

// TestLockHonorsMemlockLimit checks, against the real kernel, what Lock returns
// under RLIMIT_MEMLOCK and under security.bsd.unprivileged_mlock. With that
// sysctl at 0 an unprivileged Lock is EPERM whatever the limit. Otherwise a
// limit smaller than the buffer is ENOMEM.
func TestLockHonorsMemlockLimit(t *testing.T) {
	ps := uint64(os.Getpagesize())

	unprivilegedMlock, err := unix.SysctlUint32("security.bsd.unprivileged_mlock")
	if err != nil {
		t.Fatalf("read security.bsd.unprivileged_mlock: %v", err)
	}
	if unprivilegedMlock == 0 && os.Geteuid() != 0 {
		const hint = ", security.bsd.unprivileged_mlock is 0 and the caller is not root"
		checkMemlockLimit(t, []memlockCase{
			{name: "mlock disabled, limit of sixteen pages", limit: 16 * ps, wantErr: unix.EPERM, wantHint: hint},
		})
		return
	}

	const hint = ", locked-memory limit reached, range not allocated, or page fault error"
	checkMemlockLimit(t, []memlockCase{
		{name: "limit of zero", limit: 0, wantErr: unix.ENOMEM, wantHint: hint},
		{name: "limit of one page", limit: ps, wantErr: unix.ENOMEM, wantHint: hint},
		{name: "limit of sixteen pages", limit: 16 * ps, wantErr: nil, wantHint: ""},
	})
}
