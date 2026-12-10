//go:build freebsd

package memcall

import (
	"errors"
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
