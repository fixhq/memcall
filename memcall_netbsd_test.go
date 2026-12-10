//go:build netbsd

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
		{name: "EPERM is a missing privilege", err: unix.EPERM, want: ", the caller is not root and this architecture has no locked-page accounting"},
		{name: "EAGAIN is a limit", err: unix.EAGAIN, want: ", locked-memory limit reached"},
		{name: "ENOMEM is not a limit", err: unix.ENOMEM, want: ""},
		{name: "EINVAL", err: unix.EINVAL, want: ""},
		{name: "nil", err: nil, want: ""},
		{name: "unrelated error", err: errors.New("unrelated"), want: ""},
	})
}
