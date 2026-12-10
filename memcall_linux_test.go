//go:build linux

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
		{name: "EPERM is a missing privilege", err: unix.EPERM, want: ", the process needs CAP_IPC_LOCK"},
		{name: "ENOMEM names all three documented causes", err: unix.ENOMEM, want: ", RLIMIT_MEMLOCK reached, range not mapped, or too many mappings"},
		{name: "EAGAIN has no documented cause", err: unix.EAGAIN, want: ""},
		{name: "EINVAL", err: unix.EINVAL, want: ""},
		{name: "nil", err: nil, want: ""},
		{name: "unrelated error", err: errors.New("unrelated"), want: ""},
	})
}
