//go:build windows

package memcall

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"
)

// TestLockHint checks the hint for each error this platform documents, and
// that every other error gets none.
func TestLockHint(t *testing.T) {
	checkLockHints(t, []lockHintCase{
		{name: "working-set quota", err: windows.ERROR_WORKING_SET_QUOTA, want: ", working-set quota reached; see SetProcessWorkingSetSize"},
		{name: "no access is not a quota", err: windows.ERROR_NOACCESS, want: ""},
		{name: "invalid parameter", err: windows.ERROR_INVALID_PARAMETER, want: ""},
		{name: "nil", err: nil, want: ""},
		{name: "unrelated error", err: errors.New("unrelated"), want: ""},
	})
}
