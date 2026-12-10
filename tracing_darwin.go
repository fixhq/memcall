//go:build darwin

package memcall

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// DisableTracing asks the kernel to refuse debugger attachment to the process
// (ptrace PT_DENY_ATTACH). Call it in addition to DisableCoreDumps when other
// processes of the same user are not trusted.
//
// The setting cannot be undone for the life of the process. If the process is
// already being traced when this is called, the kernel ends it. It does not
// affect core dumps, which DisableCoreDumps covers on macOS. Nothing in memcall
// calls DisableTracing: it is opt-in because it also stops a developer
// attaching a debugger.
func DisableTracing() error {
	if err := unix.PtraceDenyAttach(); err != nil {
		return fmt.Errorf("<memcall> could not deny debugger attachment [Err: %w]", err)
	}

	return nil
}
