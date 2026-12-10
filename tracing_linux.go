//go:build linux

package memcall

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// DisableTracing marks the process as not dumpable (prctl PR_SET_DUMPABLE 0).
// Call it in addition to DisableCoreDumps when the process holds secrets
// outside buffers from Alloc, or when other processes of the same user are not
// trusted.
//
// While a process is not dumpable:
//
//   - The kernel produces no core dump for it at all. That includes a dump
//     piped to a core_pattern program such as systemd-coredump or apport,
//     which DisableCoreDumps alone does not stop.
//   - Another process cannot attach to it with ptrace unless it holds
//     CAP_SYS_PTRACE, so an unprivileged debugger cannot attach.
//   - The files under /proc/<pid> belong to root. Other processes of the same
//     user can no longer read its memory through /proc/<pid>/mem, and the
//     process itself loses access to the owner-only files there.
//
// The setting is reset by execve of a program, and the process can set it back
// with prctl. Nothing in memcall calls DisableTracing: it is opt-in because it
// also stops a developer attaching a debugger.
func DisableTracing() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("<memcall> could not mark the process as not dumpable [Err: %w]", err)
	}

	return nil
}
