//go:build linux

package memcall

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// dumpable returns the process's dumpable setting: 1 by default, 0 after
// DisableTracing.
func dumpable(t *testing.T) int {
	t.Helper()
	value, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		t.Fatalf("prctl(PR_GET_DUMPABLE): %v", err)
	}
	return value
}

// memFileOwner returns the user that owns /proc/self/mem, the file through
// which a process's memory can be read.
func memFileOwner(t *testing.T) uint32 {
	t.Helper()
	var stat unix.Stat_t
	if err := unix.Stat("/proc/self/mem", &stat); err != nil {
		t.Fatalf("stat /proc/self/mem: %v", err)
	}
	return stat.Uid
}

// TestDisableTracing checks, in the kernel's own view, that DisableTracing
// makes the process not dumpable and hands its /proc memory file to root. The
// test puts the setting back afterwards, which a process is allowed to do.
func TestDisableTracing(t *testing.T) {
	if got := dumpable(t); got != 1 {
		t.Skipf("the process starts with dumpable = %d, not 1, so there is no change to observe", got)
	}
	self := uint32(os.Geteuid())
	if got := memFileOwner(t); got != self {
		t.Fatalf("/proc/self/mem is owned by uid %d before the call, want this process's uid %d", got, self)
	}
	t.Cleanup(func() {
		if err := unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0); err != nil {
			t.Errorf("restore dumpable: %v", err)
		}
		if got := dumpable(t); got != 1 {
			t.Errorf("dumpable = %d after restoring, want 1", got)
		}
	})

	if err := DisableTracing(); err != nil {
		t.Fatalf("DisableTracing() = %v, want nil", err)
	}
	if got := dumpable(t); got != 0 {
		t.Errorf("dumpable = %d after DisableTracing, want 0", got)
	}
	if got := memFileOwner(t); got != 0 {
		t.Errorf("/proc/self/mem is owned by uid %d after DisableTracing, want root (0)", got)
	}

	// Calling it again changes nothing and is not an error.
	if err := DisableTracing(); err != nil {
		t.Errorf("second DisableTracing() = %v, want nil", err)
	}
}
