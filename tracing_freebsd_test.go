//go:build freebsd && (amd64 || arm64 || riscv64)

package memcall

import "testing"

// traceStatus returns the kernel's tracing status for this process: 0 when
// tracing is allowed and nothing is tracing it, -1 when tracing is disabled.
func traceStatus(t *testing.T) int32 {
	t.Helper()
	var status int32
	if err := procctlSelf(procctlTraceStatus, &status); err != nil {
		t.Fatalf("procctl(PROC_TRACE_STATUS): %v", err)
	}
	return status
}

// TestDisableTracing checks, in the kernel's own view, that DisableTracing
// turns tracing off for the process. The test turns it back on afterwards,
// which a process is allowed to do for itself.
func TestDisableTracing(t *testing.T) {
	if got := traceStatus(t); got != 0 {
		t.Skipf("the process starts with trace status %d, not 0, so there is no change to observe", got)
	}
	t.Cleanup(func() {
		enable := int32(procctlTraceCtlEnable)
		if err := procctlSelf(procctlTraceCtl, &enable); err != nil {
			t.Errorf("re-enable tracing: %v", err)
		}
		if got := traceStatus(t); got != 0 {
			t.Errorf("trace status = %d after re-enabling, want 0", got)
		}
	})

	if err := DisableTracing(); err != nil {
		t.Fatalf("DisableTracing() = %v, want nil", err)
	}
	if got := traceStatus(t); got != -1 {
		t.Errorf("trace status = %d after DisableTracing, want -1 (disabled)", got)
	}

	// Calling it again changes nothing and is not an error.
	if err := DisableTracing(); err != nil {
		t.Errorf("second DisableTracing() = %v, want nil", err)
	}
}
