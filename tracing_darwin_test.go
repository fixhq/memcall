//go:build darwin

package memcall

import (
	"os"
	"os/exec"
	"testing"
)

// disableTracingHelper marks the copy of the test binary that makes the call.
const disableTracingHelper = "MEMCALL_TEST_DISABLE_TRACING_HELPER"

// TestDisableTracing checks that the kernel accepts the request. The call
// cannot be undone and ends a process that is being debugged, so it is made in
// a second copy of the test binary and not in the test process itself.
//
// What this does not check is the effect. macOS does not report the setting,
// and the documented way to observe it, attaching a debugger, needs privileges
// a test does not have.
func TestDisableTracing(t *testing.T) {
	if os.Getenv(disableTracingHelper) == "1" {
		if err := DisableTracing(); err != nil {
			t.Fatalf("DisableTracing() = %v, want nil", err)
		}
		if err := DisableTracing(); err != nil {
			t.Fatalf("second DisableTracing() = %v, want nil", err)
		}
		return
	}

	helper := exec.Command(os.Args[0], "-test.run=^TestDisableTracing$", "-test.count=1")
	helper.Env = append(os.Environ(), disableTracingHelper+"=1")
	if output, err := helper.CombinedOutput(); err != nil {
		t.Fatalf("helper process failed: %v\n%s", err, output)
	}
}
