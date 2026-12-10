//go:build aix || dragonfly || netbsd || openbsd || solaris || windows || (freebsd && !(amd64 || arm64 || riscv64))

package memcall

import "testing"

// TestDisableTracingUnsupported checks that a platform with no implementation
// says so, instead of returning a success that protects nothing.
func TestDisableTracingUnsupported(t *testing.T) {
	if err := DisableTracing(); err == nil || err.Error() != ErrUnsupported {
		t.Errorf("DisableTracing() = %v, want %q", err, ErrUnsupported)
	}
}
