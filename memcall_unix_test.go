//go:build unix

package memcall

import (
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestErrorsWrapErrno checks that a failure reported by the operating system
// wraps the underlying errno, so callers can branch on the cause with
// errors.Is, and that the message text is unchanged by the wrapping.
func TestErrorsWrapErrno(t *testing.T) {
	ps := os.Getpagesize()

	b, err := Alloc(2 * ps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := Free(b); err != nil {
			t.Errorf("Free(whole mapping) = %v, want nil", err)
		}
	})

	// The first page alone is not a whole mapping, so the unmap is refused
	// with EINVAL and the mapping stays in place for the cleanup above.
	err = Free(b[:ps:ps])
	if err == nil {
		t.Fatal("Free(partial mapping) = nil, want an error")
	}
	if !errors.Is(err, unix.EINVAL) {
		t.Errorf("error %q does not wrap %v", err, unix.EINVAL)
	}
	if errno, ok := errors.AsType[unix.Errno](err); !ok {
		t.Errorf("error %q does not carry a unix.Errno", err)
	} else if errno != unix.EINVAL {
		t.Errorf("errors.As gave %v, want %v", errno, unix.EINVAL)
	}
	if errors.Is(err, unix.ENOMEM) {
		t.Errorf("error %q matches ENOMEM, want only EINVAL", err)
	}
	if want := "<memcall> could not deallocate " + _addr(b) + " [Err: " + unix.EINVAL.Error() + "]"; err.Error() != want {
		t.Errorf("error text = %q, want %q", err, want)
	}
	if strings.Contains(err.Error(), "%!") {
		t.Errorf("error text %q has a formatting fault", err)
	}
}
