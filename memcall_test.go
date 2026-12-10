package memcall

import (
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
)

func TestCycle(t *testing.T) {
	buffer, err := Alloc(32)
	if err != nil {
		t.Error(err)
	}

	if len(buffer) != 32 || cap(buffer) != 32 {
		t.Error("allocation has invalid size")
	}
	for i := range buffer {
		if buffer[i] != 0 {
			t.Error("allocated memory not zeroed:", buffer)
		}
	}

	if err := Lock(buffer); err != nil {
		t.Error(err)
	}

	for i := range buffer {
		buffer[i] = 1
		if buffer[i] != 1 {
			t.Error("read back data different to what was written")
		}
	}

	if err := Unlock(buffer); err != nil {
		t.Error(err)
	}
	if err := Free(buffer); err != nil {
		t.Error(err)
	}
	if err := DisableCoreDumps(); err != nil {
		t.Error(err)
	}
}

func TestProtect(t *testing.T) {
	buffer, _ := Alloc(32)
	if err := Protect(buffer, ReadWrite()); err != nil {
		t.Error(err)
	}
	if err := Protect(buffer, ReadOnly()); err != nil {
		t.Error(err)
	}
	if err := Protect(buffer, NoAccess()); err != nil {
		t.Error(err)
	}
	if err := Protect(buffer, MemoryProtectionFlag{flag: 4}); err == nil || err.Error() != ErrInvalidFlag {
		t.Error("expected error")
	}
	if err := Free(buffer); err != nil {
		t.Error(err)
	}
}

func TestProtFlags(t *testing.T) {
	if NoAccess().flag != 1 {
		t.Error("NoAccess value is", NoAccess().flag)
	}
	if ReadOnly().flag != 2 {
		t.Error("ReadOnly value is", ReadOnly().flag)
	}
	if ReadWrite().flag != 6 {
		t.Error("ReadWrite value is", ReadWrite().flag)
	}
}

func TestFreeEmpty(t *testing.T) {
	for _, tc := range []struct {
		name string
		buf  []byte
	}{
		{name: "nil", buf: nil},
		{name: "empty", buf: []byte{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("Free(%s) panicked: %v", tc.name, r)
				}
			}()
			if err := Free(tc.buf); err == nil || err.Error() != ErrEmptyBuffer {
				t.Errorf("Free(%s) = %v, want %q", tc.name, err, ErrEmptyBuffer)
			}
		})
	}
}

// TestEmptyBuffer checks that every call taking a buffer refuses an empty one
// with ErrEmptyBuffer, so none of them reaches the kernel with the address of
// a package variable.
func TestEmptyBuffer(t *testing.T) {
	for _, buf := range []struct {
		name string
		b    []byte
	}{
		{name: "nil", b: nil},
		{name: "empty", b: []byte{}},
	} {
		for _, tc := range []struct {
			name string
			call func(b []byte) error
		}{
			{name: "Lock", call: Lock},
			{name: "Unlock", call: Unlock},
			{name: "Protect NoAccess", call: func(b []byte) error { return Protect(b, NoAccess()) }},
			{name: "Protect ReadOnly", call: func(b []byte) error { return Protect(b, ReadOnly()) }},
			{name: "Protect ReadWrite", call: func(b []byte) error { return Protect(b, ReadWrite()) }},
			{name: "Protect invalid flag", call: func(b []byte) error { return Protect(b, MemoryProtectionFlag{flag: 4}) }},
			{name: "Free", call: Free},
		} {
			t.Run(tc.name+"/"+buf.name, func(t *testing.T) {
				if err := tc.call(buf.b); err == nil || err.Error() != ErrEmptyBuffer {
					t.Errorf("got %v, want %q", err, ErrEmptyBuffer)
				}
			})
		}
	}
}

// TestAllocInvalidSize checks that Alloc refuses a size that is not positive
// with ErrInvalidSize and hands back no buffer.
func TestAllocInvalidSize(t *testing.T) {
	for _, tc := range []struct {
		name string
		n    int
	}{
		{name: "zero", n: 0},
		{name: "negative", n: -1},
		{name: "most negative", n: math.MinInt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := Alloc(tc.n)
			if err == nil || err.Error() != ErrInvalidSize {
				t.Errorf("Alloc(%d) error = %v, want %q", tc.n, err, ErrInvalidSize)
			}
			if b != nil {
				t.Errorf("Alloc(%d) returned a buffer of length %d, want nil", tc.n, len(b))
				_ = Free(b)
			}
		})
	}
}

func TestGetStartPtr(t *testing.T) {
	str := fmt.Sprintf("<memcall> could not deallocate %p", _getStartPtr(nil))
	if !strings.HasPrefix(str, "<memcall> could not deallocate") {
		t.Error("Formatted start pointer error is", str)
	}

	str = fmt.Sprintf("<memcall> could not deallocate %p", _getStartPtr([]byte{}))
	if !strings.HasPrefix(str, "<memcall> could not deallocate") {
		t.Error("Formatted start pointer error is", str)
	}

	str = fmt.Sprintf("<memcall> could not deallocate %p", _getStartPtr([]byte{1, 2, 3}))
	if !strings.HasPrefix(str, "<memcall> could not deallocate") {
		t.Error("Formatted start pointer error is", str)
	}
}

// lockHintCase is one row of a platform's lockHint table.
type lockHintCase struct {
	err  error
	name string
	want string
}

// checkLockHints runs a platform's lockHint rows. Each error is checked bare
// and wrapped, because Lock's callers may wrap it again. A hint must read as a
// statement that continues the message: it starts with ", " and never guesses
// with a question mark.
func checkLockHints(t *testing.T, cases []lockHintCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := lockHint(tc.err); got != tc.want {
				t.Errorf("lockHint(%v) = %q, want %q", tc.err, got, tc.want)
			}
			if tc.err != nil {
				wrapped := fmt.Errorf("wrapped: %w", tc.err)
				if got := lockHint(wrapped); got != tc.want {
					t.Errorf("lockHint(wrapped %v) = %q, want %q", tc.err, got, tc.want)
				}
			}
			if tc.want != "" && !strings.HasPrefix(tc.want, ", ") {
				t.Errorf("hint %q does not start with %q", tc.want, ", ")
			}
			if strings.Contains(tc.want, "?") {
				t.Errorf("hint %q guesses with a question mark", tc.want)
			}
		})
	}
}

// TestRejectsRangeStartingMidPage checks that Lock, Unlock, and Protect refuse
// a range inside a live buffer that does not start on a page boundary, and that
// Free refuses it as not being a whole buffer. The buffer is locked first, so
// Unlock is refused for its alignment and not for a missing lock.
func TestRejectsRangeStartingMidPage(t *testing.T) {
	ps := os.Getpagesize()
	b, err := Alloc(2 * ps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := Free(b); err != nil {
			t.Errorf("Free() = %v, want nil", err)
		}
	})
	if err := Lock(b); err != nil {
		t.Fatal(err)
	}
	for i := range b {
		b[i] = 0xAA
	}

	for _, part := range []struct {
		name string
		b    []byte
	}{
		{name: "one byte in", b: b[1:]},
		{name: "one byte before the second page", b: b[ps-1:]},
		{name: "one byte into the second page", b: b[ps+1:]},
	} {
		for _, tc := range []struct {
			call func(b []byte) error
			name string
			want string
		}{
			{name: "Lock", call: Lock, want: ErrUnaligned},
			{name: "Unlock", call: Unlock, want: ErrUnaligned},
			{name: "Protect NoAccess", call: func(b []byte) error { return Protect(b, NoAccess()) }, want: ErrUnaligned},
			{name: "Protect ReadOnly", call: func(b []byte) error { return Protect(b, ReadOnly()) }, want: ErrUnaligned},
			{name: "Free", call: Free, want: ErrNotAllocated},
		} {
			t.Run(tc.name+"/"+part.name, func(t *testing.T) {
				if err := tc.call(part.b); err == nil || err.Error() != tc.want {
					t.Errorf("got %v, want %q", err, tc.want)
				}
			})
		}
	}

	// Every refusal must have left the buffer readable, writable, and locked.
	for i := range b {
		if b[i] != 0xAA {
			t.Fatalf("b[%d] = %#x after the refused calls, want 0xaa", i, b[i])
		}
	}
	b[0] = 0xAA
	if !isLocked(b) {
		t.Error("a refused call cleared the lock record")
	}
}
