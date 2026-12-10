package memcall

import (
	"math"
	"os"
	"slices"
	"testing"
	"unsafe"
)

// withEmptyRegistry swaps in an empty registry for the test and puts the real
// one back afterwards, so a test can register made-up addresses. The tests that
// use it must not run in parallel: they replace a package variable.
func withEmptyRegistry(t *testing.T) {
	t.Helper()
	registryMu.Lock()
	saved := registry
	registry = nil
	registryMu.Unlock()

	t.Cleanup(func() {
		registryMu.Lock()
		registry = saved
		registryMu.Unlock()
	})
}

// TestRegistryContains checks which ranges count as inside a live allocation.
// The addresses are made up; nothing is read or written through them.
func TestRegistryContains(t *testing.T) {
	withEmptyRegistry(t)

	// Two allocations that touch (0x4000 ends where 0x6000 begins), one that
	// stands alone, and one that ends at the top of the address space.
	// Registered out of order on purpose.
	const top = math.MaxUint
	register(0x10000, 0x1000)
	register(0x4000, 0x2000)
	register(top-0xfff, 0x1000)
	register(0x6000, 0x2000)

	for _, tc := range []struct {
		name  string
		start uintptr
		size  uintptr
		want  bool
	}{
		{name: "whole allocation", start: 0x4000, size: 0x2000, want: true},
		{name: "first page", start: 0x4000, size: 0x1000, want: true},
		{name: "second page", start: 0x5000, size: 0x1000, want: true},
		{name: "one byte at the last address", start: 0x5fff, size: 1, want: true},
		{name: "runs one byte past the end", start: 0x5000, size: 0x1001, want: false},
		{name: "spans two touching allocations", start: 0x4000, size: 0x4000, want: false},
		{name: "starts in one, ends in the next", start: 0x5000, size: 0x2000, want: false},
		{name: "second of the touching pair", start: 0x6000, size: 0x2000, want: true},
		{name: "below every allocation", start: 0x1000, size: 0x1000, want: false},
		{name: "in the gap after an allocation", start: 0x8000, size: 0x1000, want: false},
		{name: "ends where an allocation begins", start: 0x3000, size: 0x1000, want: false},
		{name: "starts before, ends inside", start: 0x3000, size: 0x2000, want: false},
		{name: "standalone allocation", start: 0x10000, size: 0x1000, want: true},
		{name: "just past the standalone one", start: 0x11000, size: 1, want: false},
		{name: "allocation at the top of the address space", start: top - 0xfff, size: 0x1000, want: true},
		{name: "size that would wrap past zero", start: top - 0xfff, size: top, want: false},
		{name: "huge size from a low start", start: 0x4000, size: top, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := contains(tc.start, tc.size); got != tc.want {
				t.Errorf("contains(%#x, %#x) = %t, want %t", tc.start, tc.size, got, tc.want)
			}
		})
	}
}

// TestRegistryTake checks that only a whole allocation can be taken, and only
// once, and that the rest stay in address order.
func TestRegistryTake(t *testing.T) {
	withEmptyRegistry(t)
	register(0x9000, 0x1000)
	register(0x4000, 0x2000)
	register(0x6000, 0x2000)

	for _, tc := range []struct {
		name  string
		start uintptr
		size  uintptr
		want  bool
	}{
		{name: "first page of an allocation", start: 0x4000, size: 0x1000, want: false},
		{name: "second page of an allocation", start: 0x5000, size: 0x1000, want: false},
		{name: "right start, too long", start: 0x4000, size: 0x4000, want: false},
		{name: "unknown address", start: 0x1000, size: 0x1000, want: false},
		{name: "whole allocation", start: 0x4000, size: 0x2000, want: true},
		{name: "same allocation again", start: 0x4000, size: 0x2000, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := take(tc.start, tc.size); got != tc.want {
				t.Errorf("take(%#x, %#x) = %t, want %t", tc.start, tc.size, got, tc.want)
			}
		})
	}

	var starts []uintptr
	for _, a := range registry {
		starts = append(starts, a.start)
	}
	if want := []uintptr{0x6000, 0x9000}; !slices.Equal(starts, want) {
		t.Errorf("remaining allocations start at %#x, want %#x", starts, want)
	}
	if contains(0x4000, 0x1000) {
		t.Error("a taken allocation still counts as live")
	}
}

// heapPage returns one page-aligned page of ordinary Go memory, filled with
// 0xAA. It passes the alignment check, so only the registry stands between it
// and a system call.
func heapPage(t *testing.T) []byte {
	t.Helper()
	ps := os.Getpagesize()
	backing := make([]byte, 2*ps)
	offset := (ps - int(uintptr(unsafe.Pointer(&backing[0]))%uintptr(ps))) % ps
	page := backing[offset : offset+ps : offset+ps]
	for i := range page {
		page[i] = 0xAA
	}
	return page
}

// allAA reports whether every byte of b is still 0xAA.
func allAA(b []byte) bool {
	for i := range b {
		if b[i] != 0xAA {
			return false
		}
	}
	return true
}

// TestFreeRefusesWhatAllocDidNotReturn checks that Free refuses, and leaves
// untouched, anything that is not a whole live buffer from Alloc. Before the
// registry a second Free crashed the process inside the wipe.
func TestFreeRefusesWhatAllocDidNotReturn(t *testing.T) {
	ps := os.Getpagesize()

	t.Run("part of a buffer", func(t *testing.T) {
		b, err := Alloc(2 * ps)
		if err != nil {
			t.Fatal(err)
		}
		for i := range b {
			b[i] = 0xAA
		}
		for _, part := range []struct {
			name string
			b    []byte
		}{
			{name: "first page", b: b[:ps:ps]},
			{name: "second page", b: b[ps:]},
			{name: "all but the last byte", b: b[: len(b)-1 : len(b)-1]},
		} {
			if err := Free(part.b); err == nil || err.Error() != ErrNotAllocated {
				t.Errorf("Free(%s) = %v, want %q", part.name, err, ErrNotAllocated)
			}
		}
		if !allAA(b) {
			t.Error("a refused Free changed the buffer")
		}
		if err := Free(b); err != nil {
			t.Errorf("Free(whole buffer) = %v, want nil", err)
		}
	})

	t.Run("a buffer already freed", func(t *testing.T) {
		b, err := Alloc(ps)
		if err != nil {
			t.Fatal(err)
		}
		if err := Free(b); err != nil {
			t.Fatalf("first Free() = %v, want nil", err)
		}
		if err := Free(b); err == nil || err.Error() != ErrNotAllocated {
			t.Errorf("second Free() = %v, want %q", err, ErrNotAllocated)
		}
	})

	t.Run("Go heap memory", func(t *testing.T) {
		page := heapPage(t)
		if err := Free(page); err == nil || err.Error() != ErrNotAllocated {
			t.Errorf("Free(heap page) = %v, want %q", err, ErrNotAllocated)
		}
		if !allAA(page) {
			t.Error("a refused Free changed the heap page")
		}
	})
}

// TestCallsRefuseWhatAllocDidNotReturn checks that Lock, Unlock, and Protect
// refuse page-aligned memory that is not inside a live Alloc buffer.
func TestCallsRefuseWhatAllocDidNotReturn(t *testing.T) {
	freed, err := Alloc(os.Getpagesize())
	if err != nil {
		t.Fatal(err)
	}
	if err := Free(freed); err != nil {
		t.Fatal(err)
	}

	for _, buf := range []struct {
		name string
		b    []byte
	}{
		{name: "Go heap memory", b: heapPage(t)},
		{name: "a freed buffer", b: freed},
	} {
		for _, tc := range []struct {
			name string
			call func(b []byte) error
		}{
			{name: "Lock", call: Lock},
			{name: "Unlock", call: Unlock},
			{name: "Protect NoAccess", call: func(b []byte) error { return Protect(b, NoAccess()) }},
			{name: "Protect ReadWrite", call: func(b []byte) error { return Protect(b, ReadWrite()) }},
		} {
			t.Run(tc.name+"/"+buf.name, func(t *testing.T) {
				if err := tc.call(buf.b); err == nil || err.Error() != ErrNotAllocated {
					t.Errorf("got %v, want %q", err, ErrNotAllocated)
				}
			})
		}
	}
}

// TestCallsAcceptRangeInsideBuffer checks that a page-aligned range inside a
// live buffer is accepted. memguard relies on this: it locks and protects the
// inner pages and the guard pages of one buffer separately.
func TestCallsAcceptRangeInsideBuffer(t *testing.T) {
	ps := os.Getpagesize()
	b, err := Alloc(3 * ps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := Free(b); err != nil {
			t.Errorf("Free() = %v, want nil", err)
		}
	})

	for _, part := range []struct {
		name string
		b    []byte
	}{
		{name: "first page", b: b[:ps]},
		{name: "middle page", b: b[ps : 2*ps]},
		{name: "last two pages", b: b[ps:]},
		{name: "whole buffer", b: b},
	} {
		t.Run(part.name, func(t *testing.T) {
			if err := Lock(part.b); err != nil {
				t.Errorf("Lock() = %v, want nil", err)
			}
			if err := Protect(part.b, ReadOnly()); err != nil {
				t.Errorf("Protect(ReadOnly) = %v, want nil", err)
			}
			if err := Protect(part.b, ReadWrite()); err != nil {
				t.Errorf("Protect(ReadWrite) = %v, want nil", err)
			}
			if err := Unlock(part.b); err != nil {
				t.Errorf("Unlock() = %v, want nil", err)
			}
		})
	}
}

// TestUnlockRequiresLock checks, on real memory, that Unlock refuses any range
// with a page that Lock has not locked, unlocks nothing when it refuses, and
// that locks are not counted.
func TestUnlockRequiresLock(t *testing.T) {
	ps := os.Getpagesize()
	b, err := Alloc(3 * ps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := Free(b); err != nil {
			t.Errorf("Free() = %v, want nil", err)
		}
	})

	first, second, firstTwo := b[:ps], b[ps:2*ps], b[:2*ps]

	notLockedErr := func(step string, err error) {
		t.Helper()
		if err == nil || err.Error() != ErrNotLocked {
			t.Fatalf("%s: got %v, want %q", step, err, ErrNotLocked)
		}
	}
	ok := func(step string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: got %v, want nil", step, err)
		}
	}

	notLockedErr("Unlock of a buffer never locked", Unlock(b))

	ok("Lock of the first page", Lock(first))
	notLockedErr("Unlock of two pages when only the first is locked", Unlock(firstTwo))
	notLockedErr("Unlock of the second page, which is not locked", Unlock(second))
	if !isLocked(first) {
		t.Fatal("a refused Unlock cleared the record for the first page")
	}
	ok("Unlock of the first page", Unlock(first))
	notLockedErr("Unlock of the first page a second time", Unlock(first))

	ok("first Lock of two pages", Lock(firstTwo))
	ok("second Lock of the same two pages", Lock(firstTwo))
	ok("one Unlock after two Locks", Unlock(firstTwo))
	notLockedErr("a second Unlock after two Locks", Unlock(firstTwo))

	ok("Lock of the whole buffer", Lock(b))
	ok("Unlock of one page out of a locked buffer", Unlock(second))
	notLockedErr("Unlock of the whole buffer with its middle page unlocked", Unlock(b))
	ok("Unlock of the first page", Unlock(first))
	ok("Unlock of the last page", Unlock(b[2*ps:]))

	// A range that ends mid-page covers the whole page, as it does in the kernel.
	ok("Lock of ten bytes", Lock(b[:10]))
	if !isLocked(first) {
		t.Error("locking ten bytes did not record the whole first page as locked")
	}
	ok("Unlock of ten bytes", Unlock(b[:10]))
	if isLocked(first) {
		t.Error("unlocking ten bytes left the first page on record as locked")
	}
}

// TestLockRecordEndsWithBuffer checks that a new buffer never inherits the
// lock record of a freed one, even when it lands at the same address.
func TestLockRecordEndsWithBuffer(t *testing.T) {
	ps := os.Getpagesize()
	for range 8 {
		b, err := Alloc(ps)
		if err != nil {
			t.Fatal(err)
		}
		if isLocked(b) {
			t.Fatal("a fresh buffer is on record as locked")
		}
		if err := Lock(b); err != nil {
			t.Fatal(err)
		}
		if err := Free(b); err != nil {
			t.Fatal(err)
		}
		if isLocked(b) {
			t.Fatal("a freed buffer is on record as locked")
		}
	}
}

// TestNotLockedRuns checks which parts of a range are reported as having no
// lock on record. It registers a made-up allocation; nothing is read or
// written through it, and the byte slices are only measured.
func TestNotLockedRuns(t *testing.T) {
	withEmptyRegistry(t)
	ps := os.Getpagesize()

	// Six pages of real Go memory, so the sub-slices are valid to form. Only
	// the registry is told about them; no system call sees them.
	backing := make([]byte, 7*ps)
	offset := (ps - int(uintptr(unsafe.Pointer(&backing[0]))%uintptr(ps))) % ps
	b := backing[offset : offset+6*ps : offset+6*ps]
	register(span(b))

	page := func(first, count int) []byte { return b[first*ps : (first+count)*ps] }
	type run struct{ first, bytes int }
	describe := func(parts [][]byte) []run {
		var out []run
		for _, part := range parts {
			start, _ := span(part)
			base, _ := span(b)
			out = append(out, run{first: int(start-base) / ps, bytes: len(part)})
		}
		return out
	}

	if got, want := describe(notLocked(b)), []run{{first: 0, bytes: 6 * ps}}; !slices.Equal(got, want) {
		t.Errorf("nothing locked: got %+v, want %+v", got, want)
	}

	markLocked(page(1, 1))
	markLocked(page(4, 1))
	if got, want := describe(notLocked(b)), []run{{first: 0, bytes: ps}, {first: 2, bytes: 2 * ps}, {first: 5, bytes: ps}}; !slices.Equal(got, want) {
		t.Errorf("pages 1 and 4 locked: got %+v, want %+v", got, want)
	}
	if got, want := describe(notLocked(page(1, 1))), []run(nil); !slices.Equal(got, want) {
		t.Errorf("a locked page: got %+v, want none", got)
	}
	if got, want := describe(notLocked(page(1, 3))), []run{{first: 2, bytes: 2 * ps}}; !slices.Equal(got, want) {
		t.Errorf("pages 1 to 3: got %+v, want %+v", got, want)
	}
	// A range that ends mid-page: the run is cut off where the range ends.
	if got, want := describe(notLocked(b[2*ps:3*ps+10])), []run{{first: 2, bytes: ps + 10}}; !slices.Equal(got, want) {
		t.Errorf("range ending mid-page: got %+v, want %+v", got, want)
	}

	markLocked(b)
	if got := notLocked(b); len(got) != 0 {
		t.Errorf("everything locked: got %d runs, want none", len(got))
	}
	// The page after the allocation is page-aligned Go memory that the
	// registry was never told about.
	if got := notLocked(backing[offset+6*ps:]); got != nil {
		t.Errorf("memory outside the allocation: got %d runs, want none", len(got))
	}
}

// BenchmarkRegistryContains measures the lookup that Lock, Unlock, and Protect
// now make before their system call, with ten thousand buffers live.
func BenchmarkRegistryContains(b *testing.B) {
	registryMu.Lock()
	saved := registry
	registry = nil
	registryMu.Unlock()
	b.Cleanup(func() {
		registryMu.Lock()
		registry = saved
		registryMu.Unlock()
	})

	const live = 10000
	for i := range live {
		register(uintptr(0x100000+i*0x10000), 0x4000)
	}

	b.ResetTimer()
	for i := range b.N {
		if !contains(uintptr(0x100000+(i%live)*0x10000), 0x4000) {
			b.Fatal("a registered allocation was not found")
		}
	}
}

// BenchmarkProtect measures a whole Protect call, lookup and system call
// together, for comparison with BenchmarkRegistryContains.
func BenchmarkProtect(b *testing.B) {
	buf, err := Alloc(os.Getpagesize())
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = Free(buf) })

	b.ResetTimer()
	for i := range b.N {
		flag := ReadOnly()
		if i%2 == 1 {
			flag = ReadWrite()
		}
		if err := Protect(buf, flag); err != nil {
			b.Fatal(err)
		}
	}
}
