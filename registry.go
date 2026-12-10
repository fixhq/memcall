package memcall

import (
	"os"
	"slices"
	"sort"
	"sync"
)

// allocation is one live buffer returned by Alloc: where it starts, how many
// bytes it holds, and which of its pages Lock has locked. locked has one entry
// per page and stays nil until the first Lock.
type allocation struct {
	locked []bool
	start  uintptr
	size   uintptr
}

// registry holds every live allocation, sorted by start address, so that Lock,
// Unlock, Protect, and Free can refuse memory that Alloc did not hand out.
// Allocations never overlap, so the entry with the greatest start at or below
// an address is the only one that can contain it.
//
// registryMu guards the slice and the lock record inside each entry. It is not
// held across a system call: a caller that uses a buffer on one goroutine while
// freeing or unlocking it on another is racing with itself, with or without the
// registry.
var (
	registryMu sync.Mutex
	registry   []allocation
)

// span returns the start address and length of a non-empty buffer.
func span(b []byte) (start, size uintptr) {
	return uintptr(_getStartPtr(b)), uintptr(len(b))
}

// find returns the index of the allocation with the greatest start at or below
// addr, or -1 when there is none. The caller holds registryMu.
func find(addr uintptr) int {
	return sort.Search(len(registry), func(i int) bool { return registry[i].start > addr }) - 1
}

// register records start and size as a live allocation.
func register(start, size uintptr) {
	registryMu.Lock()
	defer registryMu.Unlock()

	registry = slices.Insert(registry, find(start)+1, allocation{start: start, size: size})
}

// take removes the allocation that begins at start and is exactly size bytes
// long, and reports whether there was one. A sub-range of an allocation is not
// a match: only the whole buffer Alloc returned can be freed.
func take(start, size uintptr) bool {
	registryMu.Lock()
	defer registryMu.Unlock()

	i := find(start)
	if i < 0 || registry[i].start != start || registry[i].size != size {
		return false
	}
	registry = slices.Delete(registry, i, i+1)
	return true
}

// contains reports whether the size bytes at start all lie inside one live
// allocation.
func contains(start, size uintptr) bool {
	registryMu.Lock()
	defer registryMu.Unlock()

	return lookup(start, size) != nil
}

// pages returns the half-open range of page indexes within a that the size
// bytes at start touch. The caller has checked that the range lies inside a
// and starts on a page boundary. The end is rounded up, as the kernel rounds
// it: a range that ends mid-page still covers that whole page.
func (a *allocation) pages(start, size uintptr) (first, end int) {
	ps := uintptr(os.Getpagesize())
	offset := start - a.start
	return int(offset / ps), int((offset + size + ps - 1) / ps)
}

// lookup returns the live allocation that holds all size bytes at start, or
// nil. The comparison is written so that it cannot overflow. The pointer is
// valid only while the caller holds registryMu.
func lookup(start, size uintptr) *allocation {
	i := find(start)
	if i < 0 {
		return nil
	}
	a := &registry[i]
	offset := start - a.start
	if offset >= a.size || size > a.size-offset {
		return nil
	}
	return a
}

// markLocked records that Lock has locked every page of b. It does nothing if b
// is no longer inside a live allocation.
func markLocked(b []byte) {
	setLocked(b, true)
}

// markUnlocked records that Unlock has unlocked every page of b.
func markUnlocked(b []byte) {
	setLocked(b, false)
}

// setLocked sets the lock record for every page of b. The record is created
// on the first Lock of a buffer.
func setLocked(b []byte, locked bool) {
	start, size := span(b)

	registryMu.Lock()
	defer registryMu.Unlock()

	a := lookup(start, size)
	if a == nil {
		return
	}
	if a.locked == nil {
		if !locked {
			return
		}
		_, total := a.pages(a.start, a.size)
		a.locked = make([]bool, total)
	}
	first, end := a.pages(start, size)
	for i := first; i < end; i++ {
		a.locked[i] = locked
	}
}

// isLocked reports whether Lock has locked every page of b. A buffer that is
// not inside a live allocation is not locked.
func isLocked(b []byte) bool {
	start, size := span(b)

	registryMu.Lock()
	defer registryMu.Unlock()

	a := lookup(start, size)
	if a == nil || a.locked == nil {
		return false
	}
	first, end := a.pages(start, size)
	for i := first; i < end; i++ {
		if !a.locked[i] {
			return false
		}
	}
	return true
}

// notLocked returns the parts of b whose pages Lock has not locked, as runs of
// whole pages in address order (the last run is cut off where b ends). It
// returns nothing if b is not inside a live allocation.
func notLocked(b []byte) [][]byte {
	start, size := span(b)
	ps := os.Getpagesize()

	registryMu.Lock()
	defer registryMu.Unlock()

	a := lookup(start, size)
	if a == nil {
		return nil
	}
	first, end := a.pages(start, size)

	var runs [][]byte
	for i := first; i < end; {
		if a.locked != nil && a.locked[i] {
			i++
			continue
		}
		j := i
		for j < end && (a.locked == nil || !a.locked[j]) {
			j++
		}
		runs = append(runs, b[(i-first)*ps:min((j-first)*ps, len(b))])
		i = j
	}
	return runs
}
