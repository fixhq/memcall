package memcall

import (
	"slices"
	"sort"
	"sync"
)

// allocation is one live buffer returned by Alloc: where it starts and how many
// bytes it holds.
type allocation struct {
	start uintptr
	size  uintptr
}

// registry holds every live allocation, sorted by start address, so that Lock,
// Unlock, Protect, and Free can refuse memory that Alloc did not hand out.
// Allocations never overlap, so the entry with the greatest start at or below
// an address is the only one that can contain it.
//
// registryMu guards the slice only. It is not held across a system call: a
// caller that uses a buffer on one goroutine while freeing it on another is
// racing with itself, with or without the registry.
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
// allocation. The comparison is written so that it cannot overflow.
func contains(start, size uintptr) bool {
	registryMu.Lock()
	defer registryMu.Unlock()

	i := find(start)
	if i < 0 {
		return false
	}
	offset := start - registry[i].start
	return offset < registry[i].size && size <= registry[i].size-offset
}
