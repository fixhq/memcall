//go:build freebsd

package memcall

import (
	"encoding/binary"
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// TestLockHint checks the hint for each error this platform documents, and
// that every other error gets none.
func TestLockHint(t *testing.T) {
	checkLockHints(t, []lockHintCase{
		{name: "EPERM is a missing privilege", err: unix.EPERM, want: ", security.bsd.unprivileged_mlock is 0 and the caller is not root"},
		{name: "ENOMEM names all three documented causes", err: unix.ENOMEM, want: ", locked-memory limit reached, range not allocated, or page fault error"},
		{name: "EAGAIN is not documented", err: unix.EAGAIN, want: ""},
		{name: "EINVAL", err: unix.EINVAL, want: ""},
		{name: "nil", err: nil, want: ""},
		{name: "unrelated error", err: errors.New("unrelated"), want: ""},
	})
}

// TestLockHonorsMemlockLimit checks, against the real kernel, what Lock returns
// under RLIMIT_MEMLOCK and under security.bsd.unprivileged_mlock. With that
// sysctl at 0 an unprivileged Lock is EPERM whatever the limit. Otherwise a
// limit smaller than the buffer is ENOMEM.
func TestLockHonorsMemlockLimit(t *testing.T) {
	ps := uint64(os.Getpagesize())

	unprivilegedMlock, err := unix.SysctlUint32("security.bsd.unprivileged_mlock")
	if err != nil {
		t.Fatalf("read security.bsd.unprivileged_mlock: %v", err)
	}
	if unprivilegedMlock == 0 && os.Geteuid() != 0 {
		const hint = ", security.bsd.unprivileged_mlock is 0 and the caller is not root"
		checkMemlockLimit(t, []memlockCase{
			{name: "mlock disabled, limit of sixteen pages", limit: 16 * ps, wantErr: unix.EPERM, wantHint: hint},
		})
		return
	}

	const hint = ", locked-memory limit reached, range not allocated, or page fault error"
	checkMemlockLimit(t, []memlockCase{
		{name: "limit of zero", limit: 0, wantErr: unix.ENOMEM, wantHint: hint},
		{name: "limit of one page", limit: ps, wantErr: unix.ENOMEM, wantHint: hint},
		{name: "limit of sixteen pages", limit: 16 * ps, wantErr: nil, wantHint: ""},
	})
}

// Flags of a memory map entry, from sys/user.h (KVME_FLAG_*).
const (
	kvmeFlagNoCoreDump = 0x4
	kvmeFlagUserWired  = 0x40
)

// mapEntryFlags returns the kernel's flags for the map entry that holds addr,
// read from the kern.proc.vmmap sysctl. Each record is a struct kinfo_vmentry
// (sys/user.h) cut short to kve_structsize bytes: the size and type as two
// 32-bit integers, then the start and end addresses, an offset and a file id
// as four 64-bit integers, a 32-bit device id, and the 32-bit flags at byte 44.
func mapEntryFlags(t *testing.T, addr uintptr) uint32 {
	t.Helper()
	raw, err := unix.SysctlRaw("kern.proc.vmmap", os.Getpid())
	if err != nil {
		t.Fatalf("sysctl kern.proc.vmmap: %v", err)
	}

	const flagsEnd = 48
	for len(raw) >= flagsEnd {
		size := int(binary.LittleEndian.Uint32(raw[0:4]))
		if size < flagsEnd || size > len(raw) {
			t.Fatalf("kern.proc.vmmap record claims %d bytes with %d left", size, len(raw))
		}
		start := binary.LittleEndian.Uint64(raw[8:16])
		end := binary.LittleEndian.Uint64(raw[16:24])
		if uint64(addr) >= start && uint64(addr) < end {
			return binary.LittleEndian.Uint32(raw[44:48])
		}
		raw = raw[size:]
	}
	t.Fatalf("no entry in kern.proc.vmmap holds %#x", addr)
	return 0
}

// TestAllocAndLockSetKernelFlags checks, in the kernel's own view of the
// mapping, what Alloc and Lock promise on FreeBSD: the buffer is left out of
// core dumps from the moment it is allocated, and it is wired only between Lock
// and Unlock.
func TestAllocAndLockSetKernelFlags(t *testing.T) {
	b, err := Alloc(os.Getpagesize())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = Free(b) })
	addr, _ := span(b)

	flags := mapEntryFlags(t, addr)
	if flags&kvmeFlagNoCoreDump == 0 {
		t.Errorf("after Alloc the entry has flags %#x, want NOCOREDUMP (%#x)", flags, kvmeFlagNoCoreDump)
	}
	if flags&kvmeFlagUserWired != 0 {
		t.Errorf("after Alloc the entry has flags %#x, want no USER_WIRED before Lock", flags)
	}

	if err := Lock(b); err != nil {
		t.Fatal(err)
	}
	flags = mapEntryFlags(t, addr)
	if flags&kvmeFlagUserWired == 0 || flags&kvmeFlagNoCoreDump == 0 {
		t.Errorf("after Lock the entry has flags %#x, want USER_WIRED (%#x) and NOCOREDUMP", flags, kvmeFlagUserWired)
	}

	if err := Unlock(b); err != nil {
		t.Fatal(err)
	}
	if flags := mapEntryFlags(t, addr); flags&kvmeFlagUserWired != 0 {
		t.Errorf("after Unlock the entry has flags %#x, want no USER_WIRED", flags)
	}
}
