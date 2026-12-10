//go:build !(aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris || windows)

package memcall

// memcall has no implementation for this target. Each supported target has its
// own file (memcall_<os>.go); Android builds the Linux one, iOS the Darwin one
// and illumos the Solaris one.
//
// The reference below is to a name that is deliberately not declared anywhere,
// so the build stops here with that name in the compiler's message instead of
// producing a package with no Lock, Alloc or Free. Failing at build time is the
// point: a memcall that compiled and then refused at run time would let a
// program that holds secrets ship without the protections it asked for.
var _ = memcall_does_not_support_this_operating_system
