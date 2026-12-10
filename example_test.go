package memcall_test

import (
	"fmt"
	"os"

	"github.com/fixhq/memcall"
)

// Example holds a secret in memory that is locked out of swap and, once
// written, cannot be modified. The order matters: lock a buffer before
// protecting it, and free it when done.
func Example() {
	// Stop the kernel writing a core file for this process. On some
	// platforms this is the only thing that keeps a buffer out of a dump.
	if err := memcall.DisableCoreDumps(); err != nil {
		fmt.Println(err)
		return
	}

	// Only memory from Alloc is accepted by the other calls.
	secret, err := memcall.Alloc(os.Getpagesize())
	if err != nil {
		fmt.Println(err)
		return
	}

	// Keep the buffer out of swap, then fill it.
	if err := memcall.Lock(secret); err != nil {
		fmt.Println(err)
		return
	}
	n := copy(secret, "correct horse battery staple")

	// Make it read-only. A write to it now stops the program.
	if err := memcall.Protect(secret, memcall.ReadOnly()); err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(string(secret[:n]))

	// Free wipes the buffer, unlocks it, and returns the memory. It takes
	// the whole buffer, exactly as Alloc returned it, and only once.
	if err := memcall.Free(secret); err != nil {
		fmt.Println(err)
		return
	}
	if err := memcall.Free(secret); err != nil {
		fmt.Println(err)
	}

	// Output:
	// correct horse battery staple
	// <memcall> buffer is not a live buffer from Alloc
}
