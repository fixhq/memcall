//go:build aix || dragonfly || netbsd || openbsd || solaris || windows || (freebsd && !(amd64 || arm64 || riscv64))

package memcall

import "errors"

// DisableTracing is not available on this platform and always returns
// ErrUnsupported. memcall knows no call here that keeps other processes of the
// same user from attaching to this one, so it reports that plainly instead of
// returning a success that protects nothing. DisableCoreDumps still applies.
func DisableTracing() error {
	return errors.New(ErrUnsupported)
}
