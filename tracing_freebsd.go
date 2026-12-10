//go:build freebsd && (amd64 || arm64 || riscv64)

package memcall

import (
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// procctl(2) values from sys/procctl.h and sys/wait.h. x/sys has no wrapper
// for the call.
const (
	procctlIDTypePID       = 0 // P_PID
	procctlTraceCtl        = 7 // PROC_TRACE_CTL
	procctlTraceStatus     = 8 // PROC_TRACE_STATUS
	procctlTraceCtlEnable  = 1 // PROC_TRACE_CTL_ENABLE
	procctlTraceCtlDisable = 2 // PROC_TRACE_CTL_DISABLE
)

// procctlSelf makes a procctl(2) call on this process. data is read and
// written by the kernel. The id argument is a 64-bit id_t, which is why this
// file is built for 64-bit targets only: there it fills one argument slot.
func procctlSelf(command int, data *int32) error {
	_, _, errno := unix.Syscall6(unix.SYS_PROCCTL, procctlIDTypePID, uintptr(os.Getpid()), uintptr(command), uintptr(unsafe.Pointer(data)), 0, 0)
	runtime.KeepAlive(data)
	if errno != 0 {
		return errno
	}
	return nil
}

// DisableTracing turns off tracing of the process (procctl PROC_TRACE_CTL with
// PROC_TRACE_CTL_DISABLE). Call it in addition to DisableCoreDumps when other
// processes of the same user are not trusted.
//
// While tracing is disabled, ptrace attachment, ktrace, and core dumps are all
// refused for the process. Child processes inherit the setting, and it is
// reset when the process executes a new program. Nothing in memcall calls
// DisableTracing: it is opt-in because it also stops a developer attaching a
// debugger.
func DisableTracing() error {
	disable := int32(procctlTraceCtlDisable)
	if err := procctlSelf(procctlTraceCtl, &disable); err != nil {
		return fmt.Errorf("<memcall> could not disable tracing of the process [Err: %w]", err)
	}

	return nil
}
