//go:build windows

package memcall

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	winreg "golang.org/x/sys/windows/registry"
)

// TestLockHint checks the hint for each error this platform documents, and
// that every other error gets none.
func TestLockHint(t *testing.T) {
	checkLockHints(t, []lockHintCase{
		{name: "working-set quota", err: windows.ERROR_WORKING_SET_QUOTA, want: ", working-set quota reached; see SetProcessWorkingSetSize"},
		{name: "no access is not a quota", err: windows.ERROR_NOACCESS, want: ""},
		{name: "invalid parameter", err: windows.ERROR_INVALID_PARAMETER, want: ""},
		{name: "nil", err: nil, want: ""},
		{name: "unrelated error", err: errors.New("unrelated"), want: ""},
	})
}

// TestDisableCoreDumpsWithoutWER checks that DisableCoreDumps returns an error,
// and does not panic, when the WER procedure cannot be loaded.
func TestDisableCoreDumpsWithoutWER(t *testing.T) {
	orig := procWerAddExcludedApplication
	t.Cleanup(func() { procWerAddExcludedApplication = orig })
	procWerAddExcludedApplication = windows.NewLazySystemDLL("memcall-no-such-library.dll").NewProc("WerAddExcludedApplication")

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("DisableCoreDumps panicked: %v", r)
		}
	}()

	err := DisableCoreDumps()
	if err == nil {
		t.Fatal("DisableCoreDumps() = nil, want an error")
	}
	if want := "<memcall> Windows Error Reporting is unavailable [Err: "; !strings.HasPrefix(err.Error(), want) {
		t.Errorf("error text = %q, want prefix %q", err, want)
	}
}

// TestDisableCoreDumpsRegistersFileName checks what DisableCoreDumps leaves in
// the registry: an entry named after this program's file name, with no path,
// in the current user's WER exclusion list. It removes the entry afterwards.
func TestDisableCoreDumpsRegistersFileName(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(exe)

	t.Cleanup(func() {
		name16, err := windows.UTF16PtrFromString(name)
		if err != nil {
			t.Errorf("encode %q: %v", name, err)
			return
		}
		r, _, _ := modwer.NewProc("WerRemoveExcludedApplication").Call(uintptr(unsafe.Pointer(name16)), 0)
		runtime.KeepAlive(name16)
		if int32(r) < 0 {
			t.Errorf("WerRemoveExcludedApplication(%q) failed [HRESULT: 0x%08x]", name, uint32(r))
		}
	})

	if err := DisableCoreDumps(); err != nil {
		t.Fatalf("DisableCoreDumps() = %v, want nil", err)
	}

	const listKey = `Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications`
	key, err := winreg.OpenKey(winreg.CURRENT_USER, listKey, winreg.QUERY_VALUE)
	if err != nil {
		t.Fatalf("open HKCU\\%s: %v", listKey, err)
	}
	defer key.Close()

	entries, err := key.ReadValueNames(-1)
	if err != nil {
		t.Fatalf("read HKCU\\%s: %v", listKey, err)
	}
	found := false
	for _, entry := range entries {
		if strings.EqualFold(entry, name) {
			found = true
		}
		if strings.ContainsAny(entry, `\/`) && strings.EqualFold(filepath.Base(entry), name) {
			t.Errorf("exclusion list holds a path, %q, want the file name alone", entry)
		}
	}
	if !found {
		t.Errorf("exclusion list %q has no entry for %q", entries, name)
	}
}
