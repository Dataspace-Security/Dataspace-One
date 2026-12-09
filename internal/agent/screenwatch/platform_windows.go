//go:build windows

package screenwatch

import (
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// New is the Windows platform: every profile's capture folders, and the
// running processes.
//
// Not verified on Windows: this compiles and vets for windows/amd64 on every
// change; the watch itself is tested with a fake platform.
func New() Platform { return winPlatform{} }

type winPlatform struct{}

func (winPlatform) Folders() []Folder {
	root := filepath.Join(os.Getenv("SystemDrive")+`\`, "Users")
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []Folder
	for _, e := range entries {
		n := strings.ToLower(e.Name())
		if !e.IsDir() || n == "public" || n == "default" || n == "default user" || n == "all users" {
			continue
		}
		home := filepath.Join(root, e.Name())
		dedicated := []string{
			filepath.Join(home, "Pictures", "Screenshots"),
			filepath.Join(home, "Videos", "Captures"),
		}
		if od, _ := filepath.Glob(filepath.Join(home, "OneDrive*", "Pictures", "Screenshots")); len(od) > 0 {
			dedicated = append(dedicated, od...)
		}
		for _, d := range dedicated {
			out = append(out, Folder{Path: d, User: e.Name(), AnyImage: true})
		}
		out = append(out, Folder{Path: filepath.Join(home, "Desktop"), User: e.Name()},
			Folder{Path: filepath.Join(home, "Pictures"), User: e.Name()})
	}
	return out
}

func (winPlatform) Processes() ([]Proc, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	var out []Proc
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		out = append(out, Proc{PID: int(pe.ProcessID), Exe: windows.UTF16ToString(pe.ExeFile[:])})
	}
	return out, nil
}

// ScreenRecordingHolders: Windows has no per-app screen-capture permission
// list; any desktop app can call the capture APIs.
func (winPlatform) ScreenRecordingHolders() ([]string, error) { return nil, errNotHere }
