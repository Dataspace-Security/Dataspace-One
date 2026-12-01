//go:build windows

package backup

import (
	"syscall"
	"unsafe"
)

var procGetDiskFreeEx = syscall.NewLazyDLL("kernel32.dll").NewProc("GetDiskFreeSpaceExW")

// freeSpace returns the fraction of free bytes on the volume containing path.
// A call that fails reports the volume as full enough to skip pruning, so a
// Windows backup is not deleted because the free-space call could not be made.
func freeSpace(path string) float64 {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 1.0
	}
	var avail, total, free uint64
	r, _, _ := procGetDiskFreeEx.Call(
		uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&avail)),
		uintptr(unsafe.Pointer(&total)),
		uintptr(unsafe.Pointer(&free)),
	)
	if r == 0 || total == 0 {
		return 1.0
	}
	return float64(free) / float64(total)
}

func needsPrune(path string) bool {
	return freeSpace(path) < 0.10
}
