//go:build windows

package throttle

import (
	"context"
	"encoding/binary"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32              = windows.NewLazySystemDLL("kernel32.dll")
	procSetThreadPriority = kernel32.NewProc("SetThreadPriority")
	wtsapi32              = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuerySession   = wtsapi32.NewProc("WTSQuerySessionInformationW")
	ole32                 = windows.NewLazySystemDLL("ole32.dll")
	procCoCreateInstance  = ole32.NewProc("CoCreateInstance")
)

// lowerProcessPriority puts the agent in BELOW_NORMAL_PRIORITY_CLASS, one
// step down, unless it is already there or lower.
func lowerProcessPriority() error {
	h := windows.CurrentProcess()
	if cls, err := windows.GetPriorityClass(h); err == nil &&
		(cls == windows.BELOW_NORMAL_PRIORITY_CLASS || cls == windows.IDLE_PRIORITY_CLASS) {
		return nil
	}
	return windows.SetPriorityClass(h, windows.BELOW_NORMAL_PRIORITY_CLASS)
}

// threadModeBackgroundBegin puts the calling thread in background processing
// mode: lowest scheduling priority, very low I/O priority and low memory
// priority. It can only be applied to the calling thread.
const threadModeBackgroundBegin = 0x00010000

func enterBackground() error {
	r, _, err := procSetThreadPriority.Call(uintptr(windows.CurrentThread()), threadModeBackgroundBegin)
	if r == 0 {
		return err
	}
	return nil
}

// WTSQuerySessionInformationW with WTSSessionInfo returns a WTSINFOW. Read by
// offset rather than through a Go struct, because the C layout pads before its
// LARGE_INTEGER fields in a way Go's 386 layout does not: five LARGE_INTEGERs
// start at byte 176 -- connect, disconnect, last input, logon, current time,
// all in 100 ns units.
const (
	wtsSessionInfo     = 24
	wtsInfoTimes       = 176
	wtsInfoLastInput   = wtsInfoTimes + 16
	wtsInfoCurrentTime = wtsInfoTimes + 32
	wtsInfoSize        = wtsInfoTimes + 40
)

// idleTime reads the console session's last input time from Remote Desktop
// Services, which a service in session 0 can ask about another session
// (GetLastInputInfo would only see session 0, where nobody types). Windows
// leaves the field zero on some versions for the console session; that is
// reported as unknown.
func idleTime() (time.Duration, bool) {
	session := windows.WTSGetActiveConsoleSessionId()
	if session == 0xFFFFFFFF {
		return 24 * time.Hour, true // nobody at the console
	}
	var buf *byte
	var n uint32
	r, _, _ := procWTSQuerySession.Call(0, uintptr(session), wtsSessionInfo,
		uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || buf == nil {
		return 0, false
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
	if n < wtsInfoSize {
		return 0, false
	}
	b := unsafe.Slice(buf, n)
	return wtsIdle(b)
}

func wtsIdle(b []byte) (time.Duration, bool) {
	last := int64(binary.LittleEndian.Uint64(b[wtsInfoLastInput:]))
	now := int64(binary.LittleEndian.Uint64(b[wtsInfoCurrentTime:]))
	if last <= 0 || now <= 0 || now < last {
		return 0, false
	}
	return time.Duration(now-last) * 100, true
}

// INetworkCostManager, from the Network List Manager. GetCost reports the
// cost of the machine's connectivity as a whole (no destination given).
var (
	clsidNetworkListManager = windows.GUID{Data1: 0xDCB00C01, Data2: 0x570F, Data3: 0x4A9B,
		Data4: [8]byte{0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B}}
	iidNetworkCostManager = windows.GUID{Data1: 0xDCB00008, Data2: 0x570F, Data3: 0x4A9B,
		Data4: [8]byte{0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B}}
)

const (
	clsctxAll = 0x17
	// NLM_CONNECTION_COST flags that mean the user pays by use or is near or
	// over a cap: fixed (a data plan), variable (per byte), over the limit,
	// roaming.
	nlmCostMetered = 0x2 | 0x4 | 0x10000 | 0x40000
)

type comObject struct{ vtbl *[6]uintptr }

func metered(ctx context.Context) bool {
	_ = ctx
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_MULTITHREADED); err == nil || err == syscall.Errno(1) {
		defer windows.CoUninitialize()
	}
	var obj *comObject
	r, _, _ := procCoCreateInstance.Call(uintptr(unsafe.Pointer(&clsidNetworkListManager)), 0, clsctxAll,
		uintptr(unsafe.Pointer(&iidNetworkCostManager)), uintptr(unsafe.Pointer(&obj)))
	if r != 0 || obj == nil {
		return false
	}
	this := uintptr(unsafe.Pointer(obj))
	defer syscall.SyscallN(obj.vtbl[2], this) // Release
	var cost uint32
	if hr, _, _ := syscall.SyscallN(obj.vtbl[3], this, uintptr(unsafe.Pointer(&cost)), 0); hr != 0 {
		return false
	}
	return cost&nlmCostMetered != 0
}
