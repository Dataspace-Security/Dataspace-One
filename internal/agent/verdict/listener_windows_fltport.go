//go:build windows

package verdict

// Windows half of the filter communication port client: the fltlib.dll calls.
// The framing and the reader loop are fltport.go, tested on every OS.
//
// NOT VERIFIED ON WINDOWS. This file compiles for windows/amd64 and
// windows/386; it has never run, because the driver it talks to
// (deploy/shims/windows/minifilter) has never been built, signed or loaded.
//
// Facts this file relies on, to check against the SDK docs before the first
// lab run:
//
//   - fltlib.dll exports FilterLoad, FilterConnectCommunicationPort,
//     FilterGetMessage, FilterReplyMessage and FilterSendMessage, all
//     returning HRESULT.
//   - A port handle opened without FLT_PORT_FLAG_SYNC_HANDLE is an
//     overlapped handle. FilterGetMessage with an OVERLAPPED returns
//     HRESULT_FROM_WIN32(ERROR_IO_PENDING) and completes through it. A
//     synchronous handle would serialise a blocked FilterGetMessage with
//     every FilterReplyMessage on the same handle, which is a deadlock
//     between our own readers and our own answers -- so overlapped it is.
//   - FilterReplyMessage's size includes FILTER_REPLY_HEADER; the driver's
//     ReplyBuffer receives only what follows it.
//   - FilterLoad needs SeLoadDriverPrivilege enabled in the caller's token.
//     LocalSystem holds it; we enable it explicitly rather than assume.

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	// NewLazySystemDLL loads from System32 only, so a fltlib.dll planted
	// beside the agent binary is never picked up.
	fltlib                             = windows.NewLazySystemDLL("fltlib.dll")
	procFilterLoad                     = fltlib.NewProc("FilterLoad")
	procFilterConnectCommunicationPort = fltlib.NewProc("FilterConnectCommunicationPort")
	procFilterGetMessage               = fltlib.NewProc("FilterGetMessage")
	procFilterReplyMessage             = fltlib.NewProc("FilterReplyMessage")
	procFilterSendMessage              = fltlib.NewProc("FilterSendMessage")
)

const (
	hrIOPending             uint32 = 0x800703E5 // HRESULT_FROM_WIN32(ERROR_IO_PENDING)
	hrAlreadyExists         uint32 = 0x800700B7 // HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)
	hrServiceAlreadyRunning uint32 = 0x80070420 // HRESULT_FROM_WIN32(ERROR_SERVICE_ALREADY_RUNNING)
)

// hresultErr turns a failed HRESULT into an error, unwrapping Win32 codes so
// errors.Is works on them.
func hresultErr(op string, hr uint32) error {
	if int32(hr) >= 0 {
		return nil
	}
	if hr&0xFFFF0000 == 0x80070000 {
		return fmt.Errorf("%s: %w", op, windows.Errno(hr&0xFFFF))
	}
	return fmt.Errorf("%s: HRESULT %#08x", op, hr)
}

var enablePrivilegeOnce sync.Once

func enableLoadDriverPrivilege() {
	enablePrivilegeOnce.Do(func() {
		var tok windows.Token
		if err := windows.OpenProcessToken(windows.CurrentProcess(),
			windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
			return
		}
		defer tok.Close()
		name, err := windows.UTF16PtrFromString("SeLoadDriverPrivilege")
		if err != nil {
			return
		}
		var luid windows.LUID
		if err := windows.LookupPrivilegeValue(nil, name, &luid); err != nil {
			return
		}
		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
		_ = windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
	})
}

// connectFilterPort loads the minifilter if it is not loaded and connects to
// its port.
//
// The driver is a demand-start service: nothing loads it at boot, and the
// agent loads it here, only in enforce mode (shim.go). That keeps the kernel
// out of the picture entirely on a monitor-mode machine, and means safe mode
// -- where the agent service does not run -- boots without it, which is the
// first line of the ADR-0004 control 4 kill switch.
func connectFilterPort() (FilterPort, error) {
	if err := fltlib.Load(); err != nil {
		return nil, fmt.Errorf("verdict: fltlib.dll: %w", err)
	}

	enableLoadDriverPrivilege()
	driver, err := windows.UTF16PtrFromString(FilterDriverName)
	if err != nil {
		return nil, err
	}
	r, _, _ := procFilterLoad.Call(uintptr(unsafe.Pointer(driver)))
	loadErr := error(nil)
	if hr := uint32(r); hr != 0 && hr != hrAlreadyExists && hr != hrServiceAlreadyRunning {
		// Not fatal on its own: the driver may have been loaded by an
		// administrator with fltmc. The connect below is the real test.
		loadErr = hresultErr("FilterLoad", hr)
	}

	name, err := windows.UTF16PtrFromString(FilterPortName)
	if err != nil {
		return nil, err
	}
	var h windows.Handle
	r, _, _ = procFilterConnectCommunicationPort.Call(
		uintptr(unsafe.Pointer(name)),
		0, // dwOptions: an overlapped handle (see the file comment)
		0, // lpContext
		0, // wSizeOfContext
		0, // lpSecurityAttributes
		uintptr(unsafe.Pointer(&h)),
	)
	if cerr := hresultErr("FilterConnectCommunicationPort", uint32(r)); cerr != nil {
		if loadErr != nil {
			return nil, fmt.Errorf("verdict: %w; %w", loadErr, cerr)
		}
		return nil, fmt.Errorf("verdict: %w", cerr)
	}

	cancel, err := windows.CreateEvent(nil, 1 /* manual reset */, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("verdict: cancel event: %w", err)
	}
	return &winFilterPort{h: h, cancel: cancel}, nil
}

type winFilterPort struct {
	h      windows.Handle
	cancel windows.Handle // manual-reset event, set by Cancel

	cancelled atomic.Bool
	closeOnce sync.Once
}

// getOp is heap-allocated on purpose: the kernel writes the OVERLAPPED after
// FilterGetMessage has returned, so it must not live on a goroutine stack,
// which the Go runtime may move.
type getOp struct {
	ov windows.Overlapped
}

func (p *winFilterPort) GetMessage(buf []byte) (int, error) {
	if p.cancelled.Load() {
		return 0, ErrPortCancelled
	}
	if len(buf) < filterMessageHeaderBytes {
		return 0, errShortMessage
	}

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, fmt.Errorf("verdict: overlapped event: %w", err)
	}
	defer windows.CloseHandle(ev)

	op := new(getOp)
	op.ov.HEvent = ev

	r, _, _ := procFilterGetMessage.Call(
		uintptr(p.h),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&op.ov)),
	)
	hr := uint32(r)
	if hr != 0 && hr != hrIOPending {
		return 0, hresultErr("FilterGetMessage", hr)
	}

	if hr == hrIOPending {
		w, werr := windows.WaitForMultipleObjects([]windows.Handle{ev, p.cancel}, false, windows.INFINITE)
		if werr != nil || w == windows.WAIT_OBJECT_0+1 {
			// Cancelled (or the wait itself failed). Ask the kernel to abandon
			// this read, then fall through and wait for it to finish with buf
			// and op before either is released.
			_ = windows.CancelIoEx(p.h, &op.ov)
		}
	}

	var n uint32
	err = windows.GetOverlappedResult(p.h, &op.ov, &n, true)
	runtime.KeepAlive(op)
	runtime.KeepAlive(buf)
	if err != nil {
		if errors.Is(err, windows.ERROR_OPERATION_ABORTED) || p.cancelled.Load() {
			return 0, ErrPortCancelled
		}
		return 0, fmt.Errorf("verdict: FilterGetMessage: %w", err)
	}
	// A message that completed in the same instant as Cancel is still a real
	// request with a kernel thread waiting on it; return it to be answered.
	return int(n), nil
}

func (p *winFilterPort) Reply(b []byte) error {
	if len(b) == 0 {
		return errShortMessage
	}
	r, _, _ := procFilterReplyMessage.Call(uintptr(p.h), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	runtime.KeepAlive(b)
	return hresultErr("FilterReplyMessage", uint32(r))
}

func (p *winFilterPort) Send(in, out []byte) (int, error) {
	if len(in) == 0 {
		return 0, errShortMessage
	}
	var outPtr uintptr
	if len(out) > 0 {
		outPtr = uintptr(unsafe.Pointer(&out[0]))
	}
	var n uint32
	r, _, _ := procFilterSendMessage.Call(
		uintptr(p.h),
		uintptr(unsafe.Pointer(&in[0])), uintptr(len(in)),
		outPtr, uintptr(len(out)),
		uintptr(unsafe.Pointer(&n)),
	)
	runtime.KeepAlive(in)
	runtime.KeepAlive(out)
	if err := hresultErr("FilterSendMessage", uint32(r)); err != nil {
		return 0, err
	}
	return int(n), nil
}

func (p *winFilterPort) Cancel() {
	if p.cancelled.CompareAndSwap(false, true) {
		_ = windows.SetEvent(p.cancel)
		// Every outstanding read on the handle, from every thread.
		_ = windows.CancelIoEx(p.h, nil)
	}
}

func (p *winFilterPort) Close() error {
	var err error
	p.closeOnce.Do(func() {
		p.Cancel()
		err = windows.CloseHandle(p.h)
		_ = windows.CloseHandle(p.cancel)
	})
	return err
}
