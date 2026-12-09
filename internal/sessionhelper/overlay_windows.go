//go:build windows

package sessionhelper

import (
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// winOverlay is the screen watermark on Windows: one layered window over the
// whole virtual screen, topmost, click-through (WS_EX_TRANSPARENT), never
// activated, with a colour key so only the text shows. Its display affinity
// is left at WDA_NONE on purpose, so the watermark appears in screenshots
// and recordings of the screen.
//
// Not verified on Windows: this compiles and vets for windows/amd64 on every
// change.
type winOverlay struct {
	mu    sync.Mutex
	text  string
	on    bool
	hwnd  windows.Handle
	ready chan struct{}
	once  sync.Once
}

func newOverlay() Overlay { return &winOverlay{ready: make(chan struct{})} }

var (
	ovUser32 = windows.NewLazySystemDLL("user32.dll")
	ovGdi32  = windows.NewLazySystemDLL("gdi32.dll")
	ovKernel = windows.NewLazySystemDLL("kernel32.dll")

	pRegisterClassEx  = ovUser32.NewProc("RegisterClassExW")
	pCreateWindowEx   = ovUser32.NewProc("CreateWindowExW")
	pDefWindowProc    = ovUser32.NewProc("DefWindowProcW")
	pGetMessage       = ovUser32.NewProc("GetMessageW")
	pTranslateMessage = ovUser32.NewProc("TranslateMessage")
	pDispatchMessage  = ovUser32.NewProc("DispatchMessageW")
	pShowWindow       = ovUser32.NewProc("ShowWindow")
	pSetLayeredAttrs  = ovUser32.NewProc("SetLayeredWindowAttributes")
	pSetWindowPos     = ovUser32.NewProc("SetWindowPos")
	pPostMessage      = ovUser32.NewProc("PostMessageW")
	pBeginPaint       = ovUser32.NewProc("BeginPaint")
	pEndPaint         = ovUser32.NewProc("EndPaint")
	pFillRect         = ovUser32.NewProc("FillRect")
	pInvalidateRect   = ovUser32.NewProc("InvalidateRect")
	pGetSystemMetrics = ovUser32.NewProc("GetSystemMetrics")
	pSetTimer         = ovUser32.NewProc("SetTimer")
	pCreateSolidBrush = ovGdi32.NewProc("CreateSolidBrush")
	pDeleteObject     = ovGdi32.NewProc("DeleteObject")
	pSetBkMode        = ovGdi32.NewProc("SetBkMode")
	pSetTextColor     = ovGdi32.NewProc("SetTextColor")
	pTextOut          = ovGdi32.NewProc("TextOutW")
	pCreateFont       = ovGdi32.NewProc("CreateFontW")
	pSelectObject     = ovGdi32.NewProc("SelectObject")
	pGetModuleHandle  = ovKernel.NewProc("GetModuleHandleW")
)

const (
	wsPopup           = 0x80000000
	wsExLayered       = 0x00080000
	wsExTransparent   = 0x00000020
	wsExTopmost       = 0x00000008
	wsExToolWindow    = 0x00000080
	wsExNoActivate    = 0x08000000
	lwaColorKey       = 0x1
	lwaAlpha          = 0x2
	swHide            = 0
	swShowNoActivate  = 4
	wmPaint           = 0x000F
	wmTimer           = 0x0113
	wmApp             = 0x8000
	smXVirtualScreen  = 76
	smYVirtualScreen  = 77
	smCXVirtualScreen = 78
	smCYVirtualScreen = 79
	swpNoMove         = 0x2
	swpNoSize         = 0x1
	swpNoActivate     = 0x10
	transparentBk     = 1
	colorKey          = 0x00FF00FF // magenta: never drawn, so it is see-through
	textColor         = 0x00808080
)

type wndClassEx struct {
	Size, Style                        uint32
	WndProc                            uintptr
	ClsExtra, WndExtra                 int32
	Instance, Icon, Cursor, Background windows.Handle
	MenuName, ClassName                *uint16
	IconSm                             windows.Handle
}

type paintStruct struct {
	HDC         windows.Handle
	Erase       int32
	Rect        [4]int32
	Restore     int32
	IncUpdate   int32
	RGBReserved [32]byte
}

type msg struct {
	Hwnd    windows.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      [2]int32
}

var theOverlay *winOverlay

func (o *winOverlay) Show(text string) {
	o.mu.Lock()
	o.text, o.on = text, true
	o.mu.Unlock()
	o.once.Do(func() { go o.loop() })
	<-o.ready
	pPostMessage.Call(uintptr(o.hwnd), wmApp, 0, 0)
}

func (o *winOverlay) Hide() {
	o.mu.Lock()
	o.on = false
	started := o.hwnd != 0
	o.mu.Unlock()
	if started {
		pPostMessage.Call(uintptr(o.hwnd), wmApp, 0, 0)
	}
}

// loop creates the window on its own locked thread and pumps its messages.
func (o *winOverlay) loop() {
	runtime.LockOSThread()
	theOverlay = o
	inst, _, _ := pGetModuleHandle.Call(0)
	cls, _ := windows.UTF16PtrFromString("DSSONEWatermark")
	wc := wndClassEx{WndProc: windows.NewCallback(overlayProc), Instance: windows.Handle(inst), ClassName: cls}
	wc.Size = uint32(unsafe.Sizeof(wc))
	pRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc)))
	x, _, _ := pGetSystemMetrics.Call(smXVirtualScreen)
	y, _, _ := pGetSystemMetrics.Call(smYVirtualScreen)
	w, _, _ := pGetSystemMetrics.Call(smCXVirtualScreen)
	h, _, _ := pGetSystemMetrics.Call(smCYVirtualScreen)
	hwnd, _, _ := pCreateWindowEx.Call(wsExLayered|wsExTransparent|wsExTopmost|wsExToolWindow|wsExNoActivate,
		uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(cls)), wsPopup,
		uintptr(int32(x)), uintptr(int32(y)), w, h, 0, 0, inst, 0)
	o.mu.Lock()
	o.hwnd = windows.Handle(hwnd)
	o.mu.Unlock()
	close(o.ready)
	if hwnd == 0 {
		return
	}
	pSetLayeredAttrs.Call(hwnd, colorKey, 90, lwaColorKey|lwaAlpha)
	pSetTimer.Call(hwnd, 1, 30000, 0)
	var m msg
	for {
		r, _, _ := pGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func overlayProc(hwnd windows.Handle, message uint32, wparam, lparam uintptr) uintptr {
	o := theOverlay
	switch message {
	case wmApp, wmTimer:
		o.mu.Lock()
		on := o.on
		o.mu.Unlock()
		if !on {
			pShowWindow.Call(uintptr(hwnd), swHide)
			return 0
		}
		pInvalidateRect.Call(uintptr(hwnd), 0, 1)
		pShowWindow.Call(uintptr(hwnd), swShowNoActivate)
		hwndTopmost := ^uintptr(0) // HWND_TOPMOST is (HWND)-1
		pSetWindowPos.Call(uintptr(hwnd), hwndTopmost, 0, 0, 0, 0, swpNoMove|swpNoSize|swpNoActivate)
		return 0
	case wmPaint:
		var ps paintStruct
		hdc, _, _ := pBeginPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))
		brush, _, _ := pCreateSolidBrush.Call(colorKey)
		w, _, _ := pGetSystemMetrics.Call(smCXVirtualScreen)
		h, _, _ := pGetSystemMetrics.Call(smCYVirtualScreen)
		rect := [4]int32{0, 0, int32(w), int32(h)}
		pFillRect.Call(hdc, uintptr(unsafe.Pointer(&rect)), brush)
		pDeleteObject.Call(brush)
		face, _ := windows.UTF16PtrFromString("Segoe UI")
		font, _, _ := pCreateFont.Call(22, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 3 /* NONANTIALIASED: a clean colour key */, 0, uintptr(unsafe.Pointer(face)))
		old, _, _ := pSelectObject.Call(hdc, font)
		pSetBkMode.Call(hdc, transparentBk)
		pSetTextColor.Call(hdc, textColor)
		o.mu.Lock()
		line := OverlayText(o.text, time.Now())
		o.mu.Unlock()
		u, _ := windows.UTF16FromString(line)
		n := len(u) - 1
		for _, p := range tiles(int(w), int(h), n*10) {
			pTextOut.Call(hdc, uintptr(int32(p[0])), uintptr(int32(p[1])), uintptr(unsafe.Pointer(&u[0])), uintptr(n))
		}
		pSelectObject.Call(hdc, old)
		pDeleteObject.Call(font)
		pEndPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))
		return 0
	}
	r, _, _ := pDefWindowProc.Call(uintptr(hwnd), uintptr(message), wparam, lparam)
	return r
}
