//go:build windows

package remotehelper

import (
	"errors"
	"hash/crc32"
	"image"
	"sync"
	"syscall"
	"unsafe"
)

// Windows: capture with GDI (BitBlt from the virtual screen) and input with
// SendInput. This compiles and vets for windows/amd64 and has never been run.
// DXGI desktop duplication is the faster capture path and is not built.
//
// The consent card, banner and frame are not built for Windows, so Open
// reports no UI and the agent refuses every session on a Windows device: no
// banner, no session.

var (
	user32               = syscall.NewLazyDLL("user32.dll")
	gdi32                = syscall.NewLazyDLL("gdi32.dll")
	procGetSystemMetrics = user32.NewProc("GetSystemMetrics")
	procGetDC            = user32.NewProc("GetDC")
	procReleaseDC        = user32.NewProc("ReleaseDC")
	procSendInput        = user32.NewProc("SendInput")
	procCreateCompatDC   = gdi32.NewProc("CreateCompatibleDC")
	procCreateCompatBmp  = gdi32.NewProc("CreateCompatibleBitmap")
	procSelectObject     = gdi32.NewProc("SelectObject")
	procBitBlt           = gdi32.NewProc("BitBlt")
	procGetDIBits        = gdi32.NewProc("GetDIBits")
	procDeleteObject     = gdi32.NewProc("DeleteObject")
	procDeleteDC         = gdi32.NewProc("DeleteDC")
)

const (
	smXVirtual  = 76
	smYVirtual  = 77
	smCXVirtual = 78
	smCYVirtual = 79
	srcCopy     = 0x00CC0020
	captureBlt  = 0x40000000
)

// Open reports what a Windows desktop can do.
func Open() Platform {
	return Platform{Name: "windows", Screen: &gdiScreen{}, Input: &sendInput{},
		Why: "the consent card and banner are not built for Windows yet; sessions are refused"}
}

func metric(i int) int {
	r, _, _ := procGetSystemMetrics.Call(uintptr(i))
	return int(int32(r))
}

type gdiScreen struct {
	mu   sync.Mutex
	buf  []byte
	last uint32
}

func (s *gdiScreen) Size() (int, int) { return metric(smCXVirtual), metric(smCYVirtual) }

type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

func (s *gdiScreen) Capture(dst *image.RGBA) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, h := s.Size()
	x0, y0 := metric(smXVirtual), metric(smYVirtual)
	if w <= 0 || h <= 0 {
		return false, errors.New("empty screen")
	}
	screenDC, _, _ := procGetDC.Call(0)
	if screenDC == 0 {
		return false, errors.New("GetDC failed")
	}
	defer procReleaseDC.Call(0, screenDC)
	memDC, _, _ := procCreateCompatDC.Call(screenDC)
	if memDC == 0 {
		return false, errors.New("CreateCompatibleDC failed")
	}
	defer procDeleteDC.Call(memDC)
	bmp, _, _ := procCreateCompatBmp.Call(screenDC, uintptr(w), uintptr(h))
	if bmp == 0 {
		return false, errors.New("CreateCompatibleBitmap failed")
	}
	defer procDeleteObject.Call(bmp)
	old, _, _ := procSelectObject.Call(memDC, bmp)
	defer procSelectObject.Call(memDC, old)
	if r, _, _ := procBitBlt.Call(memDC, 0, 0, uintptr(w), uintptr(h), screenDC,
		uintptr(int32(x0)), uintptr(int32(y0)), srcCopy|captureBlt); r == 0 {
		return false, errors.New("BitBlt failed")
	}
	hdr := bitmapInfoHeader{Width: int32(w), Height: -int32(h), Planes: 1, BitCount: 32}
	hdr.Size = uint32(unsafe.Sizeof(hdr))
	need := w * h * 4
	if len(s.buf) < need {
		s.buf = make([]byte, need)
	}
	if r, _, _ := procGetDIBits.Call(memDC, bmp, 0, uintptr(h), uintptr(unsafe.Pointer(&s.buf[0])),
		uintptr(unsafe.Pointer(&hdr)), 0); r == 0 {
		return false, errors.New("GetDIBits failed")
	}
	dw, dh := dst.Rect.Dx(), dst.Rect.Dy()
	for dy := 0; dy < dh; dy++ {
		row := s.buf[(dy*h/dh)*w*4:]
		out := dst.Pix[dy*dst.Stride:]
		for dx := 0; dx < dw; dx++ {
			p := row[(dx*w/dw)*4:]
			o := out[dx*4:]
			o[0], o[1], o[2], o[3] = p[2], p[1], p[0], 0xff
		}
	}
	sum := crc32.ChecksumIEEE(dst.Pix)
	changed := sum != s.last
	s.last = sum
	return changed, nil
}

func (s *gdiScreen) Close() error { return nil }

// SendInput structures; the union is sized for MOUSEINPUT, the largest.
type mouseInput struct {
	dx, dy    int32
	mouseData uint32
	flags     uint32
	time      uint32
	extra     uintptr
}

type kbdInput struct {
	vk, scan uint16
	flags    uint32
	time     uint32
	extra    uintptr
	_        [8]byte
}

type minput struct {
	typ uint32
	mi  mouseInput
}

type kinput struct {
	typ uint32
	ki  kbdInput
}

const (
	inputMouse        = 0
	inputKeyboard     = 1
	mouseMove         = 0x0001
	mouseLeftDown     = 0x0002
	mouseLeftUp       = 0x0004
	mouseRightDown    = 0x0008
	mouseRightUp      = 0x0010
	mouseMiddleDown   = 0x0020
	mouseMiddleUp     = 0x0040
	mouseWheel        = 0x0800
	mouseVirtualDesk  = 0x4000
	mouseAbsolute     = 0x8000
	keyUp             = 0x0002
	keyUnicode        = 0x0004
	wheelDelta        = 120
	keyExtendedFlag   = 0x0001
	vkShift, vkCtrl   = 0x10, 0x11
	vkAlt, vkWin      = 0x12, 0x5B
	vkReturn, vkTab   = 0x0D, 0x09
	vkBack, vkEscape  = 0x08, 0x1B
	vkSpace, vkDelete = 0x20, 0x2E
)

type sendInput struct{}

func (sendInput) mouse(mi mouseInput) error {
	in := minput{typ: inputMouse, mi: mi}
	if r, _, err := procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in)); r != 1 {
		return err
	}
	return nil
}

func (s sendInput) Move(x, y int) error {
	w, h := metric(smCXVirtual), metric(smCYVirtual)
	if w <= 1 || h <= 1 {
		return errors.New("no screen")
	}
	return s.mouse(mouseInput{dx: int32(x * 65535 / (w - 1)), dy: int32(y * 65535 / (h - 1)),
		flags: mouseMove | mouseAbsolute | mouseVirtualDesk})
}

func (s sendInput) Button(b int, down bool) error {
	flags := map[[2]int]uint32{
		{1, 1}: mouseLeftDown, {1, 0}: mouseLeftUp, {2, 1}: mouseMiddleDown,
		{2, 0}: mouseMiddleUp, {3, 1}: mouseRightDown, {3, 0}: mouseRightUp,
	}
	d := 0
	if down {
		d = 1
	}
	f, ok := flags[[2]int{b, d}]
	if !ok {
		return errors.New("unknown button")
	}
	return s.mouse(mouseInput{flags: f})
}

func (s sendInput) Scroll(steps int) error {
	return s.mouse(mouseInput{flags: mouseWheel, mouseData: uint32(int32(-steps * wheelDelta))})
}

// keysymVK maps the X11 keysyms keys.go produces to virtual-key codes.
var keysymVK = map[uint32]uint16{
	0xff1b: vkEscape, 0xff09: vkTab, 0xff08: vkBack, 0xff0d: vkReturn, 0xff8d: vkReturn,
	0x20: vkSpace, 0xffff: vkDelete, 0xff63: 0x2D, 0xff50: 0x24, 0xff57: 0x23, 0xff55: 0x21,
	0xff56: 0x22, 0xff51: 0x25, 0xff52: 0x26, 0xff53: 0x27, 0xff54: 0x28, 0xffe5: 0x14,
	0xffe1: vkShift, 0xffe2: vkShift, 0xffe3: vkCtrl, 0xffe4: vkCtrl, 0xffe9: vkAlt,
	0xffea: vkAlt, 0xffeb: vkWin, 0xffec: 0x5C,
}

func (s sendInput) Key(keysym uint32, down bool) error {
	ki := kbdInput{}
	switch vk, ok := keysymVK[keysym]; {
	case ok:
		ki.vk = vk
	case keysym >= 'a' && keysym <= 'z':
		ki.vk = uint16(keysym - 'a' + 'A')
	case keysym >= '0' && keysym <= '9':
		ki.vk = uint16(keysym)
	case keysym >= 0xffbe && keysym <= 0xffc9:
		ki.vk = uint16(0x70 + keysym - 0xffbe)
	case keysym < 0x100:
		ki.scan, ki.flags = uint16(keysym), keyUnicode
	case keysym >= 0x01000000 && keysym < 0x01010000:
		ki.scan, ki.flags = uint16(keysym-0x01000000), keyUnicode
	default:
		return errors.New("unmapped key")
	}
	if !down {
		ki.flags |= keyUp
	}
	in := kinput{typ: inputKeyboard, ki: ki}
	if r, _, err := procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in)); r != 1 {
		return err
	}
	return nil
}

func (sendInput) Close() error { return nil }
