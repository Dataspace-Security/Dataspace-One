//go:build windows

package collectors

import (
	"context"
	"syscall"
	"time"
	"unsafe"

	"github.com/dataspace-security/dlp/internal/agent/collector"
	"golang.org/x/sys/windows"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procGetClipboardSequenceNumber = user32.NewProc("GetClipboardSequenceNumber")
	procOpenClipboard              = user32.NewProc("OpenClipboard")
	procCloseClipboard             = user32.NewProc("CloseClipboard")
	procGetClipboardData           = user32.NewProc("GetClipboardData")

	procGlobalLock   = kernel32.NewProc("GlobalLock")
	procGlobalUnlock = kernel32.NewProc("GlobalUnlock")
	procGlobalSize   = kernel32.NewProc("GlobalSize")
)

const (
	cfUnicodeText = 13
	// clipboardPollInterval trades latency for cost. The sequence number is a
	// single call with no clipboard lock, so polling it is cheap; opening the
	// clipboard is not, and only happens when the number actually moves.
	clipboardPollInterval = 500 * time.Millisecond
	// maxClipboardBytes caps what is inspected. Someone pasting a 50 MB log
	// into a chat window should not stall the agent.
	maxClipboardBytes = 1 << 20
)

// ClipboardCollector reports text copied to the clipboard.
//
// Clipboard is how data leaves a locked-down endpoint when every file channel
// is closed: paste into a webmail compose window, into a chat client, into an
// AI prompt. The content exists only in memory, so it is carried inline and
// inspected directly rather than being read back from a path.
type ClipboardCollector struct {
	actor func() collector.Actor
}

func NewClipboardCollector(actor func() collector.Actor) *ClipboardCollector {
	if actor == nil {
		actor = func() collector.Actor { return collector.Actor{} }
	}
	return &ClipboardCollector{actor: actor}
}

func (c *ClipboardCollector) Name() string { return "clipboard" }

func (c *ClipboardCollector) Run(ctx context.Context, out chan<- collector.Observation) error {
	ticker := time.NewTicker(clipboardPollInterval)
	defer ticker.Stop()

	last := clipboardSequence()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}

		current := clipboardSequence()
		if current == last || current == 0 {
			continue
		}
		last = current

		text, ok := readClipboardText()
		if !ok || len(text) == 0 {
			// A non-text clipboard change: an image, a file drop, an
			// application's private format. Nothing to inspect here.
			continue
		}

		if !collector.Emit(ctx, out, collector.Observation{
			Channel:     collector.ChannelClipboard,
			Operation:   collector.OpCopyOut,
			Actor:       c.actor(),
			Object:      collector.Object{Size: int64(len(text))},
			Destination: collector.Destination{Kind: "internal"},
			Inline:      text,
		}) {
			return nil
		}
	}
}

// clipboardSequence returns a counter that increments on every clipboard
// change. Reading it does not open the clipboard, so it cannot interfere with
// an application that is mid-copy.
func clipboardSequence() uint32 {
	n, _, _ := procGetClipboardSequenceNumber.Call()
	return uint32(n)
}

// readClipboardText copies out CF_UNICODETEXT.
//
// The clipboard is a single global resource: while it is open, no other process
// can use it. Everything here is written to hold it for the shortest possible
// time and to always release it, because failing to would freeze copy-and-paste
// across the whole desktop session.
func readClipboardText() ([]byte, bool) {
	// OpenClipboard fails if another process holds it. Retry briefly rather
	// than dropping the observation: contention is normal right after a copy.
	opened := false
	for attempt := 0; attempt < 5; attempt++ {
		if r, _, _ := syscall.SyscallN(procOpenClipboard.Addr(), 0); r != 0 {
			opened = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !opened {
		return nil, false
	}
	defer syscall.SyscallN(procCloseClipboard.Addr())

	handle, _, _ := syscall.SyscallN(procGetClipboardData.Addr(), cfUnicodeText)
	if handle == 0 {
		return nil, false
	}

	// GlobalLock returns an address in memory the operating system owns, not
	// the Go heap, so converting it to a pointer is sound: the garbage
	// collector has nothing to move and the block stays valid until
	// GlobalUnlock. go vet's unsafeptr check cannot see that and flags every
	// uintptr-to-pointer conversion, which is why the Makefile disables that
	// one analyser for this package alone -- see the `vet-windows` target. The
	// standard library's own syscall wrappers do exactly this.
	r0, _, _ := syscall.SyscallN(procGlobalLock.Addr(), handle)
	if r0 == 0 {
		return nil, false
	}
	base := (*uint16)(unsafe.Pointer(r0))
	defer syscall.SyscallN(procGlobalUnlock.Addr(), handle)

	size, _, _ := syscall.SyscallN(procGlobalSize.Addr(), handle)
	if size == 0 {
		return nil, false
	}
	if size > maxClipboardBytes {
		size = maxClipboardBytes
	}

	// The buffer is UTF-16 and NUL-terminated; size is in bytes.
	words := unsafe.Slice(base, size/2)
	for i, w := range words {
		if w == 0 {
			words = words[:i]
			break
		}
	}

	return []byte(windows.UTF16ToString(words)), true
}
