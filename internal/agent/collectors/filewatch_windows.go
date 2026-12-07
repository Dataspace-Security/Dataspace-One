//go:build windows

package collectors

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"golang.org/x/sys/windows"
)

// notifyMask is what we ask the kernel to tell us about.
//
// Deliberately not FILE_NOTIFY_CHANGE_LAST_ACCESS: on a machine with a backup
// agent or an indexer running, access notifications arrive continuously and
// tell us nothing about data moving.
const notifyMask = windows.FILE_NOTIFY_CHANGE_FILE_NAME |
	windows.FILE_NOTIFY_CHANGE_DIR_NAME |
	windows.FILE_NOTIFY_CHANGE_SIZE |
	windows.FILE_NOTIFY_CHANGE_LAST_WRITE |
	windows.FILE_NOTIFY_CHANGE_CREATION

// Windows FILE_ACTION_* values.
const (
	actionAdded          = 1
	actionRemoved        = 2
	actionModified       = 3
	actionRenamedOldName = 4
	actionRenamedNewName = 5
)

// notifyBufferWords is the change buffer, in 32-bit words.
//
// Backed by []uint32 rather than []byte because FILE_NOTIFY_INFORMATION must be
// DWORD-aligned and the kernel writes it directly. 64 KB is the practical
// ceiling: ReadDirectoryChangesW fails on larger buffers for network paths, and
// an overflowing buffer costs us a notification, not correctness -- the kernel
// reports ERROR_NOTIFY_ENUM_DIR and we rescan.
const notifyBufferWords = 16 * 1024

// fileNotifyInformation mirrors the Win32 structure. FileName is variable
// length and read out separately.
type fileNotifyInformation struct {
	NextEntryOffset uint32
	Action          uint32
	FileNameLength  uint32
	// FileName follows, FileNameLength bytes of UTF-16.
}

// watchDirectory streams change notifications for one tree.
//
// This is the real ReadDirectoryChangesW loop: an overlapped handle, an event
// to wait on, and a bounded wait so cancellation is noticed promptly. The
// alternative -- a blocking synchronous read -- cannot be interrupted, and the
// agent would hang on shutdown until something happened to change in the
// directory.
func watchDirectory(ctx context.Context, root string, out chan<- collector.Observation,
	channel string, destination collector.Destination, actor func() collector.Actor) error {

	pathPtr, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return fmt.Errorf("watch %s: %w", root, err)
	}

	handle, err := windows.CreateFile(
		pathPtr,
		windows.FILE_LIST_DIRECTORY,
		// Share everything: opening a directory for watching must never stop
		// another process from using it. A DLP agent that locks the user's
		// Documents folder is an outage.
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OVERLAPPED,
		0,
	)
	if err != nil {
		return fmt.Errorf("watch %s: open: %w", root, err)
	}
	defer windows.CloseHandle(handle)

	event, err := windows.CreateEvent(nil, 1 /* manual reset */, 0, nil)
	if err != nil {
		return fmt.Errorf("watch %s: create event: %w", root, err)
	}
	defer windows.CloseHandle(event)

	// Cancel any in-flight read on the way out so CloseHandle does not block.
	defer windows.CancelIoEx(handle, nil)

	buffer := make([]uint32, notifyBufferWords)
	var overlapped windows.Overlapped
	overlapped.HEvent = event

	// DLP-2: lastRead is when the last batch of notifications arrived, the
	// start of the window an overflow lost; rescan re-reports that window.
	lastRead := time.Now()
	var rescan rescanner
	overflowed := func() {
		noteOverflow(root)
		rescan.request(lastRead, func(since time.Time) {
			rescanSince(ctx, root, since, func(path string, size int64) bool {
				return collector.Emit(ctx, out, collector.Observation{
					Channel:     channel,
					Operation:   collector.OpModify,
					Actor:       actor(),
					Object:      collector.Object{Path: path, Size: size},
					Destination: destination,
				})
			})
		})
	}

	// reading is whether a read is in flight. A timed-out wait leaves it in
	// flight; issuing another into the same buffer and OVERLAPPED would have
	// two reads racing over one buffer, which loses notifications exactly as
	// an overflow does (DLP-2).
	reading := false
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}

		if !reading {
			windows.ResetEvent(event)

			err := windows.ReadDirectoryChanges(
				handle,
				(*byte)(unsafe.Pointer(&buffer[0])),
				uint32(len(buffer)*4),
				true, // watch the whole subtree
				notifyMask,
				nil,
				&overlapped,
				0,
			)
			if err != nil {
				if errors.Is(err, windows.ERROR_IO_PENDING) {
					// Expected: the read is overlapped.
				} else {
					return fmt.Errorf("watch %s: read changes: %w", root, err)
				}
			}
			reading = true
		}

		// Bounded wait so ctx cancellation is noticed within a second even on a
		// directory where nothing ever changes.
		status, err := windows.WaitForSingleObject(event, 1000)
		if err != nil {
			return fmt.Errorf("watch %s: wait: %w", root, err)
		}
		if status == uint32(windows.WAIT_TIMEOUT) {
			continue
		}
		reading = false

		var written uint32
		if err := windows.GetOverlappedResult(handle, &overlapped, &written, false); err != nil {
			if errors.Is(err, windows.ERROR_OPERATION_ABORTED) {
				return nil
			}
			if errors.Is(err, windows.ERROR_NOTIFY_ENUM_DIR) {
				overflowed()
				lastRead = time.Now()
				continue
			}
			return fmt.Errorf("watch %s: overlapped result: %w", root, err)
		}
		if written == 0 {
			// Buffer overflow: the kernel dropped notifications because we did
			// not drain fast enough. DLP-2: counted, and the root rescanned
			// in the background for what changed since the last batch -- one
			// walk at a time, bounded, so a busy volume is not made busier
			// by parallel walks.
			overflowed()
			lastRead = time.Now()
			continue
		}

		lastRead = time.Now()
		emitChanges(ctx, buffer, written, root, out, channel, destination, actor)
	}
}

// emitChanges walks the FILE_NOTIFY_INFORMATION chain the kernel wrote.
func emitChanges(ctx context.Context, buffer []uint32, written uint32, root string,
	out chan<- collector.Observation, channel string,
	destination collector.Destination, actor func() collector.Actor) {

	raw := unsafe.Slice((*byte)(unsafe.Pointer(&buffer[0])), written)

	for offset := uint32(0); offset < written; {
		if offset+uint32(unsafe.Sizeof(fileNotifyInformation{})) > written {
			return
		}
		info := (*fileNotifyInformation)(unsafe.Pointer(&raw[offset]))

		nameStart := offset + uint32(unsafe.Sizeof(fileNotifyInformation{}))
		nameEnd := nameStart + info.FileNameLength
		if nameEnd > written {
			return
		}

		// FileNameLength is in bytes; the name is UTF-16 and not
		// NUL-terminated.
		nameWords := unsafe.Slice((*uint16)(unsafe.Pointer(&raw[nameStart])), info.FileNameLength/2)
		relative := windows.UTF16ToString(nameWords)

		if op, ok := operationFor(info.Action); ok {
			full := filepath.Join(root, relative)
			if !isNoise(full) {
				var size int64
				if fi, err := os.Stat(full); err == nil {
					if fi.IsDir() {
						// Directory events are structural; the files inside
						// generate their own notifications.
						goto next
					}
					size = fi.Size()
				}

				if !collector.Emit(ctx, out, collector.Observation{
					Channel:     channel,
					Operation:   op,
					Actor:       actor(),
					Object:      collector.Object{Path: full, Size: size},
					Destination: destination,
				}) {
					return
				}
			}
		}

	next:
		if info.NextEntryOffset == 0 {
			return
		}
		offset += info.NextEntryOffset
	}
}

func operationFor(action uint32) (string, bool) {
	switch action {
	case actionAdded, actionRenamedNewName:
		return collector.OpCreate, true
	case actionModified:
		return collector.OpModify, true
	case actionRemoved, actionRenamedOldName:
		// Deletions are recorded but never inspected; the decision loop skips
		// them before opening anything.
		return collector.OpDelete, true
	default:
		return "", false
	}
}
