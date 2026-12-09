package verdict

// Pure half of the Linux fanotify enforcer. No build tag: nothing here touches
// a syscall, so the event parser, the answer-once responder, the mountinfo
// classifier and the Enforcer's fail-open rules are testable on any OS. The
// kernel-facing half is fanotify_linux.go.
//
// The rule this file exists to keep: every path that is not a clean policy
// deny answers ALLOW. A fanotify permission event holds the opening process
// blocked in the kernel until we respond, so a bug here is a hung process on
// the endpoint, not a missed detection.

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
)

// fanotify ABI constants, duplicated here (they are stable kernel ABI) so this
// file compiles on every OS without golang.org/x/sys/unix.
const (
	fanAllow uint32 = 0x01
	fanDeny  uint32 = 0x02

	fanQOverflow  uint64 = 0x4000
	fanOpenPerm   uint64 = 0x10000
	fanAccessPerm uint64 = 0x20000

	// fanotifyMetadataVersion is FANOTIFY_METADATA_VERSION.
	fanotifyMetadataVersion = 3
	// fanotifyMetadataLen is sizeof(struct fanotify_event_metadata).
	fanotifyMetadataLen = 24
)

// ErrEnforcerUnavailable means local enforcement cannot start here: not
// enough privilege (CAP_SYS_ADMIN), a kernel without fanotify permission
// events, or no mount that could be marked. The agent keeps monitoring.
var ErrEnforcerUnavailable = errors.New("verdict: local enforcement unavailable")

var (
	errFanotifyVersion   = errors.New("verdict: unsupported fanotify metadata version")
	errFanotifyTruncated = errors.New("verdict: truncated fanotify event buffer")
)

// permEvent is the part of struct fanotify_event_metadata we use.
type permEvent struct {
	Mask uint64
	FD   int32
	PID  int32
}

func (e permEvent) isPerm() bool { return e.Mask&(fanOpenPerm|fanAccessPerm) != 0 }

// parsePermEvents decodes a buffer read from a fanotify group.
//
// struct fanotify_event_metadata: event_len u32, vers u8, reserved u8,
// metadata_len u16, mask u64, fd s32, pid s32, in native byte order.
//
// A queue overflow event (FAN_Q_OVERFLOW, fd == -1) carries no file and is
// skipped. On a bad version or a truncated buffer it returns the events
// decoded so far together with the error, so the caller can still answer
// (and close the fd of) every event it was handed.
func parsePermEvents(buf []byte) ([]permEvent, error) {
	var out []permEvent
	for len(buf) > 0 {
		if len(buf) < fanotifyMetadataLen {
			return out, errFanotifyTruncated
		}
		eventLen := binary.NativeEndian.Uint32(buf[0:4])
		vers := buf[4]
		metaLen := binary.NativeEndian.Uint16(buf[6:8])
		if vers != fanotifyMetadataVersion {
			return out, fmt.Errorf("%w: got %d, understand %d", errFanotifyVersion, vers, fanotifyMetadataVersion)
		}
		if int(metaLen) < fanotifyMetadataLen || eventLen < uint32(metaLen) || int(eventLen) > len(buf) {
			return out, errFanotifyTruncated
		}
		ev := permEvent{
			Mask: binary.NativeEndian.Uint64(buf[8:16]),
			FD:   int32(binary.NativeEndian.Uint32(buf[16:20])),
			PID:  int32(binary.NativeEndian.Uint32(buf[20:24])),
		}
		buf = buf[eventLen:]

		if ev.Mask&fanQOverflow != 0 || ev.FD < 0 {
			continue
		}
		out = append(out, ev)
	}
	return out, nil
}

// permIO is what the Enforcer needs from the kernel, as an interface so tests
// inject a fake. respond writes one struct fanotify_response for fd.
type permIO interface {
	respond(fd int32, allow bool) error
	closeFD(fd int32)
}

// permResponder answers one permission event exactly once. The watchdog and
// the decision goroutine race to answer; whoever loses is a no-op, so the
// kernel never sees two responses and the event fd is closed exactly once.
type permResponder struct {
	pio  permIO
	fd   int32
	once sync.Once
}

func newPermResponder(pio permIO, fd int32) *permResponder {
	return &permResponder{pio: pio, fd: fd}
}

// answer writes the response and closes the event fd. It reports whether this
// call was the one that answered.
func (r *permResponder) answer(allow bool) (won bool) {
	r.once.Do(func() {
		won = true
		// A failed write is not retryable: the kernel releases the event when
		// we close the fd, and it treats that as allow.
		_ = r.pio.respond(r.fd, allow)
		r.pio.closeFD(r.fd)
	})
	return won
}

// --- Mounts ---------------------------------------------------------------

type mountPoint struct {
	Point string
	// Dev is the mountinfo major:minor, verbatim: "0:0" for non-block
	// filesystems, "8:17" for sdb1. The write probe keys off it, the way
	// /sys/dev/block names its entries.
	Dev string
	// Flags is the mount-options field ("rw,nosuid", "ro,nosuid").
	Flags  string
	FSType string
	Source string
}

// mountedReadonly reports whether the mount itself is read-only, which is the
// kernel's own answer to "will a write to a file on this mount point ever
// succeed". It is independent of the device flag: a writable stick mounted
// -o ro refuses writes with EROFS just like a read-only one does.
func mountedReadonly(m mountPoint) bool {
	for _, f := range strings.Split(m.Flags, ",") {
		if f == "ro" {
			return true
		}
	}
	return false
}

// parseMountInfo reads /proc/self/mountinfo. Lines look like
//
//	36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw
//
// where the optional fields end at a lone "-". Malformed lines are skipped.
func parseMountInfo(r io.Reader) []mountPoint {
	var out []mountPoint
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		sep := -1
		for i := 6; i < len(fields); i++ {
			if fields[i] == "-" {
				sep = i
				break
			}
		}
		if len(fields) < 7 || sep < 0 || sep+2 >= len(fields) {
			continue
		}
		out = append(out, mountPoint{
			Point:  unescapeMountField(fields[4]),
			Dev:    fields[2],
			Flags:  fields[5],
			FSType: fields[sep+1],
			Source: unescapeMountField(fields[sep+2]),
		})
	}
	return out
}

// unescapeMountField undoes the kernel's octal escapes (\040 is a space).
func unescapeMountField(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// classifyMount maps a mount onto an existing channel and destination kind, or
// reports it should not be marked. Only network filesystems and removable
// block devices are in scope; everything else (the system disk, tmpfs, proc)
// is left alone, which keeps the permission-event volume, and the blast
// radius of a mistake, small.
//
// The strings are the existing collector channel constants and the
// destination-kind vocabulary in policy.DestinationKinds ("removable",
// "share"), reused verbatim.
func classifyMount(m mountPoint, removable func(dev string) bool) (channel, destKind string, ok bool) {
	switch m.FSType {
	case "nfs", "nfs4", "cifs", "smb3":
		return collector.ChannelNetworkShare, "share", true
	}
	if strings.HasPrefix(m.Source, "/dev/") && removable != nil && removable(m.Source) {
		return collector.ChannelUSB, "removable", true
	}
	return "", "", false
}

// opForMount is the operation a gated open on m carries into the decision
// layer.
//
// The question write-to-USB asks is one fanotify cannot see directly: a
// permission event has no open flags, so an open for read and an open that
// will write are indistinguishable from the mask alone. The one fact that
// does separate them at open time is the file's own size: a zero-byte open is
// the open that is about to create or truncate -- the moment a write is
// visible -- while an open of a file that already has bytes is classified
// read, exactly as the blocking path has always classified it.
//
// The write classification is earned, not assumed. Every input that is not a
// positive signal degrades to the read operation, which is the path the
// blocking path has covered and tested all along:
//
//   - the channel is not a removable one: the risk on a network share runs
//     the other way, and its opens keep the read classification;
//   - the mount is read-only (the mount's own flags say "ro"): nothing
//     writes to it, ever;
//   - the device's write-ability cannot be positively proven (no probe, or
//     the probe found nothing): "unknown" must not become "write", so a
//     read-only stick, a probe failure, or a non-Linux build all degrade to
//     the read rules, which are the covered legacy ones;
//   - the file has bytes in it: an in-place append to an existing file is not
//     visible at open time and stays a read.
//
// A zero-byte read of an empty file on a writable stick is classified as a
// write. That is deliberate: at open time the two are indistinguishable, and
// the cost of the misclassification is one extra decision round under a
// write-blocking policy, while the opposite error -- a write labelled a read
// and through the read-only rules -- is the exfiltration nobody wants
// silent.
func opForMount(channel string, m mountPoint, zeroSize bool, probe WritableProbe) string {
	if !zeroSize || channel != collector.ChannelUSB || mountedReadonly(m) {
		return collector.OpRead
	}
	if probe == nil || !probe.Writable(m.Dev, m.Source) {
		return collector.OpRead
	}
	return collector.OpWrite
}

// WritableProbe answers whether writes to a device can succeed at all. The
// answer is a bool, not an error, on purpose: only a positive read of the
// kernel's own read-only flag says "no", and every other outcome -- no
// probe, an unreadable sysfs, a device we cannot find -- is "unknown", which
// the caller treats as not writable. That is the fail-open direction:
// misclassifying an unknown device as writable would relabel reads as
// writes; relabeling an unknown one as read only keeps the covered legacy
// rules in force.
//
// Dev is the mountinfo major:minor field, verbatim (the way /sys/dev/block
// names its entries) and Source is the mount's source (a block device path
// like /dev/sdb1 on removable media).
type WritableProbe interface {
	Writable(dev, source string) bool
}

// markedMount is a classified mount the enforcer has marked.
type markedMount struct {
	mountPoint
	Channel  string
	DestKind string

	// The device behind a removable mount, read from sysfs when the mount
	// was marked (collectors.ProbeBlockDevice): its USB identity and whether
	// the volume is encrypted (nil: unknown). What a device-control rule on
	// a serial, a vendor or encryption is decided against.
	Serial    string
	VID       string
	PID       string
	Encrypted *bool
}

// mountRequest is the Request for one open of a regular file on a marked
// mount: everything except who opened it, which only /proc can say.
func mountRequest(m markedMount, path string, size int64, probe WritableProbe) Request {
	return Request{
		Channel:       m.Channel,
		Operation:     opForMount(m.Channel, m.mountPoint, size == 0, probe),
		Path:          path,
		Size:          size,
		DestKind:      m.DestKind,
		DestSerial:    m.Serial,
		DestVID:       m.VID,
		DestPID:       m.PID,
		DestEncrypted: m.Encrypted,
	}
}

// lookupMount finds the marked mount that contains path, preferring the
// longest mount point (a nested mount wins over its parent).
func lookupMount(path string, mounts []markedMount) (markedMount, bool) {
	var best markedMount
	found := false
	for _, m := range mounts {
		p := strings.TrimRight(m.Point, "/")
		if path != p && !strings.HasPrefix(path, p+"/") {
			continue
		}
		if !found || len(m.Point) > len(best.Point) {
			best, found = m, true
		}
	}
	return best, found
}

// --- Enforcer -------------------------------------------------------------

// EnforcerOptions configure an Enforcer.
type EnforcerOptions struct {
	Server *Server
	Log    *slog.Logger
	// Ctx bounds decisions; defaults to context.Background().
	Ctx context.Context
	// HardDeadline is the watchdog: past it the event is answered ALLOW no
	// matter what the decision path is doing. Defaults to ShimDeadline-500ms
	// and must be below ShimDeadline.
	HardDeadline time.Duration
	// OwnPID is this process. Its events are allowed immediately: our own
	// content inspection opens files on marked mounts, and deciding about
	// that open would wait on itself.
	OwnPID int32
	// GateReads adds FAN_ACCESS_PERM (every read) to FAN_OPEN_PERM. Off by
	// default because of the volume.
	GateReads bool
	// Resolve builds the Request for an event (path, size, process, user, and
	// the mount's channel). Returning false answers allow.
	Resolve func(pid int32, fd int32) (Request, bool)
	// Prefilter, when set, is asked first and on the reading goroutine: false
	// answers allow at once, with no goroutine, budget or decision. The app
	// gate marks whole home filesystems and uses it to let every process
	// that is not a watched sender through in microseconds.
	Prefilter func(pid int32) bool
}

// LocalOptions tune StartLocalEnforcer. The zero value is the safe default.
type LocalOptions struct {
	// GateReads also gates every read (FAN_ACCESS_PERM), not just opens.
	// Off by default: far more events for little extra coverage.
	GateReads bool
	// HardDeadline overrides the always-allow watchdog (see EnforcerOptions).
	HardDeadline time.Duration
	// Rescan is how often /proc/self/mountinfo is re-read to mark newly
	// inserted media. Default 30 s.
	Rescan time.Duration
}

// Enforcer applies fanotify permission events using a Server's Decider,
// budget and counters.
type Enforcer struct {
	opt EnforcerOptions
	sem chan struct{}
}

// NewEnforcer normalises the options. It does not touch the kernel.
func NewEnforcer(opt EnforcerOptions) *Enforcer {
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.Ctx == nil {
		opt.Ctx = context.Background()
	}
	if opt.HardDeadline <= 0 || opt.HardDeadline >= ShimDeadline {
		opt.HardDeadline = ShimDeadline - 500*time.Millisecond
	}
	if opt.OwnPID == 0 {
		opt.OwnPID = int32(os.Getpid())
	}
	return &Enforcer{opt: opt, sem: make(chan struct{}, MaxInFlight)}
}

// dispatch decodes a buffer and handles every event in it. A decode error is
// logged; the events decoded before it are still answered.
func (e *Enforcer) dispatch(buf []byte, fdio permIO) {
	evs, err := parsePermEvents(buf)
	if err != nil {
		e.opt.Log.Warn("fanotify buffer could not be fully decoded", "err", err)
	}
	for _, ev := range evs {
		e.handle(ev, fdio)
	}
}

// handle answers one event. It returns quickly: the decision runs on its own
// goroutine so the read loop keeps draining the queue.
//
// Everything except a policy deny from Server.Decide answers allow: own pid,
// non-permission events, overload, an unresolved path, a panic, and the hard
// watchdog.
func (e *Enforcer) handle(ev permEvent, fdio permIO) {
	r := newPermResponder(fdio, ev.FD)
	s := e.opt.Server

	if !ev.isPerm() {
		// Not something we must answer; just release the descriptor.
		fdio.closeFD(ev.FD)
		return
	}
	if ev.PID == e.opt.OwnPID {
		r.answer(true)
		return
	}
	if e.opt.Prefilter != nil && !e.opt.Prefilter(ev.PID) {
		r.answer(true)
		return
	}

	select {
	case e.sem <- struct{}{}:
	default:
		s.overloaded.Add(1)
		r.answer(true)
		return
	}

	hard := time.AfterFunc(e.opt.HardDeadline, func() {
		if r.answer(true) {
			s.timeouts.Add(1)
			e.opt.Log.Warn("fanotify hard deadline reached; permitting", "pid", ev.PID)
		}
	})

	go func() {
		defer func() { <-e.sem }()
		defer hard.Stop()
		defer func() {
			if v := recover(); v != nil {
				s.panics.Add(1)
				e.opt.Log.Error("fanotify decision panicked; permitting", "panic", v)
				r.answer(true)
			}
		}()

		if e.opt.Resolve == nil {
			r.answer(true)
			return
		}
		req, ok := e.opt.Resolve(ev.PID, ev.FD)
		if !ok {
			r.answer(true)
			return
		}
		resp := s.Decide(e.opt.Ctx, req)
		r.answer(resp.Decision != DecisionDeny)
	}()
}
