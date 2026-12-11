//go:build linux

package appcontrol

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// ErrUnsupported: the kernel or privileges do not allow the exec gate.
var ErrUnsupported = errors.New("appcontrol: fanotify exec permission events are not available")

const (
	fanAllow = 0x01
	fanDeny  = 0x02
	metaLen  = 24 // struct fanotify_event_metadata
)

// skipFS are pseudo filesystems no program is started from.
var skipFS = map[string]bool{
	"proc": true, "sysfs": true, "cgroup": true, "cgroup2": true, "devpts": true, "securityfs": true,
	"debugfs": true, "tracefs": true, "pstore": true, "bpf": true, "mqueue": true, "hugetlbfs": true,
	"configfs": true, "fusectl": true, "binfmt_misc": true, "autofs": true, "rpc_pipefs": true, "nsfs": true,
}

// Start gates every exec on the host's real filesystems until ctx ends. A
// gate that cannot answer in time lets the program run: the kernel waits on
// us, so every path below answers.
func Start(ctx context.Context, opt Options, log *slog.Logger) error {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_CONTENT|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK,
		unix.O_RDONLY|unix.O_LARGEFILE|unix.O_CLOEXEC)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsupported, err)
	}
	defer unix.Close(fd)
	marked := map[string]bool{}
	mark := func() int {
		n := 0
		for _, mp := range mounts() {
			if marked[mp] {
				continue
			}
			if err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_MOUNT, unix.FAN_OPEN_EXEC_PERM, unix.AT_FDCWD, mp); err == nil {
				marked[mp] = true
				n++
			}
		}
		return n
	}
	if mark() == 0 {
		return fmt.Errorf("%w: no mount could be marked", ErrUnsupported)
	}
	log.Info("app control exec gate active", "mounts", len(marked))
	cache := &HashCache{}
	helpers := helperPaths()
	inflight := make(chan struct{}, maxInflight)
	rescan := time.NewTicker(time.Minute)
	defer rescan.Stop()
	buf := make([]byte, 32<<10)
	for ctx.Err() == nil {
		select {
		case <-rescan.C:
			mark()
		default:
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		if _, err := unix.Poll(fds, 500); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		if fds[0].Revents&unix.POLLIN == 0 {
			continue
		}
		n, err := unix.Read(fd, buf)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		for off := 0; off+metaLen <= n; {
			evLen := int(binary.NativeEndian.Uint32(buf[off:]))
			mask := binary.NativeEndian.Uint64(buf[off+8:])
			evFD := int32(binary.NativeEndian.Uint32(buf[off+16:]))
			pid := int32(binary.NativeEndian.Uint32(buf[off+20:]))
			if evLen < metaLen {
				break
			}
			if evFD >= 0 {
				if mask&unix.FAN_OPEN_EXEC_PERM == 0 || pid == opt.OwnPID {
					respond(log, fd, evFD, true)
					unix.Close(int(evFD))
				} else {
					// Each start is decided on its own goroutine: a
					// publisher rule runs dpkg-query or rpm, whose own exec
					// comes back through this gate and must be answered
					// while the first decision waits for it. When too many
					// are in flight the start is let through rather than
					// stalling the machine (the gate's standing rule).
					select {
					case inflight <- struct{}{}:
						go func(evFD, pid int32) {
							defer func() { <-inflight }()
							respond(log, fd, evFD, decide(log, opt, cache, helpers, evFD, pid))
							unix.Close(int(evFD))
						}(evFD, pid)
					default:
						respond(log, fd, evFD, true)
						unix.Close(int(evFD))
					}
				}
			}
			off += evLen
		}
	}
	// Answer whatever is still being decided before the descriptor closes.
	for i := 0; i < cap(inflight); i++ {
		inflight <- struct{}{}
	}
	return nil
}

// maxInflight bounds concurrent decisions.
const maxInflight = 64

// helperPaths are the package tools the identity lookup runs: their starts
// by the agent itself are always allowed (see Start).
func helperPaths() map[string]bool {
	out := map[string]bool{}
	for _, name := range []string{"dpkg-query", "rpm"} {
		if p, err := exec.LookPath(name); err == nil {
			if r, err := filepath.EvalSymlinks(p); err == nil {
				p = r
			}
			out[p] = true
		}
	}
	return out
}

// parentPID reads PPid from /proc/<pid>/status.
func parentPID(pid int32) int32 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return -1
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "PPid:"); ok {
			n, err := strconv.Atoi(strings.TrimSpace(rest))
			if err != nil {
				return -1
			}
			return int32(n)
		}
	}
	return -1
}

// GatePanics counts exec decisions that panicked and were let through (the
// gate fails open: the kernel is waiting on the answer).
var GatePanics atomic.Uint64

func decide(log *slog.Logger, opt Options, cache *HashCache, helpers map[string]bool, evFD, pid int32) (allow bool) {
	defer func() {
		if v := recover(); v != nil {
			GatePanics.Add(1)
			log.Error("app control exec decision panicked; permitting", "panic", v, "pid", pid)
			allow = true
		}
	}()
	m := opt.Current()
	if m == nil {
		return true
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", evFD))
	if err != nil {
		return true
	}
	if helpers[exe] && parentPID(pid) == opt.OwnPID {
		return true
	}
	open := func() (io.ReadSeeker, int64, error) {
		var st unix.Stat_t
		if err := unix.Fstat(int(evFD), &st); err != nil {
			return nil, 0, err
		}
		return eventFile{io.NewSectionReader(fdReader(evFD), 0, st.Size), evFD}, st.Size, nil
	}
	h, hit, blocked := m.Decide(exe, Inputs{Open: open, Hashes: cache, Identify: opt.Identify, Authorized: opt.Authorized})
	if !hit {
		return true
	}
	if opt.Record != nil {
		opt.Record(h, pid, blocked)
	}
	return !blocked
}

// eventFile reads the fanotify event's descriptor and keys the cache by
// that descriptor's fstat, never by a second lookup of the path.
type eventFile struct {
	*io.SectionReader
	fd int32
}

func (e eventFile) FileKey() (FileKey, bool) { return fdKey(int(e.fd)) }

// fdReader reads at offsets without moving the shared file position.
type fdReader int32

func (f fdReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := unix.Pread(int(f), p, off)
	if err == nil && n == 0 && len(p) > 0 {
		return 0, io.EOF
	}
	return n, err
}

// RespondFailures counts answers the kernel did not take. The process
// waiting on such an event stays blocked until the group closes.
var RespondFailures atomic.Uint64

// respondLogEvery bounds how often a failed answer is logged.
const respondLogEvery = time.Minute

var lastRespondLog atomic.Int64 // unix nanoseconds

func respond(log *slog.Logger, group int, evFD int32, allow bool) {
	v := uint32(fanDeny)
	if allow {
		v = fanAllow
	}
	var b [8]byte
	binary.NativeEndian.PutUint32(b[0:4], uint32(evFD))
	binary.NativeEndian.PutUint32(b[4:8], v)
	if _, err := unix.Write(group, b[:]); err != nil {
		n := RespondFailures.Add(1)
		now := time.Now().UnixNano()
		last := lastRespondLog.Load()
		if now-last >= int64(respondLogEvery) && lastRespondLog.CompareAndSwap(last, now) {
			log.Warn("app control could not answer an exec permission event", "err", err, "failures", n)
		}
	}
}

// mounts lists mount points of real filesystems from /proc/self/mountinfo.
func mounts() []string {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return []string{"/"}
	}
	defer f.Close()
	return parseMountinfo(f)
}

func parseMountinfo(r io.Reader) []string {
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		left, right, ok := strings.Cut(sc.Text(), " - ")
		if !ok {
			continue
		}
		lf, rf := strings.Fields(left), strings.Fields(right)
		if len(lf) < 5 || len(rf) < 1 || skipFS[rf[0]] {
			continue
		}
		out = append(out, unescapeMount(lf[4]))
	}
	return out
}

func unescapeMount(s string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(s)
}
